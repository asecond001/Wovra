//! Crash-resumable, scope-first migrator from legacy `m1.db` into `HomeDb` and device-local
//! `PrivateMemoryDb` (ADR-002 §1.7, §3.3 #2; contracts §5.4).
//!
//! Routing order is fixed: **scope FIRST, then status**.
//! - `BuddyPrivate` memories, proposals (ALL pending & settled regardless of `linked_memory_id`),
//!   private grants (`device_holds_buddy`), and private/indeterminate audit entries go 100% into
//!   the device-local encrypted [`PrivateMemoryDb`] — NEVER into [`HomeDb`].
//! - Non-private `User`, `Project`, and validly mapped `TaskNote` items, plus `Buddy`, `Persona`,
//!   verified `m1_binding`, active `m1_policy` rows (plus explicit revocations from `m1_audit`,
//!   NEVER re-seeded), shared `m1_audit`, and non-private graph archive indices go into [`HomeDb`]
//!   with `(source_binding_id, source_table, source_row_id, source_version)` idempotency and
//!   per-scope split counters (`deletion_watermark`, `revision_base`).
//! - Legacy `m1_graph` rows are NEVER injected into live `task_graph` scheduling: terminal graphs
//!   (`merged`, `handed_off`, `failed`) become read-only archives, while live-less non-terminal
//!   graphs (`ready_to_integrate`, `paused`, `conflict`) become quarantined read-only archives
//!   marked for explicit user resubmission.

use crate::{
    HomeDb, PrivateImportLedgerSummary, PrivateImportRowEntry, PrivateMemoryDb, PrivateMemoryInput,
    PrivateMemoryPayload, PrivateProposalInput, PrivateProposalPayload, Result, StoreError,
    util::{canonical_json, framed_digest, wall_ms},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use wovra_protocol::{hex, sha256, v1::MemoryProposalStatusProto};

const BATCH_SIZE: usize = 256;
const DEFAULT_PRIVATE_LEASE_MS: u64 = 24 * 60 * 60 * 1000;

/// Fault injection points for crash-resume migration tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum M1MigrationFault {
    AfterFreeze,
    AfterPrivateCopy,
    AfterFirstHomeBatch,
    AfterHomeCopyBeforeVerify,
    AfterVerifyBeforeSwitch,
}

/// Reasons a migration is blocked before copying begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum M1MigrationBlocker {
    LiveProcesses(usize),
    RunningOrMergingGraphs(Vec<String>),
    PendingMergeLedger(usize),
    UnknownBudgetLedger(usize),
    UnscrubbedDeletes { pending_gen: u64, done_gen: u64 },
}

/// A local-only quarantine record (never uploaded to `HomeDb`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalQuarantineItem {
    pub kind: String,
    pub source_id: String,
    pub reason: String,
}

/// A read-only local archive entry for a legacy `m1_graph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedM1Graph {
    pub graph_id: String,
    pub original_status: String,
    pub requires_resubmission: bool,
    pub old_approvals_voided: bool,
    pub summary_digest: String,
}

/// Per-scope non-private verification totals written to `import_checkpoint_scope`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeMigrationCounts {
    pub live_count: u64,
    pub tombstone_count: u64,
    pub proposal_count: u64,
    pub deletion_watermark: u64,
    pub revision_base: u64,
}

/// Full report returned by [`migrate_m1_db_scope_first`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M1MigrationReport {
    pub source_binding_id: String,
    pub whole_db_digest: String,
    pub shared_export_digest: [u8; 32],
    pub stage: String,
    pub private_memories_migrated: u64,
    pub private_proposals_migrated: u64,
    pub private_grants_migrated: u64,
    pub private_audits_migrated: u64,
    pub shared_memories_migrated: u64,
    pub shared_tombstones_migrated: u64,
    pub shared_proposals_migrated: u64,
    pub shared_grants_migrated: u64,
    pub shared_revocations_recorded: u64,
    pub shared_audits_migrated: u64,
    pub buddies_migrated: u64,
    pub personas_migrated: u64,
    pub repo_bindings_migrated: u64,
    pub task_notes_migrated: u64,
    pub scope_counts: BTreeMap<(String, String), ScopeMigrationCounts>,
    pub archived_graphs: Vec<ArchivedM1Graph>,
    pub local_quarantine: Vec<LocalQuarantineItem>,
}

/// Outcome of attempting to migrate `m1.db`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum M1MigrationOutcome {
    Completed(Box<M1MigrationReport>),
    Blocked(Vec<M1MigrationBlocker>),
}

/// Crash-resumable, scope-first migration from a legacy `m1.db` into `home_db` and device-local
/// `private_db`.
///
/// `device_map` translates legacy local `m1` device IDs (e.g. `"dev-local"`) to canonical Home
/// device IDs. Any unmapped `device_holds_buddy` grant is NOT granted; any `BuddyPrivate` row
/// whose mapped device does not match `private_db.device_id()` is quarantined locally.
pub fn migrate_m1_db_scope_first(
    m1_db_path: impl AsRef<Path>,
    home_db: &mut HomeDb,
    private_db: &mut PrivateMemoryDb,
    device_map: &BTreeMap<String, String>,
    binding_id: &str,
) -> Result<M1MigrationOutcome> {
    migrate_m1_db_scope_first_with_fault(m1_db_path, home_db, private_db, device_map, binding_id, None)
}

/// Same as [`migrate_m1_db_scope_first`], with an optional deterministic crash point for testing
/// crash-resume idempotency and count/digest verification.
pub fn migrate_m1_db_scope_first_with_fault(
    m1_db_path: impl AsRef<Path>,
    home_db: &mut HomeDb,
    private_db: &mut PrivateMemoryDb,
    device_map: &BTreeMap<String, String>,
    binding_id: &str,
    fault: Option<M1MigrationFault>,
) -> Result<M1MigrationOutcome> {
    if binding_id.is_empty() {
        return Err(StoreError::Corrupt("binding_id cannot be empty".into()));
    }
    let m1_path = m1_db_path.as_ref();
    let frozen_path = frozen_snapshot_path(private_db.db_path(), binding_id);
    let existing_private_run = private_db.load_import_run(binding_id)?;

    // 1. Freeze a WAL-consistent snapshot of m1.db using SQLite Online Backup API BEFORE
    //    starting migration, or verify and reuse the frozen snapshot on crash-resume.
    if let Some((_, ref recorded)) = existing_private_run {
        if !frozen_path.exists() {
            return Err(StoreError::Corrupt(format!(
                "frozen m1 snapshot '{}' missing on migration resume for '{binding_id}'",
                frozen_path.display()
            )));
        }
        let actual_digest = hex(&sha256(&fs::read(&frozen_path)?));
        if actual_digest != recorded.whole_db_digest {
            return Err(StoreError::Corrupt(format!(
                "frozen m1 snapshot digest mismatch on resume: expected {}, got {actual_digest}",
                recorded.whole_db_digest
            )));
        }
    } else {
        // Pre-check live source (including WAL) before freezing so blocked migrations never leave
        // behind a frozen copy.
        {
            let live_conn = Connection::open_with_flags(
                m1_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            live_conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
            let blockers = check_blockers(&live_conn)?;
            if !blockers.is_empty() {
                return Ok(M1MigrationOutcome::Blocked(blockers));
            }
        }
        freeze_m1_snapshot(m1_path, &frozen_path)?;
    }

    let m1 = Connection::open_with_flags(
        &frozen_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    m1.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;

    // Re-check blockers on the frozen WAL-consistent snapshot itself.
    let blockers = check_blockers(&m1)?;
    if !blockers.is_empty() {
        return Ok(M1MigrationOutcome::Blocked(blockers));
    }

    // 2. Read and classify the frozen m1 snapshot strictly scope-first.
    let now_ms = wall_ms();
    let plan = build_migration_plan(&m1, &frozen_path, private_db.device_id(), device_map, now_ms)?;

    // 3. Stage: frozen — compute and persist immutable frozen import decisions (independent of
    //    mutable `HomeDb.import_row`), bind their SHA-256 digest in `PrivateMemoryDb`, and
    //    initialize `import_run` atomically before any batch writes!
    let decisions_path = frozen_decisions_path(private_db.db_path(), binding_id);
    let existing_home_stage = load_home_import_stage(home_db.connection(), binding_id)?;
    let (frozen_decisions, decisions_digest) = if existing_home_stage.is_none() {
        let tx = Transaction::new_unchecked(home_db.connection(), TransactionBehavior::Immediate)?;
        let decisions = compute_frozen_decisions(&tx, &plan)?;
        let digest = persist_frozen_decisions(&decisions_path, &decisions)?;
        let private_summary = PrivateImportLedgerSummary {
            whole_db_digest: plan.whole_db_digest.clone(),
            frozen_decisions_digest: digest.clone(),
            private_memory_count: plan.private_memories.len() as u64,
            private_proposal_count: plan.private_proposals.len() as u64,
            private_audit_count: plan.private_audits.len() as u64,
            quarantined_count: plan.local_quarantine.len() as u64,
            private_revision: plan.old_memory_revision,
            private_erased_through_gen: plan.old_scrub_done_gen,
        };
        private_db.upsert_import_run(binding_id, "frozen", &private_summary)?;
        tx.execute(
            "INSERT INTO import_run (source_binding_id, device_id, shared_export_digest, last_batch_no, stage, shared_counts_json)
             VALUES (?1, ?2, ?3, 0, 'frozen', ?4)",
            params![binding_id, private_db.device_id(), &plan.shared_export_digest[..], plan.shared_counts_json],
        )?;
        tx.commit()?;
        (decisions, digest)
    } else {
        // Verify digest matches previous run on resume (prevents mismatched source DB).
        verify_home_import_run_digest(home_db.connection(), binding_id, &plan.shared_export_digest)?;
        let Some((_, ref recorded)) = existing_private_run else {
            return Err(StoreError::Corrupt(format!(
                "missing private_import_run on resume for '{binding_id}'"
            )));
        };
        let decisions = load_and_verify_frozen_decisions(&decisions_path, &recorded.frozen_decisions_digest)?;
        (decisions, recorded.frozen_decisions_digest.clone())
    };
    let private_summary = PrivateImportLedgerSummary {
        whole_db_digest: plan.whole_db_digest.clone(),
        frozen_decisions_digest: decisions_digest,
        private_memory_count: plan.private_memories.len() as u64,
        private_proposal_count: plan.private_proposals.len() as u64,
        private_audit_count: plan.private_audits.len() as u64,
        quarantined_count: plan.local_quarantine.len() as u64,
        private_revision: plan.old_memory_revision,
        private_erased_through_gen: plan.old_scrub_done_gen,
    };
    if fault == Some(M1MigrationFault::AfterFreeze) {
        return Err(StoreError::Crashed(crate::Fault::AfterCommit));
    }

    // 4. Stage: private_done (100% of BuddyPrivate -> PrivateMemoryDb, ZERO private items to HomeDb).
    let priv_stage =
        private_db.load_import_run(binding_id)?.map(|(s, _)| s).unwrap_or_else(|| "frozen".to_owned());
    if stage_rank_private(&priv_stage) < stage_rank_private("copied") {
        apply_private_plan(private_db, binding_id, &plan)?;
        private_db.set_erased_through_gen_at_least(plan.old_scrub_done_gen)?;
        private_db.upsert_import_run(binding_id, "copied", &private_summary)?;
    }
    advance_home_stage_if_below(home_db, binding_id, "private_done")?;
    if fault == Some(M1MigrationFault::AfterPrivateCopy) {
        return Err(StoreError::Crashed(crate::Fault::AfterCommit));
    }

    // 5. Stage: home_copied -> verified (batched transactions, idempotent per batch & per row).
    let home_stage = load_home_import_stage(home_db.connection(), binding_id)?
        .unwrap_or_else(|| "private_done".to_owned());
    if stage_rank_home(&home_stage) < stage_rank_home("verified") {
        apply_shared_batches(home_db, binding_id, &plan, fault)?;
        if fault == Some(M1MigrationFault::AfterHomeCopyBeforeVerify) {
            return Err(StoreError::Crashed(crate::Fault::AfterCommit));
        }
        verify_private_rows_exact(private_db, &plan)?;
        finalize_home_verification(home_db, binding_id, &plan, &frozen_decisions)?;
    } else {
        // Re-verify PrivateMemoryDb before final atomic Home verify+switch.
        verify_private_rows_exact(private_db, &plan)?;
    }

    if stage_rank_private(&private_db.load_import_run(binding_id)?.map(|(s, _)| s).unwrap_or_default())
        < stage_rank_private("verified")
    {
        private_db.upsert_import_run(binding_id, "verified", &private_summary)?;
    }

    if fault == Some(M1MigrationFault::AfterVerifyBeforeSwitch) {
        return Err(StoreError::Crashed(crate::Fault::AfterCommit));
    }

    // 6. Stage: switched — execute ALL final Home verification checks (including `m1_scrub`,
    //    `m1_memory_revision`, frozen dispositions, and target body hashes) AND transition to
    //    `stage = 'switched'` atomically inside ONE `BEGIN IMMEDIATE` transaction!
    verify_and_switch_home_tx(home_db, binding_id, &plan, &frozen_decisions)?;
    let final_stage =
        load_home_import_stage(home_db.connection(), binding_id)?.unwrap_or_else(|| "switched".to_owned());

    Ok(M1MigrationOutcome::Completed(Box::new(M1MigrationReport {
        source_binding_id: binding_id.to_owned(),
        whole_db_digest: plan.whole_db_digest,
        shared_export_digest: plan.shared_export_digest,
        stage: final_stage,
        private_memories_migrated: plan.private_memories.len() as u64,
        private_proposals_migrated: plan.private_proposals.len() as u64,
        private_grants_migrated: plan.private_grants.len() as u64,
        private_audits_migrated: plan.private_audits.len() as u64,
        shared_memories_migrated: plan.shared_live_count,
        shared_tombstones_migrated: plan.shared_tombstone_count,
        shared_proposals_migrated: plan.shared_proposal_count,
        shared_grants_migrated: plan.shared_grant_count,
        shared_revocations_recorded: plan.shared_revocation_count,
        shared_audits_migrated: plan.shared_audit_count,
        buddies_migrated: plan.buddies_count,
        personas_migrated: plan.personas_count,
        repo_bindings_migrated: plan.repo_bindings_count,
        task_notes_migrated: plan.task_notes_count,
        scope_counts: plan.scope_counts,
        archived_graphs: plan.archived_graphs,
        local_quarantine: plan.local_quarantine,
    })))
}

// ---------------------------------------------------------------- pre-checks

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

fn check_blockers(m1: &Connection) -> Result<Vec<M1MigrationBlocker>> {
    let mut blockers = vec![];
    if table_exists(m1, "m1_process")? {
        let count: i64 = m1.query_row("SELECT COUNT(*) FROM m1_process", [], |r| r.get(0))?;
        if count > 0 {
            blockers.push(M1MigrationBlocker::LiveProcesses(count as usize));
        }
    }
    if table_exists(m1, "m1_graph")? {
        let mut st =
            m1.prepare("SELECT id FROM m1_graph WHERE status IN ('running', 'merging') ORDER BY id")?;
        let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
        if !ids.is_empty() {
            blockers.push(M1MigrationBlocker::RunningOrMergingGraphs(ids));
        }
    }
    if table_exists(m1, "m1_merge_ledger")? {
        let count: i64 =
            m1.query_row("SELECT COUNT(*) FROM m1_merge_ledger WHERE status = 'pending'", [], |r| r.get(0))?;
        if count > 0 {
            blockers.push(M1MigrationBlocker::PendingMergeLedger(count as usize));
        }
    }
    if table_exists(m1, "m1_budget_ledger")? {
        let count: i64 = m1.query_row(
            "SELECT COUNT(*) FROM m1_budget_ledger WHERE kind IN ('unknown', 'cost_unknown', 'held')",
            [],
            |r| r.get(0),
        )?;
        if count > 0 {
            blockers.push(M1MigrationBlocker::UnknownBudgetLedger(count as usize));
        }
    }
    if table_exists(m1, "m1_scrub")? {
        let row: Option<(i64, i64)> = m1
            .query_row("SELECT pending_gen, done_gen FROM m1_scrub WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((pending, done)) = row
            && pending > done
        {
            blockers.push(M1MigrationBlocker::UnscrubbedDeletes {
                pending_gen: pending as u64,
                done_gen: done as u64,
            });
        }
    }
    Ok(blockers)
}

// ---------------------------------------------------------------- plan building

#[derive(Debug, Clone)]
enum ParsedScope {
    User,
    Project(String),
    BuddyPrivate { buddy_id: String, device_id: String },
    TaskNote { attempt_id: String },
    Unknown(String),
}

fn parse_scope_key(scope_key: &str) -> ParsedScope {
    if scope_key == "user" {
        return ParsedScope::User;
    }
    if let Some(project) = scope_key.strip_prefix("project/")
        && !project.is_empty()
        && !project.contains('/')
    {
        return ParsedScope::Project(project.to_owned());
    }
    if let Some(rest) = scope_key.strip_prefix("buddy_private/") {
        let mut parts = rest.split('/');
        if let (Some(buddy), Some(dev), None) = (parts.next(), parts.next(), parts.next())
            && !buddy.is_empty()
            && !dev.is_empty()
        {
            return ParsedScope::BuddyPrivate { buddy_id: buddy.to_owned(), device_id: dev.to_owned() };
        }
    }
    if let Some(attempt_id) = scope_key.strip_prefix("task_note/")
        && !attempt_id.is_empty()
        && !attempt_id.contains('/')
    {
        return ParsedScope::TaskNote { attempt_id: attempt_id.to_owned() };
    }
    ParsedScope::Unknown(scope_key.to_owned())
}

#[derive(Debug, Clone)]
struct PrivateMemoryPlan {
    memory_id: String,
    buddy_id: String,
    version: u64,
    tombstoned: bool,
    expires_at_ms: Option<u64>,
    payload: Option<PrivateMemoryPayload>,
}

#[derive(Debug, Clone)]
struct PrivateGrantPlan {
    buddy_id: String,
    granted_by: String,
    granted_at_ms: u64,
    lease_expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct PrivateAuditPlan {
    at_ms: u64,
    action: String,
    target: String,
    allowed: bool,
    reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum SharedEntry {
    MemoryLive {
        memory_id: String,
        scope_kind: String,
        scope_id: String,
        dedup_key: String,
        version: u64,
        expires_at_ms: Option<u64>,
        title: String,
        content: String,
        body_json: String,
    },
    MemoryTombstone {
        memory_id: String,
        scope_kind: String,
        scope_id: String,
        version: u64,
        expires_at_ms: Option<u64>,
        scrub_gen: Option<u64>,
    },
    Proposal {
        proposal_id: String,
        scope_kind: String,
        scope_id: String,
        state: i32,
        source_version: u64,
        target_version: u64,
        content_digest: Vec<u8>,
        linked_memory_id: Option<String>,
        body_json: String,
    },
    Grant {
        grant_kind: String,
        subject: String,
        object: String,
        granted_by: String,
        granted_at_ms: u64,
    },
    GrantRevocation {
        grant_kind: String,
        subject: String,
        object: String,
        revoked_by: String,
        revoked_at_ms: u64,
    },
    Audit {
        source_id: String,
        at_ms: u64,
        actor: String,
        action: String,
        target: String,
        allowed: bool,
        reason: String,
    },
    Buddy {
        buddy_id: String,
        body_json: String,
    },
    Persona {
        persona_id: String,
        body_json: String,
    },
    RepoBinding {
        source_id: String,
        repo_id: String,
        device_id: String,
        trusted_root_oid: String,
        object_format: String,
        canonical_root: String,
        baseline_commit: String,
        verified_at_ms: u64,
        body_json: String,
    },
    GraphArchive {
        graph_id: String,
        version: u64,
        status: String,
        requires_resubmission: bool,
        summary_digest: String,
    },
    MergeLedgerArchive {
        source_id: String,
        graph_id: String,
        status: String,
    },
    BudgetLedgerArchive {
        source_id: String,
        graph_id: String,
        kind: String,
        units: u64,
    },
}

impl SharedEntry {
    fn source_key(&self) -> (&'static str, String, u64) {
        match self {
            Self::MemoryLive { memory_id, version, .. }
            | Self::MemoryTombstone { memory_id, version, .. } => ("m1_memory", memory_id.clone(), *version),
            Self::Proposal { proposal_id, source_version, .. } => {
                ("m1_memory_proposal", proposal_id.clone(), *source_version)
            }
            Self::Grant { grant_kind, subject, object, .. } => {
                ("m1_policy", format!("{grant_kind}:{subject}->{object}"), 1)
            }
            Self::GrantRevocation { grant_kind, subject, object, .. } => {
                ("m1_policy", format!("revoke:{grant_kind}:{subject}->{object}"), 1)
            }
            Self::Audit { source_id, .. } => ("m1_audit", source_id.clone(), 1),
            Self::Buddy { buddy_id, .. } => ("m1_buddy", buddy_id.clone(), 1),
            Self::Persona { persona_id, .. } => ("m1_persona", persona_id.clone(), 1),
            Self::RepoBinding { source_id, .. } => ("m1_binding", source_id.clone(), 1),
            Self::GraphArchive { graph_id, version, .. } => ("m1_graph", graph_id.clone(), *version),
            Self::MergeLedgerArchive { source_id, .. } => ("m1_merge_ledger", source_id.clone(), 1),
            Self::BudgetLedgerArchive { source_id, .. } => ("m1_budget_ledger", source_id.clone(), 1),
        }
    }

    fn entry_digest(&self) -> Result<[u8; 32]> {
        let v = serde_json::to_value(self)?;
        let c = canonical_json(&v)?;
        Ok(framed_digest("wovra/m1-import-entry/v1", &[c.as_bytes()]))
    }
}

struct SharedBatch {
    batch_no: u64,
    entries: Vec<(SharedEntry, [u8; 32])>,
    batch_digest: [u8; 32],
    is_last: bool,
}

struct MigrationPlan {
    whole_db_digest: String,
    old_scrub_done_gen: u64,
    old_memory_revision: u64,
    private_memories: Vec<PrivateMemoryPlan>,
    private_proposals: Vec<PrivateProposalInput>,
    private_grants: Vec<PrivateGrantPlan>,
    private_audits: Vec<PrivateAuditPlan>,
    batches: Vec<SharedBatch>,
    scope_counts: BTreeMap<(String, String), ScopeMigrationCounts>,
    checkpoint_digest: [u8; 32],
    shared_export_digest: [u8; 32],
    shared_counts_json: String,
    totals_json: String,
    shared_live_count: u64,
    shared_tombstone_count: u64,
    shared_proposal_count: u64,
    shared_grant_count: u64,
    shared_revocation_count: u64,
    shared_audit_count: u64,
    buddies_count: u64,
    personas_count: u64,
    repo_bindings_count: u64,
    task_notes_count: u64,
    archived_graphs: Vec<ArchivedM1Graph>,
    local_quarantine: Vec<LocalQuarantineItem>,
}

fn build_migration_plan(
    m1: &Connection,
    m1_path: &Path,
    local_device_id: &str,
    device_map: &BTreeMap<String, String>,
    now_ms: u64,
) -> Result<MigrationPlan> {
    let raw_bytes = fs::read(m1_path)?;
    let whole_db_digest = hex(&sha256(&raw_bytes));

    let old_scrub_done_gen: u64 = if table_exists(m1, "m1_scrub")? {
        m1.query_row("SELECT done_gen FROM m1_scrub WHERE id = 1", [], |r| r.get::<_, i64>(0))
            .optional()?
            .unwrap_or(0) as u64
    } else {
        0
    };
    let old_memory_revision: u64 = if table_exists(m1, "m1_memory_revision")? {
        m1.query_row("SELECT revision FROM m1_memory_revision WHERE id = 1", [], |r| r.get::<_, i64>(0))
            .optional()?
            .unwrap_or(1) as u64
    } else {
        1
    };

    // Build trusted attempt_id -> archived task ID map strictly from m1_attempt + m1_node + m1_graph.
    let task_note_map = build_attempt_to_task_map(m1)?;

    let mut private_memories = vec![];
    let mut private_proposals = vec![];
    let mut private_grants = vec![];
    let mut private_audits = vec![];
    let mut shared_entries: Vec<SharedEntry> = vec![];
    let mut local_quarantine: Vec<LocalQuarantineItem> = vec![];
    let mut archived_graphs: Vec<ArchivedM1Graph> = vec![];

    // Always include `user` scope in checkpoint scopes (required by `import_run_verified` trigger).
    let mut scope_counts: BTreeMap<(String, String), ScopeMigrationCounts> = BTreeMap::new();
    scope_counts.insert(("user".into(), String::new()), ScopeMigrationCounts::default());

    // Track per-scope distinct deleted non-private memory IDs to compute split deletion_watermark.
    let mut scope_deleted_ids: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    // Track memory_id / proposal_id -> scope for shared items and private item IDs for audit classification.
    let mut shared_memory_scopes: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut shared_proposal_scopes: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut private_memory_ids: BTreeSet<String> = BTreeSet::new();
    let mut private_proposal_ids: BTreeSet<String> = BTreeSet::new();

    let mut shared_live_count = 0u64;
    let mut shared_tombstone_count = 0u64;
    let mut shared_proposal_count = 0u64;
    let mut shared_grant_count = 0u64;
    let mut shared_revocation_count = 0u64;
    let mut shared_audit_count = 0u64;
    let mut buddies_count = 0u64;
    let mut personas_count = 0u64;
    let mut repo_bindings_count = 0u64;
    let mut task_notes_count = 0u64;

    // 1. m1_memory: Route strictly by SCOPE FIRST, then status.
    if table_exists(m1, "m1_memory")? {
        let mut st = m1.prepare(
            "SELECT id, scope_key, dedup_key, allowed_models, expires_at_ms, version, tombstoned, scrub_gen, updated_at_ms, body
             FROM m1_memory ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                r.get::<_, i64>(5)? as u64,
                r.get::<_, i64>(6)? != 0,
                r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
                r.get::<_, i64>(8)? as u64,
                r.get::<_, String>(9)?,
            ))
        })?;
        for row in rows {
            let (
                id,
                scope_key,
                dedup_key,
                allowed_models_json,
                expires_at_ms,
                version,
                tombstoned,
                scrub_gen,
                updated_at_ms,
                body,
            ) = row?;

            match parse_scope_key(&scope_key) {
                ParsedScope::BuddyPrivate { buddy_id, device_id } => {
                    private_memory_ids.insert(id.clone());
                    let mapped_dev = resolve_device_id(&device_id, device_map);
                    if mapped_dev.as_deref() != Some(local_device_id) {
                        local_quarantine.push(LocalQuarantineItem {
                            kind: "m1_memory_private_wrong_device".into(),
                            source_id: id,
                            reason: format!(
                                "buddy_private row belongs to device '{device_id}', not local '{local_device_id}'"
                            ),
                        });
                        continue;
                    }
                    let payload = if tombstoned {
                        None
                    } else {
                        Some(parse_private_memory_payload(&body, &allowed_models_json, updated_at_ms)?)
                    };
                    private_memories.push(PrivateMemoryPlan {
                        memory_id: id,
                        buddy_id,
                        version,
                        tombstoned,
                        expires_at_ms,
                        payload,
                    });
                }
                ParsedScope::User => {
                    let sk = ("user".to_owned(), String::new());
                    shared_memory_scopes.insert(id.clone(), sk.clone());
                    let counts = scope_counts.entry(sk.clone()).or_default();
                    if tombstoned {
                        counts.tombstone_count += 1;
                        shared_tombstone_count += 1;
                        scope_deleted_ids.entry(sk).or_default().insert(id.clone());
                        shared_entries.push(SharedEntry::MemoryTombstone {
                            memory_id: id,
                            scope_kind: "user".into(),
                            scope_id: String::new(),
                            version,
                            expires_at_ms,
                            scrub_gen,
                        });
                    } else {
                        counts.live_count += 1;
                        shared_live_count += 1;
                        let (title, content, normalized_body) =
                            normalize_shared_memory_body(&body, &allowed_models_json)?;
                        shared_entries.push(SharedEntry::MemoryLive {
                            memory_id: id,
                            scope_kind: "user".into(),
                            scope_id: String::new(),
                            dedup_key,
                            version,
                            expires_at_ms,
                            title,
                            content,
                            body_json: normalized_body,
                        });
                    }
                }
                ParsedScope::Project(project_id) => {
                    let sk = ("project".to_owned(), project_id.clone());
                    shared_memory_scopes.insert(id.clone(), sk.clone());
                    let counts = scope_counts.entry(sk.clone()).or_default();
                    if tombstoned {
                        counts.tombstone_count += 1;
                        shared_tombstone_count += 1;
                        scope_deleted_ids.entry(sk).or_default().insert(id.clone());
                        shared_entries.push(SharedEntry::MemoryTombstone {
                            memory_id: id,
                            scope_kind: "project".into(),
                            scope_id: project_id,
                            version,
                            expires_at_ms,
                            scrub_gen,
                        });
                    } else {
                        counts.live_count += 1;
                        shared_live_count += 1;
                        let (title, content, normalized_body) =
                            normalize_shared_memory_body(&body, &allowed_models_json)?;
                        shared_entries.push(SharedEntry::MemoryLive {
                            memory_id: id,
                            scope_kind: "project".into(),
                            scope_id: project_id,
                            dedup_key,
                            version,
                            expires_at_ms,
                            title,
                            content,
                            body_json: normalized_body,
                        });
                    }
                }
                ParsedScope::TaskNote { attempt_id } => {
                    if let Some(archived_tid) = task_note_map.get(&attempt_id) {
                        let sk = ("task".to_owned(), archived_tid.clone());
                        shared_memory_scopes.insert(id.clone(), sk.clone());
                        let counts = scope_counts.entry(sk.clone()).or_default();
                        task_notes_count += 1;
                        if tombstoned {
                            counts.tombstone_count += 1;
                            shared_tombstone_count += 1;
                            scope_deleted_ids.entry(sk).or_default().insert(id.clone());
                            shared_entries.push(SharedEntry::MemoryTombstone {
                                memory_id: id,
                                scope_kind: "task".into(),
                                scope_id: archived_tid.clone(),
                                version,
                                expires_at_ms,
                                scrub_gen,
                            });
                        } else {
                            counts.live_count += 1;
                            shared_live_count += 1;
                            let (title, content, normalized_body) =
                                normalize_shared_memory_body(&body, &allowed_models_json)?;
                            shared_entries.push(SharedEntry::MemoryLive {
                                memory_id: id,
                                scope_kind: "task".into(),
                                scope_id: archived_tid.clone(),
                                dedup_key,
                                version,
                                expires_at_ms,
                                title,
                                content,
                                body_json: normalized_body,
                            });
                        }
                    } else {
                        local_quarantine.push(LocalQuarantineItem {
                            kind: "m1_task_note_orphan".into(),
                            source_id: id,
                            reason: format!(
                                "task_note attempt_id '{attempt_id}' has no unique trusted m1_attempt/m1_node/m1_graph match"
                            ),
                        });
                    }
                }
                ParsedScope::Unknown(raw) => {
                    local_quarantine.push(LocalQuarantineItem {
                        kind: "m1_memory_unknown_scope".into(),
                        source_id: id,
                        reason: format!("unrecognized scope_key '{raw}'"),
                    });
                }
            }
        }
    }

    // 2. m1_memory_proposal: Route strictly by SCOPE FIRST, then status (regardless of linked_memory_id!).
    if table_exists(m1, "m1_memory_proposal")? {
        let mut st = m1.prepare(
            "SELECT id, scope_key, status, version, linked_memory_id, created_at_ms, body
             FROM m1_memory_proposal ORDER BY id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? as u64,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)? as u64,
                r.get::<_, String>(6)?,
            ))
        })?;
        for row in rows {
            let (id, scope_key, status, version, linked_memory_id, created_at_ms, body) = row?;
            match parse_scope_key(&scope_key) {
                ParsedScope::BuddyPrivate { buddy_id, device_id } => {
                    private_proposal_ids.insert(id.clone());
                    let mapped_dev = resolve_device_id(&device_id, device_map);
                    if mapped_dev.as_deref() != Some(local_device_id) {
                        local_quarantine.push(LocalQuarantineItem {
                            kind: "m1_proposal_private_wrong_device".into(),
                            source_id: id,
                            reason: format!(
                                "buddy_private proposal belongs to device '{device_id}', not local '{local_device_id}'"
                            ),
                        });
                        continue;
                    }
                    let payload = parse_private_proposal_payload(&body, created_at_ms)?;
                    private_proposals.push(PrivateProposalInput {
                        proposal_id: id,
                        buddy_id,
                        state: status,
                        version,
                        memory_id: linked_memory_id,
                        payload,
                    });
                }
                ParsedScope::User => {
                    let sk = ("user".to_owned(), String::new());
                    shared_proposal_scopes.insert(id.clone(), sk.clone());
                    scope_counts.entry(sk).or_default().proposal_count += 1;
                    shared_proposal_count += 1;
                    shared_entries.push(build_shared_proposal(
                        id,
                        "user".into(),
                        String::new(),
                        &status,
                        version,
                        linked_memory_id,
                        &body,
                    )?);
                }
                ParsedScope::Project(project_id) => {
                    let sk = ("project".to_owned(), project_id.clone());
                    shared_proposal_scopes.insert(id.clone(), sk.clone());
                    scope_counts.entry(sk).or_default().proposal_count += 1;
                    shared_proposal_count += 1;
                    shared_entries.push(build_shared_proposal(
                        id,
                        "project".into(),
                        project_id,
                        &status,
                        version,
                        linked_memory_id,
                        &body,
                    )?);
                }
                ParsedScope::TaskNote { attempt_id } => {
                    if let Some(archived_tid) = task_note_map.get(&attempt_id) {
                        let sk = ("task".to_owned(), archived_tid.clone());
                        shared_proposal_scopes.insert(id.clone(), sk.clone());
                        scope_counts.entry(sk).or_default().proposal_count += 1;
                        shared_proposal_count += 1;
                        task_notes_count += 1;
                        shared_entries.push(build_shared_proposal(
                            id,
                            "task".into(),
                            archived_tid.clone(),
                            &status,
                            version,
                            linked_memory_id,
                            &body,
                        )?);
                    } else {
                        local_quarantine.push(LocalQuarantineItem {
                            kind: "m1_task_note_proposal_orphan".into(),
                            source_id: id,
                            reason: format!("task_note proposal attempt_id '{attempt_id}' cannot be mapped"),
                        });
                    }
                }
                ParsedScope::Unknown(raw) => {
                    local_quarantine.push(LocalQuarantineItem {
                        kind: "m1_proposal_unknown_scope".into(),
                        source_id: id,
                        reason: format!("unrecognized scope_key '{raw}'"),
                    });
                }
            }
        }
    }

    // 3. m1_policy: migrate ONLY existing rows; never re-seed missing rows!
    let mut active_shared_grants: BTreeSet<(String, String, String)> = BTreeSet::new();
    if table_exists(m1, "m1_policy")? {
        let mut st = m1.prepare(
            "SELECT grant_kind, subject, object, granted_by, granted_at_ms
             FROM m1_policy ORDER BY grant_kind, subject, object",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)? as u64,
            ))
        })?;
        for row in rows {
            let (grant_kind, subject, object, granted_by, granted_at_ms) = row?;
            match grant_kind.as_str() {
                "device_holds_buddy" => {
                    if resolve_device_id(&subject, device_map).as_deref() == Some(local_device_id) {
                        private_grants.push(PrivateGrantPlan {
                            buddy_id: object,
                            granted_by,
                            granted_at_ms,
                            lease_expires_at_ms: now_ms.saturating_add(DEFAULT_PRIVATE_LEASE_MS),
                        });
                    } else {
                        local_quarantine.push(LocalQuarantineItem {
                            kind: "m1_policy_unmapped_device".into(),
                            source_id: format!("{subject}->{object}"),
                            reason: format!(
                                "device_holds_buddy subject '{subject}' does not map to local device '{local_device_id}'"
                            ),
                        });
                    }
                }
                "buddy_reads_project" | "buddy_reads_user" | "plugin_shows_project" => {
                    active_shared_grants.insert((grant_kind.clone(), subject.clone(), object.clone()));
                    shared_grant_count += 1;
                    shared_entries.push(SharedEntry::Grant {
                        grant_kind,
                        subject,
                        object,
                        granted_by,
                        granted_at_ms,
                    });
                }
                other => {
                    local_quarantine.push(LocalQuarantineItem {
                        kind: "m1_policy_unknown_kind".into(),
                        source_id: format!("{other}:{subject}->{object}"),
                        reason: format!("unknown policy grant_kind '{other}'"),
                    });
                }
            }
        }
    }

    // 4. m1_audit: classify private/indeterminate vs shared, extract explicit policy revocations &
    //    shared deletion watermarks.
    let mut recorded_revocations: BTreeSet<(String, String, String)> = BTreeSet::new();
    if table_exists(m1, "m1_audit")? {
        let mut st =
            m1.prepare("SELECT id, at_ms, actor, action, target, allowed, reason FROM m1_audit ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? != 0,
                r.get::<_, String>(6)?,
            ))
        })?;
        for row in rows {
            let (_id, at_ms, actor, action, target, allowed, reason) = row?;

            // Explicit revocation detection from audit history.
            if action == "policy_revoke" && allowed {
                if let Some((grant_kind, subject, object)) = parse_policy_revoke_target(&target, &reason) {
                    if grant_kind == "device_holds_buddy" {
                        private_audits.push(PrivateAuditPlan { at_ms, action, target, allowed, reason });
                        continue;
                    }
                    let key = (grant_kind.clone(), subject.clone(), object.clone());
                    if !active_shared_grants.contains(&key) && recorded_revocations.insert(key) {
                        shared_revocation_count += 1;
                        shared_entries.push(SharedEntry::GrantRevocation {
                            grant_kind,
                            subject,
                            object,
                            revoked_by: actor.clone(),
                            revoked_at_ms: at_ms,
                        });
                    }
                } else {
                    private_audits.push(PrivateAuditPlan { at_ms, action, target, allowed, reason });
                    continue;
                }
            }

            // Route audit row strictly by operation-specific target type FIRST: any BuddyPrivate
            // target or unresolved/ambiguous audit row stays 100% in private_db (NEVER enters HomeDb)!
            if is_private_or_indeterminate_audit(
                &action,
                &target,
                &reason,
                &private_memory_ids,
                &private_proposal_ids,
                &shared_memory_scopes,
                &shared_proposal_scopes,
            ) {
                private_audits.push(PrivateAuditPlan { at_ms, action, target, allowed, reason });
            } else {
                // Determinably shared memory_delete contributes to that scope's deletion watermark.
                if action == "memory_delete"
                    && allowed
                    && let Some(sk) = shared_memory_scopes.get(&target)
                {
                    scope_deleted_ids.entry(sk.clone()).or_default().insert(target.clone());
                }
                // Renumber exported shared audit rows with contiguous shared-only IDs BEFORE
                // computing shared import identifiers/digests so private audit row gaps NEVER leak!
                shared_audit_count += 1;
                shared_entries.push(SharedEntry::Audit {
                    source_id: format!("shared-audit-{shared_audit_count}"),
                    at_ms,
                    actor,
                    action,
                    target,
                    allowed,
                    reason,
                });
            }
        }
    }

    // 5. m1_buddy & m1_persona: strip any private-memory reference fields before sending to Home.
    if table_exists(m1, "m1_buddy")? {
        let mut st = m1.prepare("SELECT id, body FROM m1_buddy ORDER BY id")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (buddy_id, body) = row?;
            buddies_count += 1;
            shared_entries.push(SharedEntry::Buddy { buddy_id, body_json: strip_private_refs(&body)? });
        }
    }
    if table_exists(m1, "m1_persona")? {
        let mut st = m1.prepare("SELECT id, body FROM m1_persona ORDER BY id")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (persona_id, body) = row?;
            personas_count += 1;
            shared_entries.push(SharedEntry::Persona { persona_id, body_json: strip_private_refs(&body)? });
        }
    }

    // 6. m1_binding: verify repo identity and pick current / latest per repo_id; invalid rows stay quarantined locally.
    if table_exists(m1, "m1_binding")? {
        let mut st = m1.prepare(
            "SELECT id, root, dev, ino, repo, current, bound_at_ms FROM m1_binding ORDER BY current DESC, bound_at_ms DESC, id DESC",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u64,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)? != 0,
                r.get::<_, i64>(6)? as u64,
            ))
        })?;
        let mut seen_repos: BTreeSet<String> = BTreeSet::new();
        for row in rows {
            let (id, root, dev, ino, repo_opt, current, bound_at_ms) = row?;
            let Some(repo_json) = repo_opt else {
                local_quarantine.push(LocalQuarantineItem {
                    kind: "m1_binding_no_repo".into(),
                    source_id: id.to_string(),
                    reason: "binding has no git repository identity".into(),
                });
                continue;
            };
            match parse_and_verify_repo_binding(&root, dev, ino, &repo_json) {
                Ok(parsed) => {
                    let superseded = !seen_repos.insert(parsed.repo_id.clone());
                    let body_json = serde_json::json!({
                        "m1_binding_id": id,
                        "current": current,
                        "superseded": superseded,
                        "common_dir": parsed.common_dir,
                    })
                    .to_string();
                    if !superseded {
                        repo_bindings_count += 1;
                        shared_entries.push(SharedEntry::RepoBinding {
                            source_id: id.to_string(),
                            repo_id: parsed.repo_id,
                            device_id: local_device_id.to_owned(),
                            trusted_root_oid: parsed.initial_commit.clone(),
                            object_format: parsed.object_format,
                            canonical_root: parsed.canonical_root,
                            baseline_commit: parsed.initial_commit,
                            verified_at_ms: bound_at_ms,
                            body_json,
                        });
                    }
                }
                Err(why) => {
                    local_quarantine.push(LocalQuarantineItem {
                        kind: "m1_binding_invalid".into(),
                        source_id: id.to_string(),
                        reason: why,
                    });
                }
            }
        }
    }

    // 7. m1_graph + settled ledgers: archive ONLY, NEVER inject into live task_graph!
    if table_exists(m1, "m1_graph")? {
        let mut st = m1.prepare("SELECT id, version, status, body FROM m1_graph ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (graph_id, version, status, body) = row?;
            let summary_digest = hex(&framed_digest(
                "wovra/m1-graph-archive/v1",
                &[graph_id.as_bytes(), &version.to_be_bytes(), status.as_bytes(), body.as_bytes()],
            ));
            let requires_resubmission = match status.as_str() {
                "merged" | "handed_off" | "failed" => false,
                "ready_to_integrate" | "paused" | "conflict" => true,
                _ => true,
            };
            if requires_resubmission {
                local_quarantine.push(LocalQuarantineItem {
                    kind: "m1_graph_requires_resubmission".into(),
                    source_id: graph_id.clone(),
                    reason: format!(
                        "non-terminal graph (status='{status}') archived read-only; old approvals voided, explicit user resubmission required"
                    ),
                });
            }
            archived_graphs.push(ArchivedM1Graph {
                graph_id: graph_id.clone(),
                original_status: status.clone(),
                requires_resubmission,
                old_approvals_voided: requires_resubmission,
                summary_digest: summary_digest.clone(),
            });
            shared_entries.push(SharedEntry::GraphArchive {
                graph_id,
                version,
                status,
                requires_resubmission,
                summary_digest,
            });
        }
    }
    if table_exists(m1, "m1_merge_ledger")? {
        let mut st = m1.prepare("SELECT id, graph_id, status FROM m1_merge_ledger ORDER BY id")?;
        let rows =
            st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
        for row in rows {
            let (id, graph_id, status) = row?;
            shared_entries.push(SharedEntry::MergeLedgerArchive {
                source_id: id.to_string(),
                graph_id,
                status,
            });
        }
    }
    if table_exists(m1, "m1_budget_ledger")? {
        let mut st = m1.prepare("SELECT id, graph_id, kind, units FROM m1_budget_ledger ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? as u64,
            ))
        })?;
        for row in rows {
            let (id, graph_id, kind, units) = row?;
            shared_entries.push(SharedEntry::BudgetLedgerArchive {
                source_id: id.to_string(),
                graph_id,
                kind,
                units,
            });
        }
    }

    // Finalize split scope counters: revision_base = 1 + live + tombstone + proposal,
    // deletion_watermark = distinct non-private deleted IDs in that scope (NEVER raw m1_scrub!).
    for (sk, counts) in &mut scope_counts {
        let del_count = scope_deleted_ids.get(sk).map_or(0, |s| s.len() as u64);
        counts.deletion_watermark = del_count.max(counts.tombstone_count);
        counts.revision_base = 1 + counts.live_count + counts.tombstone_count + counts.proposal_count;
    }

    // Build deterministic batches (<= 256 entries each; empty export produces 1 empty last batch).
    let mut batches: Vec<SharedBatch> = vec![];
    if shared_entries.is_empty() {
        let batch_digest = framed_digest("wovra/m1-import-batch/v1", &[&1u64.to_be_bytes()]);
        batches.push(SharedBatch { batch_no: 1, entries: vec![], batch_digest, is_last: true });
    } else {
        let chunks: Vec<&[SharedEntry]> = shared_entries.chunks(BATCH_SIZE).collect();
        let total_chunks = chunks.len();
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let batch_no = (idx + 1) as u64;
            let mut entries_with_digests = Vec::with_capacity(chunk.len());
            let mut digest_parts_owned: Vec<Vec<u8>> = Vec::with_capacity(chunk.len() + 1);
            digest_parts_owned.push(batch_no.to_be_bytes().to_vec());
            for entry in chunk {
                let d = entry.entry_digest()?;
                digest_parts_owned.push(d.to_vec());
                entries_with_digests.push((entry.clone(), d));
            }
            let part_refs: Vec<&[u8]> = digest_parts_owned.iter().map(Vec::as_slice).collect();
            let batch_digest = framed_digest("wovra/m1-import-batch/v1", &part_refs);
            batches.push(SharedBatch {
                batch_no,
                entries: entries_with_digests,
                batch_digest,
                is_last: idx + 1 == total_chunks,
            });
        }
    }

    let totals_val = serde_json::json!({
        "entry_count": shared_entries.len() as u64,
        "batch_count": batches.len() as u64,
        "shared_live": shared_live_count,
        "shared_tombstones": shared_tombstone_count,
        "shared_proposals": shared_proposal_count,
        "shared_grants": shared_grant_count,
        "shared_revocations": shared_revocation_count,
        "shared_audits": shared_audit_count,
        "buddies": buddies_count,
        "personas": personas_count,
        "repo_bindings": repo_bindings_count,
        "task_notes": task_notes_count,
        "archived_graphs": archived_graphs.len() as u64,
    });
    let totals_json = canonical_json(&totals_val)?;
    let shared_counts_json = totals_json.clone();

    let scope_checkpoint_val: Vec<Value> = scope_counts
        .iter()
        .map(|((kind, id), c)| {
            serde_json::json!({
                "scope_kind": kind,
                "scope_id": id,
                "live_count": c.live_count,
                "tombstone_count": c.tombstone_count,
                "proposal_count": c.proposal_count,
                "deletion_watermark": c.deletion_watermark,
                "revision_base": c.revision_base,
            })
        })
        .collect();
    let cp_canonical = canonical_json(&serde_json::json!({
        "entry_count": shared_entries.len() as u64,
        "batch_count": batches.len() as u64,
        "policy_snapshot_complete": true,
        "totals": totals_val,
        "scopes": scope_checkpoint_val,
    }))?;
    let checkpoint_digest = framed_digest("wovra/m1-import-checkpoint/v1", &[cp_canonical.as_bytes()]);

    let mut export_parts: Vec<&[u8]> = batches.iter().map(|b| &b.batch_digest[..]).collect();
    export_parts.push(&checkpoint_digest[..]);
    let shared_export_digest = framed_digest("wovra/m1-shared-export/v1", &export_parts);

    Ok(MigrationPlan {
        whole_db_digest,
        old_scrub_done_gen,
        old_memory_revision,
        private_memories,
        private_proposals,
        private_grants,
        private_audits,
        batches,
        scope_counts,
        checkpoint_digest,
        shared_export_digest,
        shared_counts_json,
        totals_json,
        shared_live_count,
        shared_tombstone_count,
        shared_proposal_count,
        shared_grant_count,
        shared_revocation_count,
        shared_audit_count,
        buddies_count,
        personas_count,
        repo_bindings_count,
        task_notes_count,
        archived_graphs,
        local_quarantine,
    })
}

// ---------------------------------------------------------------- apply private

fn apply_private_plan(
    private_db: &mut PrivateMemoryDb,
    binding_id: &str,
    plan: &MigrationPlan,
) -> Result<()> {
    for g in &plan.private_grants {
        private_db.ensure_buddy_key(&g.buddy_id)?;
        private_db.upsert_grant(&g.buddy_id, &g.granted_by, g.granted_at_ms, g.lease_expires_at_ms, 1)?;
    }

    for m in &plan.private_memories {
        let entry = PrivateImportRowEntry {
            source_table: "m1_memory".into(),
            source_row_id: m.memory_id.clone(),
            source_version: m.version,
            disposition: if m.tombstoned { "tombstone".into() } else { "migrated".into() },
            target_id: Some(m.memory_id.clone()),
        };
        if !private_db.record_import_row(binding_id, &m.buddy_id, &entry)? {
            continue;
        }
        if m.tombstoned {
            private_db.put_memory_tombstone(&m.memory_id, &m.buddy_id, m.version, m.expires_at_ms)?;
        } else if let Some(payload) = &m.payload {
            private_db.put_memory(&PrivateMemoryInput {
                memory_id: m.memory_id.clone(),
                buddy_id: m.buddy_id.clone(),
                version: m.version,
                expires_at_ms: m.expires_at_ms,
                payload: payload.clone(),
            })?;
        }
    }

    for p in &plan.private_proposals {
        let entry = PrivateImportRowEntry {
            source_table: "m1_memory_proposal".into(),
            source_row_id: p.proposal_id.clone(),
            source_version: p.version,
            disposition: format!("proposal:{}", p.state),
            target_id: Some(p.proposal_id.clone()),
        };
        if !private_db.record_import_row(binding_id, &p.buddy_id, &entry)? {
            continue;
        }
        private_db.put_proposal(p)?;
    }

    for a in &plan.private_audits {
        let already: bool = private_db
            .connection()
            .prepare_cached(
                "SELECT 1 FROM private_audit WHERE at_ms = ?1 AND action = ?2 AND target = ?3 AND allowed = ?4 AND reason = ?5 LIMIT 1",
            )?
            .exists(params![a.at_ms as i64, a.action, a.target, i64::from(a.allowed), a.reason])?;
        if !already {
            private_db.record_audit(a.at_ms, &a.action, &a.target, a.allowed, &a.reason)?;
        }
    }

    Ok(())
}

fn frozen_snapshot_path(private_db_path: &Path, binding_id: &str) -> std::path::PathBuf {
    let dir = private_db_path.parent().unwrap_or_else(|| Path::new("."));
    let digest = hex(&framed_digest("wovra/m1-freeze-path/v1", &[binding_id.as_bytes()]));
    dir.join(format!(".m1-frozen-{}.db", &digest[..24]))
}

fn frozen_decisions_path(private_db_path: &Path, binding_id: &str) -> std::path::PathBuf {
    let dir = private_db_path.parent().unwrap_or_else(|| Path::new("."));
    let digest = hex(&framed_digest("wovra/m1-freeze-path/v1", &[binding_id.as_bytes()]));
    dir.join(format!(".m1-frozen-{}.decisions.json", &digest[..24]))
}

/// Pre-existing target row state in `HomeDb` captured BEFORE batch writes, justifying a
/// `skipped_existing` disposition and verified against the live `HomeDb` row before switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum PreexistingTargetEvidence {
    Memory {
        version: u64,
        tombstoned: bool,
        body_hash: String,
    },
    Proposal {
        state: i32,
        version: u64,
        content_digest_hex: String,
        body_hash: String,
    },
    Buddy {
        body_hash: String,
    },
    Persona {
        body_hash: String,
    },
    RepoBinding {
        trusted_root_oid: String,
        object_format: String,
        canonical_root: String,
        baseline_commit: String,
        verified_at_ms: u64,
        body_hash: String,
    },
}

/// Immutable per-row expected import decision frozen before any Home batch writes run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenRowDecision {
    expected_disposition: String,
    expected_target_id: Option<String>,
    preexisting: Option<PreexistingTargetEvidence>,
}

/// Immutable decision map keyed by `"<source_table>:<source_row_id>:<source_version>"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FrozenImportDecisions {
    entries: BTreeMap<String, FrozenRowDecision>,
}

fn decision_key(source_table: &str, source_row_id: &str, source_version: u64) -> String {
    format!("{source_table}:{source_row_id}:{source_version}")
}

/// Computes the exact expected per-row import decisions from the pre-migration `HomeDb` state
/// BEFORE any Home batch writes execute.
fn compute_frozen_decisions(conn: &Connection, plan: &MigrationPlan) -> Result<FrozenImportDecisions> {
    let mut entries = BTreeMap::new();
    let mut planned_live_dedups: BTreeMap<(String, String, String), String> = BTreeMap::new();
    let mut planned_revocations: BTreeSet<(String, String, String)> = BTreeSet::new();

    for batch in &plan.batches {
        for (entry, _) in &batch.entries {
            let (source_table, source_row_id, source_version) = entry.source_key();
            let key = decision_key(source_table, &source_row_id, source_version);
            let decision = match entry {
                SharedEntry::MemoryLive { memory_id, scope_kind, scope_id, dedup_key, version, .. } => {
                    let existing: Option<(i64, i64, String)> = conn
                        .prepare_cached("SELECT version, tombstoned, body FROM memory WHERE memory_id = ?1")?
                        .query_row([memory_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                        .optional()?;
                    if let Some((ver, tomb, body)) = existing
                        && (tomb != 0 || (*version as i64) <= ver)
                    {
                        let body_hash = if tomb != 0 {
                            hex(&framed_digest("wovra/m1-body-verify/v1", &[body.as_bytes()]))
                        } else {
                            hex(&canonical_json_str_hash(&body)?)
                        };
                        FrozenRowDecision {
                            expected_disposition: "skipped_existing".into(),
                            expected_target_id: Some(memory_id.clone()),
                            preexisting: Some(PreexistingTargetEvidence::Memory {
                                version: ver as u64,
                                tombstoned: tomb != 0,
                                body_hash,
                            }),
                        }
                    } else {
                        let dedup_tuple = (scope_kind.clone(), scope_id.clone(), dedup_key.clone());
                        let dup_in_db: Option<String> = conn
                            .prepare_cached(
                                "SELECT memory_id FROM memory
                                 WHERE scope_kind = ?1 AND scope_id = ?2 AND dedup_key = ?3 AND tombstoned = 0 AND memory_id <> ?4",
                            )?
                            .query_row([scope_kind, scope_id, dedup_key, memory_id], |r| r.get(0))
                            .optional()?;
                        let dup_in_plan =
                            planned_live_dedups.get(&dedup_tuple).is_some_and(|other| other != memory_id);
                        if dup_in_db.is_some() || dup_in_plan {
                            FrozenRowDecision {
                                expected_disposition: "dedup_to_proposal".into(),
                                expected_target_id: Some(format!("imp-dedup-{memory_id}")),
                                preexisting: None,
                            }
                        } else {
                            planned_live_dedups.insert(dedup_tuple, memory_id.clone());
                            FrozenRowDecision {
                                expected_disposition: "inserted".into(),
                                expected_target_id: Some(memory_id.clone()),
                                preexisting: None,
                            }
                        }
                    }
                }
                SharedEntry::MemoryTombstone { memory_id, .. } => FrozenRowDecision {
                    expected_disposition: "tombstoned".into(),
                    expected_target_id: Some(memory_id.clone()),
                    preexisting: None,
                },
                SharedEntry::Proposal { proposal_id, .. } => {
                    let existing: Option<(i64, i64, Vec<u8>, String)> = conn
                        .prepare_cached(
                            "SELECT state, version, content_digest, body FROM memory_proposal WHERE proposal_id = ?1",
                        )?
                        .query_row([proposal_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                        .optional()?;
                    if let Some((st, ver, digest, body)) = existing {
                        FrozenRowDecision {
                            expected_disposition: "skipped_existing".into(),
                            expected_target_id: Some(proposal_id.clone()),
                            preexisting: Some(PreexistingTargetEvidence::Proposal {
                                state: st as i32,
                                version: ver as u64,
                                content_digest_hex: hex(&digest),
                                body_hash: hex(&canonical_json_str_hash(&body)?),
                            }),
                        }
                    } else {
                        FrozenRowDecision {
                            expected_disposition: "inserted".into(),
                            expected_target_id: Some(proposal_id.clone()),
                            preexisting: None,
                        }
                    }
                }
                SharedEntry::Grant { grant_kind, subject, object, .. } => {
                    let revoked_in_db: bool = conn
                        .prepare_cached(
                            "SELECT 1 FROM memory_grant_revocation
                             WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
                        )?
                        .exists([grant_kind, subject, object])?;
                    let revoked = revoked_in_db
                        || planned_revocations.contains(&(
                            grant_kind.clone(),
                            subject.clone(),
                            object.clone(),
                        ));
                    if revoked {
                        FrozenRowDecision {
                            expected_disposition: "blocked_by_revocation".into(),
                            expected_target_id: None,
                            preexisting: None,
                        }
                    } else {
                        FrozenRowDecision {
                            expected_disposition: "granted".into(),
                            expected_target_id: Some(format!("{grant_kind}:{subject}->{object}")),
                            preexisting: None,
                        }
                    }
                }
                SharedEntry::GrantRevocation { grant_kind, subject, object, .. } => {
                    planned_revocations.insert((grant_kind.clone(), subject.clone(), object.clone()));
                    FrozenRowDecision {
                        expected_disposition: "revoked".into(),
                        expected_target_id: Some(format!("{grant_kind}:{subject}->{object}")),
                        preexisting: None,
                    }
                }
                SharedEntry::Audit { .. } => FrozenRowDecision {
                    expected_disposition: "audited".into(),
                    expected_target_id: None,
                    preexisting: None,
                },
                SharedEntry::Buddy { buddy_id, .. } => {
                    let existing: Option<String> = conn
                        .prepare_cached("SELECT body FROM buddy WHERE buddy_id = ?1")?
                        .query_row([buddy_id], |r| r.get(0))
                        .optional()?;
                    if let Some(body) = existing {
                        FrozenRowDecision {
                            expected_disposition: "skipped_existing".into(),
                            expected_target_id: Some(buddy_id.clone()),
                            preexisting: Some(PreexistingTargetEvidence::Buddy {
                                body_hash: hex(&canonical_json_str_hash(&body)?),
                            }),
                        }
                    } else {
                        FrozenRowDecision {
                            expected_disposition: "migrated".into(),
                            expected_target_id: Some(buddy_id.clone()),
                            preexisting: None,
                        }
                    }
                }
                SharedEntry::Persona { persona_id, .. } => {
                    let existing: Option<String> = conn
                        .prepare_cached("SELECT body FROM persona WHERE persona_id = ?1")?
                        .query_row([persona_id], |r| r.get(0))
                        .optional()?;
                    if let Some(body) = existing {
                        FrozenRowDecision {
                            expected_disposition: "skipped_existing".into(),
                            expected_target_id: Some(persona_id.clone()),
                            preexisting: Some(PreexistingTargetEvidence::Persona {
                                body_hash: hex(&canonical_json_str_hash(&body)?),
                            }),
                        }
                    } else {
                        FrozenRowDecision {
                            expected_disposition: "migrated".into(),
                            expected_target_id: Some(persona_id.clone()),
                            preexisting: None,
                        }
                    }
                }
                SharedEntry::RepoBinding { repo_id, device_id, .. } => {
                    let existing: Option<(String, String, String, String, i64, String)> = conn
                        .prepare_cached(
                            "SELECT trusted_root_oid, object_format, canonical_root, baseline_commit, verified_at_ms, body
                             FROM repo_binding WHERE repo_id = ?1 AND device_id = ?2",
                        )?
                        .query_row([repo_id, device_id], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                        })
                        .optional()?;
                    if let Some((oid, fmt, root, base, ver_at, body)) = existing {
                        FrozenRowDecision {
                            expected_disposition: "skipped_existing".into(),
                            expected_target_id: Some(repo_id.clone()),
                            preexisting: Some(PreexistingTargetEvidence::RepoBinding {
                                trusted_root_oid: oid,
                                object_format: fmt,
                                canonical_root: root,
                                baseline_commit: base,
                                verified_at_ms: ver_at as u64,
                                body_hash: hex(&canonical_json_str_hash(&body)?),
                            }),
                        }
                    } else {
                        FrozenRowDecision {
                            expected_disposition: "bound".into(),
                            expected_target_id: Some(repo_id.clone()),
                            preexisting: None,
                        }
                    }
                }
                SharedEntry::GraphArchive { graph_id, requires_resubmission, .. } => FrozenRowDecision {
                    expected_disposition: if *requires_resubmission {
                        "archived_requires_resubmission".into()
                    } else {
                        "archived_terminal".into()
                    },
                    expected_target_id: Some(graph_id.clone()),
                    preexisting: None,
                },
                SharedEntry::MergeLedgerArchive { graph_id, .. } => FrozenRowDecision {
                    expected_disposition: "archived_merge_ledger".into(),
                    expected_target_id: Some(graph_id.clone()),
                    preexisting: None,
                },
                SharedEntry::BudgetLedgerArchive { graph_id, .. } => FrozenRowDecision {
                    expected_disposition: "archived_budget_ledger".into(),
                    expected_target_id: Some(graph_id.clone()),
                    preexisting: None,
                },
            };
            entries.insert(key, decision);
        }
    }
    Ok(FrozenImportDecisions { entries })
}

fn persist_frozen_decisions(path: &Path, decisions: &FrozenImportDecisions) -> Result<String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let val = serde_json::to_value(decisions)?;
    let canon = canonical_json(&val)?;
    let bytes = canon.as_bytes();
    let digest = hex(&sha256(bytes));
    let tmp = path.with_extension("json.tmp");
    if tmp.try_exists()? {
        fs::remove_file(&tmp)?;
    }
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(digest)
}

fn load_and_verify_frozen_decisions(path: &Path, expected_digest: &str) -> Result<FrozenImportDecisions> {
    if expected_digest.is_empty() {
        return Err(StoreError::Corrupt(
            "private_import_run missing frozen_decisions_digest on resume".into(),
        ));
    }
    if !path.exists() {
        return Err(StoreError::Corrupt(format!(
            "frozen import decisions file '{}' missing on resume",
            path.display()
        )));
    }
    let bytes = fs::read(path)?;
    let actual_digest = hex(&sha256(&bytes));
    if actual_digest != expected_digest {
        return Err(StoreError::Corrupt(format!(
            "frozen import decisions digest mismatch on resume: expected {expected_digest}, got {actual_digest}"
        )));
    }
    let decisions: FrozenImportDecisions = serde_json::from_slice(&bytes)?;
    Ok(decisions)
}

/// Freezes a WAL-consistent snapshot of `m1_path` into `frozen_path` using the SQLite Online Backup API.
fn freeze_m1_snapshot(m1_path: &Path, frozen_path: &Path) -> Result<()> {
    if let Some(parent) = frozen_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = frozen_path.with_extension("db.tmp");
    if tmp.try_exists()? {
        fs::remove_file(&tmp)?;
    }
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&tmp)?;
    }
    let src = Connection::open_with_flags(
        m1_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    src.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
    src.backup("main", &tmp, None::<fn(rusqlite::backup::Progress)>)?;
    {
        let copy = Connection::open(&tmp)?;
        let ok: String = copy.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if ok != "ok" {
            let _ = fs::remove_file(&tmp);
            return Err(StoreError::Corrupt(format!("frozen m1 snapshot failed integrity_check: {ok}")));
        }
    }
    fs::OpenOptions::new().read(true).write(true).open(&tmp)?.sync_all()?;
    fs::rename(&tmp, frozen_path)?;
    Ok(())
}

fn canonical_payload_hash<T: Serialize>(v: &T) -> Result<[u8; 32]> {
    let val = serde_json::to_value(v)?;
    let canon = canonical_json(&val)?;
    Ok(framed_digest("wovra/m1-row-verify/v1", &[canon.as_bytes()]))
}

fn canonical_json_str_hash(raw: &str) -> Result<[u8; 32]> {
    let val: Value = serde_json::from_str(raw)?;
    let canon = canonical_json(&val)?;
    Ok(framed_digest("wovra/m1-body-verify/v1", &[canon.as_bytes()]))
}

fn recompute_pending_proposal_digest(scope_kind: &str, scope_id: &str, body: &str) -> Result<[u8; 32]> {
    let v: Value = serde_json::from_str(body)?;
    let title = v.get("title").and_then(Value::as_str).unwrap_or("");
    let content = v.get("content").and_then(Value::as_str).unwrap_or("");
    let source = v.get("source").and_then(Value::as_str).unwrap_or("worker_proposal");
    let models_json = v.get("allowed_models").map(canonical_json).transpose()?.unwrap_or_else(|| "[]".into());
    let exp = v.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
    Ok(framed_digest(
        "wovra/memory-proposal/v1",
        &[
            scope_kind.as_bytes(),
            scope_id.as_bytes(),
            title.as_bytes(),
            content.as_bytes(),
            source.as_bytes(),
            models_json.as_bytes(),
            &exp.to_be_bytes(),
        ],
    ))
}

/// Verifies per-row `(id, version, tombstoned/state, content_hash)` for every migrated private
/// memory and proposal in `PrivateMemoryDb` before switching!
fn verify_private_rows_exact(private_db: &PrivateMemoryDb, plan: &MigrationPlan) -> Result<()> {
    type PrivateProposalSnapshot = (String, u64, Option<String>, Option<[u8; 32]>);
    let mut live_by_buddy: BTreeMap<&str, BTreeMap<String, (u64, [u8; 32])>> = BTreeMap::new();
    let mut props_by_buddy: BTreeMap<&str, BTreeMap<String, PrivateProposalSnapshot>> = BTreeMap::new();

    for m in &plan.private_memories {
        let row: Option<(i64, i64)> = private_db
            .connection()
            .prepare_cached(
                "SELECT version, tombstoned FROM private_memory WHERE memory_id = ?1 AND buddy_id = ?2",
            )?
            .query_row([&m.memory_id, &m.buddy_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((actual_ver, actual_tomb)) = row else {
            return Err(StoreError::Corrupt(format!(
                "private migration verify failed: missing private_memory '{}'",
                m.memory_id
            )));
        };
        if actual_ver as u64 != m.version || (actual_tomb != 0) != m.tombstoned {
            return Err(StoreError::Corrupt(format!(
                "private migration verify failed: private_memory '{}' mismatch (expected v{}/tomb={}, got v{}/tomb={})",
                m.memory_id,
                m.version,
                m.tombstoned,
                actual_ver,
                actual_tomb != 0
            )));
        }
        if let Some(expected_payload) = &m.payload {
            let buddy_map = match live_by_buddy.get(m.buddy_id.as_str()) {
                Some(map) => map,
                None => {
                    let mut map = BTreeMap::new();
                    for rec in private_db.list_memories_local(&m.buddy_id)? {
                        let hash = canonical_payload_hash(&rec.payload)?;
                        map.insert(rec.memory_id, (rec.version, hash));
                    }
                    live_by_buddy.insert(m.buddy_id.as_str(), map);
                    live_by_buddy.get(m.buddy_id.as_str()).expect("inserted")
                }
            };
            let expected_hash = canonical_payload_hash(expected_payload)?;
            match buddy_map.get(&m.memory_id) {
                Some((v, h)) if *v == m.version && *h == expected_hash => {}
                _ => {
                    return Err(StoreError::Corrupt(format!(
                        "private migration verify failed: content hash or version mismatch on private_memory '{}'",
                        m.memory_id
                    )));
                }
            }
        }
    }

    for p in &plan.private_proposals {
        let buddy_map = match props_by_buddy.get(p.buddy_id.as_str()) {
            Some(map) => map,
            None => {
                let mut map = BTreeMap::new();
                for rec in private_db.list_proposals_local(&p.buddy_id)? {
                    let h = rec.payload.as_ref().map(canonical_payload_hash).transpose()?;
                    map.insert(rec.proposal_id, (rec.state, rec.version, rec.memory_id, h));
                }
                props_by_buddy.insert(p.buddy_id.as_str(), map);
                props_by_buddy.get(p.buddy_id.as_str()).expect("inserted")
            }
        };
        let expected_hash = p.payload.as_ref().map(canonical_payload_hash).transpose()?;
        match buddy_map.get(&p.proposal_id) {
            Some((st, ver, mem_id, h))
                if *st == p.state && *ver == p.version && *mem_id == p.memory_id && *h == expected_hash => {}
            _ => {
                return Err(StoreError::Corrupt(format!(
                    "private migration verify failed: private_proposal '{}' mismatch",
                    p.proposal_id
                )));
            }
        }
    }

    Ok(())
}

/// Verifies `(source_table, source_row_id, source_version, entry_digest, disposition, target_id)`
/// in `import_row` against the frozen migration plan for EVERY imported entry — including archive-only
/// rows (`m1_graph`, `m1_merge_ledger`, `m1_budget_ledger`, `m1_audit`, etc.) — AND recomputes
/// canonical SHA-256 hashes of ACTUAL persisted body/content columns across all imported shared
/// row types in `HomeDb` before switching!
fn verify_home_rows_exact(
    conn: &Connection,
    binding_id: &str,
    plan: &MigrationPlan,
    frozen_decisions: &FrozenImportDecisions,
    verify_scope_accounting: bool,
) -> Result<()> {
    type HomeMemoryRow = (String, String, String, i64, i64, Option<i64>, String);
    type HomeProposalRow = (String, String, i64, i64, Vec<u8>, Option<String>, String);

    let mut expected_entry_count = 0usize;
    for batch in &plan.batches {
        // Re-verify each committed batch digest against the frozen plan.
        let stored_batch_digest: Option<Vec<u8>> = conn
            .prepare_cached(
                "SELECT batch_digest FROM import_batch WHERE source_binding_id = ?1 AND batch_no = ?2",
            )?
            .query_row(params![binding_id, batch.batch_no as i64], |r| r.get(0))
            .optional()?;
        if stored_batch_digest.as_deref() != Some(batch.batch_digest.as_slice()) {
            return Err(StoreError::Corrupt(format!(
                "home migration verify failed: import_batch ({binding_id}, {}) digest mismatch",
                batch.batch_no
            )));
        }

        for (entry, expected_entry_digest) in &batch.entries {
            expected_entry_count += 1;
            let (source_table, source_row_id, source_version) = entry.source_key();
            let dkey_str = decision_key(source_table, &source_row_id, source_version);
            let Some(frozen) = frozen_decisions.entries.get(&dkey_str) else {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: missing frozen decision for ({source_table}, {source_row_id}, v{source_version})"
                )));
            };
            let imp: Option<(Vec<u8>, String, Option<String>)> = conn
                .prepare_cached(
                    "SELECT entry_digest, disposition, target_id FROM import_row
                     WHERE source_binding_id = ?1 AND source_table = ?2 AND source_row_id = ?3 AND source_version = ?4",
                )?
                .query_row(params![binding_id, source_table, source_row_id, source_version as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()?;
            let Some((stored_digest, disp, target_id)) = imp else {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: missing import_row ({source_table}, {source_row_id}, v{source_version})"
                )));
            };
            if stored_digest.as_slice() != expected_entry_digest.as_slice() {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: import_row ({source_table}, {source_row_id}, v{source_version}) entry_digest mismatch"
                )));
            }
            // Enforce exact frozen disposition and target_id (prevents relabeling an inserted row
            // as `skipped_existing` to bypass body verification!).
            if disp != frozen.expected_disposition || target_id != frozen.expected_target_id {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: import_row ({source_table}, {source_row_id}, v{source_version}) disposition/target_id mismatch (expected '{}'/{:?}, got '{}'/{:?})",
                    frozen.expected_disposition, frozen.expected_target_id, disp, target_id
                )));
            }

            match entry {
                SharedEntry::MemoryLive {
                    memory_id,
                    scope_kind,
                    scope_id,
                    dedup_key,
                    version,
                    expires_at_ms,
                    body_json,
                    ..
                } => {
                    if disp == "dedup_to_proposal" {
                        let Some(prop_id) = target_id else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: dedup proposal missing target_id for '{memory_id}'"
                            )));
                        };
                        let actual_body: Option<String> = conn
                            .prepare_cached("SELECT body FROM memory_proposal WHERE proposal_id = ?1")?
                            .query_row([&prop_id], |r| r.get(0))
                            .optional()?;
                        let Some(actual_body) = actual_body else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: missing dedup proposal '{prop_id}'"
                            )));
                        };
                        if canonical_json_str_hash(&actual_body)? != canonical_json_str_hash(body_json)? {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: dedup proposal '{prop_id}' body hash mismatch"
                            )));
                        }
                        continue;
                    }
                    if disp == "skipped_existing" {
                        let Some(PreexistingTargetEvidence::Memory {
                            version: pre_ver,
                            tombstoned: pre_tomb,
                            body_hash: pre_hash,
                        }) = &frozen.preexisting
                        else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing memory '{memory_id}' lacks frozen pre-existing evidence"
                            )));
                        };
                        let row: Option<(i64, i64, String)> = conn
                            .prepare_cached(
                                "SELECT version, tombstoned, body FROM memory WHERE memory_id = ?1",
                            )?
                            .query_row([memory_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                            .optional()?;
                        let Some((actual_ver, actual_tomb, actual_body)) = row else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: pre-existing memory '{memory_id}' missing"
                            )));
                        };
                        let actual_hash = if actual_tomb != 0 {
                            hex(&framed_digest("wovra/m1-body-verify/v1", &[actual_body.as_bytes()]))
                        } else {
                            hex(&canonical_json_str_hash(&actual_body)?)
                        };
                        if (actual_tomb != 0) != *pre_tomb
                            || actual_ver as u64 != *pre_ver
                            || !(*pre_tomb || *pre_ver >= *version)
                            || actual_hash != *pre_hash
                        {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing memory '{memory_id}' target state/body hash mismatch"
                            )));
                        }
                        continue;
                    }
                    if disp != "inserted" || target_id.as_deref() != Some(memory_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: memory '{memory_id}' unexpected disposition '{disp}'"
                        )));
                    }
                    let row: Option<HomeMemoryRow> = conn
                        .prepare_cached(
                            "SELECT scope_kind, scope_id, dedup_key, version, tombstoned, expires_at_ms, body
                             FROM memory WHERE memory_id = ?1",
                        )?
                        .query_row([memory_id], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
                        })
                        .optional()?;
                    let Some((sk, sid, dkey, actual_ver, actual_tomb, actual_exp, actual_body)) = row else {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing memory '{memory_id}'"
                        )));
                    };
                    let body_match =
                        canonical_json_str_hash(&actual_body)? == canonical_json_str_hash(body_json)?;
                    if sk != *scope_kind
                        || sid != *scope_id
                        || dkey != *dedup_key
                        || actual_ver as u64 != *version
                        || actual_tomb != 0
                        || actual_exp.map(|v| v as u64) != *expires_at_ms
                        || !body_match
                    {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: memory '{memory_id}' version/body hash mismatch"
                        )));
                    }
                }
                SharedEntry::MemoryTombstone { memory_id, version, .. } => {
                    if disp != "tombstoned" || target_id.as_deref() != Some(memory_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: tombstone '{memory_id}' unexpected disposition '{disp}'"
                        )));
                    }
                    let row: Option<(i64, i64, String)> = conn
                        .prepare_cached("SELECT version, tombstoned, body FROM memory WHERE memory_id = ?1")?
                        .query_row([memory_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                        .optional()?;
                    let Some((actual_ver, actual_tomb, actual_body)) = row else {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing tombstone '{memory_id}'"
                        )));
                    };
                    if actual_tomb != 1 || (actual_ver as u64) < *version || actual_body != "{}" {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: tombstone '{memory_id}' mismatch"
                        )));
                    }
                }
                SharedEntry::Proposal {
                    proposal_id,
                    scope_kind,
                    scope_id,
                    state,
                    target_version,
                    content_digest,
                    linked_memory_id,
                    body_json,
                    ..
                } => {
                    if target_id.as_deref() != Some(proposal_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: proposal '{proposal_id}' target_id mismatch"
                        )));
                    }
                    if disp == "skipped_existing" {
                        let Some(PreexistingTargetEvidence::Proposal {
                            state: pre_st,
                            version: pre_ver,
                            content_digest_hex: pre_dig,
                            body_hash: pre_hash,
                        }) = &frozen.preexisting
                        else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing proposal '{proposal_id}' lacks frozen pre-existing evidence"
                            )));
                        };
                        let row: Option<(i64, i64, Vec<u8>, String)> = conn
                            .prepare_cached(
                                "SELECT state, version, content_digest, body FROM memory_proposal WHERE proposal_id = ?1",
                            )?
                            .query_row([proposal_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                            .optional()?;
                        let Some((st, ver, dig, body)) = row else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: pre-existing proposal '{proposal_id}' missing"
                            )));
                        };
                        if st as i32 != *pre_st
                            || ver as u64 != *pre_ver
                            || hex(&dig) != *pre_dig
                            || hex(&canonical_json_str_hash(&body)?) != *pre_hash
                        {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing proposal '{proposal_id}' target state/body hash mismatch"
                            )));
                        }
                        continue;
                    }
                    if disp != "inserted" {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: proposal '{proposal_id}' unexpected disposition '{disp}'"
                        )));
                    }
                    let row: Option<HomeProposalRow> = conn
                        .prepare_cached(
                            "SELECT scope_kind, scope_id, state, version, content_digest, memory_id, body
                             FROM memory_proposal WHERE proposal_id = ?1",
                        )?
                        .query_row([proposal_id], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
                        })
                        .optional()?;
                    let Some((sk, sid, st, ver, digest, mem_id, actual_body)) = row else {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing proposal '{proposal_id}'"
                        )));
                    };
                    if sk != *scope_kind
                        || sid != *scope_id
                        || st as i32 != *state
                        || ver as u64 != *target_version
                        || digest != *content_digest
                        || mem_id != *linked_memory_id
                    {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: proposal '{proposal_id}' metadata mismatch"
                        )));
                    }
                    // NEVER trust only `content_digest`: rehash the actual persisted `body` column
                    // for BOTH pending AND settled/rejected proposals!
                    let actual_body_hash = canonical_json_str_hash(&actual_body)?;
                    let expected_body_hash = canonical_json_str_hash(body_json)?;
                    if actual_body_hash != expected_body_hash {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: proposal '{proposal_id}' persisted body hash mismatch"
                        )));
                    }
                    if *state == MemoryProposalStatusProto::Pending as i32 {
                        let recomputed = recompute_pending_proposal_digest(&sk, &sid, &actual_body)?;
                        if recomputed.as_slice() != digest.as_slice()
                            || recomputed.as_slice() != content_digest.as_slice()
                        {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: pending proposal '{proposal_id}' recomputed digest mismatch"
                            )));
                        }
                    } else {
                        let parsed: Value = serde_json::from_str(&actual_body)?;
                        if parsed.get("title").is_some() || parsed.get("content").is_some() {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: settled proposal '{proposal_id}' retained plaintext body"
                            )));
                        }
                    }
                }
                SharedEntry::Buddy { buddy_id, body_json } => {
                    if target_id.as_deref() != Some(buddy_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: buddy '{buddy_id}' target_id mismatch"
                        )));
                    }
                    let actual_body: Option<String> = conn
                        .prepare_cached("SELECT body FROM buddy WHERE buddy_id = ?1")?
                        .query_row([buddy_id], |r| r.get(0))
                        .optional()?;
                    let Some(actual_body) = actual_body else {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing buddy '{buddy_id}'"
                        )));
                    };
                    if disp == "skipped_existing" {
                        let Some(PreexistingTargetEvidence::Buddy { body_hash: pre_hash }) =
                            &frozen.preexisting
                        else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing buddy '{buddy_id}' lacks frozen pre-existing evidence"
                            )));
                        };
                        if hex(&canonical_json_str_hash(&actual_body)?) != *pre_hash {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing buddy '{buddy_id}' body hash mismatch"
                            )));
                        }
                        continue;
                    }
                    if disp != "migrated" {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: buddy '{buddy_id}' unexpected disposition '{disp}'"
                        )));
                    }
                    if canonical_json_str_hash(&actual_body)? != canonical_json_str_hash(body_json)? {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: buddy '{buddy_id}' persisted body hash mismatch"
                        )));
                    }
                }
                SharedEntry::Persona { persona_id, body_json } => {
                    if target_id.as_deref() != Some(persona_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: persona '{persona_id}' target_id mismatch"
                        )));
                    }
                    let actual_body: Option<String> = conn
                        .prepare_cached("SELECT body FROM persona WHERE persona_id = ?1")?
                        .query_row([persona_id], |r| r.get(0))
                        .optional()?;
                    let Some(actual_body) = actual_body else {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing persona '{persona_id}'"
                        )));
                    };
                    if disp == "skipped_existing" {
                        let Some(PreexistingTargetEvidence::Persona { body_hash: pre_hash }) =
                            &frozen.preexisting
                        else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing persona '{persona_id}' lacks frozen pre-existing evidence"
                            )));
                        };
                        if hex(&canonical_json_str_hash(&actual_body)?) != *pre_hash {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing persona '{persona_id}' body hash mismatch"
                            )));
                        }
                        continue;
                    }
                    if disp != "migrated" {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: persona '{persona_id}' unexpected disposition '{disp}'"
                        )));
                    }
                    if canonical_json_str_hash(&actual_body)? != canonical_json_str_hash(body_json)? {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: persona '{persona_id}' persisted body hash mismatch"
                        )));
                    }
                }
                SharedEntry::RepoBinding {
                    repo_id,
                    device_id,
                    trusted_root_oid,
                    object_format,
                    canonical_root,
                    baseline_commit,
                    verified_at_ms,
                    body_json,
                    ..
                } => {
                    if target_id.as_deref() != Some(repo_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: repo_binding '{repo_id}' target_id mismatch"
                        )));
                    }
                    let row: Option<(String, String, String, String, i64, String)> = conn
                        .prepare_cached(
                            "SELECT trusted_root_oid, object_format, canonical_root, baseline_commit, verified_at_ms, body
                             FROM repo_binding WHERE repo_id = ?1 AND device_id = ?2",
                        )?
                        .query_row([repo_id, device_id], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                        })
                        .optional()?;
                    let Some((oid, fmt, root, base, ver_at, actual_body)) = row else {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing repo_binding '{repo_id}'"
                        )));
                    };
                    if disp == "skipped_existing" {
                        let Some(PreexistingTargetEvidence::RepoBinding {
                            trusted_root_oid: pre_oid,
                            object_format: pre_fmt,
                            canonical_root: pre_root,
                            baseline_commit: pre_base,
                            verified_at_ms: pre_ver_at,
                            body_hash: pre_hash,
                        }) = &frozen.preexisting
                        else {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing repo_binding '{repo_id}' lacks frozen pre-existing evidence"
                            )));
                        };
                        if oid != *pre_oid
                            || fmt != *pre_fmt
                            || root != *pre_root
                            || base != *pre_base
                            || ver_at as u64 != *pre_ver_at
                            || hex(&canonical_json_str_hash(&actual_body)?) != *pre_hash
                        {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: skipped_existing repo_binding '{repo_id}' target body/metadata mismatch"
                            )));
                        }
                        continue;
                    }
                    if disp != "bound" {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: repo_binding '{repo_id}' unexpected disposition '{disp}'"
                        )));
                    }
                    if oid != *trusted_root_oid
                        || fmt != *object_format
                        || root != *canonical_root
                        || base != *baseline_commit
                        || ver_at as u64 != *verified_at_ms
                        || canonical_json_str_hash(&actual_body)? != canonical_json_str_hash(body_json)?
                    {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: repo_binding '{repo_id}' persisted body/metadata mismatch"
                        )));
                    }
                }
                SharedEntry::Grant { grant_kind, subject, object, granted_by, granted_at_ms } => {
                    if disp == "blocked_by_revocation" {
                        let revoked: bool = conn
                            .prepare_cached(
                                "SELECT 1 FROM memory_grant_revocation
                                 WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
                            )?
                            .exists([grant_kind, subject, object])?;
                        if !revoked {
                            return Err(StoreError::Corrupt(format!(
                                "home migration verify failed: grant '{grant_kind}:{subject}->{object}' marked blocked without revocation"
                            )));
                        }
                        continue;
                    }
                    let expected_target = format!("{grant_kind}:{subject}->{object}");
                    if disp != "granted" || target_id.as_deref() != Some(expected_target.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: grant '{expected_target}' unexpected disposition '{disp}'"
                        )));
                    }
                    let revoked: bool = conn
                        .prepare_cached(
                            "SELECT 1 FROM memory_grant_revocation
                             WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
                        )?
                        .exists([grant_kind, subject, object])?;
                    if revoked {
                        continue;
                    }
                    let exists: bool = conn
                        .prepare_cached(
                            "SELECT 1 FROM memory_grant
                             WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3
                               AND granted_by = ?4 AND granted_at_ms = ?5",
                        )?
                        .exists(params![grant_kind, subject, object, granted_by, *granted_at_ms as i64])?;
                    if !exists {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing memory_grant '{expected_target}'"
                        )));
                    }
                }
                SharedEntry::GrantRevocation { grant_kind, subject, object, revoked_by, revoked_at_ms } => {
                    let expected_target = format!("{grant_kind}:{subject}->{object}");
                    if disp != "revoked" || target_id.as_deref() != Some(expected_target.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: grant revocation '{expected_target}' unexpected disposition '{disp}'"
                        )));
                    }
                    let exists: bool = conn
                        .prepare_cached(
                            "SELECT 1 FROM memory_grant_revocation
                             WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3
                               AND revoked_by = ?4 AND revoked_at_ms = ?5",
                        )?
                        .exists(params![grant_kind, subject, object, revoked_by, *revoked_at_ms as i64])?;
                    let still_granted: bool = conn
                        .prepare_cached(
                            "SELECT 1 FROM memory_grant WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
                        )?
                        .exists([grant_kind, subject, object])?;
                    if !exists || still_granted {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: grant revocation '{expected_target}' violated"
                        )));
                    }
                }
                SharedEntry::Audit { source_id, at_ms, actor, action, target, allowed, reason } => {
                    if disp != "audited" || target_id.is_some() {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: shared audit '{source_id}' unexpected disposition '{disp}'"
                        )));
                    }
                    let exists: bool = conn
                        .prepare_cached(
                            "SELECT 1 FROM audit
                             WHERE origin = 'm1' AND at_ms = ?1 AND actor = ?2 AND action = ?3
                               AND target = ?4 AND allowed = ?5 AND reason = ?6",
                        )?
                        .exists(params![*at_ms as i64, actor, action, target, i64::from(*allowed), reason])?;
                    if !exists {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: missing shared audit '{source_id}'"
                        )));
                    }
                }
                SharedEntry::GraphArchive { graph_id, requires_resubmission, .. } => {
                    let expected_disp = if *requires_resubmission {
                        "archived_requires_resubmission"
                    } else {
                        "archived_terminal"
                    };
                    if disp != expected_disp || target_id.as_deref() != Some(graph_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: graph archive '{graph_id}' disposition/target mismatch"
                        )));
                    }
                    let leaked_live: bool = conn
                        .prepare_cached("SELECT 1 FROM task_graph WHERE graph_id = ?1")?
                        .exists([graph_id])?;
                    if leaked_live {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: archived graph '{graph_id}' leaked into live task_graph"
                        )));
                    }
                }
                SharedEntry::MergeLedgerArchive { graph_id, .. } => {
                    if disp != "archived_merge_ledger" || target_id.as_deref() != Some(graph_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: merge ledger archive for '{graph_id}' disposition/target mismatch"
                        )));
                    }
                }
                SharedEntry::BudgetLedgerArchive { graph_id, .. } => {
                    if disp != "archived_budget_ledger" || target_id.as_deref() != Some(graph_id.as_str()) {
                        return Err(StoreError::Corrupt(format!(
                            "home migration verify failed: budget ledger archive for '{graph_id}' disposition/target mismatch"
                        )));
                    }
                }
            }
        }
    }

    // Verify scope accounting rows (`m1_scrub` and `m1_memory_revision`), `import_checkpoint`,
    // `import_checkpoint_scope`, `memory_scope_state`, and exact TOTAL `import_row` count!
    let expected_total_rows = if verify_scope_accounting {
        let cp_row: Option<(Vec<u8>, i64, i64, i64, String)> = conn
            .prepare_cached(
                "SELECT checkpoint_digest, entry_count, batch_count, policy_snapshot_complete, totals_json
                 FROM import_checkpoint WHERE source_binding_id = ?1",
            )?
            .query_row([binding_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .optional()?;
        let Some((cp_digest, cp_entries, cp_batches, cp_pol, cp_totals)) = cp_row else {
            return Err(StoreError::Corrupt(format!(
                "home migration verify failed: missing import_checkpoint for '{binding_id}'"
            )));
        };
        if cp_digest.as_slice() != plan.checkpoint_digest.as_slice()
            || cp_entries as usize != expected_entry_count
            || cp_batches as usize != plan.batches.len()
            || cp_pol != 1
            || cp_totals != plan.totals_json
        {
            return Err(StoreError::Corrupt(format!(
                "home migration verify failed: import_checkpoint mismatch for '{binding_id}'"
            )));
        }

        let mut scope_accounting_count = 0usize;
        for ((scope_kind, scope_id), c) in &plan.scope_counts {
            let scope_key =
                if scope_id.is_empty() { scope_kind.clone() } else { format!("{scope_kind}:{scope_id}") };
            let expected_scrub_digest = framed_digest(
                "wovra/m1-scope-scrub/v1",
                &[scope_key.as_bytes(), &c.deletion_watermark.to_be_bytes()],
            );
            let expected_rev_digest = framed_digest(
                "wovra/m1-scope-rev/v1",
                &[scope_key.as_bytes(), &c.revision_base.to_be_bytes()],
            );

            for (table, expected_digest, expected_disp) in [
                ("m1_scrub", &expected_scrub_digest, "split_watermark"),
                ("m1_memory_revision", &expected_rev_digest, "split_revision"),
            ] {
                let row: Option<(Vec<u8>, String, Option<String>)> = conn
                    .prepare_cached(
                        "SELECT entry_digest, disposition, target_id FROM import_row
                         WHERE source_binding_id = ?1 AND source_table = ?2 AND source_row_id = ?3 AND source_version = 1",
                    )?
                    .query_row([binding_id, table, &scope_key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .optional()?;
                let Some((dig, disp, tid)) = row else {
                    return Err(StoreError::Corrupt(format!(
                        "home migration verify failed: missing scope accounting row ({table}, '{scope_key}', v1)"
                    )));
                };
                if dig.as_slice() != expected_digest.as_slice()
                    || disp != expected_disp
                    || tid.as_deref() != Some(scope_key.as_str())
                {
                    return Err(StoreError::Corrupt(format!(
                        "home migration verify failed: scope accounting row ({table}, '{scope_key}', v1) digest/disposition/target mismatch"
                    )));
                }
                scope_accounting_count += 1;
            }

            let cs_row: Option<(i64, i64, i64, i64, i64)> = conn
                .prepare_cached(
                    "SELECT live_count, tombstone_count, proposal_count, deletion_watermark, revision_base
                     FROM import_checkpoint_scope
                     WHERE source_binding_id = ?1 AND scope_kind = ?2 AND scope_id = ?3",
                )?
                .query_row([binding_id, scope_kind, scope_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .optional()?;
            let Some((lc, tc, pc, dw, rb)) = cs_row else {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: missing import_checkpoint_scope for '{scope_key}'"
                )));
            };
            if lc as u64 != c.live_count
                || tc as u64 != c.tombstone_count
                || pc as u64 != c.proposal_count
                || dw as u64 != c.deletion_watermark
                || rb as u64 != c.revision_base
            {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: import_checkpoint_scope mismatch for '{scope_key}'"
                )));
            }
            let ms_row: Option<(i64, i64)> = conn
                .prepare_cached(
                    "SELECT deletion_watermark, revision FROM memory_scope_state
                     WHERE scope_kind = ?1 AND scope_id = ?2",
                )?
                .query_row([scope_kind, scope_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((ms_dw, ms_rev)) = ms_row else {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: missing memory_scope_state for '{scope_key}'"
                )));
            };
            if (ms_dw as u64) < c.deletion_watermark || (ms_rev as u64) < c.revision_base {
                return Err(StoreError::Corrupt(format!(
                    "home migration verify failed: memory_scope_state regressed for '{scope_key}'"
                )));
            }
        }
        expected_entry_count + scope_accounting_count
    } else {
        expected_entry_count
    };

    // Verify exact TOTAL `import_row` count (including `m1_scrub` and `m1_memory_revision`!).
    let actual_total_rows: i64 =
        conn.query_row("SELECT count(*) FROM import_row WHERE source_binding_id = ?1", [binding_id], |r| {
            r.get(0)
        })?;
    if actual_total_rows as usize != expected_total_rows {
        return Err(StoreError::Corrupt(format!(
            "home migration verify failed: total import_row count mismatch (expected {expected_total_rows}, got {actual_total_rows})"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------- apply shared (HomeDb)

fn load_home_import_stage(conn: &Connection, binding_id: &str) -> Result<Option<String>> {
    Ok(conn
        .prepare_cached("SELECT stage FROM import_run WHERE source_binding_id = ?1")?
        .query_row([binding_id], |r| r.get(0))
        .optional()?)
}

fn verify_home_import_run_digest(conn: &Connection, binding_id: &str, expected: &[u8; 32]) -> Result<()> {
    let stored: Vec<u8> = conn.query_row(
        "SELECT shared_export_digest FROM import_run WHERE source_binding_id = ?1",
        [binding_id],
        |r| r.get(0),
    )?;
    if stored.as_slice() != expected {
        return Err(StoreError::Corrupt(format!(
            "import_run '{binding_id}' shared_export_digest mismatch on resume"
        )));
    }
    Ok(())
}

/// Executes ALL final Home verification checks (`shared_export_digest`, `import_batch`, every
/// `import_row` including `m1_scrub` and `m1_memory_revision`, frozen dispositions, and recomputed
/// persisted body hashes) AND transitions `import_run.stage = 'switched'` atomically in ONE
/// `BEGIN IMMEDIATE` transaction!
fn verify_and_switch_home_tx(
    home_db: &mut HomeDb,
    binding_id: &str,
    plan: &MigrationPlan,
    frozen_decisions: &FrozenImportDecisions,
) -> Result<()> {
    let tx = Transaction::new_unchecked(home_db.connection(), TransactionBehavior::Immediate)?;
    verify_home_import_run_digest(&tx, binding_id, &plan.shared_export_digest)?;
    verify_home_rows_exact(&tx, binding_id, plan, frozen_decisions, true)?;
    let cur = load_home_import_stage(&tx, binding_id)?
        .ok_or_else(|| StoreError::Corrupt(format!("missing import_run '{binding_id}'")))?;
    if stage_rank_home(&cur) < stage_rank_home("switched") {
        tx.execute("UPDATE import_run SET stage = 'switched' WHERE source_binding_id = ?1", [binding_id])?;
    }
    tx.commit()?;
    Ok(())
}

fn advance_home_stage_if_below(home_db: &mut HomeDb, binding_id: &str, target: &str) -> Result<()> {
    let cur = load_home_import_stage(home_db.connection(), binding_id)?
        .ok_or_else(|| StoreError::Corrupt(format!("missing import_run '{binding_id}'")))?;
    if stage_rank_home(&cur) >= stage_rank_home(target) {
        return Ok(());
    }
    let tx = home_db.connection().unchecked_transaction()?;
    tx.execute("UPDATE import_run SET stage = ?2 WHERE source_binding_id = ?1", [binding_id, target])?;
    tx.commit()?;
    Ok(())
}

fn apply_shared_batches(
    home_db: &mut HomeDb,
    binding_id: &str,
    plan: &MigrationPlan,
    fault: Option<M1MigrationFault>,
) -> Result<()> {
    for batch in &plan.batches {
        // Check batch idempotency first.
        let existing: Option<Vec<u8>> = home_db
            .connection()
            .prepare_cached(
                "SELECT batch_digest FROM import_batch WHERE source_binding_id = ?1 AND batch_no = ?2",
            )?
            .query_row(params![binding_id, batch.batch_no as i64], |r| r.get(0))
            .optional()?;
        if let Some(stored) = existing {
            if stored.as_slice() != &batch.batch_digest[..] {
                return Err(StoreError::Corrupt(format!(
                    "ID_REUSED: import_batch ({binding_id}, {}) digest mismatch",
                    batch.batch_no
                )));
            }
            continue;
        }

        let tx = Transaction::new_unchecked(home_db.connection(), TransactionBehavior::Immediate)?;
        let last_batch_no: i64 = tx.query_row(
            "SELECT last_batch_no FROM import_run WHERE source_binding_id = ?1",
            [binding_id],
            |r| r.get(0),
        )?;
        if batch.batch_no != (last_batch_no as u64) + 1 {
            return Err(StoreError::Corrupt(format!(
                "VERSION_CONFLICT: expected batch {}, got {}",
                last_batch_no + 1,
                batch.batch_no
            )));
        }

        for (entry, entry_digest) in &batch.entries {
            apply_one_shared_entry(&tx, binding_id, entry, entry_digest)?;
        }

        let receipt_json = serde_json::json!({
            "batch_no": batch.batch_no,
            "entry_count": batch.entries.len(),
            "is_last": batch.is_last,
        })
        .to_string();
        tx.execute(
            "INSERT INTO import_batch (source_binding_id, batch_no, batch_digest, entry_count, is_last, receipt_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                binding_id,
                batch.batch_no as i64,
                &batch.batch_digest[..],
                batch.entries.len() as i64,
                i64::from(batch.is_last),
                receipt_json,
            ],
        )?;
        tx.execute(
            "UPDATE import_run SET last_batch_no = ?2, stage = 'home_copied' WHERE source_binding_id = ?1",
            params![binding_id, batch.batch_no as i64],
        )?;
        tx.commit()?;

        if batch.batch_no == 1 && fault == Some(M1MigrationFault::AfterFirstHomeBatch) {
            return Err(StoreError::Crashed(crate::Fault::AfterCommit));
        }
    }
    Ok(())
}

fn apply_one_shared_entry(
    tx: &Transaction<'_>,
    binding_id: &str,
    entry: &SharedEntry,
    entry_digest: &[u8; 32],
) -> Result<()> {
    let (source_table, source_row_id, source_version) = entry.source_key();
    let known: Option<Vec<u8>> = tx
        .prepare_cached(
            "SELECT entry_digest FROM import_row
             WHERE source_binding_id = ?1 AND source_table = ?2 AND source_row_id = ?3 AND source_version = ?4",
        )?
        .query_row(params![binding_id, source_table, source_row_id, source_version as i64], |r| {
            r.get(0)
        })
        .optional()?;
    if let Some(stored) = known {
        if stored.as_slice() != entry_digest {
            return Err(StoreError::Corrupt(format!(
                "ID_REUSED: import_row ({source_table}, {source_row_id}, v{source_version}) digest mismatch"
            )));
        }
        return Ok(());
    }

    let (disposition, target_id): (String, Option<String>) = match entry {
        SharedEntry::MemoryLive {
            memory_id,
            scope_kind,
            scope_id,
            dedup_key,
            version,
            expires_at_ms,
            title,
            content,
            body_json,
        } => {
            let existing: Option<(i64, i64)> = tx
                .prepare_cached("SELECT version, tombstoned FROM memory WHERE memory_id = ?1")?
                .query_row([memory_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            if let Some((ver, tomb)) = existing
                && (tomb != 0 || (*version as i64) <= ver)
            {
                ("skipped_existing".into(), Some(memory_id.clone()))
            } else {
                // Check dedup collision with another live memory in the same scope.
                let dup_other: Option<String> = tx
                    .prepare_cached(
                        "SELECT memory_id FROM memory
                         WHERE scope_kind = ?1 AND scope_id = ?2 AND dedup_key = ?3 AND tombstoned = 0 AND memory_id <> ?4",
                    )?
                    .query_row([scope_kind, scope_id, dedup_key, memory_id], |r| r.get(0))
                    .optional()?;
                if dup_other.is_some() {
                    let prop_id = format!("imp-dedup-{memory_id}");
                    let digest = framed_digest(
                        "wovra/memory-proposal/v1",
                        &[scope_kind.as_bytes(), scope_id.as_bytes(), title.as_bytes(), content.as_bytes()],
                    );
                    tx.execute(
                        "INSERT OR IGNORE INTO memory_proposal (proposal_id, scope_kind, scope_id, state, version, content_digest, memory_id, body)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5, NULL, ?6)",
                        params![
                            prop_id,
                            scope_kind,
                            scope_id,
                            MemoryProposalStatusProto::Pending as i32,
                            &digest[..],
                            body_json,
                        ],
                    )?;
                    ("dedup_to_proposal".into(), Some(prop_id))
                } else {
                    tx.execute(
                        "INSERT INTO memory (memory_id, scope_kind, scope_id, dedup_key, version, tombstoned, expires_at_ms, scrub_gen, body)
                         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, NULL, ?7)
                         ON CONFLICT (memory_id) DO UPDATE SET
                           dedup_key = excluded.dedup_key,
                           version = excluded.version,
                           expires_at_ms = excluded.expires_at_ms,
                           body = excluded.body",
                        params![
                            memory_id,
                            scope_kind,
                            scope_id,
                            dedup_key,
                            *version as i64,
                            expires_at_ms.map(|v| v as i64),
                            body_json,
                        ],
                    )?;
                    crate::fts::put(tx, memory_id, title, content)?;
                    ("inserted".into(), Some(memory_id.clone()))
                }
            }
        }
        SharedEntry::MemoryTombstone {
            memory_id,
            scope_kind,
            scope_id,
            version,
            expires_at_ms,
            scrub_gen,
        } => {
            let existing: Option<(i64, i64)> = tx
                .prepare_cached("SELECT version, tombstoned FROM memory WHERE memory_id = ?1")?
                .query_row([memory_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            match existing {
                Some((ver, tomb)) if tomb != 0 && ver >= *version as i64 => {}
                Some((ver, _)) if (*version as i64) > ver => {
                    tx.execute(
                        "UPDATE memory SET version = ?2, tombstoned = 1, dedup_key = '', body = '{}', scrub_gen = ?3
                         WHERE memory_id = ?1",
                        params![memory_id, *version as i64, scrub_gen.map(|v| v as i64)],
                    )?;
                    crate::fts::remove(tx, memory_id)?;
                }
                Some(_) => {}
                None => {
                    tx.execute(
                        "INSERT INTO memory (memory_id, scope_kind, scope_id, dedup_key, version, tombstoned, expires_at_ms, scrub_gen, body)
                         VALUES (?1, ?2, ?3, '', ?4, 1, ?5, ?6, '{}')",
                        params![
                            memory_id,
                            scope_kind,
                            scope_id,
                            *version as i64,
                            expires_at_ms.map(|v| v as i64),
                            scrub_gen.map(|v| v as i64),
                        ],
                    )?;
                }
            }
            ("tombstoned".into(), Some(memory_id.clone()))
        }
        SharedEntry::Proposal {
            proposal_id,
            scope_kind,
            scope_id,
            state,
            target_version,
            content_digest,
            linked_memory_id,
            body_json,
            ..
        } => {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO memory_proposal (proposal_id, scope_kind, scope_id, state, version, content_digest, memory_id, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    proposal_id,
                    scope_kind,
                    scope_id,
                    state,
                    *target_version as i64,
                    content_digest,
                    linked_memory_id,
                    body_json,
                ],
            )?;
            (
                if inserted > 0 { "inserted".into() } else { "skipped_existing".into() },
                Some(proposal_id.clone()),
            )
        }
        SharedEntry::Grant { grant_kind, subject, object, granted_by, granted_at_ms } => {
            // Revocation always takes precedence over imported grant!
            let revoked: bool = tx
                .prepare_cached(
                    "SELECT 1 FROM memory_grant_revocation WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
                )?
                .exists([grant_kind, subject, object])?;
            if revoked {
                ("blocked_by_revocation".into(), None)
            } else {
                tx.execute(
                    "INSERT OR IGNORE INTO memory_grant (grant_kind, subject, object, granted_by, granted_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![grant_kind, subject, object, granted_by, *granted_at_ms as i64],
                )?;
                ("granted".into(), Some(format!("{grant_kind}:{subject}->{object}")))
            }
        }
        SharedEntry::GrantRevocation { grant_kind, subject, object, revoked_by, revoked_at_ms } => {
            tx.execute(
                "DELETE FROM memory_grant WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
                [grant_kind, subject, object],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO memory_grant_revocation (grant_kind, subject, object, revoked_by, revoked_at_ms, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'm1')",
                params![grant_kind, subject, object, revoked_by, *revoked_at_ms as i64],
            )?;
            ("revoked".into(), Some(format!("{grant_kind}:{subject}->{object}")))
        }
        SharedEntry::Audit { at_ms, actor, action, target, allowed, reason, .. } => {
            tx.execute(
                "INSERT INTO audit (at_ms, actor, action, target, allowed, reason, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'm1')",
                params![*at_ms as i64, actor, action, target, i64::from(*allowed), reason],
            )?;
            ("audited".into(), None)
        }
        SharedEntry::Buddy { buddy_id, body_json } => {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO buddy (buddy_id, body) VALUES (?1, ?2)",
                [buddy_id, body_json],
            )?;
            (if inserted > 0 { "migrated".into() } else { "skipped_existing".into() }, Some(buddy_id.clone()))
        }
        SharedEntry::Persona { persona_id, body_json } => {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO persona (persona_id, body) VALUES (?1, ?2)",
                [persona_id, body_json],
            )?;
            (
                if inserted > 0 { "migrated".into() } else { "skipped_existing".into() },
                Some(persona_id.clone()),
            )
        }
        SharedEntry::RepoBinding {
            repo_id,
            device_id,
            trusted_root_oid,
            object_format,
            canonical_root,
            baseline_commit,
            verified_at_ms,
            body_json,
            ..
        } => {
            let existing: Option<(String, String)> = tx
                .prepare_cached(
                    "SELECT trusted_root_oid, object_format FROM repo_binding WHERE repo_id = ?1 LIMIT 1",
                )?
                .query_row([repo_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            if let Some((oid, fmt)) = existing
                && (oid != *trusted_root_oid || fmt != *object_format)
            {
                return Err(StoreError::Corrupt(format!(
                    "repo_binding '{repo_id}' conflicts with existing trusted_root_oid/object_format"
                )));
            }
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO repo_binding (repo_id, device_id, trusted_root_oid, object_format, canonical_root, baseline_commit, verified_at_ms, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    repo_id,
                    device_id,
                    trusted_root_oid,
                    object_format,
                    canonical_root,
                    baseline_commit,
                    *verified_at_ms as i64,
                    body_json,
                ],
            )?;
            (if inserted > 0 { "bound".into() } else { "skipped_existing".into() }, Some(repo_id.clone()))
        }
        SharedEntry::GraphArchive { graph_id, requires_resubmission, .. } => {
            // NEVER inserted into live `task_graph`! Recorded only as read-only archive metadata.
            (
                if *requires_resubmission {
                    "archived_requires_resubmission".into()
                } else {
                    "archived_terminal".into()
                },
                Some(graph_id.clone()),
            )
        }
        SharedEntry::MergeLedgerArchive { graph_id, .. } => {
            ("archived_merge_ledger".into(), Some(graph_id.clone()))
        }
        SharedEntry::BudgetLedgerArchive { graph_id, .. } => {
            ("archived_budget_ledger".into(), Some(graph_id.clone()))
        }
    };

    tx.execute(
        "INSERT INTO import_row (source_binding_id, source_table, source_row_id, source_version, entry_digest, disposition, target_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            binding_id,
            source_table,
            source_row_id,
            source_version as i64,
            &entry_digest[..],
            disposition,
            target_id,
        ],
    )?;
    Ok(())
}

fn finalize_home_verification(
    home_db: &mut HomeDb,
    binding_id: &str,
    plan: &MigrationPlan,
    frozen_decisions: &FrozenImportDecisions,
) -> Result<()> {
    let tx = Transaction::new_unchecked(home_db.connection(), TransactionBehavior::Immediate)?;
    // Recompute shared_export_digest from committed import_batch rows + checkpoint_digest.
    let mut batch_digests: Vec<Vec<u8>> = tx
        .prepare("SELECT batch_digest FROM import_batch WHERE source_binding_id = ?1 ORDER BY batch_no")?
        .query_map([binding_id], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    if batch_digests.len() != plan.batches.len() {
        return Err(StoreError::Corrupt(format!(
            "import_batch count mismatch: expected {}, found {}",
            plan.batches.len(),
            batch_digests.len()
        )));
    }
    batch_digests.push(plan.checkpoint_digest.to_vec());
    let parts: Vec<&[u8]> = batch_digests.iter().map(Vec::as_slice).collect();
    let recomputed = framed_digest("wovra/m1-shared-export/v1", &parts);
    if recomputed != plan.shared_export_digest {
        return Err(StoreError::Corrupt("shared_export_digest verification failed".into()));
    }

    // Idempotently insert checkpoint + per-scope watermarks (adds deletion_watermark ONCE!).
    let total_entries: u64 = plan.batches.iter().map(|b| b.entries.len() as u64).sum();
    let inserted_cp = tx.execute(
        "INSERT OR IGNORE INTO import_checkpoint (source_binding_id, checkpoint_digest, entry_count, batch_count, policy_snapshot_complete, totals_json)
         VALUES (?1, ?2, ?3, ?4, 1, ?5)",
        params![
            binding_id,
            &plan.checkpoint_digest[..],
            total_entries as i64,
            plan.batches.len() as i64,
            plan.totals_json,
        ],
    )?;

    if inserted_cp > 0 {
        for ((scope_kind, scope_id), c) in &plan.scope_counts {
            tx.execute(
                "INSERT INTO import_checkpoint_scope (source_binding_id, scope_kind, scope_id, live_count, tombstone_count, proposal_count, deletion_watermark, revision_base)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    binding_id,
                    scope_kind,
                    scope_id,
                    c.live_count as i64,
                    c.tombstone_count as i64,
                    c.proposal_count as i64,
                    c.deletion_watermark as i64,
                    c.revision_base as i64,
                ],
            )?;

            // Update memory_scope_state: add deletion_watermark once, advance revision >= revision_base.
            tx.execute(
                "INSERT INTO memory_scope_state (scope_kind, scope_id, deletion_watermark, revision)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (scope_kind, scope_id) DO UPDATE SET
                   deletion_watermark = memory_scope_state.deletion_watermark + excluded.deletion_watermark,
                   revision = max(memory_scope_state.revision, excluded.revision) + 1",
                params![scope_kind, scope_id, c.deletion_watermark as i64, c.revision_base as i64,],
            )?;

            // Record per-scope m1_scrub & m1_memory_revision accounting rows in import_row.
            let scope_key =
                if scope_id.is_empty() { scope_kind.clone() } else { format!("{scope_kind}:{scope_id}") };
            let scrub_digest = framed_digest(
                "wovra/m1-scope-scrub/v1",
                &[scope_key.as_bytes(), &c.deletion_watermark.to_be_bytes()],
            );
            let rev_digest = framed_digest(
                "wovra/m1-scope-rev/v1",
                &[scope_key.as_bytes(), &c.revision_base.to_be_bytes()],
            );
            tx.execute(
                "INSERT OR IGNORE INTO import_row (source_binding_id, source_table, source_row_id, source_version, entry_digest, disposition, target_id)
                 VALUES (?1, 'm1_scrub', ?2, 1, ?3, 'split_watermark', ?2)",
                params![binding_id, scope_key, &scrub_digest[..]],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO import_row (source_binding_id, source_table, source_row_id, source_version, entry_digest, disposition, target_id)
                 VALUES (?1, 'm1_memory_revision', ?2, 1, ?3, 'split_revision', ?2)",
                params![binding_id, scope_key, &rev_digest[..]],
            )?;
        }
    }

    // Also record private_holder metadata (buddy_id, device_id) ONLY for authorized local grants;
    // contains ZERO private content, digests, or counts.
    for g in &plan.private_grants {
        tx.execute(
            "INSERT OR IGNORE INTO private_holder (buddy_id, device_id, state, policy_generation, erase_confirmed_at_ms)
             VALUES (?1, ?2, 'authorized', 1, NULL)",
            params![g.buddy_id, home_db_device_for_binding(&tx, binding_id)?],
        )?;
    }

    // Verify every imported row (including newly recorded `m1_scrub` and `m1_memory_revision`
    // accounting rows, frozen dispositions, and persisted body hashes) BEFORE setting `verified`!
    verify_home_rows_exact(&tx, binding_id, plan, frozen_decisions, true)?;

    // Trigger `import_run_verified` validates batch count, entry count, user scope, and scope state!
    tx.execute("UPDATE import_run SET stage = 'verified' WHERE source_binding_id = ?1", [binding_id])?;
    tx.commit()?;
    Ok(())
}

fn home_db_device_for_binding(tx: &Transaction<'_>, binding_id: &str) -> Result<String> {
    Ok(tx.query_row("SELECT device_id FROM import_run WHERE source_binding_id = ?1", [binding_id], |r| {
        r.get(0)
    })?)
}

// ---------------------------------------------------------------- helpers

fn stage_rank_private(stage: &str) -> u8 {
    match stage {
        "frozen" => 1,
        "copied" => 2,
        "verified" => 3,
        "erased" => 4,
        _ => 0,
    }
}

fn stage_rank_home(stage: &str) -> u8 {
    match stage {
        "frozen" => 1,
        "private_done" => 2,
        "home_copied" => 3,
        "verified" => 4,
        "switched" => 5,
        "erased" => 6,
        _ => 0,
    }
}

fn resolve_device_id(raw: &str, device_map: &BTreeMap<String, String>) -> Option<String> {
    if let Some(mapped) = device_map.get(raw) {
        Some(mapped.clone())
    } else if !raw.starts_with("dev-") && !raw.is_empty() {
        Some(raw.to_owned())
    } else {
        None
    }
}

/// Builds a trusted `attempt_id -> archived_task_id` map from `m1_attempt` JOIN `m1_node` JOIN `m1_graph`.
/// Only uniquely matched attempts with valid graph & node rows are included.
fn build_attempt_to_task_map(m1: &Connection) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    if !table_exists(m1, "m1_attempt")? || !table_exists(m1, "m1_node")? || !table_exists(m1, "m1_graph")? {
        return Ok(out);
    }
    let mut st = m1.prepare(
        "SELECT a.id, a.graph_id, a.node_id, g.body, n.body
         FROM m1_attempt a
         JOIN m1_graph g ON g.id = a.graph_id
         JOIN m1_node n ON n.graph_id = a.graph_id AND n.node_id = a.node_id
         ORDER BY a.id",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidates: Vec<(String, String)> = vec![];
    for row in rows {
        let (attempt_id, graph_id, node_id, graph_body, node_body) = row?;
        let g_val: Value = match serde_json::from_str(&graph_body) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let n_val: Value = match serde_json::from_str(&node_body) {
            Ok(v) => v,
            Err(_) => continue,
        };
        // Verify buddy_id and project_id are present on the owning graph, and if node repeats them, they match.
        let g_buddy = g_val.get("buddy_id").and_then(Value::as_str).unwrap_or("");
        let g_project = g_val.get("project_id").and_then(Value::as_str).unwrap_or("");
        if g_buddy.is_empty() || g_project.is_empty() {
            continue;
        }
        if let Some(nb) = n_val.get("buddy_id").and_then(Value::as_str)
            && nb != g_buddy
        {
            continue;
        }
        if let Some(np) = n_val.get("project_id").and_then(Value::as_str)
            && np != g_project
        {
            continue;
        }
        *counts.entry(attempt_id.clone()).or_default() += 1;
        let archived_tid = format!("m1-task-{}-{}", sanitize_key(&graph_id), sanitize_key(&node_id));
        candidates.push((attempt_id, archived_tid));
    }
    for (attempt_id, tid) in candidates {
        if counts.get(&attempt_id) == Some(&1) {
            out.insert(attempt_id, tid);
        }
    }
    Ok(out)
}

fn sanitize_key(s: &str) -> String {
    s.chars().map(|c| if c == ':' || c == '/' { '-' } else { c }).collect()
}

fn parse_private_memory_payload(
    body: &str,
    allowed_models_json: &str,
    updated_at_ms: u64,
) -> Result<PrivateMemoryPayload> {
    let v: Value = serde_json::from_str(body)?;
    let title = v.get("title").and_then(Value::as_str).unwrap_or("").to_owned();
    let content = v.get("content").and_then(Value::as_str).unwrap_or("").to_owned();
    let tags: Vec<String> = v
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    let allowed_models: Vec<String> = serde_json::from_str(allowed_models_json).unwrap_or_else(|_| {
        v.get("allowed_models")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
            .unwrap_or_default()
    });
    let source = v.get("source").and_then(Value::as_str).unwrap_or("user_direct").to_owned();
    let created_at_ms = v.get("created_at_ms").and_then(Value::as_u64).unwrap_or(updated_at_ms);
    Ok(PrivateMemoryPayload { title, content, tags, allowed_models, source, created_at_ms, updated_at_ms })
}

fn parse_private_proposal_payload(body: &str, created_at_ms: u64) -> Result<Option<PrivateProposalPayload>> {
    let v: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let title = v.get("title").and_then(Value::as_str).unwrap_or("").to_owned();
    let content = v.get("content").and_then(Value::as_str).unwrap_or("").to_owned();
    if title.is_empty() && content.is_empty() {
        return Ok(None);
    }
    let source = v.get("source").and_then(Value::as_str).unwrap_or("worker_proposal").to_owned();
    let proposed_by = v.get("proposed_by").and_then(Value::as_str).unwrap_or("").to_owned();
    let allowed_models = v
        .get("allowed_models")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    let expires_at_ms = v.get("expires_at_ms").and_then(Value::as_u64);
    Ok(Some(PrivateProposalPayload {
        title,
        content,
        source,
        proposed_by,
        allowed_models,
        expires_at_ms,
        created_at_ms,
    }))
}

fn normalize_shared_memory_body(body: &str, allowed_models_json: &str) -> Result<(String, String, String)> {
    let mut v: Value = serde_json::from_str(body)?;
    let title = v.get("title").and_then(Value::as_str).unwrap_or("").to_owned();
    let content = v.get("content").and_then(Value::as_str).unwrap_or("").to_owned();
    if let Some(obj) = v.as_object_mut()
        && let Ok(models) = serde_json::from_str::<Value>(allowed_models_json)
    {
        obj.insert("allowed_models".into(), models);
    }
    Ok((title, content, serde_json::to_string(&v)?))
}

fn build_shared_proposal(
    proposal_id: String,
    scope_kind: String,
    scope_id: String,
    status: &str,
    version: u64,
    linked_memory_id: Option<String>,
    body: &str,
) -> Result<SharedEntry> {
    let status_proto = match status {
        "pending" => MemoryProposalStatusProto::Pending,
        "approved" => MemoryProposalStatusProto::Approved,
        "rejected" => MemoryProposalStatusProto::Rejected,
        "deduplicated" => MemoryProposalStatusProto::Deduplicated,
        "tombstoned" => MemoryProposalStatusProto::Tombstoned,
        _ => MemoryProposalStatusProto::Rejected,
    };
    let is_pending = status_proto == MemoryProposalStatusProto::Pending;
    let (target_version, content_digest, body_json) = if is_pending {
        let v: Value = serde_json::from_str(body)?;
        let title = v.get("title").and_then(Value::as_str).unwrap_or("");
        let content = v.get("content").and_then(Value::as_str).unwrap_or("");
        let source = v.get("source").and_then(Value::as_str).unwrap_or("worker_proposal");
        let models_json =
            v.get("allowed_models").map(canonical_json).transpose()?.unwrap_or_else(|| "[]".into());
        let exp = v.get("expires_at_ms").and_then(Value::as_u64).unwrap_or(0);
        let digest = framed_digest(
            "wovra/memory-proposal/v1",
            &[
                scope_kind.as_bytes(),
                scope_id.as_bytes(),
                title.as_bytes(),
                content.as_bytes(),
                source.as_bytes(),
                models_json.as_bytes(),
                &exp.to_be_bytes(),
            ],
        );
        let mut updated = v;
        if let Some(obj) = updated.as_object_mut() {
            obj.insert("version".into(), Value::from(version + 1));
            obj.insert("content_digest".into(), Value::from(hex(&digest)));
            obj.insert("requires_reapproval".into(), Value::from(true));
        }
        (version + 1, digest.to_vec(), serde_json::to_string(&updated)?)
    } else {
        // Settled proposal: erase plaintext title/content, preserve terminal status & linked_memory_id.
        let digest = framed_digest(
            "wovra/memory-proposal-terminal/v1",
            &[proposal_id.as_bytes(), status.as_bytes(), &version.to_be_bytes()],
        );
        let terminal_body = serde_json::json!({
            "status": status,
            "version": version,
            "linked_memory_id": linked_memory_id,
        })
        .to_string();
        (version, digest.to_vec(), terminal_body)
    };
    Ok(SharedEntry::Proposal {
        proposal_id,
        scope_kind,
        scope_id,
        state: status_proto as i32,
        source_version: version,
        target_version,
        content_digest,
        linked_memory_id,
        body_json,
    })
}

fn parse_policy_revoke_target(target: &str, reason: &str) -> Option<(String, String, String)> {
    // Support explicit "grant_kind:subject->object" or legacy "subject->object".
    let (explicit_kind, pair) = match target.split_once(':') {
        Some((k, rest))
            if matches!(
                k,
                "device_holds_buddy" | "buddy_reads_project" | "buddy_reads_user" | "plugin_shows_project"
            ) =>
        {
            (Some(k.to_owned()), rest)
        }
        _ => (None, target),
    };
    let (subject, object) = pair.split_once("->")?;
    if subject.is_empty() || object.is_empty() {
        return None;
    }
    let kind = explicit_kind.unwrap_or_else(|| {
        if reason.contains("plugin_shows_project") || subject.starts_with("plugin") {
            "plugin_shows_project".to_owned()
        } else if reason.contains("device_holds_buddy") || subject.starts_with("dev-") {
            "device_holds_buddy".to_owned()
        } else if reason.contains("buddy_reads_user") || object == "user" {
            "buddy_reads_user".to_owned()
        } else {
            "buddy_reads_project".to_owned()
        }
    });
    Some((kind, subject.to_owned(), object.to_owned()))
}

fn is_private_or_indeterminate_audit(
    action: &str,
    target: &str,
    reason: &str,
    private_memory_ids: &BTreeSet<String>,
    private_proposal_ids: &BTreeSet<String>,
    shared_memory_scopes: &BTreeMap<String, (String, String)>,
    shared_proposal_scopes: &BTreeMap<String, (String, String)>,
) -> bool {
    // 1. Any explicit private marker goes strictly to PrivateMemoryDb.
    if target.contains("buddy_private") || target.starts_with("dev-") || action.contains("private") {
        return true;
    }
    // 2. Policy actions: only determinably shared grant kinds may enter HomeDb.
    if matches!(action, "policy_grant" | "policy_revoke") {
        return match parse_policy_revoke_target(target, reason) {
            Some((kind, _, _)) => kind == "device_holds_buddy",
            None => true,
        };
    }
    // 3. Proposal operations strictly resolve ONLY against `m1_memory_proposal`!
    //    NEVER fall back to `m1_memory` or a scope-like string.
    if matches!(action, "memory_propose" | "memory_approve" | "memory_reject" | "memory_dedup")
        || action.starts_with("proposal_")
    {
        if private_proposal_ids.contains(target) {
            return true;
        }
        return !shared_proposal_scopes.contains_key(target);
    }
    // 4. Memory item operations strictly resolve ONLY against `m1_memory`!
    //    NEVER fall back to `m1_memory_proposal` or a scope-like string.
    if matches!(
        action,
        "memory_delete"
            | "memory_read"
            | "memory_write"
            | "memory_update"
            | "memory_tombstone"
            | "memory_expire"
            | "memory_inject"
    ) {
        if private_memory_ids.contains(target) {
            return true;
        }
        return !shared_memory_scopes.contains_key(target);
    }
    // 5. Fail closed: any unknown/ambiguous audit operation stays device-local in PrivateMemoryDb.
    true
}

fn strip_private_refs(body: &str) -> Result<String> {
    let mut v: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return Ok(body.to_owned()),
    };
    if let Some(obj) = v.as_object_mut() {
        obj.retain(|k, _| {
            let lower = k.to_ascii_lowercase();
            !lower.contains("private_memory")
                && !lower.contains("private_summary")
                && !lower.contains("private_notes")
        });
    }
    Ok(serde_json::to_string(&v)?)
}

struct ParsedRepoBinding {
    repo_id: String,
    canonical_root: String,
    common_dir: String,
    initial_commit: String,
    object_format: String,
}

fn parse_and_verify_repo_binding(
    root: &str,
    dev: u64,
    ino: u64,
    repo_json: &str,
) -> std::result::Result<ParsedRepoBinding, String> {
    if root.is_empty() {
        return Err("binding has empty canonical_root".into());
    }
    let v: Value = serde_json::from_str(repo_json).map_err(|e| format!("invalid repo JSON: {e}"))?;
    let repo_root = v.get("root").and_then(Value::as_str).unwrap_or("");
    let repo_ino = v.get("root_ino").and_then(Value::as_u64).unwrap_or(0);
    let repo_dev = v.get("root_dev").and_then(Value::as_u64).unwrap_or(0);
    let common_dir = v.get("common_dir").and_then(Value::as_str).unwrap_or("").to_owned();
    let common_ino = v.get("common_ino").and_then(Value::as_u64).unwrap_or(0);
    if repo_root != root || repo_ino != ino || (dev != 0 && repo_dev != 0 && repo_dev != dev) {
        return Err("binding root/(dev,ino) does not match repo identity".into());
    }
    let Some(initial_commit) = v.get("initial_commit").and_then(Value::as_str) else {
        return Err("repository has no initial_commit".into());
    };
    let object_format = match initial_commit.len() {
        40 if initial_commit.bytes().all(|b| b.is_ascii_hexdigit()) => "sha1".to_owned(),
        64 if initial_commit.bytes().all(|b| b.is_ascii_hexdigit()) => "sha256".to_owned(),
        _ => return Err(format!("invalid initial_commit OID '{initial_commit}'")),
    };
    // If the directory exists on disk, re-verify its inode/path hasn't moved to a different directory!
    let root_path = Path::new(root);
    if !root_path.exists() {
        return Err(format!("repository directory '{root}' does not exist on disk"));
    }
    let canonical =
        fs::canonicalize(root_path).map_err(|e| format!("failed to canonicalize '{root}': {e}"))?;
    let canonical_str = canonical.to_string_lossy();
    let canonical_norm = canonical_str.strip_prefix(r"\\?\").unwrap_or(&canonical_str);
    let root_norm = root.strip_prefix(r"\\?\").unwrap_or(root);
    if canonical_norm != root_norm {
        return Err(format!("canonical root mismatch: expected '{root}', got '{}'", canonical.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&canonical).map_err(|e| format!("stat failed: {e}"))?;
        if ino != 0 && meta.ino() != ino {
            return Err(format!("directory inode changed: expected {ino}, got {}", meta.ino()));
        }
        if dev != 0 && meta.dev() != dev {
            return Err(format!("directory dev changed: expected {dev}, got {}", meta.dev()));
        }
    }
    if !common_dir.is_empty() && !Path::new(&common_dir).exists() {
        return Err(format!("git common_dir '{common_dir}' does not exist"));
    }
    let place = serde_json::json!([repo_root, repo_ino, common_dir, common_ino, initial_commit]);
    let repo_id = format!("repo-{}", &hex(&sha256(place.to_string().as_bytes()))[..24]);
    Ok(ParsedRepoBinding {
        repo_id,
        canonical_root: root.to_owned(),
        common_dir,
        initial_commit: initial_commit.to_ascii_lowercase(),
        object_format,
    })
}
