//! Three-domain persistent memory with proposals, ACLs and tombstones (ADR §5.1).
//!
//! - Authorisation runs on metadata columns before any title or body is read. Every entry
//!   point, lists included, goes through [`check_scope`] or the same rule inside its query.
//! - Proposals move `Pending -> Approved | Rejected | Deduplicated | Tombstoned` through
//!   updates conditioned on their version; a terminal state never changes back.
//! - Text can never grant anything: rights live in `m1_policy`, which this module only reads.
//! - Deletion commits a tombstone together with a scrub generation. The generation is cleared
//!   only once SQLite confirmed that the WAL holding the old bytes was truncated.

use crate::{
    error::{ErrorCode, M1Error, Result, fail},
    session::{self, AuthenticatedSession, MemoryCaller, Right},
    util::{clip, now_wall_ms, sha256_hex, validate_id},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const MAX_CONTENT_BYTES: usize = 8 * 1024;
const MAX_TITLE_BYTES: usize = 200;

pub(crate) const SCHEMA: &str = "
CREATE TABLE m1_memory (
  id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, dedup_key TEXT NOT NULL,
  allowed_models TEXT NOT NULL, expires_at_ms INTEGER, version INTEGER NOT NULL,
  tombstoned INTEGER NOT NULL DEFAULT 0, scrub_gen INTEGER,
  updated_at_ms INTEGER NOT NULL, body TEXT NOT NULL
) WITHOUT ROWID;
CREATE UNIQUE INDEX m1_memory_live ON m1_memory (scope_key, dedup_key) WHERE tombstoned = 0;
CREATE TABLE m1_memory_proposal (
  id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, status TEXT NOT NULL, version INTEGER NOT NULL,
  linked_memory_id TEXT, created_at_ms INTEGER NOT NULL, body TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX m1_memory_proposal_link ON m1_memory_proposal (linked_memory_id);
CREATE TABLE m1_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL
);
CREATE INDEX m1_audit_refusals ON m1_audit (action, target, id) WHERE allowed = 0;
CREATE INDEX m1_audit_policy ON m1_audit (id) WHERE action IN ('policy_grant', 'policy_revoke');
CREATE TABLE m1_scrub (id INTEGER PRIMARY KEY CHECK (id = 1), pending_gen INTEGER NOT NULL, done_gen INTEGER NOT NULL);
INSERT INTO m1_scrub VALUES (1, 0, 0);
";

/// A counter raised in the same transaction as every change to memories, proposals or grants.
/// Triggers do it, so no present or future statement can forget.
pub(crate) fn revision_schema() -> String {
    let mut sql =
        "CREATE TABLE m1_memory_revision (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL);
                   INSERT INTO m1_memory_revision VALUES (1, 1);\n"
            .to_owned();
    for table in ["m1_memory", "m1_memory_proposal", "m1_policy"] {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            sql.push_str(&format!(
                "CREATE TRIGGER {table}_revision_{event} AFTER {event} ON {table}
                 BEGIN UPDATE m1_memory_revision SET revision = revision + 1; END;\n"
            ));
        }
    }
    sql
}

/// Read this before the data it describes: a client may then fetch once too often, but never
/// takes old data for current.
pub(crate) fn revision(conn: &Connection) -> Result<u64> {
    Ok(conn.query_row("SELECT revision FROM m1_memory_revision", [], |r| r.get::<_, i64>(0))? as u64)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemoryScope {
    User,
    BuddyPrivate { buddy_id: String, device_id: String },
    Project { project_id: String },
    TaskNote { task_id: String },
}

impl MemoryScope {
    /// Injective because identifiers may not contain `/`.
    pub fn key(&self) -> String {
        match self {
            Self::User => "user".into(),
            Self::BuddyPrivate { buddy_id, device_id } => format!("buddy_private/{buddy_id}/{device_id}"),
            Self::Project { project_id } => format!("project/{project_id}"),
            Self::TaskNote { task_id } => format!("task_note/{task_id}"),
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::User => Ok(()),
            Self::BuddyPrivate { buddy_id, device_id } => {
                validate_id("buddy", buddy_id)?;
                validate_id("device", device_id)
            }
            Self::Project { project_id } => validate_id("project", project_id),
            Self::TaskNote { task_id } => validate_id("task", task_id),
        }
    }
}

/// Where a proposal's text came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemorySource {
    UserDirect,
    LeadProposal,
    WorkerProposal,
    WebContent,
    RepoFile,
}

impl MemorySource {
    /// Text written by third parties. It may only suggest project-level facts: never personal
    /// or private memory, and never retrieval restrictions, whatever the text says.
    pub fn is_untrusted(self) -> bool {
        matches!(self, Self::WebContent | Self::RepoFile)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub id: String,
    pub scope: MemoryScope,
    pub title: String,
    pub content: String,
    pub content_digest: String,
    pub source: MemorySource,
    pub confidence: f32,
    /// Empty means any authorised model.
    pub allowed_models: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub logical_deleted: bool,
    pub wal_scrubbed: bool,
    pub pending_scrub_gen: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
    Deduplicated,
    Tombstoned,
}

impl ProposalStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Deduplicated => "deduplicated",
            Self::Tombstoned => "tombstoned",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryProposal {
    pub id: String,
    pub scope: MemoryScope,
    pub title: String,
    pub content: String,
    /// Covers scope, title and exact content; approval must quote it.
    pub content_digest: String,
    pub source: MemorySource,
    pub proposed_by: String,
    pub confidence: f32,
    pub allowed_models: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub status: ProposalStatus,
    pub version: u64,
    pub linked_memory_id: Option<String>,
    pub created_at_ms: u64,
}

/// Caller-supplied part of a proposal. Author, source ceiling and time come from the session.
#[derive(Debug, Clone)]
pub struct NewProposal {
    pub id: String,
    pub scope: MemoryScope,
    pub title: String,
    pub content: String,
    pub source: MemorySource,
    pub confidence: f32,
    pub allowed_models: Vec<String>,
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryDeletion {
    pub memory_id: String,
    pub logical_deleted: bool,
    pub wal_scrubbed: bool,
    pub pending_scrub_gen: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub at_ms: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub allowed: bool,
    pub reason: String,
}

fn proposal_digest(scope: &MemoryScope, title: &str, content: &str) -> String {
    let framed = serde_json::json!([scope.key(), title, content]).to_string();
    sha256_hex(framed.as_bytes())
}

fn dedup_key(content: &str) -> String {
    sha256_hex(content.trim().to_lowercase().as_bytes())
}

/// Decides access from the scope alone. Runs before any row is read.
fn check_scope(conn: &Connection, caller: &MemoryCaller, scope: &MemoryScope) -> Result<()> {
    scope.validate()?;
    let deny = |why: &str| fail(ErrorCode::MemoryUnauthorized, why);
    if let MemoryScope::BuddyPrivate { buddy_id, device_id } = scope
        && (*device_id != caller.device_id
            || !session::has_right(conn, Right::DeviceHoldsBuddy, device_id, buddy_id)?)
    {
        return deny("this device does not hold that buddy's private memory");
    }
    let AuthenticatedSession::Worker(w) = &caller.session else { return Ok(()) };
    w.require_live(conn)?;
    match scope {
        MemoryScope::User if !session::has_right(conn, Right::BuddyReadsUser, &w.buddy_id, "user")? => {
            deny("the buddy has no right to the user's personal domain")
        }
        MemoryScope::BuddyPrivate { buddy_id, .. } if *buddy_id != w.buddy_id => {
            deny("private memory belongs to another buddy")
        }
        MemoryScope::Project { project_id }
            if *project_id != w.project_id
                || !session::has_right(conn, Right::BuddyReadsProject, &w.buddy_id, project_id)? =>
        {
            deny("the task is not authorised for that project")
        }
        MemoryScope::TaskNote { task_id } if *task_id != w.attempt_id => deny("notes belong to another task"),
        _ => Ok(()),
    }
}

/// Records a refusal. If that fails, the caller learns about both problems.
fn refuse<T>(
    conn: &Connection,
    caller: &MemoryCaller,
    action: &str,
    target: &str,
    err: M1Error,
) -> Result<T> {
    audit(conn, &caller.session.actor(), action, target, false, err.code().as_str())?;
    Err(err)
}

/// Audit rows carry identifiers and error codes, never memory text or raw commands.
pub(crate) fn audit(
    conn: &Connection,
    actor: &str,
    action: &str,
    target: &str,
    allowed: bool,
    reason: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![now_wall_ms() as i64, actor, action, clip(target, 200), allowed, clip(reason, 200)],
    )
    .map_err(|e| M1Error::new(ErrorCode::AuditWriteFailed, format!("{action} was not recorded: {e}")))?;
    Ok(())
}

/// Records a refusal in something that is polled. The same refusal is written once, and again
/// after the policy changed, so watching the overview does not flood the log.
fn audit_withheld(conn: &Connection, actor: &str, action: &str, scope_key: &str) -> Result<()> {
    let reason = ErrorCode::MemoryUnauthorized.as_str();
    let known: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM m1_audit WHERE action = ?1 AND target = ?2 AND allowed = 0 AND actor = ?3
           AND id > (SELECT COALESCE(MAX(id), 0) FROM m1_audit WHERE action IN ('policy_grant', 'policy_revoke')))",
        params![action, clip(scope_key, 200), actor],
        |r| r.get(0),
    )?;
    if known { Ok(()) } else { audit(conn, actor, action, scope_key, false, reason) }
}

pub(crate) fn audit_log(conn: &Connection, limit: usize) -> Result<Vec<AuditEvent>> {
    let mut st = conn.prepare_cached(
        "SELECT id, at_ms, actor, action, target, allowed, reason FROM m1_audit ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = st.query_map([limit as i64], |r| {
        Ok(AuditEvent {
            id: r.get(0)?,
            at_ms: r.get::<_, i64>(1)? as u64,
            actor: r.get(2)?,
            action: r.get(3)?,
            target: r.get(4)?,
            allowed: r.get(5)?,
            reason: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn begin(conn: &mut Connection) -> Result<Transaction<'_>> {
    Ok(conn.transaction_with_behavior(TransactionBehavior::Immediate)?)
}

fn earlier_expiry(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn live_duplicate(conn: &Connection, scope_key: &str, dedup: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT id FROM m1_memory WHERE scope_key = ?1 AND dedup_key = ?2 AND tombstoned = 0",
            params![scope_key, dedup],
            |r| r.get(0),
        )
        .optional()?)
}

pub(crate) fn propose(
    conn: &mut Connection,
    caller: &MemoryCaller,
    new: NewProposal,
) -> Result<MemoryProposal> {
    validate_id("proposal", &new.id)?;
    let target = new.scope.key();
    // A worker's words are never recorded as the user's, whatever source it names.
    let source = match (&caller.session, new.source) {
        (AuthenticatedSession::Worker(_), s) if !s.is_untrusted() => MemorySource::WorkerProposal,
        (_, s) => s,
    };
    let checked = check_scope(conn, caller, &new.scope).and_then(|()| {
        if new.content.trim().is_empty()
            || new.content.len() > MAX_CONTENT_BYTES
            || new.title.len() > MAX_TITLE_BYTES
        {
            return fail(
                ErrorCode::InvalidArgument,
                format!(
                    "content must be 1..={MAX_CONTENT_BYTES} bytes and the title at most {MAX_TITLE_BYTES}"
                ),
            );
        }
        if !new.confidence.is_finite() {
            return fail(ErrorCode::InvalidArgument, "confidence must be a finite number");
        }
        let policy_fields = !new.allowed_models.is_empty() || new.expires_at_ms.is_some();
        let project_only = matches!(new.scope, MemoryScope::Project { .. });
        if source.is_untrusted() && (policy_fields || !project_only) {
            return fail(
                ErrorCode::MemorySourceUntrusted,
                "web and repository text may only propose project facts without retrieval policy",
            );
        }
        Ok(())
    });
    if let Err(e) = checked {
        return refuse(conn, caller, "memory_propose", &target, e);
    }

    let tx = begin(conn)?;
    let dedup = dedup_key(&new.content);
    // A duplicate the caller may not see is not mentioned; the user finds it on approval.
    let linked = match live_duplicate(&tx, &target, &dedup)? {
        Some(id) if visible(&tx, &id, caller.now_ms, &required_models(caller, None)?)? => Some(id),
        _ => None,
    };
    let linked_expiry = match &linked {
        Some(id) => load_entry(&tx, id)?.expires_at_ms,
        None => None,
    };
    let proposal = MemoryProposal {
        id: new.id,
        content_digest: proposal_digest(&new.scope, &new.title, &new.content),
        scope: new.scope,
        title: new.title,
        content: new.content,
        source,
        proposed_by: caller.session.actor(),
        confidence: new.confidence.clamp(0.0, 1.0),
        allowed_models: new.allowed_models,
        expires_at_ms: earlier_expiry(new.expires_at_ms, linked_expiry),
        status: if linked.is_some() { ProposalStatus::Deduplicated } else { ProposalStatus::Pending },
        version: 1,
        linked_memory_id: linked,
        created_at_ms: caller.now_ms,
    };
    tx.execute(
        "INSERT INTO m1_memory_proposal (id, scope_key, status, version, linked_memory_id, created_at_ms, body)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6)",
        params![
            proposal.id,
            target,
            proposal.status.as_str(),
            proposal.linked_memory_id,
            proposal.created_at_ms as i64,
            serde_json::to_string(&proposal)?
        ],
    )?;
    audit(&tx, &proposal.proposed_by, "memory_propose", &target, true, proposal.status.as_str())?;
    tx.commit()?;
    Ok(proposal)
}

/// Reads only the scope of a proposal and decides access from it. The text is not touched.
fn check_proposal(conn: &Connection, caller: &MemoryCaller, id: &str) -> Result<()> {
    let key: Option<String> = conn
        .query_row("SELECT scope_key FROM m1_memory_proposal WHERE id = ?1", [id], |r| r.get(0))
        .optional()?;
    match key {
        Some(k) => check_scope(conn, caller, &parse_scope_key(&k)?),
        None => fail(ErrorCode::NotFound, format!("proposal {:?}", clip(id, 80))),
    }
}

/// Call only after [`check_proposal`]. Propagates the earlier of the proposal's own expiry
/// and its linked memory's expiry so existing and newly linked records agree.
fn load_proposal(conn: &Connection, id: &str) -> Result<MemoryProposal> {
    let (body, linked_expiry): (String, Option<i64>) = conn.query_row(
        "SELECT p.body, m.expires_at_ms
         FROM m1_memory_proposal p
         LEFT JOIN m1_memory m ON p.linked_memory_id = m.id
         WHERE p.id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut p: MemoryProposal = serde_json::from_str(&body)?;
    p.expires_at_ms = earlier_expiry(p.expires_at_ms, linked_expiry.map(|v| v as u64));
    Ok(p)
}

pub(crate) fn get_proposal(conn: &Connection, caller: &MemoryCaller, id: &str) -> Result<MemoryProposal> {
    match caller.session.require_user().and_then(|_| check_proposal(conn, caller, id)) {
        Ok(()) => {
            let p = load_proposal(conn, id)?;
            // As in [`list_proposals`]: a decided text expires.
            let open = matches!(p.status, ProposalStatus::Pending | ProposalStatus::Tombstoned);
            if !open && p.expires_at_ms.is_some_and(|at| at <= caller.now_ms) {
                let e = M1Error::new(ErrorCode::MemoryUnauthorized, "withheld by expiry");
                return refuse(conn, caller, "memory_proposal_read", id, e);
            }
            Ok(p)
        }
        Err(e) => refuse(conn, caller, "memory_proposal_read", clip(id, 80), e),
    }
}

/// Moves a proposal out of `Pending`, conditioned on the version the caller saw.
fn transition(
    tx: &Transaction<'_>,
    p: &mut MemoryProposal,
    to: ProposalStatus,
    linked: Option<String>,
) -> Result<()> {
    let seen = p.version;
    p.status = to;
    p.version += 1;
    if linked.is_some() {
        p.linked_memory_id = linked;
    }
    let changed = tx.execute(
        "UPDATE m1_memory_proposal SET status = ?3, version = ?4, linked_memory_id = ?5, body = ?6
         WHERE id = ?1 AND version = ?2 AND status = 'pending'",
        params![
            p.id,
            seen as i64,
            to.as_str(),
            p.version as i64,
            p.linked_memory_id,
            serde_json::to_string(p)?
        ],
    )?;
    if changed != 1 {
        return fail(ErrorCode::ProposalVersionConflict, format!("proposal {} changed meanwhile", p.id));
    }
    Ok(())
}

/// Access is decided before the state of the proposal is revealed or its text loaded.
fn reviewable(
    conn: &Connection,
    caller: &MemoryCaller,
    id: &str,
    expected_version: u64,
) -> Result<MemoryProposal> {
    caller.session.require_user()?;
    check_proposal(conn, caller, id)?;
    let p = load_proposal(conn, id)?;
    if p.status != ProposalStatus::Pending {
        return fail(
            ErrorCode::ProposalNotPending,
            format!("proposal {id} is already {}", p.status.as_str()),
        );
    }
    if p.version != expected_version {
        return fail(
            ErrorCode::ProposalVersionConflict,
            format!("proposal {id} is at version {}, not {expected_version}", p.version),
        );
    }
    Ok(p)
}

/// Approves exactly the version and text the user reviewed. If the same fact was approved
/// through another proposal meanwhile, this one links to the existing memory.
pub(crate) fn approve(
    conn: &mut Connection,
    caller: &MemoryCaller,
    id: &str,
    expected_version: u64,
    expected_digest: &str,
    memory_id: &str,
) -> Result<(MemoryEntry, MemoryProposal)> {
    let checked = validate_id("memory", memory_id).and_then(|()| {
        let p = reviewable(conn, caller, id, expected_version)?;
        if p.content_digest != expected_digest {
            return fail(
                ErrorCode::ProposalDigestMismatch,
                format!("proposal {id} is not the reviewed text"),
            );
        }
        Ok(())
    });
    if let Err(e) = checked {
        return refuse(conn, caller, "memory_approve", clip(id, 80), e);
    }
    let tx = begin(conn)?;
    let mut p = reviewable(&tx, caller, id, expected_version)?;
    let scope_key = p.scope.key();
    let dedup = dedup_key(&p.content);
    // An expired copy must not swallow the renewed fact.
    tx.execute(
        "UPDATE m1_memory SET dedup_key = 'expired:' || id
         WHERE scope_key = ?1 AND dedup_key = ?2 AND tombstoned = 0 AND expires_at_ms <= ?3",
        params![scope_key, dedup, caller.now_ms as i64],
    )?;
    if let Some(existing) = live_duplicate(&tx, &scope_key, &dedup)? {
        let entry = load_entry(&tx, &existing)?;
        p.expires_at_ms = earlier_expiry(p.expires_at_ms, entry.expires_at_ms);
        transition(&tx, &mut p, ProposalStatus::Deduplicated, Some(existing))?;
        audit(&tx, &caller.session.actor(), "memory_approve", id, true, "deduplicated")?;
        tx.commit()?;
        return Ok((entry, p));
    }
    let entry = MemoryEntry {
        id: memory_id.to_owned(),
        scope: p.scope.clone(),
        title: p.title.clone(),
        content: p.content.clone(),
        content_digest: p.content_digest.clone(),
        source: p.source,
        confidence: p.confidence,
        allowed_models: p.allowed_models.clone(),
        expires_at_ms: p.expires_at_ms,
        version: 1,
        created_at_ms: caller.now_ms,
        updated_at_ms: caller.now_ms,
        logical_deleted: false,
        wal_scrubbed: false,
        pending_scrub_gen: None,
    };
    tx.execute(
        "INSERT INTO m1_memory (id, scope_key, dedup_key, allowed_models, expires_at_ms, version, updated_at_ms, body)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)",
        params![
            entry.id,
            scope_key,
            dedup,
            serde_json::to_string(&entry.allowed_models)?,
            entry.expires_at_ms.map(|v| v as i64),
            entry.updated_at_ms as i64,
            serde_json::to_string(&entry)?
        ],
    )?;
    transition(&tx, &mut p, ProposalStatus::Approved, Some(entry.id.clone()))?;
    audit(&tx, &caller.session.actor(), "memory_approve", id, true, "approved")?;
    tx.commit()?;
    Ok((entry, p))
}

pub(crate) fn reject(
    conn: &mut Connection,
    caller: &MemoryCaller,
    id: &str,
    expected_version: u64,
) -> Result<MemoryProposal> {
    if let Err(e) = reviewable(conn, caller, id, expected_version) {
        return refuse(conn, caller, "memory_reject", clip(id, 80), e);
    }
    let tx = begin(conn)?;
    let mut p = reviewable(&tx, caller, id, expected_version)?;
    transition(&tx, &mut p, ProposalStatus::Rejected, None)?;
    audit(&tx, &caller.session.actor(), "memory_reject", id, true, "rejected")?;
    tx.commit()?;
    Ok(p)
}

fn load_entry(conn: &Connection, id: &str) -> Result<MemoryEntry> {
    let body: String = conn.query_row("SELECT body FROM m1_memory WHERE id = ?1", [id], |r| r.get(0))?;
    Ok(serde_json::from_str(&body)?)
}

/// Model and expiry conditions, evaluated by SQLite on metadata columns.
const VISIBLE: &str = "tombstoned = 0 AND (expires_at_ms IS NULL OR expires_at_ms > ?2)
  AND (allowed_models = '[]' OR ?3 = '[]' OR NOT EXISTS (
    SELECT 1 FROM json_each(?3) AS want
    WHERE want.value NOT IN (SELECT value FROM json_each(m1_memory.allowed_models))))";

fn visible(conn: &Connection, id: &str, now_ms: u64, models: &str) -> Result<bool> {
    let sql = format!("SELECT EXISTS (SELECT 1 FROM m1_memory WHERE id = ?1 AND {VISIBLE})");
    Ok(conn.query_row(&sql, params![id, now_ms as i64, models], |r| r.get(0))?)
}

/// Models that must all be permitted. An empty list is the user reading their own data.
fn required_models(caller: &MemoryCaller, model: Option<&str>) -> Result<String> {
    let models = match &caller.session {
        AuthenticatedSession::User(_) => model.map(|m| vec![m.to_owned()]).unwrap_or_default(),
        AuthenticatedSession::Worker(w) => {
            if w.allowed_models.is_empty() {
                return fail(ErrorCode::MemoryUnauthorized, "the task has no authorised model");
            }
            w.allowed_models.clone()
        }
    };
    Ok(serde_json::to_string(&models)?)
}

pub(crate) fn query(
    conn: &Connection,
    caller: &MemoryCaller,
    scope: &MemoryScope,
    model: Option<&str>,
    keyword: Option<&str>,
) -> Result<Vec<MemoryEntry>> {
    let key = scope.key();
    let models = match check_scope(conn, caller, scope).and_then(|()| required_models(caller, model)) {
        Ok(m) => m,
        Err(e) => return refuse(conn, caller, "memory_query", &key, e),
    };
    let args = params![key, caller.now_ms as i64, models];
    let withheld: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM m1_memory WHERE scope_key = ?1 AND tombstoned = 0 AND NOT ({VISIBLE})"
        ),
        args,
        |r| r.get(0),
    )?;
    if withheld > 0 {
        audit(
            conn,
            &caller.session.actor(),
            "memory_query",
            &key,
            false,
            &format!("{withheld} withheld by model or expiry"),
        )?;
    }
    let needle = keyword.map(|k| k.trim().to_lowercase()).filter(|k| !k.is_empty());
    let mut st =
        conn.prepare(&format!("SELECT body FROM m1_memory WHERE scope_key = ?1 AND {VISIBLE} ORDER BY id"))?;
    let mut out = Vec::new();
    for body in st.query_map(args, |r| r.get::<_, String>(0))? {
        let entry: MemoryEntry = serde_json::from_str(&body?)?;
        if needle
            .as_ref()
            .is_none_or(|n| format!("{} {}", entry.title, entry.content).to_lowercase().contains(n))
        {
            out.push(entry);
        }
    }
    Ok(out)
}

pub(crate) fn get(conn: &Connection, caller: &MemoryCaller, id: &str) -> Result<MemoryEntry> {
    let row: Option<(String, bool)> = conn
        .query_row("SELECT scope_key, tombstoned FROM m1_memory WHERE id = ?1", [id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((scope_key, false)) = row else {
        return fail(ErrorCode::NotFound, format!("memory {:?}", clip(id, 80)));
    };
    let allowed = parse_scope_key(&scope_key)
        .and_then(|scope| check_scope(conn, caller, &scope))
        .and_then(|()| required_models(caller, None))
        .and_then(|models| {
            if visible(conn, id, caller.now_ms, &models)? {
                Ok(())
            } else {
                fail(ErrorCode::MemoryUnauthorized, "withheld by model or expiry")
            }
        });
    match allowed {
        Ok(()) => load_entry(conn, id),
        Err(e) => refuse(conn, caller, "memory_read", id, e),
    }
}

fn parse_scope_key(key: &str) -> Result<MemoryScope> {
    let parts: Vec<&str> = key.split('/').collect();
    Ok(match parts[..] {
        ["user"] => MemoryScope::User,
        ["buddy_private", b, d] => MemoryScope::BuddyPrivate { buddy_id: b.into(), device_id: d.into() },
        ["project", p] => MemoryScope::Project { project_id: p.into() },
        ["task_note", t] => MemoryScope::TaskNote { task_id: t.into() },
        _ => return fail(ErrorCode::Storage, "stored memory scope is malformed"),
    })
}

/// Condition for rows the user may list on this device; `?1` holds [`private_scopes`]. It
/// repeats [`check_scope`] for user sessions, so that no withheld text leaves the database.
const LISTABLE: &str =
    "(scope_key NOT GLOB 'buddy_private/*' OR scope_key IN (SELECT value FROM json_each(?1)))";

/// Private scopes this device holds right now, as a JSON list of scope keys.
fn private_scopes(conn: &Connection, caller: &MemoryCaller) -> Result<String> {
    let keys: Vec<String> = session::objects(conn, Right::DeviceHoldsBuddy, &caller.device_id)?
        .into_iter()
        .map(|buddy_id| MemoryScope::BuddyPrivate { buddy_id, device_id: caller.device_id.clone() }.key())
        .collect();
    Ok(serde_json::to_string(&keys)?)
}

/// Notes in the audit log which private scopes a listing left out.
fn note_withheld(
    conn: &Connection,
    caller: &MemoryCaller,
    table: &str,
    action: &str,
    scopes: &str,
) -> Result<()> {
    let mut st = conn.prepare(&format!("SELECT DISTINCT scope_key FROM {table} WHERE NOT {LISTABLE}"))?;
    let keys =
        st.query_map([scopes], |r| r.get::<_, String>(0))?.collect::<std::result::Result<Vec<_>, _>>()?;
    keys.iter().try_for_each(|k| audit_withheld(conn, &caller.session.actor(), action, k))
}

fn read_entries(conn: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<Vec<MemoryEntry>> {
    let done: i64 = conn.query_row("SELECT done_gen FROM m1_scrub", [], |r| r.get(0))?;
    let mut st = conn.prepare_cached(sql)?;
    let rows = st.query_map(args, |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, String>(1)?)))?;
    rows.map(|row| {
        let (scrub_gen, body) = row?;
        let mut entry: MemoryEntry = serde_json::from_str(&body)?;
        if let Some(generation) = scrub_gen {
            entry.wal_scrubbed = generation <= done;
            entry.pending_scrub_gen = (generation > done).then_some(generation as u64);
        }
        Ok(entry)
    })
    .collect()
}

/// Condition for rows with a text that is still valid at the time given.
const UNEXPIRED: &str = "(expires_at_ms IS NULL OR expires_at_ms > ";

/// Everything the user interface lists, newest first, tombstones included as empty rows. An
/// expired memory is left out like in [`query`] and [`get`].
pub(crate) fn list_for_user(
    conn: &Connection,
    caller: &MemoryCaller,
    limit: usize,
) -> Result<Vec<MemoryEntry>> {
    caller.session.require_user()?;
    let scopes = private_scopes(conn, caller)?;
    note_withheld(conn, caller, "m1_memory", "memory_list", &scopes)?;
    let sql = format!(
        "SELECT scrub_gen, body FROM m1_memory WHERE {LISTABLE} AND (tombstoned = 1 OR {UNEXPIRED} ?3))
         ORDER BY tombstoned, updated_at_ms DESC, id LIMIT ?2"
    );
    read_entries(conn, &sql, params![scopes, limit as i64, caller.now_ms as i64])
}

/// One page of live, unexpired memories, newest first, optionally of one scope only.
pub(crate) fn page(
    conn: &Connection,
    caller: &MemoryCaller,
    before: Option<&(u64, String)>,
    limit: usize,
    scope: Option<&MemoryScope>,
) -> Result<Vec<MemoryEntry>> {
    caller.session.require_user()?;
    if let Some(scope) = scope
        && let Err(e) = check_scope(conn, caller, scope)
    {
        return refuse(conn, caller, "memory_list", &scope.key(), e);
    }
    let scopes = private_scopes(conn, caller)?;
    if scope.is_none() {
        note_withheld(conn, caller, "m1_memory", "memory_list", &scopes)?;
    }
    let (at, id) = before.map_or((i64::MAX, ""), |(at, id)| (*at as i64, id.as_str()));
    let sql = format!(
        "SELECT scrub_gen, body FROM m1_memory WHERE {LISTABLE} AND tombstoned = 0 AND {UNEXPIRED} ?6)
           AND (?2 IS NULL OR scope_key = ?2) AND (updated_at_ms, id) < (?3, ?4)
         ORDER BY updated_at_ms DESC, id DESC LIMIT ?5"
    );
    read_entries(
        conn,
        &sql,
        params![scopes, scope.map(MemoryScope::key), at, id, limit as i64, caller.now_ms as i64],
    )
}

/// Earlier of a proposal's own expiry and its linked memory's expiry (ignoring NULL).
const EFFECTIVE_PROPOSAL_EXPIRY: &str = "CASE
  WHEN json_extract(p.body, '$.expires_at_ms') IS NULL THEN m.expires_at_ms
  WHEN m.expires_at_ms IS NULL THEN json_extract(p.body, '$.expires_at_ms')
  WHEN json_extract(p.body, '$.expires_at_ms') < m.expires_at_ms THEN json_extract(p.body, '$.expires_at_ms')
  ELSE m.expires_at_ms
END";

/// Proposals, the undecided ones first. The text of one that became or was linked to a memory
/// expires at the earlier of its own date and the linked memory's date; an undecided one stays
/// until the user decides, whatever its date.
pub(crate) fn list_proposals(
    conn: &Connection,
    caller: &MemoryCaller,
    limit: usize,
) -> Result<Vec<MemoryProposal>> {
    caller.session.require_user()?;
    let scopes = private_scopes(conn, caller)?;
    note_withheld(conn, caller, "m1_memory_proposal", "memory_proposal_list", &scopes)?;
    let mut st = conn.prepare_cached(&format!(
        "SELECT p.body, m.expires_at_ms
         FROM m1_memory_proposal p
         LEFT JOIN m1_memory m ON p.linked_memory_id = m.id
         WHERE (p.scope_key NOT GLOB 'buddy_private/*' OR p.scope_key IN (SELECT value FROM json_each(?1)))
           AND (p.status IN ('pending', 'tombstoned')
             OR COALESCE(({EFFECTIVE_PROPOSAL_EXPIRY}) > ?3, 1))
         ORDER BY p.status = 'pending' DESC, p.created_at_ms DESC, p.id LIMIT ?2",
    ))?;
    let rows = st
        .query_map(params![scopes, limit as i64, caller.now_ms as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(body, linked_expiry)| {
            let mut p: MemoryProposal = serde_json::from_str(&body)?;
            p.expires_at_ms = earlier_expiry(p.expires_at_ms, linked_expiry.map(|v| v as u64));
            Ok(p)
        })
        .collect()
}

/// Proposals still waiting for a decision that the user may see on this device.
pub(crate) fn pending_proposals(conn: &Connection, caller: &MemoryCaller) -> Result<u64> {
    let sql = format!("SELECT COUNT(*) FROM m1_memory_proposal WHERE {LISTABLE} AND status = 'pending'");
    let n: i64 = conn.query_row(&sql, [private_scopes(conn, caller)?], |r| r.get(0))?;
    Ok(n as u64)
}

/// Erases a memory and the proposals linked to it. Equal text elsewhere is not touched.
pub(crate) fn delete(conn: &mut Connection, caller: &MemoryCaller, id: &str) -> Result<MemoryDeletion> {
    if let Err(e) = caller.session.require_user() {
        return refuse(conn, caller, "memory_delete", clip(id, 80), e);
    }
    let scope_key: Option<String> =
        conn.query_row("SELECT scope_key FROM m1_memory WHERE id = ?1", [id], |r| r.get(0)).optional()?;
    let Some(scope_key) = scope_key else {
        return fail(ErrorCode::NotFound, format!("memory {:?}", clip(id, 80)));
    };
    if let Err(e) = parse_scope_key(&scope_key).and_then(|s| check_scope(conn, caller, &s)) {
        return refuse(conn, caller, "memory_delete", id, e);
    }

    let tx = begin(conn)?;
    let mut entry = load_entry(&tx, id)?;
    if !entry.logical_deleted {
        let generation: i64 = tx.query_row(
            "UPDATE m1_scrub SET pending_gen = pending_gen + 1 WHERE id = 1 RETURNING pending_gen",
            [],
            |r| r.get(0),
        )?;
        entry.logical_deleted = true;
        entry.version += 1;
        entry.title.clear();
        entry.content.clear();
        entry.content_digest.clear();
        entry.updated_at_ms = caller.now_ms;
        // The digests go too: short facts could be guessed from them.
        tx.execute(
            "UPDATE m1_memory SET tombstoned = 1, dedup_key = '', version = ?2, scrub_gen = ?3, updated_at_ms = ?4, body = ?5
             WHERE id = ?1",
            params![id, entry.version as i64, generation, caller.now_ms as i64, serde_json::to_string(&entry)?],
        )?;
        let linked: Vec<String> = tx
            .prepare("SELECT body FROM m1_memory_proposal WHERE linked_memory_id = ?1 AND scope_key = ?2")?
            .query_map(params![id, scope_key], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        for body in linked {
            // An unreadable row aborts the deletion instead of leaving its text behind.
            let mut p: MemoryProposal = serde_json::from_str(&body)?;
            p.title.clear();
            p.content.clear();
            p.content_digest.clear();
            p.status = ProposalStatus::Tombstoned;
            p.version += 1;
            tx.execute(
                "UPDATE m1_memory_proposal SET status = 'tombstoned', version = ?2, body = ?3 WHERE id = ?1",
                params![p.id, p.version as i64, serde_json::to_string(&p)?],
            )?;
        }
        audit(&tx, &caller.session.actor(), "memory_delete", id, true, "tombstoned")?;
    }
    tx.commit()?;
    retry_scrub(conn)?;
    let (generation, done): (i64, i64) = conn.query_row(
        "SELECT COALESCE(m.scrub_gen, 0), s.done_gen FROM m1_memory m, m1_scrub s WHERE m.id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(MemoryDeletion {
        memory_id: id.to_owned(),
        logical_deleted: true,
        wal_scrubbed: generation <= done,
        pending_scrub_gen: (generation > done).then_some(generation as u64),
    })
}

/// Truncates the WAL if a deletion still waits for it. Returns the generation still pending.
/// Called at startup, before memory operations and by the daemon's maintenance tick.
pub(crate) fn retry_scrub(conn: &Connection) -> Result<Option<u64>> {
    let (pending, done): (i64, i64) =
        conn.query_row("SELECT pending_gen, done_gen FROM m1_scrub", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if pending == done {
        return Ok(None);
    }
    conn.busy_timeout(Duration::from_millis(50))?;
    let result = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)));
    conn.busy_timeout(crate::engine::BUSY_TIMEOUT)?;
    match result {
        Ok((0, 0)) => {
            conn.execute("UPDATE m1_scrub SET done_gen = MAX(done_gen, ?1) WHERE id = 1", [pending])?;
            Ok(None)
        }
        Ok(_) => Ok(Some(pending as u64)),
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::DatabaseBusy => {
            Ok(Some(pending as u64))
        }
        Err(e) => Err(e.into()),
    }
}
