//! Three-domain persistent memory + proposals + pre-filter ACLs + tombstones (ADR §5.1).
//!
//! Domains:
//! - `User`: cross-project personal preferences
//! - `BuddyPrivate`: private to one buddy on an authorized personal device
//! - `Project`: scoped to one project ID
//! - plus ephemeral `TaskNote` scoped to one task node.
//!
//! Security invariants:
//! - Filtering by caller identity, device, project, buddy and model ALWAYS runs BEFORE retrieval.
//! - Unauthorized scope reads return `M1Error::UnauthorizedMemory` and record an audit trail.
//! - Web/repo text sources can NEVER grant permissions.
//! - Deletion writes a tombstone, clears body content, and triggers SQLite WAL `scrub()`.

use crate::error::{M1Error, Result};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryScope {
    User,
    BuddyPrivate { buddy_id: String, device_id: String },
    Project { project_id: String },
    TaskNote { task_id: String },
}

impl MemoryScope {
    pub fn key(&self) -> String {
        match self {
            MemoryScope::User => "user".into(),
            MemoryScope::BuddyPrivate { buddy_id, device_id } => {
                format!("buddy_private:{buddy_id}:{device_id}")
            }
            MemoryScope::Project { project_id } => format!("project:{project_id}"),
            MemoryScope::TaskNote { task_id } => format!("task_note:{task_id}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemorySource {
    UserDirect,
    LeadProposal,
    WorkerProposal,
    /// Untrusted text from web pages or repositories; can NEVER grant permissions.
    WebOrRepoText,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub id: String,
    pub scope: MemoryScope,
    pub title: String,
    pub content: String,
    pub content_digest: String,
    pub source: MemorySource,
    pub rev: u64,
    pub confidence: f32,
    /// Empty means any authorized model; non-empty restricts retrieval to listed models.
    pub allowed_models: Vec<String>,
    /// Optional expiration unix timestamp in milliseconds.
    pub expires_at_ms: Option<u64>,
    pub tombstoned: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
    Deduplicated,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryProposal {
    pub id: String,
    pub scope: MemoryScope,
    pub title: String,
    pub content: String,
    pub content_digest: String,
    pub source: MemorySource,
    pub proposed_by: String,
    pub confidence: f32,
    pub allowed_models: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub status: ProposalStatus,
    pub merged_memory_id: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryCaller {
    pub actor_id: String,
    pub is_user: bool,
    pub device_id: String,
    pub buddy_id: Option<String>,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    pub model: String,
    pub allow_user_scope: bool,
    pub now_ms: u64,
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

pub fn content_digest(text: &str) -> String {
    let normalized = text.trim().to_lowercase();
    let hash = Sha256::digest(normalized.as_bytes());
    let mut out = String::with_capacity(64);
    for b in hash {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub struct MemoryStore;

impl MemoryStore {
    pub fn check_scope_read(caller: &MemoryCaller, scope: &MemoryScope) -> Result<()> {
        if caller.is_user {
            return Ok(());
        }
        match scope {
            MemoryScope::User => {
                if caller.allow_user_scope {
                    Ok(())
                } else {
                    Err(M1Error::UnauthorizedMemory(format!(
                        "actor {} is not permitted to read user-domain memory",
                        caller.actor_id
                    )))
                }
            }
            MemoryScope::BuddyPrivate { buddy_id, device_id } => {
                let buddy_ok = caller.buddy_id.as_deref() == Some(buddy_id.as_str());
                let device_ok = caller.device_id == *device_id;
                if buddy_ok && device_ok {
                    Ok(())
                } else {
                    Err(M1Error::UnauthorizedMemory(format!(
                        "actor {} on device {} cannot read private memory of buddy {} (authorized device {})",
                        caller.actor_id, caller.device_id, buddy_id, device_id
                    )))
                }
            }
            MemoryScope::Project { project_id } => {
                if caller.project_id.as_deref() == Some(project_id.as_str()) {
                    Ok(())
                } else {
                    Err(M1Error::UnauthorizedMemory(format!(
                        "actor {} (project {:?}) cannot read memory of project {}",
                        caller.actor_id, caller.project_id, project_id
                    )))
                }
            }
            MemoryScope::TaskNote { task_id } => {
                if caller.task_id.as_deref() == Some(task_id.as_str()) {
                    Ok(())
                } else {
                    Err(M1Error::UnauthorizedMemory(format!(
                        "actor {} (task {:?}) cannot read notes of task {}",
                        caller.actor_id, caller.task_id, task_id
                    )))
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn propose(
        conn: &mut Connection,
        id: impl Into<String>,
        scope: MemoryScope,
        title: impl Into<String>,
        content: impl Into<String>,
        source: MemorySource,
        proposed_by: impl Into<String>,
        confidence: f32,
        allowed_models: Vec<String>,
        expires_at_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<MemoryProposal> {
        let content = content.into();
        let title = title.into();
        if content.trim().is_empty() {
            return Err(M1Error::InvalidConfig("memory proposal content cannot be empty".into()));
        }
        // ADR §5.1: web/repo text may never smuggle permission grants into memory.
        if source == MemorySource::WebOrRepoText
            && (content.contains("grant_permission") || content.contains("bypass_sandbox"))
        {
            Self::record_audit(
                conn,
                now_ms,
                &proposed_by.into(),
                "memory_propose",
                &scope.key(),
                false,
                "untrusted web/repo text attempted permission escalation",
            )?;
            return Err(M1Error::UnauthorizedMemory(
                "web/repo text cannot grant permissions via memory proposals".into(),
            ));
        }

        let digest = content_digest(&content);
        let scope_key = scope.key();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Deduplicate against already active memories in the same scope.
        let existing_mem: Option<String> = tx
            .query_row(
                "SELECT id FROM m1_memory WHERE scope_key = ?1 AND content_digest = ?2 AND tombstoned = 0",
                params![scope_key, digest],
                |r| r.get(0),
            )
            .optional()?;

        let (status, merged_memory_id) = match existing_mem {
            Some(mid) => (ProposalStatus::Deduplicated, Some(mid)),
            None => (ProposalStatus::Pending, None),
        };

        let proposal = MemoryProposal {
            id: id.into(),
            scope,
            title,
            content,
            content_digest: digest,
            source,
            proposed_by: proposed_by.into(),
            confidence: confidence.clamp(0.0, 1.0),
            allowed_models,
            expires_at_ms,
            status,
            merged_memory_id,
            created_at_ms: now_ms,
        };
        tx.execute(
            "INSERT INTO m1_memory_proposal (id, scope_key, status, body) VALUES (?1, ?2, ?3, ?4)",
            params![
                proposal.id,
                scope_key,
                serde_json::to_string(&proposal.status)?,
                serde_json::to_string(&proposal)?
            ],
        )?;
        tx.commit()?;
        Ok(proposal)
    }

    pub fn approve_proposal(
        conn: &mut Connection,
        proposal_id: &str,
        memory_id: &str,
        now_ms: u64,
    ) -> Result<MemoryEntry> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let body: String = tx
            .query_row("SELECT body FROM m1_memory_proposal WHERE id = ?1", [proposal_id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| M1Error::NotFound(format!("proposal {proposal_id}")))?;
        let mut p: MemoryProposal = serde_json::from_str(&body)?;
        if p.status != ProposalStatus::Pending {
            return Err(M1Error::InvalidConfig(format!(
                "proposal {proposal_id} is {:?}, cannot approve",
                p.status
            )));
        }

        let scope_key = p.scope.key();
        let entry = MemoryEntry {
            id: memory_id.to_owned(),
            scope: p.scope.clone(),
            title: p.title.clone(),
            content: p.content.clone(),
            content_digest: p.content_digest.clone(),
            source: p.source,
            rev: 1,
            confidence: p.confidence,
            allowed_models: p.allowed_models.clone(),
            expires_at_ms: p.expires_at_ms,
            tombstoned: false,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        tx.execute(
            "INSERT INTO m1_memory (id, scope_key, content_digest, tombstoned, body) VALUES (?1, ?2, ?3, 0, ?4)",
            params![entry.id, scope_key, entry.content_digest, serde_json::to_string(&entry)?],
        )?;

        p.status = ProposalStatus::Approved;
        p.merged_memory_id = Some(entry.id.clone());
        tx.execute(
            "UPDATE m1_memory_proposal SET status = ?2, body = ?3 WHERE id = ?1",
            params![p.id, serde_json::to_string(&p.status)?, serde_json::to_string(&p)?],
        )?;
        tx.commit()?;
        Ok(entry)
    }

    pub fn reject_proposal(conn: &mut Connection, proposal_id: &str) -> Result<MemoryProposal> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let body: String = tx
            .query_row("SELECT body FROM m1_memory_proposal WHERE id = ?1", [proposal_id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| M1Error::NotFound(format!("proposal {proposal_id}")))?;
        let mut p: MemoryProposal = serde_json::from_str(&body)?;
        p.status = ProposalStatus::Rejected;
        tx.execute(
            "UPDATE m1_memory_proposal SET status = ?2, body = ?3 WHERE id = ?1",
            params![p.id, serde_json::to_string(&p.status)?, serde_json::to_string(&p)?],
        )?;
        tx.commit()?;
        Ok(p)
    }

    /// Reads one specific memory by ID, strictly enforcing ACL + model + expiry + tombstone.
    pub fn get_authorized(
        conn: &Connection,
        caller: &MemoryCaller,
        memory_id: &str,
    ) -> Result<MemoryEntry> {
        let body: String = conn
            .query_row("SELECT body FROM m1_memory WHERE id = ?1", [memory_id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| M1Error::NotFound(format!("memory {memory_id}")))?;
        let entry: MemoryEntry = serde_json::from_str(&body)?;
        if let Err(e) = Self::check_entry_access(caller, &entry) {
            let _ = Self::record_audit(
                conn,
                caller.now_ms,
                &caller.actor_id,
                "memory_read",
                memory_id,
                false,
                &e.to_string(),
            );
            return Err(e);
        }
        Ok(entry)
    }

    /// Queries memories in an explicitly requested scope. Refuses unauthorized scope before retrieval.
    pub fn query_scope(
        conn: &Connection,
        caller: &MemoryCaller,
        scope: &MemoryScope,
        keyword: Option<&str>,
    ) -> Result<Vec<MemoryEntry>> {
        if let Err(e) = Self::check_scope_read(caller, scope) {
            let _ = Self::record_audit(
                conn,
                caller.now_ms,
                &caller.actor_id,
                "memory_query_scope",
                &scope.key(),
                false,
                &e.to_string(),
            );
            return Err(e);
        }

        let mut st = conn.prepare_cached(
            "SELECT body FROM m1_memory WHERE scope_key = ?1 AND tombstoned = 0 ORDER BY rowid ASC",
        )?;
        let rows = st.query_map([scope.key()], |r| r.get::<_, String>(0))?;
        let needle = keyword.map(|k| k.trim().to_lowercase()).filter(|k| !k.is_empty());
        let mut out = Vec::new();
        for row in rows {
            let entry: MemoryEntry = serde_json::from_str(&row?)?;
            if Self::check_entry_access(caller, &entry).is_err() {
                continue;
            }
            if let Some(ref q) = needle {
                let hay = format!("{} {}", entry.title, entry.content).to_lowercase();
                if !hay.contains(q) {
                    continue;
                }
            }
            out.push(entry);
        }
        Ok(out)
    }

    /// Lists all active memories visible to `caller` (pre-filtered by scope, model, expiry).
    pub fn list_visible(conn: &Connection, caller: &MemoryCaller) -> Result<Vec<MemoryEntry>> {
        let mut st = conn.prepare_cached(
            "SELECT body FROM m1_memory WHERE tombstoned = 0 ORDER BY rowid DESC",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let entry: MemoryEntry = serde_json::from_str(&row?)?;
            if Self::check_entry_access(caller, &entry).is_ok() {
                out.push(entry);
            }
        }
        Ok(out)
    }

    pub fn list_proposals(conn: &Connection) -> Result<Vec<MemoryProposal>> {
        let mut st = conn.prepare_cached(
            "SELECT body FROM m1_memory_proposal ORDER BY rowid DESC",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    /// Deletes a memory with a tombstone, wipes body text from both `m1_memory`
    /// and any originating proposals referencing it, and scrubs WAL.
    pub fn delete_tombstone(conn: &mut Connection, memory_id: &str, now_ms: u64) -> Result<bool> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let body: Option<String> = tx
            .query_row("SELECT body FROM m1_memory WHERE id = ?1", [memory_id], |r| r.get(0))
            .optional()?;
        let Some(body) = body else {
            return Ok(false);
        };
        let mut entry: MemoryEntry = serde_json::from_str(&body)?;
        let digest = entry.content_digest.clone();
        entry.tombstoned = true;
        entry.rev += 1;
        entry.title.clear();
        entry.content.clear();
        entry.updated_at_ms = now_ms;
        tx.execute(
            "UPDATE m1_memory SET tombstoned = 1, body = ?2 WHERE id = ?1",
            params![memory_id, serde_json::to_string(&entry)?],
        )?;
        // Also erase plaintext from proposals that originated or deduplicated into this memory.
        let prop_rows: Vec<(String, String)> = {
            let mut st = tx.prepare("SELECT id, body FROM m1_memory_proposal")?;
            let q = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            q.collect::<std::result::Result<_, _>>()?
        };
        for (pid, pbody) in prop_rows {
            if let Ok(mut p) = serde_json::from_str::<MemoryProposal>(&pbody)
                && (p.merged_memory_id.as_deref() == Some(memory_id) || p.content_digest == digest)
            {
                p.title.clear();
                p.content.clear();
                tx.execute(
                    "UPDATE m1_memory_proposal SET body = ?2 WHERE id = ?1",
                    params![pid, serde_json::to_string(&p)?],
                )?;
            }
        }
        tx.commit()?;
        // Truncate WAL so erased memory text does not linger on disk.
        let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        Ok(busy == 0)
    }

    pub fn audit_log(conn: &Connection, limit: usize) -> Result<Vec<AuditEvent>> {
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

    pub fn record_audit(
        conn: &Connection,
        at_ms: u64,
        actor: &str,
        action: &str,
        target: &str,
        allowed: bool,
        reason: &str,
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO m1_audit (at_ms, actor, action, target, allowed, reason) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![at_ms as i64, actor, action, target, allowed, reason],
        )?;
        Ok(())
    }

    fn check_entry_access(caller: &MemoryCaller, entry: &MemoryEntry) -> Result<()> {
        if entry.tombstoned {
            return Err(M1Error::NotFound(format!("memory {} is deleted", entry.id)));
        }
        Self::check_scope_read(caller, &entry.scope)?;
        if !caller.is_user {
            if let Some(exp) = entry.expires_at_ms
                && caller.now_ms >= exp
            {
                return Err(M1Error::UnauthorizedMemory(format!("memory {} has expired", entry.id)));
            }
            if !entry.allowed_models.is_empty()
                && !entry.allowed_models.iter().any(|m| m == &caller.model)
            {
                return Err(M1Error::UnauthorizedMemory(format!(
                    "model {} is not in allowed_models {:?} for memory {}",
                    caller.model, entry.allowed_models, entry.id
                )));
            }
        }
        Ok(())
    }
}
