//! From a restored backup to a working Home, in three transactions that a person drives:
//!
//! 1. [`HomeDb::record_isolation_proof_tx`]: the previous Home can no longer act.
//! 2. [`HomeDb::reconcile_restored_state_tx`]: what happened after the backup was taken is
//!    settled, item by item. Budgets still open are frozen first, because the backup only shows
//!    what had been reported by then.
//! 3. [`HomeDb::activate_restored_home_tx`]: checks everything again and activates.
//!
//! None of them replaces another: having nothing to settle is not the same as having looked.
//! On the wire the mode stays `RESTORED_READ_ONLY` until the third.

use crate::{
    HomeDb, IsolationProofRecord, Result, StoreError,
    home::{persist, record_device_revocations, verify_run_gen},
    jobs::{audit, names},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::BTreeSet;
use wovra_core::{
    Now,
    home::{Change, Decision, Input, ProbeOutcome},
};
use wovra_protocol::v1::{EffectState, HomeMode};

// Wire values for `publish_authorization.outcome` (contracts §3.5).
const PUBLISH_OUTCOME_UNSPECIFIED: i32 = 0;
const PUBLISH_OUTCOME_COMMITTED: i32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RestoreStage {
    RestoredReadOnly,
    RestoredIsolated,
    Reconciled,
    Active,
}
names!(RestoreStage {
    RestoredReadOnly = "restored_read_only",
    RestoredIsolated = "restored_isolated",
    Reconciled = "reconciled",
    Active = "active",
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Happened,
    Absent,
    /// Counts all units the item may have cost. For the two kinds of billing only.
    ChargedMax,
}
names!(Resolution { Happened = "happened", Absent = "absent", ChargedMax = "charged_max" });

/// Something that may have happened without this Home knowing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreItem {
    pub item_kind: String,
    pub item_id: String,
    /// Which send, request, or allowance generation this is about.
    pub generation_key: String,
    pub blocking: bool,
    pub max_units: Option<u64>,
}

/// What an operator found out about one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreResolution {
    pub item_kind: String,
    pub item_id: String,
    pub generation_key: String,
    pub resolution: Resolution,
    pub evidence: String,
    /// The actual cost, for billing that happened.
    pub charged_units: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RestoreReconcile {
    pub operator: String,
    /// Devices revoked after the backup was taken, and up to where that log was read.
    pub revoked_devices: BTreeSet<String>,
    pub revocation_watermark: u64,
    /// Shared memories erased after the backup was taken, and up to where that log was read.
    pub erased_memories: BTreeSet<String>,
    pub erasure_watermark: u64,
    pub resolutions: Vec<RestoreResolution>,
}

/// Why a step was refused. Nothing changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreRefusal {
    /// This Home is not waiting to be activated.
    NotRestored,
    /// The proof is about another Home, or is no proof.
    InvalidProof(String),
    /// An earlier step is missing.
    OutOfOrder(RestoreStage),
    /// Objects that are missing or damaged.
    ObjectsMissing(Vec<String>),
    /// Still open, by item.
    Unresolved(Vec<RestoreItem>),
    InvalidResolution(String),
}

impl std::fmt::Display for RestoreRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRestored => f.write_str("this Home is not awaiting activation"),
            Self::InvalidProof(why) => write!(f, "invalid isolation proof: {why}"),
            Self::OutOfOrder(stage) => write!(f, "an earlier step is missing, stage is {}", stage.as_str()),
            Self::ObjectsMissing(m) => write!(f, "{} referenced objects are missing or damaged", m.len()),
            Self::Unresolved(items) => {
                write!(f, "{} items from before the restore are unresolved", items.len())
            }
            Self::InvalidResolution(why) => write!(f, "invalid resolution: {why}"),
        }
    }
}

pub type RestoreResult<T> = std::result::Result<T, RestoreRefusal>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReconciled {
    /// Blocks activation until resolved in another call.
    pub unresolved: Vec<RestoreItem>,
    pub committed: bool,
}

/// Restores of earlier versions had no id of their own.
fn instance_id(recorded: &str, old_home: &str, old_epoch: u64) -> String {
    if recorded.is_empty() { format!("legacy:{old_home}:{old_epoch}") } else { recorded.to_owned() }
}

/// Starts the stages of the recorded restore, unless they were started. Every restore starts
/// from the beginning, whatever an earlier one of the same data had settled.
pub(crate) fn ensure_stage(tx: &Connection) -> Result<()> {
    let origin: Option<(String, i64, String)> = tx
        .query_row(
            "SELECT old_home_id, old_home_epoch, restore_instance_id FROM home_restore_origin WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let mode: Option<String> = tx
        .query_row("SELECT json_extract(body, '$.mode') FROM workspace WHERE id = 1", [], |r| r.get(0))
        .optional()?;
    let (Some((home, epoch, recorded)), Some(mode)) = (origin, mode) else { return Ok(()) };
    if mode != HomeMode::RestoredReadOnly.as_str_name() {
        return Ok(());
    }
    let instance = instance_id(&recorded, &home, epoch as u64);
    let known: Option<String> = tx
        .query_row("SELECT restore_instance_id FROM restore_reconcile_stage WHERE id = 1", [], |r| r.get(0))
        .optional()?;
    if known.as_ref() != Some(&instance) {
        tx.execute("DELETE FROM restore_reconcile_stage", [])?;
        tx.execute(
            "INSERT INTO restore_reconcile_stage (id, restore_instance_id, stage) VALUES (1, ?1, 'restored_read_only')",
            [&instance],
        )?;
    }
    Ok(())
}

fn stage_of(conn: &Connection) -> Result<Option<(String, RestoreStage)>> {
    let row: Option<(String, String)> = conn
        .query_row("SELECT restore_instance_id, stage FROM restore_reconcile_stage WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    row.map(|(id, stage)| {
        let stage = RestoreStage::parse(&stage)
            .ok_or_else(|| StoreError::Corrupt(format!("unknown restore stage {stage}")))?;
        Ok((id, stage))
    })
    .transpose()
}

fn unresolved(conn: &Connection, instance: &str) -> Result<Vec<RestoreItem>> {
    items(
        conn,
        "WHERE i.restore_instance_id = ?1 AND i.blocking = 1 AND NOT EXISTS (SELECT 1 FROM restore_resolution r
           WHERE r.restore_instance_id = i.restore_instance_id AND r.item_kind = i.item_kind AND r.item_id = i.item_id
             AND r.generation_key = i.generation_key)",
        [instance],
    )
}

fn items(conn: &Connection, filter: &str, args: impl rusqlite::Params) -> Result<Vec<RestoreItem>> {
    let mut st = conn.prepare(&format!(
        "SELECT i.item_kind, i.item_id, i.generation_key, i.blocking, i.max_units FROM restore_item i {filter}
         ORDER BY i.item_kind, i.item_id, i.generation_key"
    ))?;
    let rows = st.query_map(args, |r| {
        Ok(RestoreItem {
            item_kind: r.get(0)?,
            item_id: r.get(1)?,
            generation_key: r.get(2)?,
            blocking: r.get(3)?,
            max_units: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Freezes budgets and lists everything whose outcome the backup does not show.
fn scan(tx: &Transaction<'_>, instance: &str) -> Result<()> {
    // An allowance without any request may still have been spent: the report can be lost.
    tx.execute("UPDATE budget_request SET state = 'unknown' WHERE state = 'held'", [])?;
    tx.execute("UPDATE budget_allowance SET state = 'cost_unknown' WHERE state = 'open'", [])?;
    let add = |sql: &str| -> Result<()> {
        tx.execute(
            &format!(
                "INSERT INTO restore_item (restore_instance_id, item_kind, item_id, generation_key, blocking, max_units, detail_json) {sql}"
            ),
            [instance],
        )?;
        Ok(())
    };
    add("SELECT ?1, 'billing', sub_allowance_id, sub_allowance_id || ':' || request_id, 1, held_units, '{}'
         FROM budget_request WHERE state = 'unknown'")?;
    // A negative remainder violates the table and undoes the whole scan: such a backup is damaged.
    add("SELECT ?1, 'billing_allowance', sub_allowance_id, attempt_id || ':' || allowance_gen, 1, remainder, '{}'
         FROM budget_remainder WHERE state = 'cost_unknown' AND remainder <> 0")?;
    // Used up beyond doubt.
    let spent: Vec<String> = tx
        .prepare(
            "SELECT sub_allowance_id FROM budget_remainder WHERE state = 'cost_unknown' AND remainder = 0 AND open_requests = 0",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for id in spent {
        charge(tx, &id, 0)?;
        settle_allowance(tx, &id)?;
    }
    add("SELECT ?1, 'effect', effect_id, 'send:' || send_gen, 1, NULL, json_object('kind', kind)
         FROM effect_v2 WHERE state IN (3, 4)")?;
    // The first version counts sends. An action it had not sent yet is listed as well: the old
    // Home may have sent it after the backup.
    add("SELECT ?1, 'effect', id, 'v1-send:' || json_extract(body, '$.sends'), 1, NULL, '{}'
         FROM effect WHERE json_extract(body, '$.state') IN ('SENDING', 'UNKNOWN')")?;
    add("SELECT ?1, 'publish', effect_id, 'send:' || send_gen, 1, NULL, '{}'
         FROM publish_authorization WHERE outcome IS NULL OR outcome = 4")?;
    // Handed to an engine without a confirmation that it was taken.
    add("SELECT ?1, 'intent', logical_input_id, 'delivery:' || task_id || ':' || delivery_no, 1, NULL, '{}'
         FROM input_delivery_attempt WHERE state IN (2, 3, 6)")?;
    // A permission that was used although nothing records for what.
    add("SELECT ?1, 'intent', a.approval_id, 'send:' || a.consumed_send_gen, 1, NULL, '{}'
         FROM approval_v2 a JOIN effect_v2 e USING (effect_id) WHERE a.state = 4 AND e.state IN (1, 2)")?;
    add("SELECT ?1, 'expired_approval', approval_id, 'policy:' || policy_generation, 0, NULL, '{}'
         FROM approval_v2 WHERE state IN (1, 2)")?;
    tx.execute("UPDATE approval_v2 SET state = 5 WHERE state IN (1, 2)", [])?;
    add("SELECT ?1, 'isolated_memory', m.scope_kind || ':' || m.scope_id, 'scope', 0, NULL, '{}'
         FROM (SELECT DISTINCT scope_kind, scope_id FROM memory) m
         WHERE NOT EXISTS (SELECT 1 FROM memory_scope_state s WHERE s.scope_kind = m.scope_kind AND s.scope_id = m.scope_id)")?;
    Ok(())
}

/// Moves `units` of an allowance from reserved to used, along with anything its settled
/// requests show beyond what had been counted.
fn charge(tx: &Transaction<'_>, allowance: &str, units: i64) -> Result<()> {
    let (parent, used, settled): (String, i64, i64) = tx.query_row(
        "SELECT a.parent_budget_id, a.used_units, (SELECT coalesce(sum(final_units), 0) FROM budget_request r
           WHERE r.sub_allowance_id = a.sub_allowance_id AND r.state = 'settled')
         FROM budget_allowance a WHERE a.sub_allowance_id = ?1",
        [allowance],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let after = used.max(settled) + units;
    tx.execute(
        "UPDATE budget_allowance SET used_units = ?2 WHERE sub_allowance_id = ?1",
        params![allowance, after],
    )?;
    tx.execute(
        "UPDATE budget_account SET reserved_units = reserved_units - ?2, used_units = used_units + ?2 WHERE parent_budget_id = ?1",
        params![parent, after - used],
    )?;
    Ok(())
}

/// Closes an allowance and gives back what it did not use.
fn settle_allowance(tx: &Transaction<'_>, allowance: &str) -> Result<()> {
    tx.execute("UPDATE budget_allowance SET state = 'settled' WHERE sub_allowance_id = ?1", [allowance])?;
    tx.execute(
        "UPDATE budget_account SET reserved_units = reserved_units
           - (SELECT granted_units - used_units FROM budget_allowance WHERE sub_allowance_id = ?1)
         WHERE parent_budget_id = (SELECT parent_budget_id FROM budget_allowance WHERE sub_allowance_id = ?1)",
        [allowance],
    )?;
    Ok(())
}

impl HomeDb {
    /// Where the current restore stands; `None` if this Home is not a restored one.
    pub fn restore_stage(&self) -> Result<Option<RestoreStage>> {
        Ok(stage_of(&self.conn)?.map(|(_, s)| s))
    }

    /// Everything the scan of the current restore listed, resolved or not.
    pub fn restore_items(&self) -> Result<Vec<RestoreItem>> {
        items(
            &self.conn,
            "JOIN restore_reconcile_stage s ON s.id = 1 AND s.restore_instance_id = i.restore_instance_id",
            [],
        )
    }

    pub fn unresolved_restore_items(&self) -> Result<Vec<RestoreItem>> {
        match stage_of(&self.conn)? {
            Some((instance, _)) => unresolved(&self.conn, &instance),
            None => Ok(vec![]),
        }
    }

    /// First step. The caller has verified the proof itself; this checks whom it is about.
    pub fn record_isolation_proof_tx(
        &mut self,
        proof: &IsolationProofRecord,
        mark_old_sealed: bool,
        now: Now,
    ) -> Result<RestoreResult<()>> {
        let origin = self.get_restore_origin()?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let read_only = self.state.workspace.as_ref().is_some_and(|w| w.mode == HomeMode::RestoredReadOnly);
        let Some(origin) = origin.filter(|_| read_only) else { return Ok(Err(RestoreRefusal::NotRestored)) };
        if proof.old_home_id != origin.old_home_id || proof.old_home_epoch != origin.old_home_epoch {
            return Ok(Err(RestoreRefusal::InvalidProof("it is about another Home".into())));
        }
        if !matches!(proof.proof_kind.as_str(), "sealed_receipt" | "external_attestation")
            || serde_json::from_str::<serde_json::Value>(&proof.proof_json)
                .ok()
                .and_then(|v| v.as_object().map(|o| o.is_empty()))
                != Some(false)
        {
            return Ok(Err(RestoreRefusal::InvalidProof("unknown kind or no content".into())));
        }
        ensure_stage(&tx)?;
        let Some((instance, stage)) = stage_of(&tx)? else { return Ok(Err(RestoreRefusal::NotRestored)) };
        if stage != RestoreStage::RestoredReadOnly {
            return Ok(Ok(()));
        }
        tx.execute(
            "INSERT INTO restore_isolation_proof (restore_instance_id, old_home_id, old_home_epoch, proof_kind, proof_json, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                instance,
                proof.old_home_id,
                proof.old_home_epoch as i64,
                proof.proof_kind,
                proof.proof_json,
                now.wall_ms as i64
            ],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO home_isolation_proof
               (id, old_home_id, old_home_epoch, proof_kind, proof_json, confirmed_at_ms, restore_instance_id)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                proof.old_home_id,
                proof.old_home_epoch as i64,
                proof.proof_kind,
                proof.proof_json,
                proof.confirmed_at_ms as i64,
                instance
            ],
        )?;
        if mark_old_sealed {
            tx.execute("UPDATE home_restore_origin SET old_home_sealed = 1 WHERE id = 1", [])?;
        }
        tx.execute("UPDATE restore_reconcile_stage SET stage = 'restored_isolated' WHERE id = 1", [])?;
        crate::jobs::commit(tx, self.fault)?;
        Ok(Ok(()))
    }

    /// Second step. May be called again with more resolutions until nothing is left open; the
    /// scan and the freezing happen once.
    pub fn reconcile_restored_state_tx(
        &mut self,
        req: &RestoreReconcile,
        now: Now,
    ) -> Result<RestoreResult<RestoreReconciled>> {
        if req.operator.trim().is_empty() {
            return Ok(Err(RestoreRefusal::InvalidResolution("needs a named operator".into())));
        }
        let mut state = self.state.clone();
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        if state.workspace.as_ref().is_none_or(|w| w.mode != HomeMode::RestoredReadOnly) {
            return Ok(Err(RestoreRefusal::NotRestored));
        }
        let Some((instance, stage)) = stage_of(&tx)? else { return Ok(Err(RestoreRefusal::NotRestored)) };
        match stage {
            RestoreStage::RestoredIsolated => {}
            RestoreStage::Reconciled if req.resolutions.is_empty() => {
                return Ok(Ok(RestoreReconciled { unresolved: vec![], committed: true }));
            }
            other => return Ok(Err(RestoreRefusal::OutOfOrder(other))),
        }

        // Rights that were withdrawn after the backup must not come back.
        let mut changes = vec![];
        for id in &req.revoked_devices {
            if let Some(d) = state.devices.get(id).filter(|d| !d.revoked) {
                changes.push(Change::Device(wovra_core::home::Device { revoked: true, ..d.clone() }));
            }
        }
        if !changes.is_empty()
            && let Some(mut ws) = state.workspace.clone()
        {
            ws.policy_generation += 1;
            changes.push(Change::Workspace(ws));
        }
        for c in &changes {
            persist(&tx, c, now)?;
        }
        record_device_revocations(&tx, &state, &changes)?;
        changes.iter().for_each(|c| state.apply(c));
        tx.execute("DELETE FROM pairing_invite WHERE consumed_at_ms IS NULL", [])?;
        tx.execute("DELETE FROM pairing_session", [])?;
        for id in &req.erased_memories {
            erase_memory(&tx, id)?;
        }

        let check = crate::backup::collect_recursive_object_closure(&tx, &self.objects)?;
        let bad: BTreeSet<String> = check.missing.into_iter().chain(check.tampered).collect();
        if !bad.is_empty() {
            return Ok(Err(RestoreRefusal::ObjectsMissing(bad.into_iter().collect())));
        }
        crate::jobs::seal_previous_run(&tx, "restored", now)?;

        let scanned: bool =
            tx.query_row("SELECT items_scanned FROM restore_reconcile_stage WHERE id = 1", [], |r| r.get(0))?;
        if !scanned {
            scan(&tx, &instance)?;
        }
        tx.execute(
            "UPDATE restore_reconcile_stage SET revocations_applied = 1, invites_cleared = 1, erasure_checked = 1,
               closure_checked = 1, stops_rebuilt = 1, items_scanned = 1,
               revocation_watermark = max(coalesce(revocation_watermark, 0), ?1),
               erasure_watermark = max(coalesce(erasure_watermark, 0), ?2) WHERE id = 1",
            params![req.revocation_watermark as i64, req.erasure_watermark as i64],
        )?;

        for r in &req.resolutions {
            match resolve(&tx, &state, &instance, r, &req.operator, now)? {
                Ok(more) => {
                    for c in &more {
                        state.apply(c);
                    }
                }
                Err(why) => {
                    return Ok(Err(RestoreRefusal::InvalidResolution(format!(
                        "{} {} {}: {why}",
                        r.item_kind, r.item_id, r.generation_key
                    ))));
                }
            }
        }
        let left = unresolved(&tx, &instance)?;
        let committed = left.is_empty();
        if committed {
            tx.execute(
                "UPDATE restore_reconcile_stage SET stage = 'reconciled', committed = 1,
                   reconciled_instance_id = restore_instance_id, reconciled_by = ?1, reconciled_at_ms = ?2 WHERE id = 1",
                params![req.operator, now.wall_ms as i64],
            )?;
            audit(&tx, now, &req.operator, "restore_reconcile", &instance, true, "")?;
        }
        crate::jobs::commit(tx, self.fault)?;
        self.state = state;
        Ok(Ok(RestoreReconciled { unresolved: left, committed }))
    }

    /// Third step. Trusts nothing that the first two found out but looks at all of it again.
    pub fn activate_restored_home_tx(&mut self, operator: &str, now: Now) -> Result<RestoreResult<()>> {
        self.activate(operator, None, now)
    }

    fn activate(
        &mut self,
        operator: &str,
        decision: Option<&Decision>,
        now: Now,
    ) -> Result<RestoreResult<()>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let ws = self.state.workspace.clone().filter(|w| w.mode == HomeMode::RestoredReadOnly);
        let (Some(mut ws), Some((instance, stage))) = (ws, stage_of(&tx)?) else {
            return Ok(Err(RestoreRefusal::NotRestored));
        };
        let left = unresolved(&tx, &instance)?;
        if !left.is_empty() {
            return Ok(Err(RestoreRefusal::Unresolved(left)));
        }
        let ready: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM restore_reconcile_stage s JOIN restore_isolation_proof p USING (restore_instance_id)
                 WHERE s.id = 1 AND s.stage = 'reconciled' AND s.committed = 1 AND s.reconciled_instance_id = s.restore_instance_id)
               AND NOT EXISTS (SELECT 1 FROM budget_allowance WHERE state <> 'settled')
               AND NOT EXISTS (SELECT 1 FROM budget_request WHERE state <> 'settled')
               AND NOT EXISTS (SELECT 1 FROM effect_v2 WHERE state IN (3, 4))
               AND NOT EXISTS (SELECT 1 FROM verification_job WHERE state IN ('assigned', 'claimed'))",
            [],
            |r| r.get(0),
        )?;
        if !ready {
            return Ok(Err(RestoreRefusal::OutOfOrder(stage)));
        }
        let check = crate::backup::collect_recursive_object_closure(&tx, &self.objects)?;
        let bad: BTreeSet<String> = check.missing.into_iter().chain(check.tampered).collect();
        if !bad.is_empty() {
            return Ok(Err(RestoreRefusal::ObjectsMissing(bad.into_iter().collect())));
        }
        tx.execute("UPDATE restore_reconcile_stage SET stage = 'active' WHERE id = 1", [])?;
        ws.mode = HomeMode::Active;
        let own = [Change::Workspace(ws)];
        let changes = decision.map_or(&own[..], |d| &d.changes[..]);
        for c in changes {
            persist(&tx, c, now)?;
        }
        audit(&tx, now, operator, "restore_activate", &instance, true, "")?;
        crate::jobs::commit(tx, self.fault)?;
        changes.iter().for_each(|c| self.state.apply(c));
        Ok(Ok(()))
    }

    /// The three steps for a confirmation that arrives as one command. It carries no logs and no
    /// resolutions, so it succeeds only if there is nothing to resolve. What it completed stays.
    pub(crate) fn confirm_isolation_steps(
        &mut self,
        input: &Input,
        operator: &str,
        proof: &IsolationProofRecord,
        mark_old_sealed: bool,
        now: Now,
    ) -> Result<RestoreResult<Decision>> {
        if let Err(r) = self.record_isolation_proof_tx(proof, mark_old_sealed, now)? {
            return Ok(Err(r));
        }
        let erasure: i64 = self.conn.query_row(
            "SELECT coalesce(max(deletion_watermark), 0) FROM memory_scope_state",
            [],
            |r| r.get(0),
        )?;
        let req = RestoreReconcile {
            operator: operator.to_owned(),
            // No log was supplied, so the backup itself is as far as anyone looked.
            revocation_watermark: self.state.ws().policy_generation,
            erasure_watermark: erasure as u64,
            ..Default::default()
        };
        match self.reconcile_restored_state_tx(&req, now)? {
            Err(r) => return Ok(Err(r)),
            Ok(done) if !done.committed => return Ok(Err(RestoreRefusal::Unresolved(done.unresolved))),
            Ok(_) => {}
        }
        let d = self.state.decide(input, now);
        Ok(self.activate(operator, Some(&d), now)?.map(|()| d))
    }
}

/// Shared memory is overwritten, not just marked: neither text nor its digest may stay.
pub(crate) fn erase_memory(tx: &Connection, id: &str) -> Result<()> {
    let scope: Option<(String, String)> = tx
        .query_row(
            "SELECT scope_kind, scope_id FROM memory WHERE memory_id = ?1 AND tombstoned = 0",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((kind, scope)) = scope else { return Ok(()) };
    tx.execute(
        "UPDATE memory SET tombstoned = 1, version = version + 1, dedup_key = '', body = '{}' WHERE memory_id = ?1",
        [id],
    )?;
    crate::fts::remove(tx, id)?;
    tx.execute("UPDATE memory_proposal SET content_digest = x'', body = '{}' WHERE memory_id = ?1", [id])?;
    tx.execute(
        "INSERT INTO memory_scope_state (scope_kind, scope_id, deletion_watermark, revision) VALUES (?1, ?2, 1, 1)
         ON CONFLICT (scope_kind, scope_id) DO UPDATE SET deletion_watermark = deletion_watermark + 1, revision = revision + 1",
        [kind, scope],
    )?;
    Ok(())
}

/// Writes down one resolution and carries it out. Repeating it changes nothing.
fn resolve(
    tx: &Transaction<'_>,
    state: &wovra_core::home::HomeState,
    instance: &str,
    r: &RestoreResolution,
    operator: &str,
    now: Now,
) -> Result<std::result::Result<Vec<Change>, String>> {
    let key = params![instance, r.item_kind, r.item_id, r.generation_key];
    let item: Option<Option<i64>> = tx
        .query_row(
            "SELECT max_units FROM restore_item
             WHERE restore_instance_id = ?1 AND item_kind = ?2 AND item_id = ?3 AND generation_key = ?4",
            key,
            |r| r.get(0),
        )
        .optional()?;
    let Some(max_units) = item else { return Ok(Err("no such item in this restore".into())) };
    if r.evidence.trim().is_empty() {
        return Ok(Err("needs evidence".into()));
    }
    let charged = match (max_units, r.resolution, r.charged_units) {
        (None, Resolution::ChargedMax, _) | (None, _, Some(_)) => {
            return Ok(Err("this item has no cost".into()));
        }
        (None, _, None) => None,
        (Some(max), Resolution::ChargedMax, _) => Some(max),
        (Some(_), Resolution::Absent, None | Some(0)) => Some(0),
        (Some(max), Resolution::Happened, Some(units)) if units <= max as u64 => Some(units as i64),
        _ => return Ok(Err("the cost is missing or exceeds what is unaccounted for".into())),
    };
    let known: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT resolution, charged_units FROM restore_resolution
             WHERE restore_instance_id = ?1 AND item_kind = ?2 AND item_id = ?3 AND generation_key = ?4",
            key,
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some(known) = known {
        return Ok(if known == (r.resolution.as_str().to_owned(), charged) {
            Ok(vec![])
        } else {
            Err("resolved differently before".into())
        });
    }
    tx.execute(
        "INSERT INTO restore_resolution (restore_instance_id, item_kind, item_id, generation_key, resolution, evidence,
           charged_units, operator_uid, at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            instance,
            r.item_kind,
            r.item_id,
            r.generation_key,
            r.resolution.as_str(),
            r.evidence,
            charged,
            operator,
            now.wall_ms as i64
        ],
    )?;
    let happened = r.resolution == Resolution::Happened;
    let mut changes = vec![];
    match r.item_kind.as_str() {
        "effect" if r.generation_key.starts_with("v1-send:") => {
            // An absent one needs a new approval before it can be sent.
            let outcome = if happened {
                ProbeOutcome::Found { receipt: r.evidence.clone() }
            } else {
                ProbeOutcome::ProvenAbsent
            };
            changes = state.decide(&Input::Probe { action_id: r.item_id.clone(), outcome }, now).changes;
            for c in &changes {
                persist(tx, c, now)?;
            }
        }
        "effect" => {
            let to = if happened { EffectState::Done } else { EffectState::RejectedByRemote };
            tx.execute(
                "UPDATE effect_v2 SET state = ?2, receipt = ?3, rev = rev + 1 WHERE effect_id = ?1",
                params![r.item_id, to as i32, r.evidence],
            )?;
        }
        "publish" => {
            // There is no wire value for "never happened". Zero ends the authorization without
            // claiming an answer from the remote.
            let to = if happened { PUBLISH_OUTCOME_COMMITTED } else { PUBLISH_OUTCOME_UNSPECIFIED };
            tx.execute(
                "UPDATE publish_authorization SET outcome = ?3, receipt_json = ?4 WHERE effect_id = ?1 AND 'send:' || send_gen = ?2",
                params![
                    r.item_id,
                    r.generation_key,
                    to,
                    serde_json::json!({ "resolution": r.resolution.as_str(), "evidence": r.evidence }).to_string()
                ],
            )?;
        }
        "billing" | "billing_allowance" => {
            let units = charged.unwrap_or_default();
            if r.item_kind == "billing" {
                // Counted before the request is: `charge` looks at settled requests itself.
                charge(tx, &r.item_id, units)?;
                tx.execute(
                    "UPDATE budget_request SET state = 'settled', final_units = ?2 WHERE sub_allowance_id || ':' || request_id = ?1",
                    params![r.generation_key, units],
                )?;
            } else {
                charge(tx, &r.item_id, units)?;
            }
            let open: i64 = tx.query_row(
                "SELECT count(*) FROM restore_item i LEFT JOIN restore_resolution x USING (restore_instance_id, item_kind, item_id, generation_key)
                 WHERE i.restore_instance_id = ?1 AND i.item_kind IN ('billing', 'billing_allowance') AND i.item_id = ?2 AND x.resolution IS NULL",
                [instance, &r.item_id],
                |r| r.get(0),
            )?;
            if open == 0 {
                settle_allowance(tx, &r.item_id)?;
            }
        }
        // The record is the result: nothing here repeats an input or a permission by itself.
        _ => {}
    }
    Ok(Ok(changes))
}
