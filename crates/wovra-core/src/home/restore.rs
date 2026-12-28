//! From a backup to an active Home in three separate steps (ADR-002 §3.3 #2):
//! read-only → isolated, once the old Home is proven unable to act → active, once everything it
//! may have done after the backup is accounted for. No step can be skipped, and "there is
//! nothing to reconcile" counts only after somebody looked.
//!
//! On the wire the first two are both `RESTORED_READ_ONLY`; [`RestoreStage`] tells them apart.

use super::{budget::RequestState, tx::Tx, unified::Canon, *};
use serde::{Deserialize, Serialize};
use wovra_protocol::v1::{EffectState, HomeMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestorePhase {
    ReadOnly,
    Isolated,
    Active,
}

/// How the operator knows that the previous Home can no longer act.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationProof {
    pub restore_instance_id: String,
    pub old_home_id: String,
    pub old_home_epoch: u64,
    /// Checked by the host: a signed receipt or an attestation.
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreItemKind {
    /// Sent, with an unknown outcome.
    Effect,
    /// The open part of one upstream request.
    Billing,
    /// The part of a share that no request explains.
    BillingAllowance,
    Publish,
    /// Could have been approved and sent after the backup was taken.
    Intent,
}

/// What a person established about one item. Every one of them blocks activation until then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreResolution {
    Happened {
        evidence: String,
    },
    Absent {
        evidence: String,
    },
    /// Billing only.
    Charged {
        units: u64,
        evidence: String,
    },
    /// Billing only: books the most it can have been.
    ChargedMax,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreItem {
    pub kind: RestoreItemKind,
    pub id: String,
    /// The one send or share this is about.
    pub generation_key: String,
    pub max_units: u64,
    pub resolution: Option<RestoreResolution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreStage {
    /// New for every restore, so nothing proven for an earlier one counts.
    pub restore_instance_id: String,
    pub phase: RestorePhase,
    pub old_home_id: String,
    pub old_home_epoch: u64,
    pub proof: Option<IsolationProof>,
    pub facts: RestoreFacts,
    pub items_scanned: bool,
    pub items: Vec<RestoreItem>,
    pub reconcile_stage_committed: bool,
    pub reconciled_instance_id: String,
}

impl RestoreStage {
    pub fn unresolved(&self) -> impl Iterator<Item = &RestoreItem> {
        self.items.iter().filter(|i| i.resolution.is_none())
    }
}

/// What only the host can check about its own storage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFacts {
    /// The list of revocations since the backup is complete.
    pub revocations_complete: bool,
    pub invites_cleared: bool,
    pub deletions_checked: bool,
    pub objects_verified: bool,
}

impl RestoreFacts {
    fn all(self) -> bool {
        self.revocations_complete && self.invites_cleared && self.deletions_checked && self.objects_verified
    }
}

fn refuse(msg: &str) -> Reject {
    Reject::new(ErrorCode::VersionConflict, msg)
}

pub(super) fn begin(tx: &mut Tx<'_>, instance: Option<&str>, old_home_id: &str, old_home_epoch: u64) {
    let w = tx.ws();
    let id = instance
        .map(str::to_owned)
        .unwrap_or_else(|| Canon::new("wovra/restore-instance/v1").str(&w.home_id).num(w.epoch).id("ri"));
    let stage = RestoreStage {
        restore_instance_id: id,
        phase: RestorePhase::ReadOnly,
        old_home_id: old_home_id.to_owned(),
        old_home_epoch,
        proof: None,
        facts: RestoreFacts::default(),
        items_scanned: false,
        items: vec![],
        reconcile_stage_committed: false,
        reconciled_instance_id: String::new(),
    };
    put(tx, stage);
}

fn put(tx: &mut Tx<'_>, s: RestoreStage) {
    tx.edit_ws(|w| w.limits.restore = Some(Box::new(s)));
}

fn stage(tx: &Tx<'_>, instance: &str, phases: &[RestorePhase]) -> Result<RestoreStage, Reject> {
    let s = tx.ws().limits.restore.as_deref().filter(|_| tx.ws().mode == HomeMode::RestoredReadOnly);
    let s = s.ok_or_else(|| refuse("this Home was not restored"))?;
    if s.restore_instance_id != instance {
        return Err(refuse("this is about another restore"));
    }
    if !phases.contains(&s.phase) {
        return Err(refuse("the previous step is missing"));
    }
    Ok(s.clone())
}

pub(super) fn record_proof(tx: &mut Tx<'_>, p: &IsolationProof) -> Result<(), Reject> {
    let mut s = stage(tx, &p.restore_instance_id, &[RestorePhase::ReadOnly, RestorePhase::Isolated])?;
    if s.proof.as_ref() == Some(p) {
        return Ok(());
    }
    if s.proof.is_some() {
        return Err(refuse("another proof was recorded"));
    }
    if p.evidence.trim().is_empty() || p.old_home_id != s.old_home_id || p.old_home_epoch < s.old_home_epoch {
        return Err(Reject::new(ErrorCode::PermissionDenied, "the proof is not about the previous Home"));
    }
    s.proof = Some(p.clone());
    s.phase = RestorePhase::Isolated;
    put(tx, s);
    Ok(())
}

fn scan(tx: &Tx<'_>) -> Vec<RestoreItem> {
    let item = |kind, id: &str, generation_key, max_units| RestoreItem {
        kind,
        id: id.to_owned(),
        generation_key,
        max_units,
        resolution: None,
    };
    let mut out = vec![];
    for e in tx.base.effects.keys().filter_map(|e| tx.effect(e)).filter(|e| effect_unresolved(e.state)) {
        let kind = if e.sends == 0 { RestoreItemKind::Intent } else { RestoreItemKind::Effect };
        out.push(item(kind, &e.action_id, format!("v1-send:{}", e.sends), 0));
    }
    let u = tx.u();
    for e in u.effects.values() {
        match e.state {
            EffectState::Sending | EffectState::Unknown => {
                let kind = match e.kind {
                    EffectKind::GitPublish => RestoreItemKind::Publish,
                    EffectKind::ExternalRemote => RestoreItemKind::Effect,
                };
                out.push(item(kind, &e.action_id, format!("send:{}", e.send_gen), 0));
            }
            // The send that may have followed the backup.
            EffectState::Proposed | EffectState::Authorized => {
                out.push(item(RestoreItemKind::Intent, &e.action_id, format!("send:{}", e.send_gen + 1), 0));
            }
            _ => {}
        }
    }
    for r in u.budget.requests.values().filter(|r| r.state != RequestState::Settled) {
        let key = format!("{}:{}", r.holder, r.request_id);
        out.push(item(RestoreItemKind::Billing, &r.request_id, key, r.held));
    }
    for a in u.budget.unsettled().filter(|a| !a.remainder_resolved) {
        let left = u.budget.remainder(&a.holder).unwrap_or(a.granted);
        if left > 0 {
            let key = format!("{}:{}", a.holder, a.allowance_gen);
            out.push(item(RestoreItemKind::BillingAllowance, &a.holder, key, left));
        }
    }
    out
}

/// Applies what is known, freezes and lists what is not. May be repeated; the list is made once.
pub(super) fn reconcile(
    tx: &mut Tx<'_>,
    instance: &str,
    revoked: &[String],
    facts: RestoreFacts,
) -> Result<(), Reject> {
    let mut s = stage(tx, instance, &[RestorePhase::Isolated])?;
    for id in revoked {
        if let Some(d) = tx.device(id).filter(|d| !d.revoked) {
            lifecycle::access_changed(tx, &d, Device { revoked: true, ..d.clone() }, "restore");
            tx.act(Action::Disconnect { device: id.clone() });
        }
    }
    s.facts = RestoreFacts {
        revocations_complete: s.facts.revocations_complete || facts.revocations_complete,
        invites_cleared: s.facts.invites_cleared || facts.invites_cleared,
        deletions_checked: s.facts.deletions_checked || facts.deletions_checked,
        objects_verified: s.facts.objects_verified || facts.objects_verified,
    };
    if !s.items_scanned {
        // An open share only says that the backup had not heard back yet, not that nothing was
        // spent. All of it is locked before anything is listed.
        tx.budget(BudgetLedger::freeze_open).map_err(graph::budget_reject)?;
        s.items = scan(tx);
        s.items_scanned = true;
    }
    if s.facts.all() && s.unresolved().next().is_none() {
        s.reconcile_stage_committed = true;
        s.reconciled_instance_id = s.restore_instance_id.clone();
    }
    put(tx, s);
    Ok(())
}

/// Settles one item with what a person found out. An action that did not happen is not repeated
/// by itself either; it needs a new approval.
pub(super) fn resolve(
    tx: &mut Tx<'_>,
    instance: &str,
    kinds: &[RestoreItemKind],
    generation_key: &str,
    id: &str,
    r: &RestoreResolution,
) -> Result<(), Reject> {
    use {RestoreItemKind as Kind, RestoreResolution as Res};
    let mut s = stage(tx, instance, &[RestorePhase::Isolated])?;
    let item = s
        .items
        .iter_mut()
        .find(|i| i.id == id && i.generation_key == generation_key && kinds.contains(&i.kind))
        .ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such item"))?;
    if let Some(seen) = &item.resolution {
        return if seen == r { Ok(()) } else { Err(refuse("this item was resolved differently")) };
    }
    if let Res::Happened { evidence } | Res::Absent { evidence } | Res::Charged { evidence, .. } = r
        && evidence.trim().is_empty()
    {
        return Err(Reject::new(ErrorCode::InvalidMessage, "evidence is missing"));
    }
    if matches!(item.kind, Kind::Billing | Kind::BillingAllowance) {
        let units = match r {
            Res::Absent { .. } => 0,
            Res::Charged { units, .. } if *units <= item.max_units => *units,
            Res::ChargedMax => item.max_units,
            _ => return Err(Reject::new(ErrorCode::InvalidMessage, "say how much was charged")),
        };
        let holder = generation_key.rsplit_once(':').map_or("", |(h, _)| h).to_owned();
        let request = item.kind == Kind::Billing;
        tx.budget(|b| {
            if request { b.resolve_request(&holder, id, units) } else { b.resolve_remainder(&holder, units) }
        })
        .map_err(graph::budget_reject)?;
    } else {
        let happened = match r {
            Res::Happened { evidence } => Some(evidence.clone()),
            Res::Absent { .. } => None,
            _ => return Err(Reject::new(ErrorCode::InvalidMessage, "say whether it happened")),
        };
        if generation_key.starts_with("v1-send:") {
            let mut e = tx.effect(id).ok_or_else(|| refuse("no such action"))?;
            e.approval = None;
            e.proven_absent = false;
            e.state = if happened.is_some() { EffectState::Done } else { EffectState::Proposed };
            e.receipt = happened.unwrap_or_default();
            tx.put_effect(e);
        } else {
            let mut e = tx.u().effects.get(id).cloned().ok_or_else(|| refuse("no such action"))?;
            e.approval = None;
            if let Some(receipt) = happened {
                if item.kind == Kind::Intent {
                    e.send_gen += 1;
                }
                e.state = EffectState::Done;
                e.receipt = receipt;
            } else {
                e.state = EffectState::Proposed;
            }
            effects_v2::finish(tx, e, "restore");
        }
    }
    item.resolution = Some(r.clone());
    put(tx, s);
    Ok(())
}

pub(super) fn activate(tx: &mut Tx<'_>, instance: &str) -> Result<(), Reject> {
    let mut s = stage(tx, instance, &[RestorePhase::Isolated])?;
    let proven = s.proof.as_ref().is_some_and(|p| p.restore_instance_id == s.restore_instance_id);
    if !proven {
        return Err(refuse("the previous Home is not proven to be isolated"));
    }
    // Looked at again, not remembered: nothing may have become unknown since.
    if s.unresolved().next().is_some()
        || tx.base.effects.keys().filter_map(|e| tx.effect(e)).any(|e| effect_unresolved(e.state))
        || tx.u().effects.values().any(|e| effect_unresolved(e.state))
        || tx.u().budget.unsettled().next().is_some()
    {
        return Err(Reject::new(ErrorCode::ResultUnknown, "what the previous Home did is not settled"));
    }
    if !s.items_scanned || !s.reconcile_stage_committed || s.reconciled_instance_id != s.restore_instance_id {
        return Err(refuse("this restore was not reconciled"));
    }
    s.phase = RestorePhase::Active;
    put(tx, s);
    tx.edit_ws(|w| w.mode = HomeMode::Active);
    lifecycle::resume_actions(tx);
    Ok(())
}

/// The one-step command of older clients and hosts. The host checked the isolation, the storage
/// and the revocations before it passes the command on, so all three steps are taken at once,
/// but none of their conditions is waived: anything unsettled still refuses it.
pub(super) fn confirm(tx: &mut Tx<'_>, evidence: &str) -> Result<(), Reject> {
    if tx.ws().mode != HomeMode::RestoredReadOnly {
        return Err(refuse("Home is not awaiting confirmation"));
    }
    if tx.ws().limits.restore.is_none() {
        // Restored before the steps were told apart; which Home it was is not recorded.
        begin(tx, None, "", 0);
    }
    let Some(s) = tx.ws().limits.restore.as_deref().cloned() else { return Ok(()) };
    let instance = s.restore_instance_id;
    if s.phase == RestorePhase::ReadOnly {
        record_proof(
            tx,
            &IsolationProof {
                restore_instance_id: instance.clone(),
                old_home_id: s.old_home_id,
                old_home_epoch: s.old_home_epoch,
                evidence: evidence.to_owned(),
            },
        )?;
    }
    let facts = RestoreFacts {
        revocations_complete: true,
        invites_cleared: true,
        deletions_checked: true,
        objects_verified: true,
    };
    reconcile(tx, &instance, &[], facts)?;
    activate(tx, &instance)
}
