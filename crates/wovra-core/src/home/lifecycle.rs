//! Scheduling, lease expiry, restarts, restore and permission changes.

use super::{
    tx::{Tx, stopped},
    *,
};
use crate::{incarnation, next_incarnation};
use std::collections::BTreeMap;
use wovra_protocol::v1::{EffectState, HomeMode, ProcessEvidence, TaskState};

pub(super) fn requeue(tx: &mut Tx<'_>, t: &mut Task, reason: &str, cause: &str) {
    tx.edit_ws(|w| {
        t.queue_no = w.next_queue_no;
        w.next_queue_no += 1;
    });
    tx.transition(t, TaskState::Queued, reason, cause);
}

pub(super) fn order_stop(tx: &mut Tx<'_>, t: &Task) {
    if let Some(a) = t.active_attempt.as_ref().and_then(|a| tx.attempt(a)) {
        let msg = Body::StopOrder(v1::StopOrder { r#ref: Some(exec::lease_ref(&a)) });
        tx.reply(&a.runner, msg);
    }
}

/// `Cancelled` requires proof that nothing is running and nothing is in flight.
pub(super) fn finish_cancel(tx: &mut Tx<'_>, t: &mut Task, cause: &str) {
    if tx.has_unresolved_effects(&t.id) {
        tx.transition(t, TaskState::Reconciling, "an external action is unresolved", cause);
    } else if !t.unproven.is_empty() {
        tx.transition(t, TaskState::Reconciling, "waiting for proof that the runner stopped", cause);
    } else {
        tx.transition(t, TaskState::Cancelled, "cancelled", cause);
    }
}

/// Re-evaluates a task under reconciliation after new evidence arrived.
pub(super) fn settle(tx: &mut Tx<'_>, task: &str, cause: &str) {
    let Some(mut t) = tx.task(task) else { return };
    if t.state != TaskState::Reconciling || t.needs_review || tx.has_unresolved_effects(task) {
        return;
    }
    let never_started = t
        .last_attempt
        .as_ref()
        .and_then(|a| tx.attempt(a))
        .is_some_and(|a| a.evidence == ProcessEvidence::NeverStarted);
    if t.cancel_requested {
        if t.unproven.is_empty() {
            finish_cancel(tx, &mut t, cause);
        }
    } else if t.pause_requested {
        if t.unproven.is_empty() {
            tx.transition(&mut t, TaskState::Paused, "paused", cause);
        }
    } else if never_started {
        requeue(tx, &mut t, "previous attempt never started", cause);
    } else if t.retry_safe && t.auto_retries == 0 {
        t.auto_retries = 1;
        requeue(tx, &mut t, "retrying a repeatable task once", cause);
    }
}

/// The active lease ended without a result.
pub(super) fn lease_lost(tx: &mut Tx<'_>, t: &mut Task, reason: CloseReason, text: &str) {
    let Some(a) = tx.close_attempt(t, reason) else { return };
    let clean = !t.cancel_requested && !t.pause_requested && !tx.has_unresolved_effects(&t.id);
    if a.evidence == ProcessEvidence::NeverStarted && clean {
        requeue(tx, t, text, &a.id);
    } else {
        tx.transition(t, TaskState::Reconciling, text, &a.id);
        settle(tx, &t.id, &a.id);
    }
}

pub(super) fn expire(tx: &mut Tx<'_>) {
    for mut t in tx.live_tasks() {
        let expired = t
            .active_attempt
            .as_ref()
            .and_then(|a| tx.attempt(a))
            .is_some_and(|a| tx.now.mono_ms >= a.expires_at);
        if expired {
            lease_lost(tx, &mut t, CloseReason::Expired, "lost contact with the runner");
        }
        for e in tx.effects_of(&t.id) {
            let lapsed = e.approval.as_ref().and_then(|a| tx.approval(a)).is_some_and(|a| {
                matches!(a.state, v1::ApprovalState::Pending | v1::ApprovalState::Approved)
                    && tx.now.wall_ms >= a.expires_at_wall_ms
            });
            if lapsed {
                effects::void_approval(tx, e, "");
            }
        }
    }
}

pub(super) fn dispatch(tx: &mut Tx<'_>) {
    if !tx.active_mode() || tx.base.dispatch_paused {
        return;
    }
    let live = tx.live_tasks();
    let mut load: BTreeMap<String, usize> = BTreeMap::new();
    let mut active = 0;
    for a in live.iter().filter_map(|t| t.active_attempt.as_ref()).filter_map(|a| tx.attempt(a)) {
        *load.entry(a.runner).or_default() += 1;
        active += 1;
    }
    let limits = tx.ws().limits.clone();
    let mut queued: Vec<Task> = live.into_iter().filter(|t| t.state == TaskState::Queued).collect();
    queued.sort_by_key(|t| t.queue_no);
    for mut t in queued {
        if active >= limits.max_parallel {
            return;
        }
        let online = |tx: &Tx<'_>, d: &Device| {
            tx.liveness(&d.id)
                .filter(|l| tx.now.mono_ms < l.at_mono_ms + limits.heartbeat_timeout_ms)
                .cloned()
        };
        let pick = tx
            .base
            .devices
            .values()
            .filter(|d| !d.revoked && d.roles.contains(&Role::Execute))
            .filter(|d| d.access.covers(&t.session))
            .filter(|d| t.pinned_runner.as_ref().is_none_or(|p| *p == d.id))
            .filter_map(|d| online(tx, d).map(|l| (d, l)))
            .filter(|(_, l)| tx.base.may_run(&t, &l.capabilities))
            .map(|(d, l)| (load.get(&d.id).copied().unwrap_or(0), l.slots as usize, d.id.clone()))
            .filter(|(used, slots, _)| used < slots)
            .min();
        let Some((_, _, runner)) = pick else {
            // Say why it waits; never substitute another machine for a pinned one.
            let why = match (tx.base.quarantined(&t.id), &t.pinned_runner) {
                (Some(reason), _) => reason.to_owned(),
                (None, Some(p)) => format!("waiting for {p}"),
                (None, None) => "waiting for an eligible runner".to_owned(),
            };
            if t.reason != why {
                t.reason = why;
                tx.announce(&t, "");
            }
            continue;
        };
        let w = tx.ws().clone();
        t.fence += 1;
        let a = Attempt {
            // Epoch is part of the id, so a restored Home never reissues an id
            // that a runner has already claimed for the previous one.
            id: format!("{}/{}.{}.{}", t.id, incarnation(w.epoch), w.epoch & 0xffff_ffff, t.fence),
            task: t.id.clone(),
            runner: runner.clone(),
            epoch: w.epoch,
            fence: t.fence,
            phase: Phase::Leased,
            closed: None,
            expires_at: tx.now.mono_ms + limits.lease_ttl_ms,
            through_chunk: 0,
            evidence: ProcessEvidence::Unspecified,
            manifest: String::new(),
        };
        tx.reply(&runner, Body::Lease(exec::lease_offer(&w, &t, &a, limits.lease_ttl_ms)));
        t.active_attempt = Some(a.id.clone());
        t.last_attempt = Some(a.id.clone());
        let cause = a.id.clone();
        tx.put_attempt(a);
        tx.transition(&mut t, TaskState::Leased, "", &cause);
        *load.entry(runner).or_default() += 1;
        active += 1;
    }
}

pub(super) fn verified(tx: &mut Tx<'_>, task: &str, rev: u64, passed: bool) {
    let Some(mut t) = tx.task(task) else { return };
    // A cancellation that committed first has moved the revision on.
    if t.state != TaskState::Verifying || t.rev != rev {
        return;
    }
    let (state, why) =
        if passed { (TaskState::Succeeded, "verified") } else { (TaskState::Failed, "verification failed") };
    tx.transition(&mut t, state, why, "");
    dispatch(tx);
}

pub(super) fn restarted(tx: &mut Tx<'_>) {
    tx.edit_ws(|w| w.epoch += 1);
    // The write may have been sent before the crash: look, never repeat.
    for mut e in tx.base.effects.values().filter(|e| e.state == EffectState::Sending).cloned() {
        e.state = EffectState::Unknown;
        tx.put_effect(e);
    }
    for mut t in tx.live_tasks() {
        if t.active_attempt.is_some() {
            lease_lost(tx, &mut t, CloseReason::HomeRestart, "Home restarted");
        }
    }
    let actions: Vec<_> =
        tx.base
            .effects
            .values()
            .filter(|e| effect_unresolved(e.state))
            .map(|e| Action::ProbeRemote { action_id: e.action_id.clone() })
            .chain(
                tx.live_tasks()
                    .into_iter()
                    .filter(|t| t.state == TaskState::Verifying)
                    .map(|t| Action::Verify { task: t.id, rev: t.rev, manifest: t.manifest }),
            )
            .collect();
    actions.into_iter().for_each(|a| tx.act(a));
}

pub(super) fn restored(tx: &mut Tx<'_>, home_id: &str) {
    tx.edit_ws(|w| {
        w.home_id = home_id.to_owned();
        w.epoch = next_incarnation(w.epoch);
        w.mode = HomeMode::RestoredReadOnly;
        w.policy_generation += 1;
    });
    // The old Home may have approved and performed any open action after the
    // backup was taken, so all of them are unknown until checked.
    for e in tx.base.effects.values().cloned().collect::<Vec<_>>() {
        if matches!(
            e.state,
            EffectState::Proposed | EffectState::Authorized | EffectState::Sending | EffectState::Unknown
        ) {
            effects::void_approval(tx, e.clone(), "");
            let mut e = tx.effect(&e.action_id).unwrap_or(e);
            e.state = EffectState::Unknown;
            e.proven_absent = false;
            tx.act(Action::ProbeRemote { action_id: e.action_id.clone() });
            tx.put_effect(e);
        }
    }
    for mut t in tx.live_tasks() {
        if let Some(mut a) = tx.close_attempt(&mut t, CloseReason::HomeRestart) {
            // "Never claimed" was only true when the backup was taken.
            a.evidence = ProcessEvidence::Unspecified;
            t.unproven.insert(a.id.clone());
            tx.put_attempt(a);
        }
        t.needs_review = true;
        tx.transition(&mut t, TaskState::Reconciling, "restored from backup; later progress is unknown", "");
    }
    // Replicas may be ahead of the backup: force new baselines everywhere.
    for name in tx.base.feeds.keys().cloned().collect::<Vec<_>>() {
        tx.new_generation(&name);
        let mut f = tx.feed(&name);
        f.generation = next_incarnation(f.generation);
        tx.put_feed(&name, f);
    }
}

pub(super) fn observed_home(tx: &mut Tx<'_>, home_id: &str, epoch: u64) {
    let w = tx.ws();
    if w.home_id == home_id || incarnation(epoch) <= incarnation(w.epoch) || w.mode == HomeMode::Sealed {
        return;
    }
    // Superseded. Stop issuing anything; leases already out will expire unrenewed.
    tx.edit_ws(|w| w.mode = HomeMode::Sealed);
}

/// Applies a changed device record. Any change invalidates outstanding approvals
/// because they were granted under the previous policy.
pub(super) fn access_changed(tx: &mut Tx<'_>, before: &Device, after: Device, cause: &str) {
    tx.edit_ws(|w| w.policy_generation += 1);
    for name in tx.base.feeds.keys().cloned().collect::<Vec<_>>() {
        let feed: Feed = match name.parse() {
            Ok(f) => f,
            Err(()) => continue,
        };
        if can_read(before, &feed) && !can_read(&after, &feed) {
            tx.new_generation(&name);
        }
    }
    for mut t in tx.live_tasks() {
        let lost = t
            .active_attempt
            .as_ref()
            .and_then(|a| tx.attempt(a))
            .is_some_and(|a| a.runner == after.id && (after.revoked || !after.access.covers(&t.session)));
        if lost {
            order_stop(tx, &t);
            lease_lost(tx, &mut t, CloseReason::Revoked, "runner access was withdrawn");
        }
    }
    for mut t in tx.live_tasks() {
        effects::void_approvals(tx, &t.id, cause);
        if t.state == TaskState::WaitingApproval {
            effects::reissue_approvals(tx, &mut t, cause);
        }
    }
    if after.revoked {
        tx.log(Change::Liveness(after.id.clone(), None));
    }
    tx.log(Change::Device(after));
}

/// Records what a runner can prove about an old process.
pub(super) fn record_evidence(tx: &mut Tx<'_>, a: &mut Attempt, evidence: ProcessEvidence) {
    if stopped(a.evidence) || !stopped(evidence) {
        return;
    }
    a.evidence = evidence;
    tx.put_attempt(a.clone());
    if let Some(mut t) = tx.task(&a.task)
        && t.unproven.remove(&a.id)
    {
        tx.put_task(&t);
    }
}
