//! Scheduling, lease expiry, restarts, restore and permission changes.

use super::{
    tx::{Tx, stopped},
    *,
};
use crate::{incarnation, next_incarnation};
use std::collections::BTreeMap;
use wovra_protocol::v1::{EffectState, HomeMode, ProcessEvidence, TaskState};

pub(super) fn requeue(tx: &mut Tx<'_>, t: &mut Task, reason: &str, cause: &str) {
    let indeterminate = t
        .unproven
        .iter()
        .any(|id| tx.attempt(id).is_some_and(|a| a.evidence == ProcessEvidence::Indeterminate));
    if indeterminate {
        tx.transition(
            t,
            TaskState::Reconciling,
            "runner could not prove the previous process stopped",
            cause,
        );
        return;
    }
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
    // Nothing follows from a process that may still run, however repeatable its work is.
    if !t.unproven.is_empty() {
        return;
    }
    if t.cancel_requested {
        finish_cancel(tx, &mut t, cause);
    } else if t.pause_requested {
        tx.transition(&mut t, TaskState::Paused, "paused", cause);
    } else if inputs::undecided(tx, &t) || tx.u().budget.cost_unknown(task) {
        // For a person, or for a late usage report.
    } else if never_started {
        requeue(tx, &mut t, "previous attempt never started", cause);
    } else if t.retry_safe
        && t.auto_retries < tx.u().policy.as_ref().map_or(1, |p| p.lead_bounds.max_auto_retries.min(1))
    {
        t.auto_retries += 1;
        requeue(tx, &mut t, "retrying a repeatable task once", cause);
    }
}

/// The active lease ended without a result.
pub(super) fn lease_lost(tx: &mut Tx<'_>, t: &mut Task, reason: CloseReason, text: &str) {
    let Some(a) = tx.close_attempt(t, reason) else { return };
    let clean = !t.cancel_requested && !t.pause_requested && !tx.has_unresolved_effects(&t.id);
    if a.evidence == ProcessEvidence::NeverStarted && clean && t.unproven.is_empty() {
        requeue(tx, t, text, &a.id);
    } else {
        tx.transition(t, TaskState::Reconciling, text, &a.id);
        settle(tx, &t.id, &a.id);
    }
}

pub(super) fn expire(tx: &mut Tx<'_>) {
    for mut t in tx.live_tasks() {
        let expired = t.active_attempt.as_ref().and_then(|a| tx.attempt(a)).is_some_and(|a| {
            tx.now.mono_ms >= a.expires_at
                || matches!(
                    graph::duration_for_task(tx, &t.id),
                    CommandDurationStatus::Expired | CommandDurationStatus::UnknownAfterRestartPaused
                )
        });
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
    effects_v2::expire(tx);
}

pub(super) fn dispatch(tx: &mut Tx<'_>) {
    if !tx.active_mode() || tx.base.dispatch_paused {
        return;
    }
    let limits = tx.ws().limits.clone();
    let live = tx.live_tasks();
    let mut active = live.iter().filter(|t| t.active_attempt.is_some()).count();
    let mut queued: Vec<Task> = live.into_iter().filter(|t| t.state == TaskState::Queued).collect();
    queued.sort_by_key(|t| t.queue_no);
    for mut t in queued {
        if active >= limits.max_parallel {
            return;
        }
        let pass = match gate::resume_gate(tx, &t) {
            Ok(p) => p,
            Err(why) => {
                if t.reason != why {
                    t.reason = why;
                    tx.announce(&t, "");
                }
                continue;
            }
        };
        // R4 P1 #10: Cap initial lease TTL by remaining duration; refuse on Expired or UnknownAfterRestartPaused!
        let ttl = match graph::duration_for_task(tx, &t.id) {
            CommandDurationStatus::Expired | CommandDurationStatus::UnknownAfterRestartPaused => continue,
            CommandDurationStatus::Remaining(rem) => limits.lease_ttl_ms.min(rem),
            CommandDurationStatus::Uncapped => limits.lease_ttl_ms,
        };
        let w = tx.ws().clone();
        t.fence += 1;
        // P0 #9: Freeze the runner's physical host_id and binding_gen at lease time so a later
        // BindHost change NEVER retroactively alters the recorded executor host!
        let (host_id, host_binding_gen) =
            tx.u().hosts.get(&pass.runner).map(|h| (h.host_id.clone(), h.binding_gen)).unwrap_or_default();
        let a = Attempt {
            // Epoch is part of the id, so a restored Home never reissues an id
            // that a runner has already claimed for the previous one.
            id: format!("{}/{}.{}.{}", t.id, incarnation(w.epoch), w.epoch & 0xffff_ffff, t.fence),
            task: t.id.clone(),
            runner: pass.runner,
            epoch: w.epoch,
            fence: t.fence,
            phase: Phase::Leased,
            closed: None,
            expires_at: tx.now.mono_ms + ttl,
            through_chunk: 0,
            evidence: ProcessEvidence::Unspecified,
            manifest: String::new(),
            started: false,
            operator_isolated: false,
            inputs: BTreeMap::new(),
            host_id,
            host_binding_gen,
        };
        if let Some(x) = tx.u().tasks.get(&t.id).cloned()
            && tx.budget(|b| b.grant(&x.parent_budget, &a.id, &t.id, t.fence, pass.units)).is_err()
        {
            continue;
        }
        let offer = Body::Lease(exec::lease_offer(tx, &t, &a, ttl));
        tx.reply(&a.runner, offer);
        t.active_attempt = Some(a.id.clone());
        t.last_attempt = Some(a.id.clone());
        let cause = a.id.clone();
        tx.put_attempt(a);
        tx.transition(&mut t, TaskState::Leased, "", &cause);
        active += 1;
    }
}

pub(super) fn verified(tx: &mut Tx<'_>, task: &str, rev: u64, passed: bool) {
    // Work on the unified core is only finished by a verification job.
    if tx.ws().mode == HomeMode::RestoredReadOnly || tx.u().tasks.contains_key(task) {
        return;
    }
    finish_verification(tx, task, rev, passed);
    dispatch(tx);
}

pub(super) fn finish_verification(tx: &mut Tx<'_>, task: &str, rev: u64, passed: bool) {
    let Some(mut t) = tx.task(task) else { return };
    // A cancellation that committed first has moved the revision on.
    if t.state != TaskState::Verifying || t.rev != rev {
        return;
    }
    // R3 P0 #5: Defer task advancement while ANY allowance under this task or its parent budget
    // is `CostUnknown` or overrun (e.g. a NodeVerify report that triggered a cost overrun).
    if let Some(ext) = tx.u().tasks.get(task)
        && (tx.u().budget.cost_unknown(task) || tx.u().budget.parent_has_cost_unknown(&ext.parent_budget))
    {
        return;
    }
    let (state, why) =
        if passed { (TaskState::Succeeded, "verified") } else { (TaskState::Failed, "verification failed") };
    tx.transition(&mut t, state, why, "");
    if passed {
        prepare_publish(tx, &t);
    }
}

/// Builds the commit that a finished task outside any graph can be published as.
/// P0 #6: Uses ONLY the `frozen_root` captured at admission (never mutable `SetRepoRoot`), and
/// freezes `expected_result_commit` from the validated artifact manifest / NodeVerify receipt.
fn prepare_publish(tx: &mut Tx<'_>, t: &Task) {
    let ext = tx.u().tasks.get(&t.id).cloned();
    let (Some(key), Some(root)) =
        (ext.as_ref().and_then(|x| x.publish_key.clone()), ext.as_ref().and_then(|x| x.frozen_root.clone()))
    else {
        return;
    };
    let Some(check) = jobs::passed_verification(tx, t, None) else { return };
    if check.expected_result_commit.is_empty()
        || check.receipt.as_ref().is_none_or(|r| r.result_commit != check.expected_result_commit)
    {
        return;
    }
    let gen_before = tx.u().publishes.get(&key).map_or(0, |p| p.integration_gen);
    let p = TaskPublish {
        key,
        task: t.id.clone(),
        root,
        expected_result_commit: check.expected_result_commit,
        integration_gen: gen_before + 1,
        candidate: None,
    };
    tx.put_u(UnifiedChange::TaskPublish(p.clone()));
    jobs::queue_task_build(tx, t, &p);
}

/// Asks for the publication of a completed graph or task, building it again if that failed.
pub(super) fn request_publish(tx: &mut Tx<'_>, s: &EffectSubject) -> Result<(), Reject> {
    if let EffectSubject::TaskPublish(key) = s
        && let Some(p) = tx.u().publishes.get(key).cloned().filter(|p| p.candidate.is_none())
        && let Some(t) = tx.task(&p.task).filter(|t| t.state == TaskState::Succeeded)
    {
        let running = tx.u().jobs.values().any(|j| {
            j.publish_key.as_ref() == Some(key) && (j.state == JobState::Queued || j.occupies_slot())
        });
        if !running {
            prepare_publish(tx, &t);
        }
        return Ok(());
    }
    effects_v2::propose_publish(tx, s.clone(), "")
}

/// Work implied by what is stored, for a host that has lost track or just became active.
pub(super) fn resume_actions(tx: &mut Tx<'_>) {
    let probes: Vec<_> =
        tx.base.effects.keys().filter_map(|e| tx.effect(e)).filter(|e| effect_unresolved(e.state)).collect();
    probes.into_iter().for_each(|e| {
        tx.act(Action::ProbeRemote { action_id: e.action_id, send_gen: u64::from(e.sends) });
    });
    for t in tx.live_tasks().into_iter().filter(|t| t.state == TaskState::Verifying) {
        if !tx.u().tasks.contains_key(&t.id) {
            tx.act(Action::Verify { task: t.id, rev: t.rev, manifest: t.manifest });
        }
    }
    for e in tx.u().effects.values().cloned().collect::<Vec<_>>() {
        if effect_unresolved(e.state) {
            tx.act_u(UnifiedAction::ProbeRemote { action_id: e.action_id, send_gen: e.send_gen });
        } else if e.state == EffectState::Proposed && e.approval.is_none() {
            // Fails for everything that is no longer ready to be published, which is fine.
            let _ = effects_v2::propose_publish(tx, e.subject, "");
        }
    }
}

pub(super) fn restarted(tx: &mut Tx<'_>) {
    tx.edit_ws(|w| w.epoch += 1);
    // The write may have been sent before the crash: look, never repeat.
    for mut e in tx.base.effects.values().filter(|e| e.state == EffectState::Sending).cloned() {
        e.state = EffectState::Unknown;
        tx.put_effect(e);
    }
    effects_v2::forget_sends(tx);
    for mut t in tx.live_tasks() {
        if t.active_attempt.is_some() {
            lease_lost(tx, &mut t, CloseReason::HomeRestart, "Home restarted");
        }
    }
    jobs::seal_all(tx);
    resume_actions(tx);
}

pub(super) fn restored(tx: &mut Tx<'_>, home_id: &str, instance: Option<&str>) {
    let (old_home, old_epoch) = (tx.ws().home_id.clone(), tx.ws().epoch);
    tx.edit_ws(|w| {
        w.home_id = home_id.to_owned();
        w.epoch = next_incarnation(w.epoch);
        w.mode = HomeMode::RestoredReadOnly;
        w.policy_generation += 1;
    });
    restore::begin(tx, instance, &old_home, old_epoch);
    // "Never claimed" was only true when the backup was taken.
    tx.restoring = true;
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
            // Nobody is asked now: a restored Home does not act on the outside world.
            tx.put_effect(e);
        }
    }
    effects_v2::forget_sends(tx);
    for e in tx.u().effects.values().cloned().collect::<Vec<_>>() {
        effects_v2::void(tx, e, "");
    }
    jobs::seal_all(tx);
    for mut t in tx.live_tasks() {
        tx.close_attempt(&mut t, CloseReason::HomeRestart);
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

/// Outstanding approvals were granted under the previous policy.
pub(super) fn policy_changed(tx: &mut Tx<'_>, cause: &str) {
    for mut t in tx.live_tasks() {
        effects::void_approvals(tx, &t.id, cause);
        if t.state == TaskState::WaitingApproval {
            effects::reissue_approvals(tx, &mut t, cause);
        }
    }
    effects_v2::policy_changed(tx, cause);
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
    if after.revoked {
        tx.log(Change::Liveness(after.id.clone(), None));
    }
    tx.log(Change::Device(after));
    policy_changed(tx, cause);
}

/// Records what a runner can prove about an old process.
pub(super) fn record_evidence(tx: &mut Tx<'_>, a: &mut Attempt, evidence: ProcessEvidence) {
    if stopped(a.evidence) {
        return;
    }
    if !stopped(evidence) {
        if evidence == ProcessEvidence::Indeterminate && a.evidence != evidence {
            a.evidence = evidence;
            tx.put_attempt(a.clone());
        }
        return;
    }
    a.evidence = evidence;
    tx.put_attempt(a.clone());
    if evidence == ProcessEvidence::NeverStarted && tx.u().budget.allowances.contains_key(&a.id) {
        let _ = tx.budget(|b| b.close(&a.id, Some(0)));
    }
    if let Some(mut t) = tx.task(&a.task)
        && t.unproven.remove(&a.id)
    {
        tx.put_task(&t);
    }
}
