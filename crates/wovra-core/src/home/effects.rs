//! External writes: `Proposed -> Authorized -> Sending -> Done | Unknown`.
//! The ledger says `Sending` before the request leaves, so a crash can only
//! produce "unknown, go and look", never a blind repeat.

use super::{tx::Tx, *};
use crate::incarnation;
use wovra_protocol::v1::{ApprovalState, EffectState, TaskState, event};

pub(super) fn put_approval(tx: &mut Tx<'_>, a: Approval, e: &Effect, cause: &str) {
    tx.emit(
        &Feed::Approvals,
        cause,
        event::Kind::ApprovalChanged(v1::ApprovalChanged {
            approval: a.id.clone(),
            action_id: a.action_id.clone(),
            task: a.task.clone(),
            state: a.state as i32,
            kind: e.kind.clone(),
            target: e.target.clone(),
            expected_old: e.expected_old.clone(),
            params_digest: a.params_digest.to_vec(),
            policy_generation: a.policy_generation,
            expires_at_ms: a.expires_at_wall_ms,
        }),
    );
    tx.put_approval(a);
}

fn new_approval(tx: &mut Tx<'_>, e: &mut Effect, cause: &str) {
    let w = tx.ws().clone();
    let a = Approval {
        id: format!("ap/{}.{}", incarnation(w.epoch), w.next_approval_no),
        action_id: e.action_id.clone(),
        task: e.task.clone(),
        params_digest: e.params_digest,
        policy_generation: w.policy_generation,
        expires_at_wall_ms: tx.now.wall_ms + w.limits.approval_ttl_ms,
        state: ApprovalState::Pending,
        decided_by: None,
    };
    tx.edit_ws(|w| w.next_approval_no += 1);
    e.state = EffectState::Proposed;
    e.proven_absent = false;
    e.approval = Some(a.id.clone());
    put_approval(tx, a, e, cause);
    tx.put_effect(e.clone());
}

/// Withdraws an undecided or unused approval. Sent actions are left alone.
pub(super) fn void_approval(tx: &mut Tx<'_>, mut e: Effect, cause: &str) {
    if !matches!(e.state, EffectState::Proposed | EffectState::Authorized) {
        return;
    }
    if let Some(mut a) = e.approval.take().and_then(|a| tx.approval(&a))
        && matches!(a.state, ApprovalState::Pending | ApprovalState::Approved)
    {
        a.state = ApprovalState::Invalidated;
        put_approval(tx, a, &e, cause);
    }
    e.state = EffectState::Proposed;
    e.proven_absent = false;
    tx.put_effect(e);
}

pub(super) fn void_approvals(tx: &mut Tx<'_>, task: &str, cause: &str) {
    for e in tx.effects_of(task) {
        void_approval(tx, e, cause);
    }
    effects_v2::void_for_task(tx, task, cause);
}

pub(super) fn has_pending_approval(tx: &Tx<'_>, task: &str) -> bool {
    tx.effects_of(task).iter().any(|e| {
        e.approval.as_ref().and_then(|a| tx.approval(a)).is_some_and(|a| a.state == ApprovalState::Pending)
    }) || effects_v2::pending_for_task(tx, task)
}

/// Asks again, under current permissions, for everything the task waits on.
pub(super) fn reissue_approvals(tx: &mut Tx<'_>, t: &mut Task, cause: &str) {
    for mut e in tx.effects_of(&t.id) {
        if e.state == EffectState::Proposed {
            void_approval(tx, e.clone(), cause);
            new_approval(tx, &mut e, cause);
        }
    }
    effects_v2::reissue_for_task(tx, &t.id, cause);
    tx.transition(t, TaskState::WaitingApproval, "approval needed again", cause);
}

/// Re-checked at the moment of use, not when it was granted. A consumed approval is gone for
/// good, even if the send it covered is later proven not to have happened.
fn approval_valid(tx: &Tx<'_>, e: &Effect, session: &str) -> bool {
    let Some(a) = e.approval.as_ref().and_then(|a| tx.approval(a)) else { return false };
    let approver = a.decided_by.as_ref().and_then(|d| tx.device(d));
    a.state == ApprovalState::Approved
        && a.params_digest == e.params_digest
        && a.policy_generation == tx.ws().policy_generation
        && tx.now.wall_ms < a.expires_at_wall_ms
        && approver
            .is_some_and(|d| !d.revoked && d.roles.contains(&Role::Approve) && d.access.covers(session))
}

fn status(e: &Effect) -> Body {
    Body::EffectStatus(v1::EffectStatus {
        action_id: e.action_id.clone(),
        state: e.state as i32,
        receipt: e.receipt.clone(),
    })
}

fn is_legacy_publish_kind(kind: &str) -> bool {
    let k = kind.trim().to_ascii_lowercase();
    k == "git-push"
        || k == "git_push"
        || k == "git-publish"
        || k == "git_publish"
        || k == "publish"
        || k.starts_with("git-publish")
        || k.starts_with("git_publish")
}

pub(super) fn request(tx: &mut Tx<'_>, mut t: Task, a: Attempt, m: &v1::EffectRequest) -> Result<(), Reject> {
    if tx.u().tasks.get(&t.id).is_some_and(lead::is_lead) {
        return Err(Reject::new(ErrorCode::PermissionDenied, "lead turns may not request external effects"));
    }
    if is_legacy_publish_kind(&m.kind) {
        return Err(Reject::new(
            ErrorCode::PermissionDenied,
            "publishing is excluded from legacy v1 effects; use the unified GitPublish gate",
        ));
    }
    if tx.u().tasks.contains_key(&t.id) {
        return Err(Reject::new(ErrorCode::Unsupported, "this task needs the current effect ledger"));
    }
    if t.cancel_requested || t.pause_requested {
        lifecycle::order_stop(tx, &t);
        return Ok(());
    }
    if a.phase != Phase::Started || m.last_chunk != a.through_chunk {
        let ack = v1::ChunkAck { attempt: a.id.clone(), through: a.through_chunk };
        tx.reply(&a.runner, Body::ChunkAck(ack));
        return Ok(());
    }
    let digest = digest32(&m.params_digest);
    let mut e = match tx.effect(&m.action_id) {
        Some(e) => {
            let same = e.task == t.id
                && e.kind == m.kind
                && e.target == m.target
                && e.expected_old == m.expected_old
                && e.params_digest == digest;
            if !same {
                return Err(Reject::new(ErrorCode::IdReused, "action id has different parameters"));
            }
            e
        }
        None => Effect {
            action_id: m.action_id.clone(),
            task: t.id.clone(),
            kind: m.kind.clone(),
            target: m.target.clone(),
            expected_old: m.expected_old.clone(),
            params_digest: digest,
            state: EffectState::Proposed,
            approval: None,
            proven_absent: false,
            receipt: String::new(),
            sends: 0,
        },
    };
    match e.state {
        EffectState::Authorized if approval_valid(tx, &e, &t.session) => {
            if let Some(mut ap) = e.approval.as_ref().and_then(|x| tx.approval(x))
                && ap.state == ApprovalState::Approved
            {
                ap.state = ApprovalState::Consumed;
                put_approval(tx, ap, &e, &a.id);
            }
            e.state = EffectState::Sending;
            e.proven_absent = false;
            e.sends += 1;
            let send_gen = u64::from(e.sends);
            t.checkpoint = m.checkpoint.clone();
            tx.put_task(&t);
            tx.act(Action::CallRemote { action_id: e.action_id.clone(), send_gen });
            tx.reply(&a.runner, status(&e));
            tx.put_effect(e);
        }
        EffectState::Proposed | EffectState::Authorized => {
            void_approval(tx, e.clone(), &a.id);
            new_approval(tx, &mut e, &a.id);
            tx.reply(&a.runner, status(&e));
            tx.close_attempt(&mut t, CloseReason::Suspended);
            t.checkpoint = m.checkpoint.clone();
            tx.transition(&mut t, TaskState::WaitingApproval, "approval needed", &a.id);
            lifecycle::dispatch(tx);
        }
        EffectState::Unknown => {
            return Err(Reject::new(ErrorCode::ResultUnknown, "outcome is being checked"));
        }
        _ => tx.reply(&a.runner, status(&e)),
    }
    Ok(())
}

fn finish(tx: &mut Tx<'_>, mut e: Effect) {
    let task = tx.task(&e.task);
    let active = task.as_ref().and_then(|t| t.active_attempt.as_ref()).and_then(|a| tx.attempt(a));
    if e.state == EffectState::Proposed
        && let (Some(mut t), Some(a)) = (task, &active)
        && !t.cancel_requested
        && !t.pause_requested
    {
        // The task still wants it, and only a person can allow another send.
        new_approval(tx, &mut e, &a.id);
        tx.reply(&a.runner, status(&e));
        tx.close_attempt(&mut t, CloseReason::Suspended);
        tx.transition(&mut t, TaskState::WaitingApproval, "approval needed again", &a.id);
        return;
    }
    if let Some(a) = active {
        tx.reply(&a.runner, status(&e));
    }
    let task = e.task.clone();
    tx.put_effect(e);
    lifecycle::settle(tx, &task, "");
}

pub(super) fn remote(tx: &mut Tx<'_>, action_id: &str, send_gen: u64, outcome: &RemoteOutcome) {
    let Some(mut e) = tx.effect(action_id) else { return };
    // Strictly fence callback to the active send generation (P1 #11).
    if send_gen == 0 || send_gen != u64::from(e.sends) || !effect_unresolved(e.state) {
        return;
    }
    match outcome {
        RemoteOutcome::Done { receipt } => {
            e.state = EffectState::Done;
            e.receipt = receipt.clone();
        }
        RemoteOutcome::Refused => e.state = EffectState::RejectedByRemote,
        RemoteOutcome::NoResponse => {
            e.state = EffectState::Unknown;
            tx.put_effect(e);
            tx.act(Action::ProbeRemote { action_id: action_id.to_owned(), send_gen });
            return;
        }
    }
    finish(tx, e);
}

pub(super) fn probed(tx: &mut Tx<'_>, action_id: &str, send_gen: u64, outcome: &ProbeOutcome) {
    let Some(mut e) = tx.effect(action_id) else { return };
    // Strictly fence probe callback to the active send generation (P1 #11).
    if send_gen == 0 || send_gen != u64::from(e.sends) || e.state != EffectState::Unknown {
        return;
    }
    match outcome {
        ProbeOutcome::Found { receipt } => {
            e.state = EffectState::Done;
            e.receipt = receipt.clone();
        }
        ProbeOutcome::ProvenAbsent => {
            e.state = EffectState::Proposed;
            e.approval = None;
        }
        ProbeOutcome::Indeterminate => {
            // Release the slot and hand the question to a person.
            if let Some(mut t) = tx.task(&e.task).filter(|t| t.active_attempt.is_some()) {
                lifecycle::order_stop(tx, &t);
                lifecycle::lease_lost(
                    tx,
                    &mut t,
                    CloseReason::Suspended,
                    "an external action needs checking",
                );
            }
            return;
        }
    }
    finish(tx, e);
}
