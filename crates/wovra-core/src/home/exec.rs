//! Runner messages. Every execution write must match the active lease exactly.

use super::{tx::Tx, *};
use wovra_protocol::{
    MAX_BLOCK_BYTES, sha256,
    v1::{ProcessEvidence, TaskState, event},
};

pub(super) fn lease_ref(a: &Attempt) -> v1::LeaseRef {
    v1::LeaseRef { task: a.task.clone(), attempt: a.id.clone(), epoch: a.epoch, fence: a.fence }
}

pub(super) fn lease_offer(tx: &Tx<'_>, t: &Task, a: &Attempt, ttl_ms: u64) -> v1::Lease {
    v1::Lease {
        r#ref: Some(lease_ref(a)),
        home_id: tx.ws().home_id.clone(),
        runner: a.runner.clone(),
        ttl_ms,
        session: t.session.clone(),
        input: t.input.clone(),
        base: t.base.clone(),
        first_input: inputs::first(tx, t),
        checkpoint: t.checkpoint.clone(),
    }
}

pub(super) fn delivery(a: &Attempt, i: &InputItem) -> v1::InputDelivery {
    v1::InputDelivery { r#ref: Some(lease_ref(a)), input_no: i.no, text: i.text.clone() }
}

/// The attempt named by `r`, if this device ran it and every field matches.
pub(super) fn known_attempt(tx: &Tx<'_>, d: &Device, r: &v1::LeaseRef) -> Option<Attempt> {
    tx.attempt(&r.attempt)
        .filter(|a| a.runner == d.id && a.task == r.task && a.epoch == r.epoch && a.fence == r.fence)
}

pub(super) fn active(tx: &Tx<'_>, d: &Device, r: &v1::LeaseRef) -> Result<(Task, Attempt), Reject> {
    let stale = || Reject::new(ErrorCode::StaleLease, "lease is not active");
    let a = known_attempt(tx, d, r).ok_or_else(stale)?;
    let t = tx.task(&a.task).ok_or_else(stale)?;
    let current = tx.active_mode()
        && a.phase != Phase::Closed
        && t.active_attempt.as_ref() == Some(&a.id)
        && a.epoch == tx.ws().epoch
        && a.fence == t.fence
        && tx.now.mono_ms < a.expires_at;
    if current { Ok((t, a)) } else { Err(stale()) }
}

pub(super) fn runner_message(tx: &mut Tx<'_>, d: &Device, body: &Body) {
    let attempt = |r: &Option<v1::LeaseRef>| r.as_ref().map(|r| r.attempt.clone()).unwrap_or_default();
    let (res, ref_id) = match body {
        Body::Heartbeat(m) => (heartbeat(tx, d, m), String::new()),
        Body::Claimed(m) => (phase(tx, d, &m.r#ref, m.echo, v1::LeasePhase::Claimed), attempt(&m.r#ref)),
        Body::Started(m) => (phase(tx, d, &m.r#ref, m.echo, v1::LeasePhase::Started), attempt(&m.r#ref)),
        Body::Renew(m) => (phase(tx, d, &m.r#ref, m.echo, v1::LeasePhase::Renewed), attempt(&m.r#ref)),
        Body::Chunk(m) => (chunk(tx, d, m), attempt(&m.r#ref)),
        Body::Wait(m) => (wait(tx, d, m), attempt(&m.r#ref)),
        Body::Complete(m) => (complete(tx, d, m), attempt(&m.r#ref)),
        Body::AttemptReport(m) => (report(tx, d, m), attempt(&m.r#ref)),
        Body::InputRead(m) => (input_read(tx, d, m), attempt(&m.r#ref)),
        Body::EffectRequest(m) => {
            let r = need(&m.r#ref).and_then(|r| active(tx, d, r));
            (r.and_then(|(t, a)| effects::request(tx, t, a, m)), attempt(&m.r#ref))
        }
        Body::EffectRequestV2(m) => {
            let r = need(&m.r#ref).and_then(|r| active(tx, d, r));
            (r.and_then(|(t, a)| effects_v2::request(tx, t, a, m)), attempt(&m.r#ref))
        }
        Body::LeadOutcomeReport(m) => {
            (lead::outcome(tx, d, m), attempt(&m.binding.as_ref().and_then(|b| b.r#ref.clone())))
        }
        _ => unreachable!("filtered by the caller"),
    };
    if let Err(r) = res {
        tx.reply(&d.id, Body::Error(r.into_error(&ref_id)));
    }
}

fn need(r: &Option<v1::LeaseRef>) -> Result<&v1::LeaseRef, Reject> {
    r.as_ref().ok_or_else(|| Reject::new(ErrorCode::InvalidMessage, "missing lease reference"))
}

fn heartbeat(tx: &mut Tx<'_>, d: &Device, m: &v1::Heartbeat) -> Result<(), Reject> {
    let l = Liveness {
        at_mono_ms: tx.now.mono_ms,
        capabilities: m.capabilities.iter().cloned().collect(),
        slots: m.slots,
    };
    let capabilities = l.capabilities.clone();
    tx.log(Change::Liveness(d.id.clone(), Some(l.clone())));
    tx.fresh = Some((d.id.clone(), l));
    // Redeliver what this runner may have missed.
    for t in tx.live_tasks() {
        let Some(a) = t.active_attempt.as_ref().and_then(|a| tx.attempt(a)) else { continue };
        if a.runner != d.id || !tx.active_mode() || tx.now.mono_ms >= a.expires_at {
            continue;
        }
        if a.phase == Phase::Leased {
            // It may be back with less than it had. Unclaimed, the lease just runs out.
            if !tx.base.may_run(&t, &capabilities) {
                continue;
            }
            let ttl = a.expires_at - tx.now.mono_ms;
            let offer = Body::Lease(lease_offer(tx, &t, &a, ttl));
            tx.reply(&d.id, offer);
        } else if t.cancel_requested || t.pause_requested {
            lifecycle::order_stop(tx, &t);
        }
    }
    lifecycle::dispatch(tx);
    Ok(())
}

/// R4 P1 #10: If this live attempt's command has reached/passed its hard duration deadline or has
/// an unknown post-restart deadline, emit `StopOrder` and refuse.
pub(super) fn check_command_deadline(tx: &mut Tx<'_>, d: &Device, r: &v1::LeaseRef) -> Result<(), Reject> {
    let Some(a) = known_attempt(tx, d, r) else { return Ok(()) };
    let Some(t) = tx.task(&a.task) else { return Ok(()) };
    let live = tx.active_mode()
        && a.phase != Phase::Closed
        && t.active_attempt.as_ref() == Some(&a.id)
        && a.epoch == tx.ws().epoch
        && a.fence == t.fence;
    if !live {
        return Ok(());
    }
    match graph::duration_for_task(tx, &t.id) {
        CommandDurationStatus::Expired => {
            lifecycle::order_stop(tx, &t);
            Err(Reject::new(ErrorCode::BudgetExceeded, "command duration limit exceeded"))
        }
        CommandDurationStatus::UnknownAfterRestartPaused => {
            lifecycle::order_stop(tx, &t);
            Err(Reject::new(
                ErrorCode::ResultUnknown,
                "command deadline unknown after restart; paused pending reconciliation",
            ))
        }
        CommandDurationStatus::Uncapped | CommandDurationStatus::Remaining(_) => Ok(()),
    }
}

fn phase(
    tx: &mut Tx<'_>,
    d: &Device,
    r: &Option<v1::LeaseRef>,
    echo: u64,
    kind: v1::LeasePhase,
) -> Result<(), Reject> {
    let r = need(r)?;
    check_command_deadline(tx, d, r)?;
    let (mut t, mut a) = active(tx, d, r)?;
    let ttl = tx.ws().limits.lease_ttl_ms;
    let extend = match (kind, a.phase) {
        (v1::LeasePhase::Claimed, Phase::Leased) => {
            a.phase = Phase::Claimed;
            true
        }
        (v1::LeasePhase::Started, Phase::Claimed) => {
            a.phase = Phase::Started;
            a.started = true;
            true
        }
        (v1::LeasePhase::Renewed, Phase::Claimed | Phase::Started) => true,
        // Duplicates are answered with what is left, never extended.
        (v1::LeasePhase::Claimed, _) | (v1::LeasePhase::Started, Phase::Started) => false,
        _ => return Err(Reject::new(ErrorCode::StaleLease, "lease was not claimed")),
    };
    if extend {
        // R4 P1 #10: Hard command duration cap on Claimed/Started/Renewed!
        let eff_ttl = match graph::duration_for_task(tx, &t.id) {
            CommandDurationStatus::Expired => {
                lifecycle::order_stop(tx, &t);
                return Err(Reject::new(ErrorCode::BudgetExceeded, "command duration limit exceeded"));
            }
            CommandDurationStatus::UnknownAfterRestartPaused => {
                lifecycle::order_stop(tx, &t);
                return Err(Reject::new(
                    ErrorCode::ResultUnknown,
                    "command deadline unknown after restart; paused pending reconciliation",
                ));
            }
            CommandDurationStatus::Remaining(rem) => ttl.min(rem),
            CommandDurationStatus::Uncapped => ttl,
        };
        a.expires_at = tx.now.mono_ms + eff_ttl;
    }
    let left = a.expires_at - tx.now.mono_ms;
    tx.put_attempt(a.clone());
    tx.reply(
        &d.id,
        Body::LeaseAck(v1::LeaseAck { r#ref: Some(lease_ref(&a)), phase: kind as i32, ttl_ms: left, echo }),
    );
    let next = match (a.phase, t.state) {
        (Phase::Claimed, TaskState::Leased) => Some(TaskState::Claimed),
        (Phase::Started, TaskState::Claimed) => Some(TaskState::Running),
        _ => None,
    };
    if let Some(s) = next {
        tx.transition(&mut t, s, "", &a.id);
    }
    if t.cancel_requested || t.pause_requested {
        lifecycle::order_stop(tx, &t);
    } else if a.phase == Phase::Started {
        inputs::deliver(tx, &t, &a);
    }
    Ok(())
}

pub(super) fn ack_chunks(tx: &mut Tx<'_>, a: &Attempt) {
    let ack = v1::ChunkAck { attempt: a.id.clone(), through: a.through_chunk };
    tx.reply(&a.runner, Body::ChunkAck(ack));
}

fn chunk(tx: &mut Tx<'_>, d: &Device, m: &v1::Chunk) -> Result<(), Reject> {
    let (t, mut a) = active(tx, d, need(&m.r#ref)?)?;
    let invalid = |msg| Reject::new(ErrorCode::InvalidMessage, msg);
    // Identity of the chunk's content, independent of the lease reference.
    let digest = {
        let bare = v1::Chunk { r#ref: None, ..m.clone() };
        sha256(&prost_bytes(&bare))
    };
    if m.chunk_no <= a.through_chunk {
        if tx.base.chunks.get(&(a.id.clone(), m.chunk_no)) != Some(&digest) {
            return Err(Reject::new(ErrorCode::IdReused, "chunk number has different content"));
        }
        ack_chunks(tx, &a);
        return Ok(());
    }
    // Out of order, or before Started was recorded: tell the runner where we are.
    if a.phase != Phase::Started || m.chunk_no != a.through_chunk + 1 {
        ack_chunks(tx, &a);
        return Ok(());
    }

    let feed = Feed::session(&t.session);
    let mut b = match tx.block(&m.block_id) {
        Some(b) if b.attempt.as_ref() != Some(&a.id) => {
            return Err(Reject::new(ErrorCode::IdReused, "block belongs to another writer"));
        }
        Some(b) if b.deleted => {
            // Deleted while streaming: accept and drop, so the worker can go on.
            a.through_chunk = m.chunk_no;
            tx.log(Change::Chunk { attempt: a.id.clone(), no: m.chunk_no, digest });
            tx.put_attempt(a.clone());
            ack_chunks(tx, &a);
            return Ok(());
        }
        Some(b) if b.sealed => return Err(invalid("block is sealed")),
        Some(b) => b,
        None => BlockMeta {
            id: m.block_id.clone(),
            session: t.session.clone(),
            ord: tx.next_ord(&feed),
            rev: 0,
            author: v1::Author::Agent,
            attempt: Some(a.id.clone()),
            len: 0,
            sealed: false,
            deleted: false,
        },
    };
    if m.base_offset != b.len {
        return Err(invalid("chunk does not continue the block"));
    }
    if b.len + m.text.len() as u64 > MAX_BLOCK_BYTES as u64 {
        return Err(invalid("block exceeds the display limit; start a new block"));
    }
    if let Some(seal) = &m.seal {
        let mut full = tx.base.open_text.get(&b.id).cloned().unwrap_or_default();
        full.push_str(&m.text);
        if seal.total_len != full.len() as u64 || seal.sha256 != sha256(full.as_bytes()) {
            return Err(invalid("block digest mismatch"));
        }
    }
    if !m.text.is_empty() || b.rev == 0 {
        b.rev += 1;
        tx.log(Change::BlockText { block: b.id.clone(), base: b.len, text: m.text.clone() });
        tx.emit(
            &feed,
            &a.id,
            event::Kind::BlockAppended(v1::BlockAppended {
                block_id: b.id.clone(),
                ord: b.ord,
                rev: b.rev,
                base_offset: b.len,
                text: m.text.clone(),
                author: b.author as i32,
            }),
        );
        b.len += m.text.len() as u64;
    }
    if let Some(seal) = &m.seal {
        b.rev += 1;
        b.sealed = true;
        tx.emit(
            &feed,
            &a.id,
            event::Kind::BlockSealed(v1::BlockSealed {
                block_id: b.id.clone(),
                ord: b.ord,
                rev: b.rev,
                total_len: seal.total_len,
                sha256: seal.sha256.clone(),
            }),
        );
    }
    tx.put_block(b);
    a.through_chunk = m.chunk_no;
    tx.log(Change::Chunk { attempt: a.id.clone(), no: m.chunk_no, digest });
    tx.put_attempt(a.clone());
    ack_chunks(tx, &a);
    Ok(())
}

fn prost_bytes(c: &v1::Chunk) -> Vec<u8> {
    let env = v1::Envelope { body: Some(Body::Chunk(c.clone())), ..Default::default() };
    wovra_protocol::raw_bytes(&env)
}

/// Seals are per block, so an attempt may only end when none is left open.
pub(super) fn has_open_block(tx: &Tx<'_>, attempt: &str) -> bool {
    tx.base
        .open_text
        .keys()
        .any(|b| tx.block(b).is_some_and(|b| b.attempt.as_deref() == Some(attempt) && !b.sealed))
}

fn wait(tx: &mut Tx<'_>, d: &Device, m: &v1::Wait) -> Result<(), Reject> {
    let r = need(&m.r#ref)?;
    let ended = |a: &Attempt| {
        // The checkpoint is kept. The process still has to be reported gone.
        Body::CompleteAck(v1::CompleteAck { attempt: a.id.clone(), accepted: true, through: a.through_chunk })
    };
    let (mut t, a) = match active(tx, d, r) {
        Ok(x) => x,
        Err(e) => {
            let a = known_attempt(tx, d, r).filter(|a| a.closed == Some(CloseReason::Waited)).ok_or(e)?;
            tx.reply(&d.id, ended(&a)); // the earlier ack was lost
            return Ok(());
        }
    };
    if m.last_chunk != a.through_chunk || a.phase != Phase::Started {
        ack_chunks(tx, &a);
        return Ok(());
    }
    tx.close_attempt(&mut t, CloseReason::Waited);
    t.checkpoint = m.checkpoint.clone();
    tx.reply(&d.id, ended(&a));
    if t.cancel_requested {
        lifecycle::finish_cancel(tx, &mut t, &a.id);
    } else if t.pause_requested {
        t.pause_requested = false;
        tx.transition(&mut t, TaskState::Paused, "paused", &a.id);
    } else if inputs::undecided(tx, &t) {
        tx.transition(&mut t, TaskState::Reconciling, WaitReason::InputUnsettled.text(), &a.id);
    } else if inputs::waiting(tx, &t) {
        lifecycle::requeue(tx, &mut t, "input already available", &a.id);
    } else {
        tx.transition(&mut t, TaskState::WaitingInput, "waiting for your input", &a.id);
    }
    lifecycle::dispatch(tx);
    Ok(())
}

fn complete(tx: &mut Tx<'_>, d: &Device, m: &v1::Complete) -> Result<(), Reject> {
    let r = need(&m.r#ref)?;
    let ack = |a: &Attempt, accepted| {
        Body::CompleteAck(v1::CompleteAck { attempt: a.id.clone(), accepted, through: a.through_chunk })
    };
    let (mut t, a) = match active(tx, d, r) {
        Ok(x) => x,
        Err(e) => {
            if let Some(a) = known_attempt(tx, d, r) {
                if a.closed == Some(CloseReason::Completed) && a.manifest == m.manifest {
                    tx.reply(&d.id, ack(&a, true)); // the earlier ack was lost
                    return Ok(());
                }
                tx.log(Change::Quarantine { attempt: a.id.clone(), manifest: m.manifest.clone() });
            }
            return Err(e);
        }
    };
    if a.phase != Phase::Started || m.last_chunk != a.through_chunk || has_open_block(tx, &a.id) {
        tx.reply(&d.id, ack(&a, false));
        return Ok(());
    }
    if tx.has_unresolved_effects(&t.id) {
        return Err(Reject::new(ErrorCode::ResultUnknown, "an external action is unresolved"));
    }
    let ext = tx.u().tasks.get(&t.id).cloned();
    // R4 P0 #6: Reject mismatched Complete against a pre-bound `(attempt, manifest)` BEFORE
    // closing the attempt, and NEVER synthesize `expected_result_commit` from `Complete.manifest`!
    if let Some(x) = &ext {
        if m.manifest.is_empty() {
            return Err(Reject::new(ErrorCode::InvalidMessage, "missing artifact manifest"));
        }
        if x.bound_attempt == a.id && !x.bound_manifest.is_empty() && x.bound_manifest != m.manifest {
            return Err(Reject::new(
                ErrorCode::VersionConflict,
                "Complete.manifest does not match bound task manifest",
            ));
        }
    }
    // Decided by the ledger as it was before the attempt ended, in the transaction that ends it.
    let undecided = inputs::undecided(tx, &t);
    // Close unified attempt budget BEFORE `close_attempt` (so an Open share settles with
    // `m.cost_units`, while an already-locked `CostUnknown` or overrun stays locked!).
    if ext.is_some() {
        let _ = tx.budget(|b| b.close(&a.id, Some(m.cost_units)));
    } else {
        tx.edit_ws(|w| w.budget_spent += m.cost_units);
    }
    let mut a = tx.close_attempt(&mut t, CloseReason::Completed).unwrap_or(a);
    if !undecided {
        a.manifest = m.manifest.clone();
        tx.put_attempt(a.clone());
    }
    if undecided {
        // The result may or may not include an input. Not accepted, only kept as a candidate.
        tx.log(Change::Quarantine { attempt: a.id.clone(), manifest: m.manifest.clone() });
        let why = WaitReason::InputUnsettled.text();
        tx.transition(&mut t, TaskState::Reconciling, why, &a.id);
        tx.reply(&d.id, Body::Error(Reject::new(ErrorCode::ResultUnknown, why).into_error(&a.id)));
        lifecycle::dispatch(tx);
        return Ok(());
    }
    tx.reply(&d.id, ack(&a, true));
    if t.cancel_requested {
        // Cancellation committed first; keep the output only as a candidate.
        tx.log(Change::Quarantine { attempt: a.id.clone(), manifest: m.manifest.clone() });
        lifecycle::finish_cancel(tx, &mut t, &a.id);
    } else if ext.as_ref().is_some_and(lead::is_lead) {
        t.pause_requested = false;
        tx.transition(&mut t, TaskState::Failed, "the lead ended without an outcome", &a.id);
    } else if inputs::waiting(tx, &t) {
        // An input this turn did not take starts the next one. This result is not the last word.
        tx.log(Change::Quarantine { attempt: a.id.clone(), manifest: m.manifest.clone() });
        if t.pause_requested {
            t.pause_requested = false;
            tx.transition(&mut t, TaskState::Paused, "paused", &a.id);
        } else if inputs::ignored(tx, &t) {
            tx.transition(&mut t, TaskState::Reconciling, "an input was not taken by two turns", &a.id);
        } else {
            lifecycle::requeue(tx, &mut t, "an input arrived before the end", &a.id);
        }
    } else {
        t.pause_requested = false;
        t.manifest = m.manifest.clone();
        // R4 P0 #6: NEVER synthesize `expected_result_commit` from `Complete.manifest`!
        // `NodeVerify` stays Queued (deferred) until `Input::BindTaskManifest` binds the validated
        // `(task, attempt, manifest, expected_result_commit)` immutably.
        tx.transition(&mut t, TaskState::Verifying, "checking the result", &a.id);
        if ext.is_some() {
            jobs::queue_verify(tx, &t, &a);
        } else {
            tx.act(Action::Verify { task: t.id.clone(), rev: t.rev, manifest: t.manifest.clone() });
        }
    }
    lifecycle::dispatch(tx);
    Ok(())
}

fn report(tx: &mut Tx<'_>, d: &Device, m: &v1::AttemptReport) -> Result<(), Reject> {
    let r = need(&m.r#ref)?;
    let mut a = known_attempt(tx, d, r).ok_or_else(|| Reject::new(ErrorCode::NotFound, "unknown attempt"))?;
    let evidence = match ProcessEvidence::try_from(m.evidence).unwrap_or_default() {
        // It told us itself that it had launched.
        ProcessEvidence::NeverStarted if a.started => ProcessEvidence::Indeterminate,
        e => e,
    };
    tx.reply(&d.id, Body::ReportAck(v1::ReportAck { attempt: a.id.clone() }));
    // Evidence is about a process, not a lease, so it is welcome at any age.
    lifecycle::record_evidence(tx, &mut a, evidence);
    let Some(mut t) = tx.task(&a.task) else { return Ok(()) };
    if t.active_attempt.as_ref() == Some(&a.id) {
        lifecycle::lease_lost(tx, &mut t, CloseReason::Reported, "the runner stopped");
    } else if evidence == ProcessEvidence::Indeterminate
        && t.unproven.contains(&a.id)
        && t.state == TaskState::Queued
    {
        tx.transition(
            &mut t,
            TaskState::Reconciling,
            "runner could not prove the previous process stopped",
            &a.id,
        );
    } else {
        lifecycle::settle(tx, &t.id, &a.id);
    }
    lifecycle::dispatch(tx);
    Ok(())
}

fn input_read(tx: &mut Tx<'_>, d: &Device, m: &v1::InputRead) -> Result<(), Reject> {
    let (mut t, a) = active(tx, d, need(&m.r#ref)?)?;
    inputs::read_through(tx, &mut t, &a, m.through);
    Ok(())
}
