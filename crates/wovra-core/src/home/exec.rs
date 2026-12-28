//! Runner messages. Every execution write must match the active lease exactly.

use super::{tx::Tx, *};
use wovra_protocol::{
    MAX_BLOCK_BYTES, sha256,
    v1::{ProcessEvidence, TaskState, event},
};

pub(super) fn lease_ref(a: &Attempt) -> v1::LeaseRef {
    v1::LeaseRef { task: a.task.clone(), attempt: a.id.clone(), epoch: a.epoch, fence: a.fence }
}

pub(super) fn lease_offer(w: &Workspace, t: &Task, a: &Attempt, ttl_ms: u64) -> v1::Lease {
    v1::Lease {
        r#ref: Some(lease_ref(a)),
        home_id: w.home_id.clone(),
        runner: a.runner.clone(),
        ttl_ms,
        session: t.session.clone(),
        input: t.input.clone(),
        base: t.base.clone(),
        first_input: t.inputs_read + 1,
        checkpoint: t.checkpoint.clone(),
    }
}

pub(super) fn delivery(a: &Attempt, i: &InputItem) -> v1::InputDelivery {
    v1::InputDelivery { r#ref: Some(lease_ref(a)), input_no: i.no, text: i.text.clone() }
}

fn deliver_inputs(tx: &mut Tx<'_>, t: &Task, a: &Attempt) {
    let items: Vec<_> = tx
        .base
        .inputs
        .range((t.id.clone(), t.inputs_read + 1)..=(t.id.clone(), u64::MAX))
        .map(|(_, i)| Body::InputDelivery(delivery(a, i)))
        .collect();
    items.into_iter().for_each(|b| tx.reply(&a.runner, b));
}

/// The attempt named by `r`, if this device ran it and every field matches.
fn known_attempt(tx: &Tx<'_>, d: &Device, r: &v1::LeaseRef) -> Option<Attempt> {
    tx.attempt(&r.attempt)
        .filter(|a| a.runner == d.id && a.task == r.task && a.epoch == r.epoch && a.fence == r.fence)
}

fn active(tx: &Tx<'_>, d: &Device, r: &v1::LeaseRef) -> Result<(Task, Attempt), Reject> {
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
    let w = tx.ws().clone();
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
            tx.reply(&d.id, Body::Lease(lease_offer(&w, &t, &a, ttl)));
        } else if t.cancel_requested || t.pause_requested {
            lifecycle::order_stop(tx, &t);
        }
    }
    lifecycle::dispatch(tx);
    Ok(())
}

fn phase(
    tx: &mut Tx<'_>,
    d: &Device,
    r: &Option<v1::LeaseRef>,
    echo: u64,
    kind: v1::LeasePhase,
) -> Result<(), Reject> {
    let (mut t, mut a) = active(tx, d, need(r)?)?;
    let ttl = tx.ws().limits.lease_ttl_ms;
    let extend = match (kind, a.phase) {
        (v1::LeasePhase::Claimed, Phase::Leased) => {
            a.phase = Phase::Claimed;
            true
        }
        (v1::LeasePhase::Started, Phase::Claimed) => {
            a.phase = Phase::Started;
            true
        }
        (v1::LeasePhase::Renewed, Phase::Claimed | Phase::Started) => true,
        // Duplicates are answered with what is left, never extended.
        (v1::LeasePhase::Claimed, _) | (v1::LeasePhase::Started, Phase::Started) => false,
        _ => return Err(Reject::new(ErrorCode::StaleLease, "lease was not claimed")),
    };
    if extend {
        a.expires_at = tx.now.mono_ms + ttl;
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
        deliver_inputs(tx, &t, &a);
    }
    Ok(())
}

fn ack_chunks(tx: &mut Tx<'_>, a: &Attempt) {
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
fn has_open_block(tx: &Tx<'_>, attempt: &str) -> bool {
    tx.base
        .open_text
        .keys()
        .any(|b| tx.block(b).is_some_and(|b| b.attempt.as_deref() == Some(attempt) && !b.sealed))
}

fn wait(tx: &mut Tx<'_>, d: &Device, m: &v1::Wait) -> Result<(), Reject> {
    let (mut t, a) = active(tx, d, need(&m.r#ref)?)?;
    if m.last_chunk != a.through_chunk || a.phase != Phase::Started {
        ack_chunks(tx, &a);
        return Ok(());
    }
    tx.close_attempt(&mut t, CloseReason::Waited);
    t.checkpoint = m.checkpoint.clone();
    tx.reply(&d.id, Body::ReportAck(v1::ReportAck { attempt: a.id.clone() }));
    if t.cancel_requested {
        lifecycle::finish_cancel(tx, &mut t, &a.id);
    } else if t.pause_requested {
        t.pause_requested = false;
        tx.transition(&mut t, TaskState::Paused, "paused", &a.id);
    } else if t.next_input > t.inputs_read + 1 {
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
    let mut a = tx.close_attempt(&mut t, CloseReason::Completed).unwrap_or(a);
    a.manifest = m.manifest.clone();
    tx.reply(&d.id, ack(&a, true));
    tx.put_attempt(a.clone());
    tx.edit_ws(|w| w.budget_spent += m.cost_units);
    if t.cancel_requested {
        // Cancellation committed first; keep the output only as a candidate.
        tx.log(Change::Quarantine { attempt: a.id.clone(), manifest: m.manifest.clone() });
        lifecycle::finish_cancel(tx, &mut t, &a.id);
    } else {
        t.pause_requested = false;
        t.manifest = m.manifest.clone();
        tx.transition(&mut t, TaskState::Verifying, "checking the result", &a.id);
        tx.act(Action::Verify { task: t.id.clone(), rev: t.rev, manifest: t.manifest.clone() });
    }
    lifecycle::dispatch(tx);
    Ok(())
}

fn report(tx: &mut Tx<'_>, d: &Device, m: &v1::AttemptReport) -> Result<(), Reject> {
    let r = need(&m.r#ref)?;
    let mut a = known_attempt(tx, d, r).ok_or_else(|| Reject::new(ErrorCode::NotFound, "unknown attempt"))?;
    let evidence = ProcessEvidence::try_from(m.evidence).unwrap_or_default();
    tx.reply(&d.id, Body::ReportAck(v1::ReportAck { attempt: a.id.clone() }));
    // Evidence is about a process, not a lease, so it is welcome at any age.
    lifecycle::record_evidence(tx, &mut a, evidence);
    let Some(mut t) = tx.task(&a.task) else { return Ok(()) };
    if t.active_attempt.as_ref() == Some(&a.id) {
        lifecycle::lease_lost(tx, &mut t, CloseReason::Reported, "the runner stopped");
    } else {
        lifecycle::settle(tx, &t.id, &a.id);
    }
    lifecycle::dispatch(tx);
    Ok(())
}

fn input_read(tx: &mut Tx<'_>, d: &Device, m: &v1::InputRead) -> Result<(), Reject> {
    let (mut t, a) = active(tx, d, need(&m.r#ref)?)?;
    let through = m.through.min(t.next_input - 1);
    for no in t.inputs_read + 1..=through {
        let command_id =
            tx.base.inputs.get(&(t.id.clone(), no)).map(|i| i.command_id.clone()).unwrap_or_default();
        tx.emit(
            &Feed::session(&t.session),
            &a.id,
            event::Kind::InputProgress(v1::InputProgress {
                task: t.id.clone(),
                input_no: no,
                read: true,
                command_id,
            }),
        );
    }
    if through > t.inputs_read {
        t.inputs_read = through;
        tx.put_task(&t);
    }
    Ok(())
}
