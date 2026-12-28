//! Client commands: exactly-once by receipt, optimistic by task revision.

use super::{tx::Tx, *};
use wovra_protocol::{
    ProtocolError, command_feature, sha256, thaw_command,
    v1::{EffectState, ProcessEvidence, TaskState, Verdict, command::Kind, event, query_result},
};

type Res = Result<Outcome, Reject>;

fn accepted(t: &Task, block_id: String) -> Res {
    Ok(Outcome::Accepted { task: t.id.clone(), rev: t.rev, state: t.state, block_id })
}
fn admin_ok() -> Res {
    Ok(Outcome::Accepted {
        task: String::new(),
        rev: 0,
        state: TaskState::Unspecified,
        block_id: String::new(),
    })
}

fn outcome_body(command_id: &str, outcome: &Outcome, replayed: bool) -> Body {
    match outcome {
        Outcome::Accepted { task, rev, state, block_id } => Body::Accepted(v1::Accepted {
            command_id: command_id.to_owned(),
            task: task.clone(),
            rev: *rev,
            state: *state as i32,
            block_id: block_id.clone(),
            replayed,
        }),
        Outcome::Rejected(r) => Body::Error(r.clone().into_error(command_id)),
    }
}

fn may_see(d: &Device, r: &Receipt) -> bool {
    r.session.as_ref().is_none_or(|s| d.access.covers(s))
}

pub(super) fn query(s: &HomeState, d: &Device, command_id: &str) -> query_result::Outcome {
    match s.receipts.get(&(d.id.clone(), command_id.to_owned())) {
        None => query_result::Outcome::Unknown(true),
        Some(r) if !may_see(d, r) => query_result::Outcome::Rejected(
            Reject::new(ErrorCode::Revoked, "session is not authorised").into_error(command_id),
        ),
        Some(r) => match outcome_body(command_id, &r.outcome, true) {
            Body::Accepted(a) => query_result::Outcome::Accepted(a),
            Body::Error(e) => query_result::Outcome::Rejected(e),
            _ => unreachable!(),
        },
    }
}

pub(super) fn command<'a>(
    s: &'a HomeState,
    mut tx: Tx<'a>,
    d: &Device,
    frame: &v1::CommandFrame,
) -> Decision {
    let id = &frame.command_id;
    // Refusals below this line until `execute` leave no receipt: they say
    // nothing about the command itself and may legitimately change later.
    let refuse = |code, msg: String| {
        let mut tx = Tx::new(s, Now::default());
        tx.reply(&d.id, Body::Error(Reject::new(code, msg).into_error(id)));
        tx.finish()
    };
    // P0 #1: Gate ALL command handling, receipt lookups, digest comparisons, and replays behind
    // `HomeMode::Active`. During restore/sealed modes no ordinary client command or receipt replay
    // is served — only instance-bound local restore operations are permitted.
    if !tx.active_mode() {
        if matches!(thaw_command(&frame.payload), Ok(Kind::ConfirmIsolation(_))) {
            return refuse(
                ErrorCode::Unsupported,
                "legacy ConfirmIsolation is unsupported; use 3-phase restore (RecordIsolationProof -> ReconcileRestoredState -> ActivateRestoredHome)".into(),
            );
        }
        return refuse(ErrorCode::HomeReadOnly, "this Home may not accept work".into());
    }
    let digest = sha256(&frame.payload);
    if let Some(r) = s.receipts.get(&(d.id.clone(), id.clone())) {
        let body = if r.digest != digest {
            Body::Error(
                Reject::new(ErrorCode::IdReused, "command id was used for different content").into_error(id),
            )
        } else if !may_see(d, r) {
            Body::Error(Reject::new(ErrorCode::Revoked, "session is not authorised").into_error(id))
        } else {
            outcome_body(id, &r.outcome, true)
        };
        tx.reply(&d.id, body);
        return tx.finish();
    }
    let kind = match thaw_command(&frame.payload) {
        Ok(k) => k,
        Err(e @ ProtocolError::NotCanonical) => return refuse(ErrorCode::Unsupported, e.to_string()),
        Err(e) => return refuse(ErrorCode::InvalidMessage, e.to_string()),
    };
    // ADR-002 §3.3 #2: Legacy one-step ConfirmIsolation is permanently disabled; recovery MUST
    // go through the 3 independent restore_instance_id-bound local operations
    // (RecordIsolationProof -> ReconcileRestoredState -> ActivateRestoredHome).
    if matches!(kind, Kind::ConfirmIsolation(_)) {
        return refuse(
            ErrorCode::Unsupported,
            "legacy ConfirmIsolation is unsupported; use 3-phase restore (RecordIsolationProof -> ReconcileRestoredState -> ActivateRestoredHome)".into(),
        );
    }
    // Known on the wire, but nothing here executes them yet. No receipt is kept, so the same
    // command can still succeed once this Home was updated.
    let executes = s.unified_enabled
        && matches!(
            kind,
            Kind::CreateGraph(_)
                | Kind::DecideGraphPlan(_)
                | Kind::CancelGraph(_)
                | Kind::TriggerReplan(_)
                | Kind::DecideV2(_)
                | Kind::ResolveGraphConflict(_)
                | Kind::ResolveEffectV2(_)
        );
    if let Some(feature) = command_feature(&kind).filter(|_| !executes) {
        return refuse(ErrorCode::Unsupported, format!("this Home does not execute {feature} commands"));
    }
    let role = match kind {
        Kind::Decide(_)
        | Kind::ResolveTask(_)
        | Kind::ResolveEffect(_)
        | Kind::DecideGraphPlan(_)
        | Kind::DecideV2(_)
        | Kind::ResolveGraphConflict(_)
        | Kind::ResolveEffectV2(_) => Role::Approve,
        Kind::RevokeDevice(_) | Kind::SetSessionAccess(_) | Kind::ConfirmIsolation(_) => Role::Manage,
        _ => Role::Submit,
    };
    let session = session_of(&tx, &kind);
    if !d.roles.contains(&role) || session.as_ref().is_some_and(|x| !d.access.covers(x)) {
        return refuse(ErrorCode::PermissionDenied, "not permitted for this device".into());
    }

    let outcome = match execute(&mut tx, d, id, &kind) {
        Ok(o) => o,
        Err(r) => {
            // Discard partial work but remember the refusal: a retry of the same
            // command must not succeed later behind the user's back.
            tx = Tx::new(s, tx.now);
            Outcome::Rejected(r)
        }
    };
    tx.log(Change::Receipt(Receipt {
        device: d.id.clone(),
        command_id: id.clone(),
        digest,
        session,
        outcome: outcome.clone(),
    }));
    tx.reply(&d.id, outcome_body(id, &outcome, false));
    tx.finish()
}

/// Processes a `Submit` whose frozen `input`, `base`, and `needs` were materialized by Home
/// BEFORE core dispatch while recording the client's exact `original_digest` on the receipt (P0-4).
pub(super) fn command_enriched<'a>(
    s: &'a HomeState,
    mut tx: Tx<'a>,
    d: &Device,
    id: &str,
    digest: Digest32,
    submit: &v1::Submit,
) -> Decision {
    let refuse = |code, msg: String| {
        let mut tx = Tx::new(s, Now::default());
        tx.reply(&d.id, Body::Error(Reject::new(code, msg).into_error(id)));
        tx.finish()
    };
    // P0 #1: Refuse BEFORE any receipt lookup or replay whenever Home mode is not Active.
    if !tx.active_mode() {
        return refuse(ErrorCode::HomeReadOnly, "this Home may not accept work".into());
    }
    if let Some(r) = s.receipts.get(&(d.id.clone(), id.to_owned())) {
        let body = if r.digest != digest {
            Body::Error(
                Reject::new(ErrorCode::IdReused, "command id was used for different content").into_error(id),
            )
        } else if !may_see(d, r) {
            Body::Error(Reject::new(ErrorCode::Revoked, "session is not authorised").into_error(id))
        } else {
            outcome_body(id, &r.outcome, true)
        };
        tx.reply(&d.id, body);
        return tx.finish();
    }
    let kind = Kind::Submit(submit.clone());
    let session = Some(submit.session.clone());
    if !d.roles.contains(&Role::Submit) || !d.access.covers(&submit.session) {
        return refuse(ErrorCode::PermissionDenied, "not permitted for this device".into());
    }
    let outcome = match execute(&mut tx, d, id, &kind) {
        Ok(o) => o,
        Err(r) => {
            tx = Tx::new(s, tx.now);
            Outcome::Rejected(r)
        }
    };
    tx.log(Change::Receipt(Receipt {
        device: d.id.clone(),
        command_id: id.to_owned(),
        digest,
        session,
        outcome: outcome.clone(),
    }));
    tx.reply(&d.id, outcome_body(id, &outcome, false));
    tx.finish()
}

fn session_of(tx: &Tx<'_>, kind: &Kind) -> Option<String> {
    let of_task = |t: &str| tx.task(t).map(|t| t.session);
    let of_graph = |g: &str| tx.u().graphs.get(g).map(|g| g.session.clone());
    let of_effect = |e: &str| tx.u().effects.get(e).map(|e| e.session.clone());
    match kind {
        Kind::Submit(m) => Some(m.session.clone()),
        Kind::DeleteBlock(m) => Some(m.session.clone()),
        Kind::FollowUp(m) => of_task(&m.task),
        Kind::Pause(m) => of_task(&m.task),
        Kind::Resume(m) => of_task(&m.task),
        Kind::Cancel(m) => of_task(&m.task),
        Kind::ResolveTask(m) => of_task(&m.task),
        Kind::Decide(m) => tx.approval(&m.approval).and_then(|a| of_task(&a.task)),
        Kind::ResolveEffect(m) => tx.effect(&m.action_id).and_then(|e| of_task(&e.task)),
        Kind::RevokeDevice(_) | Kind::SetSessionAccess(_) | Kind::ConfirmIsolation(_) => None,
        Kind::CreateGraph(m) => Some(m.session.clone()),
        Kind::DecideGraphPlan(m) => of_graph(&m.graph_id),
        Kind::CancelGraph(m) => of_graph(&m.graph_id),
        Kind::TriggerReplan(m) => of_graph(&m.graph_id),
        Kind::ResolveGraphConflict(m) => of_graph(&m.graph_id),
        Kind::DecideV2(m) => tx.u().approvals.get(&m.approval).and_then(|a| of_effect(&a.action_id)),
        Kind::ResolveEffectV2(m) => of_effect(&m.action_id),
        // Refused before this is asked.
        Kind::ProposeMemory(_) | Kind::DecideMemoryProposal(_) | Kind::DeleteMemory(_) => None,
    }
}

fn load(tx: &Tx<'_>, id: &str, expected_rev: u64) -> Result<Task, Reject> {
    let t = tx.task(id).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such task"))?;
    if expected_rev < t.barrier || expected_rev > t.rev {
        return Err(Reject::conflict(&t, "task changed"));
    }
    Ok(t)
}

fn execute(tx: &mut Tx<'_>, d: &Device, cmd: &str, kind: &Kind) -> Res {
    match kind {
        Kind::Submit(m) => submit(tx, d, cmd, m),
        Kind::FollowUp(m) => follow_up(tx, d, cmd, m),
        Kind::Pause(m) => {
            let mut t = load(tx, &m.task, m.expected_rev)?;
            match t.state {
                TaskState::Queued | TaskState::WaitingInput => {
                    tx.transition(&mut t, TaskState::Paused, "paused", cmd)
                }
                TaskState::Leased => {
                    tx.close_attempt(&mut t, CloseReason::Withdrawn);
                    tx.transition(&mut t, TaskState::Paused, "paused", cmd);
                }
                TaskState::Claimed | TaskState::Running => {
                    t.pause_requested = true;
                    tx.transition(&mut t, TaskState::PauseRequested, "waiting for a safe point", cmd);
                    lifecycle::order_stop(tx, &t);
                }
                _ => return Err(Reject::conflict(&t, "cannot pause in this state")),
            }
            accepted(&t, String::new())
        }
        Kind::Resume(m) => {
            let mut t = load(tx, &m.task, m.expected_rev)?;
            match t.state {
                TaskState::Paused => {
                    t.pause_requested = false;
                    lifecycle::requeue(tx, &mut t, "resumed", cmd);
                    lifecycle::dispatch(tx);
                    // The receipt reflects this command, not the dispatch after it.
                    accepted(&t, String::new())
                }
                TaskState::WaitingApproval if !effects::has_pending_approval(tx, &t.id) => {
                    effects::reissue_approvals(tx, &mut t, cmd);
                    accepted(&t, String::new())
                }
                _ => Err(Reject::conflict(&t, "nothing to resume")),
            }
        }
        Kind::Cancel(m) => cancel(tx, d, cmd, m),
        Kind::Decide(m) => decide(tx, d, cmd, m),
        Kind::DeleteBlock(m) => {
            let mut b = tx
                .block(&m.block_id)
                .filter(|b| b.session == m.session)
                .ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such block"))?;
            if b.deleted || b.rev != m.expected_rev {
                let mut r = Reject::new(ErrorCode::VersionConflict, "block changed");
                r.entity = b.id;
                r.current_rev = b.rev;
                return Err(r);
            }
            b.rev += 1;
            b.deleted = true;
            b.sealed = true;
            tx.log(Change::EraseText { block: b.id.clone() });
            let feed = Feed::session(&b.session);
            let seq = tx.emit(
                &feed,
                cmd,
                event::Kind::BlockDeleted(v1::BlockDeleted {
                    block_id: b.id.clone(),
                    ord: b.ord,
                    rev: b.rev,
                }),
            );
            tx.put_block(b);
            // Earlier events still carry the deleted text, so compact them away.
            let name = feed.to_string();
            let mut f = tx.feed(&name);
            f.trimmed = seq - 1;
            tx.put_feed(&name, f);
            tx.log(Change::TrimEvents { feed: name, through: seq - 1 });
            admin_ok()
        }
        Kind::ResolveTask(m) => resolve_task(tx, cmd, m),
        Kind::ResolveEffect(m) => {
            let mut e =
                tx.effect(&m.action_id).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such action"))?;
            if e.state != EffectState::Unknown {
                return Err(Reject::new(ErrorCode::VersionConflict, "outcome is already known"));
            }
            if m.happened {
                e.state = EffectState::Done;
                e.receipt = m.receipt.clone();
            } else {
                e.state = EffectState::Proposed;
                e.approval = None;
                e.proven_absent = false;
            }
            let task = e.task.clone();
            tx.put_effect(e);
            lifecycle::settle(tx, &task, cmd);
            admin_ok()
        }
        Kind::RevokeDevice(m) => {
            let mut target = tx
                .base
                .devices
                .get(&m.device)
                .cloned()
                .ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such device"))?;
            if !target.revoked {
                let before = target.clone();
                target.revoked = true;
                lifecycle::access_changed(tx, &before, target, cmd);
                tx.act(Action::Disconnect { device: m.device.clone() });
            }
            admin_ok()
        }
        Kind::SetSessionAccess(m) => {
            let mut target = tx
                .base
                .devices
                .get(&m.device)
                .filter(|x| !x.revoked)
                .cloned()
                .ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such device"))?;
            let before = target.clone();
            target.access =
                if m.all_sessions { Access::All } else { Access::Only(m.sessions.iter().cloned().collect()) };
            if target != before {
                lifecycle::access_changed(tx, &before, target, cmd);
            }
            admin_ok()
        }
        Kind::ConfirmIsolation(_) => Err(Reject::new(
            ErrorCode::Unsupported,
            "legacy ConfirmIsolation is unsupported; use 3-phase restore",
        )),
        Kind::CreateGraph(m) => graph::create(tx, d, cmd, m).and_then(|()| admin_ok()),
        Kind::DecideGraphPlan(m) => graph::decide_plan(tx, d, cmd, m).and_then(|()| admin_ok()),
        Kind::CancelGraph(m) => graph::cancel_command(tx, d, cmd, m).and_then(|()| admin_ok()),
        Kind::TriggerReplan(m) => graph::replan(tx, cmd, m).and_then(|()| admin_ok()),
        Kind::ResolveGraphConflict(m) => graph::resolve_conflict(tx, cmd, m).and_then(|()| admin_ok()),
        Kind::DecideV2(m) => effects_v2::decide(tx, d, cmd, m).and_then(|()| admin_ok()),
        Kind::ResolveEffectV2(m) => effects_v2::resolve(tx, cmd, m).and_then(|()| admin_ok()),
        Kind::ProposeMemory(_) | Kind::DecideMemoryProposal(_) | Kind::DeleteMemory(_) => {
            Err(Reject::new(ErrorCode::Unsupported, "not executed by this Home"))
        }
    }
}

fn submit(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::Submit) -> Res {
    if tx.task(&m.task).is_some() {
        return Err(Reject::new(ErrorCode::IdReused, "task id already exists"));
    }
    let mark = CancelMark { task: m.task.clone(), creator: d.id.clone(), submit_command: cmd.to_owned() };
    let cancelled = tx.base.cancel_marks.contains(&mark);
    let pinned = (!m.pinned_runner.is_empty()).then(|| m.pinned_runner.clone());
    if let Some(p) = &pinned {
        let ok =
            tx.base.devices.get(p).is_some_and(|r| {
                !r.revoked && r.roles.contains(&Role::Execute) && r.access.covers(&m.session)
            });
        if !ok {
            return Err(Reject::new(ErrorCode::NotFound, "pinned runner is not available here"));
        }
    }
    let reserve = if cancelled { 0 } else { m.budget_units };
    let w = tx.ws();
    let free = w.budget_total.saturating_sub(w.budget_reserved).saturating_sub(w.budget_spent);
    if reserve > free {
        return Err(Reject::new(
            ErrorCode::BudgetExceeded,
            format!("needs {reserve} units, {free} available"),
        ));
    }
    let mut t = Task {
        id: m.task.clone(),
        rev: 0,
        barrier: 0,
        state: TaskState::Queued,
        reason: String::new(),
        session: m.session.clone(),
        creator: d.id.clone(),
        submit_command: cmd.to_owned(),
        input: m.input.clone(),
        base: m.base.clone(),
        needs: m.needs.clone(),
        pinned_runner: pinned,
        retry_safe: m.retry_safe,
        reserved: reserve,
        fence: 0,
        active_attempt: None,
        last_attempt: None,
        unproven: Default::default(),
        auto_retries: 0,
        cancel_requested: cancelled,
        pause_requested: false,
        needs_review: false,
        checkpoint: String::new(),
        manifest: String::new(),
        queue_no: 0,
        next_input: 1,
        inputs_read: 0,
    };
    tx.edit_ws(|w| w.budget_reserved += reserve);
    let mut block = String::new();
    if !m.text.is_empty() {
        block = bubble_id(&d.id, cmd);
        tx.user_block(&m.session, block.clone(), &m.text, cmd);
    }
    if cancelled {
        tx.transition(&mut t, TaskState::Cancelled, "cancelled before it arrived", cmd);
        return accepted(&t, block);
    }
    lifecycle::requeue(tx, &mut t, "", cmd);
    lifecycle::dispatch(tx);
    accepted(&t, block)
}

/// Scoped by device: two devices may independently pick the same command id.
pub(super) fn bubble_id(device: &str, cmd: &str) -> String {
    format!("u/{device}/{cmd}")
}

fn follow_up(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::FollowUp) -> Res {
    let mut t = load(tx, &m.task, m.expected_rev)?;
    if is_terminal(t.state) || t.cancel_requested || t.state == TaskState::Verifying {
        return Err(Reject::conflict(&t, "this turn has ended; start a new one"));
    }
    let block = inputs::accept(tx, &mut t, d, cmd, &m.text);
    if let Some(a) = t.active_attempt.as_ref().and_then(|a| tx.attempt(a)) {
        inputs::deliver(tx, &t, &a);
    }
    if t.state == TaskState::WaitingInput {
        lifecycle::requeue(tx, &mut t, "input received", cmd);
        lifecycle::dispatch(tx);
    } else {
        tx.put_task(&t);
    }
    accepted(&t, block)
}

fn cancel(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::Cancel) -> Res {
    let Some(t) = tx.task(&m.task) else {
        if m.submit_command.is_empty() {
            return Err(Reject::new(ErrorCode::NotFound, "no such task"));
        }
        tx.log(Change::CancelMark(CancelMark {
            task: m.task.clone(),
            creator: d.id.clone(),
            submit_command: m.submit_command.clone(),
        }));
        return admin_ok();
    };
    // Withdrawing one's own submission does not require having seen its revision.
    let own = t.creator == d.id && t.submit_command == m.submit_command;
    let t = if own && m.expected_rev == 0 { t } else { load(tx, &m.task, m.expected_rev)? };
    match t.state {
        s if is_terminal(s) => return Err(Reject::conflict(&t, "already finished")),
        TaskState::CancelRequested => return accepted(&t, String::new()),
        _ => {}
    }
    let id = t.id.clone();
    cancel_task(tx, t, cmd);
    lifecycle::dispatch(tx);
    tx.task(&id).map_or_else(
        || Err(Reject::new(ErrorCode::NotFound, "no such task")),
        |t| accepted(&t, String::new()),
    )
}

/// Withdraws a task that is not finished. `Cancelled` still waits for proof.
pub(super) fn cancel_task(tx: &mut Tx<'_>, mut t: Task, cmd: &str) {
    t.cancel_requested = true;
    effects::void_approvals(tx, &t.id, cmd);
    match t.state {
        TaskState::Claimed | TaskState::Running | TaskState::PauseRequested => {
            tx.transition(&mut t, TaskState::CancelRequested, "waiting for the runner to stop", cmd);
            lifecycle::order_stop(tx, &t);
        }
        TaskState::Reconciling => {
            tx.transition(&mut t, TaskState::Reconciling, "cancel requested; runner state unknown", cmd);
            lifecycle::settle(tx, &t.id, cmd);
        }
        _ => {
            tx.close_attempt(&mut t, CloseReason::Withdrawn);
            lifecycle::finish_cancel(tx, &mut t, cmd);
        }
    }
}

fn decide(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::Decide) -> Res {
    let conflict = |msg| Reject::new(ErrorCode::VersionConflict, msg);
    let mut a =
        tx.approval(&m.approval).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such approval"))?;
    if a.state != v1::ApprovalState::Pending {
        return Err(conflict("already decided or no longer valid"));
    }
    if a.action_id != m.action_id || a.params_digest[..] != m.params_digest[..] {
        return Err(conflict("the action differs from what was shown"));
    }
    if a.policy_generation != m.policy_generation || a.policy_generation != tx.ws().policy_generation {
        return Err(conflict("permissions changed since it was shown"));
    }
    if tx.now.wall_ms >= a.expires_at_wall_ms {
        return Err(conflict("approval expired"));
    }
    let mut e = tx.effect(&a.action_id).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no action"))?;
    if e.state != EffectState::Proposed
        || e.approval.as_deref() != Some(a.id.as_str())
        || e.task != a.task
        || e.params_digest != a.params_digest
    {
        return Err(conflict("approval no longer matches the active effect"));
    }
    let mut t = tx.task(&a.task).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no task"))?;
    let approve = m.verdict == Verdict::Approve as i32;
    a.state = if approve { v1::ApprovalState::Approved } else { v1::ApprovalState::Refused };
    a.decided_by = Some(d.id.clone());
    e.state = if approve { EffectState::Authorized } else { EffectState::Denied };
    effects::put_approval(tx, a, &e, cmd);
    tx.put_effect(e);
    if t.state == TaskState::WaitingApproval {
        let why = if approve { "approved" } else { "refused" };
        lifecycle::requeue(tx, &mut t, why, cmd);
        lifecycle::dispatch(tx);
    }
    accepted(&t, String::new())
}

fn resolve_task(tx: &mut Tx<'_>, cmd: &str, m: &v1::ResolveTask) -> Res {
    let mut t = load(tx, &m.task, m.expected_rev)?;
    if m.resolution == v1::Resolution::ConfirmStopped as i32 && !t.unproven.is_empty() {
        // Whatever the task does meanwhile, its old processes keep slots and paths until this.
        confirm_stopped(tx, &mut t);
        if t.state == TaskState::Reconciling && !tx.has_unresolved_effects(&t.id) {
            t.needs_review = false;
            tx.put_task(&t);
        }
        lifecycle::settle(tx, &t.id, cmd);
        lifecycle::dispatch(tx);
        return accepted(&tx.task(&t.id).unwrap_or(t), String::new());
    }
    if t.state != TaskState::Reconciling {
        return Err(Reject::conflict(&t, "not awaiting reconciliation"));
    }
    if tx.has_unresolved_effects(&t.id) {
        return Err(Reject {
            entity: t.id.clone(),
            ..Reject::new(ErrorCode::ResultUnknown, "resolve the external action first")
        });
    }
    match v1::Resolution::try_from(m.resolution) {
        Ok(v1::Resolution::Retry) if !t.cancel_requested => {
            if !t.unproven.is_empty() {
                return Err(Reject {
                    entity: t.id.clone(),
                    ..Reject::new(ErrorCode::ResultUnknown, "confirm that the runner stopped first")
                });
            }
            t.needs_review = false;
            lifecycle::requeue(tx, &mut t, "retried by user", cmd);
            lifecycle::dispatch(tx);
        }
        Ok(v1::Resolution::Fail) => {
            t.needs_review = false;
            tx.transition(&mut t, TaskState::Failed, "closed by user", cmd);
        }
        Ok(v1::Resolution::ConfirmStopped) => {
            t.needs_review = false;
            tx.put_task(&t);
            lifecycle::settle(tx, &t.id, cmd);
            t = tx.task(&t.id).unwrap_or(t);
        }
        _ => return Err(Reject::conflict(&t, "cancellation is pending")),
    }
    accepted(&t, String::new())
}

/// A person vouches for the machine: isolated, wiped or switched off.
fn confirm_stopped(tx: &mut Tx<'_>, t: &mut Task) {
    for id in std::mem::take(&mut t.unproven) {
        if let Some(mut a) = tx.attempt(&id) {
            a.evidence = ProcessEvidence::Stopped;
            a.operator_isolated = true;
            tx.put_attempt(a);
        }
    }
    tx.put_task(t);
}

/// Runs a command that the wire does not carry yet, under the rules of those it does: one
/// receipt per command id, and a refusal is remembered like a success.
pub(super) fn local<'a>(
    tx: Tx<'a>,
    from: &Identity,
    cmd: &str,
    digest: Digest32,
    role: Role,
    session: Option<String>,
    run: impl FnOnce(&mut Tx<'a>, &Device) -> Result<(Option<Task>, String), Reject>,
) -> Decision {
    if !tx.base.unified_enabled {
        let r = Reject::new(ErrorCode::Unsupported, "this Home does not store such work");
        return Decision {
            send: vec![(from.device.clone(), Body::Error(r.clone().into_error(cmd)))],
            refused: Some(r),
            ..Decision::default()
        };
    }
    local_input(tx, from, cmd, digest, role, session, run)
}

/// Same as [`local`], for input-ledger operations that persist purely through core `Change` rows.
pub(super) fn local_input<'a>(
    mut tx: Tx<'a>,
    from: &Identity,
    cmd: &str,
    digest: Digest32,
    role: Role,
    session: Option<String>,
    run: impl FnOnce(&mut Tx<'a>, &Device) -> Result<(Option<Task>, String), Reject>,
) -> Decision {
    let s = tx.base;
    let refuse = |code, msg: &str| {
        let r = Reject::new(code, msg);
        Decision {
            send: vec![(from.device.clone(), Body::Error(r.clone().into_error(cmd)))],
            refused: Some(r),
            ..Decision::default()
        }
    };
    let Some(d) = s.active_device(from) else {
        return refuse(ErrorCode::Revoked, "device is not authorised");
    };
    // P0 #1: Refuse BEFORE any receipt lookup or replay whenever Home mode is not Active.
    if !tx.active_mode() {
        return refuse(ErrorCode::HomeReadOnly, "this Home may not accept work");
    }
    if let Some(r) = s.receipts.get(&(d.id.clone(), cmd.to_owned())) {
        if r.digest != digest {
            return refuse(ErrorCode::IdReused, "command id was used for different content");
        }
        if !may_see(d, r) {
            return refuse(ErrorCode::Revoked, "session is not authorised");
        }
        tx.reply(&d.id, outcome_body(cmd, &r.outcome, true));
        if let Outcome::Rejected(r) = &r.outcome {
            tx.refused = Some(r.clone());
        }
        return tx.finish();
    }
    if !d.roles.contains(&role) || session.as_ref().is_some_and(|x| !d.access.covers(x)) {
        return refuse(ErrorCode::PermissionDenied, "not permitted for this device");
    }
    let outcome = match run(&mut tx, d) {
        Ok((Some(t), block_id)) => {
            Outcome::Accepted { task: t.id.clone(), rev: t.rev, state: t.state, block_id }
        }
        Ok((None, block_id)) => {
            Outcome::Accepted { task: String::new(), rev: 0, state: TaskState::Unspecified, block_id }
        }
        Err(r) => {
            tx = Tx::new(s, tx.now);
            tx.refused = Some(r.clone());
            Outcome::Rejected(r)
        }
    };
    tx.log(Change::Receipt(Receipt {
        device: d.id.clone(),
        command_id: cmd.to_owned(),
        digest,
        session,
        outcome: outcome.clone(),
    }));
    tx.reply(&d.id, outcome_body(cmd, &outcome, false));
    tx.finish()
}
