//! The ledger of inputs (ADR-002 §2.2). Every input a task accepted, `1 <= no < next_input`, has
//! a state of its own; nothing is derived from a cursor. The current state is the record with
//! the highest delivery number over all attempts, and an input without one is still pending.

use super::{tx::Tx, unified::Canon, *};
use InputDeliveryState as State;
use wovra_protocol::v1::{InputSettlementStateProto as Settled, TaskState, event};

pub(super) fn logical_id(device: &str, command: &str) -> String {
    Canon::new("wovra/logical-input/v1").str(device).str(command).id("li")
}

fn ledger_of(t: &Task, attempts: &[Attempt], item: impl Fn(u64) -> Option<InputItem>) -> Vec<InputEntry> {
    (1..t.next_input)
        .map(|no| {
            let current = attempts
                .iter()
                .filter_map(|a| a.inputs.get(&no).map(|r| (r, a)))
                .max_by_key(|(r, _)| r.delivery_no);
            let named = |item: Option<InputItem>| {
                item.map(|i| i.logical_input_id)
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| Canon::new("wovra/logical-input/legacy").str(&t.id).num(no).id("li"))
            };
            let mut e = match current {
                Some((r, a)) => InputEntry {
                    no,
                    logical_input_id: r.logical_input_id.clone(),
                    state: r.state,
                    delivery_no: r.delivery_no,
                    attempt: (a.fence > 0).then(|| a.id.clone()),
                },
                None => {
                    let it = item(no);
                    // P0 #8: Distinguish freshly ledger-tracked inputs explicitly from legacy
                    // migrated inputs (NEVER derive `Pending` from `no > inputs_read` on legacy
                    // rows without delivery metadata!). Any non-terminal migrated legacy row
                    // without proven non-delivery MUST be `Uncertain` and resolvable via
                    // delivery-0 `ResolveUncertainInput`.
                    let state = if it.as_ref().is_some_and(|i| i.tracked_by_ledger) {
                        State::Pending
                    } else {
                        State::Uncertain
                    };
                    InputEntry { no, logical_input_id: named(it), state, delivery_no: 0, attempt: None }
                }
            };
            if t.state == TaskState::Cancelled && !e.state.settled() && !e.state.undecided() {
                e.state = State::Cancelled;
            }
            e
        })
        .collect()
}

impl HomeState {
    /// Every input of a task with its current state, in order.
    pub fn input_ledger(&self, task: &str) -> Vec<InputEntry> {
        let Some(t) = self.tasks.get(task) else { return vec![] };
        let ids = self.task_attempts.get(task);
        let attempts: Vec<_> =
            ids.into_iter().flatten().filter_map(|a| self.attempts.get(a)).cloned().collect();
        ledger_of(t, &attempts, |no| self.inputs.get(&(task.to_owned(), no)).cloned())
    }
}

pub(super) fn ledger(tx: &Tx<'_>, t: &Task) -> Vec<InputEntry> {
    ledger_of(t, &tx.attempts_of(&t.id), |no| tx.input(&t.id, no))
}

pub(super) fn undecided(tx: &Tx<'_>, t: &Task) -> bool {
    ledger(tx, t).iter().any(|e| e.state.undecided())
}

/// Something is left for another turn.
pub(super) fn waiting(tx: &Tx<'_>, t: &Task) -> bool {
    ledger(tx, t).iter().any(|e| !e.state.settled())
}

/// What a new attempt is told to expect first.
pub(super) fn first(tx: &Tx<'_>, t: &Task) -> u64 {
    ledger(tx, t).iter().find(|e| !e.state.settled()).map_or(t.next_input, |e| e.no)
}

/// Delivers the lowest input that is not settled, and only that one: a later input never
/// overtakes an earlier one, and one that may have taken effect is never sent again.
pub(super) fn deliver(tx: &mut Tx<'_>, t: &Task, a: &Attempt) {
    if t.cancel_requested || t.pause_requested {
        return;
    }
    let Some(mut a) = tx.attempt(&a.id).filter(|a| a.phase == Phase::Started) else { return };
    let Some(e) = ledger(tx, t).into_iter().find(|e| !e.state.settled()) else { return };
    let here = e.attempt.as_ref() == Some(&a.id);
    let again = match e.state {
        // This runner has it already, or lost it on the way.
        State::Delivered if here => true,
        // What this turn refused is for the next one.
        State::RejectedNotExecuted if here => return,
        State::Pending | State::RejectedNotExecuted => false,
        _ => return,
    };
    let Some(item) = tx.input(&t.id, e.no) else { return };
    if !again {
        a.inputs.insert(
            e.no,
            InputRecord {
                state: State::Delivered,
                delivery_no: e.delivery_no + 1,
                logical_input_id: e.logical_input_id,
                turn_id: String::new(),
                steer_id: String::new(),
            },
        );
        tx.put_attempt(a.clone());
    }
    tx.reply(&a.runner, Body::InputDelivery(exec::delivery(&a, &item)));
}

fn settled_event(tx: &mut Tx<'_>, t: &Task, a: &str, no: u64, r: &InputRecord, cause: &str) {
    let (state, reason) = match r.state {
        State::Applied => (Settled::Applied, ""),
        State::RejectedNotExecuted => (Settled::RejectedNotExecuted, "the engine did not take it"),
        State::Uncertain => (Settled::Uncertain, "it is unknown whether it took effect"),
        State::Cancelled => (Settled::Cancelled, ""),
        State::UserSkipped => (Settled::UserSkipped, "skipped by user"),
        State::Pending | State::Delivered | State::Assigned => return,
    };
    let feed = Feed::session(&t.session);
    if r.state == State::Applied {
        let command_id = tx.input(&t.id, no).map(|i| i.command_id).unwrap_or_default();
        tx.emit(
            &feed,
            cause,
            event::Kind::InputProgress(v1::InputProgress {
                task: t.id.clone(),
                input_no: no,
                read: true,
                command_id,
            }),
        );
    }
    if tx.base.unified_enabled {
        tx.emit(
            &feed,
            cause,
            event::Kind::InputSettled(v1::InputSettled {
                task: t.id.clone(),
                input_no: no,
                logical_input_id: r.logical_input_id.clone(),
                state: state as i32,
                attempt_id: a.to_owned(),
                reason: reason.to_owned(),
            }),
        );
    }
}

/// Keeps the number old clients show: how far inputs were applied without a gap.
fn show_progress(tx: &mut Tx<'_>, t: &mut Task) {
    let applied = ledger(tx, t).iter().take_while(|e| e.state == State::Applied).count() as u64;
    if applied > t.inputs_read {
        t.inputs_read = applied;
        tx.put_task(t);
    }
}

/// Legacy `InputRead` is strictly decoupled from input consumption (ADR-002 §2.2 / P0 #8):
/// it NEVER marks a `Delivered` input as `Applied`. Only exact `(attempt_id, logical_input_id,
/// delivery_no)` settlement via `SettleInput` advances state; `inputs_read` is derived solely
/// as a read-only projection from the settled `Applied` prefix.
pub(super) fn read_through(_tx: &mut Tx<'_>, _t: &mut Task, _a: &Attempt, _through: u64) {}

/// The attempt is over. What was not registered goes to the next one; what was registered and
/// not settled may have taken effect.
pub(super) fn close(tx: &mut Tx<'_>, t: &Task, a: &mut Attempt) {
    let mut lost = vec![];
    for (no, r) in &mut a.inputs {
        match r.state {
            State::Delivered => r.state = State::Pending,
            State::Assigned => {
                r.state = State::Uncertain;
                lost.push((*no, r.clone()));
            }
            _ => {}
        }
    }
    for (no, r) in lost {
        settled_event(tx, t, &a.id, no, &r, &a.id);
    }
}

/// An input that two turns ended without taking. A third would not do better.
pub(super) fn ignored(tx: &Tx<'_>, t: &Task) -> bool {
    ledger(tx, t).iter().any(|e| !e.state.settled() && e.delivery_no >= 2)
}

/// Names one delivery of one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputRef {
    pub lease: v1::LeaseRef,
    pub turn_id: String,
    /// Empty when the input starts a turn instead of steering one.
    pub steer_id: String,
    pub input_no: u64,
    pub logical_input_id: String,
    pub delivery_no: u64,
}

fn conflict(msg: &str) -> Reject {
    Reject::new(ErrorCode::VersionConflict, msg)
}

/// The record a runner talks about.
fn addressed(a: &Attempt, m: &InputRef) -> Result<InputRecord, Reject> {
    a.inputs
        .get(&m.input_no)
        .filter(|r| r.delivery_no == m.delivery_no && r.logical_input_id == m.logical_input_id)
        .cloned()
        .ok_or_else(|| conflict("this input was not delivered here"))
}

/// Registered before the engine sees it, so that a crash can tell "not given" from "unknown".
/// The runner may hand it over only after this is stored.
pub(super) fn assign(tx: &mut Tx<'_>, d: &Device, m: &InputRef) -> Result<(), Reject> {
    let (t, mut a) = exec::active(tx, d, &m.lease)?;
    let mut r = addressed(&a, m)?;
    let same = r.turn_id == m.turn_id && r.steer_id == m.steer_id;
    match r.state {
        State::Assigned if same => return Ok(()),
        State::Delivered if !m.turn_id.is_empty() => {}
        _ => return Err(conflict("this input can no longer be assigned")),
    }
    if t.cancel_requested || t.pause_requested || a.phase != Phase::Started {
        return Err(conflict("the task is stopping"));
    }
    r.state = State::Assigned;
    r.turn_id = m.turn_id.clone();
    r.steer_id = m.steer_id.clone();
    a.inputs.insert(m.input_no, r.clone());
    tx.put_attempt(a.clone());
    tx.emit(
        &Feed::session(&t.session),
        &a.id,
        event::Kind::InputAssigned(v1::InputAssigned {
            task: t.id.clone(),
            input_no: m.input_no,
            attempt_id: a.id.clone(),
            turn_id: r.turn_id,
            logical_input_id: r.logical_input_id,
            steer_id: r.steer_id,
        }),
    );
    Ok(())
}

pub(super) fn settle(
    tx: &mut Tx<'_>,
    d: &Device,
    m: &InputRef,
    outcome: InputDeliveryState,
) -> Result<(), Reject> {
    if !matches!(outcome, State::Applied | State::RejectedNotExecuted | State::Uncertain) {
        return Err(Reject::new(ErrorCode::InvalidMessage, "an engine cannot report this"));
    }
    let (mut t, mut a) = exec::active(tx, d, &m.lease)?;
    let mut r = addressed(&a, m)?;
    if r.turn_id != m.turn_id || r.steer_id != m.steer_id {
        return Err(conflict("this input belongs to another turn"));
    }
    if r.state == outcome {
        return Ok(());
    }
    if r.state != State::Assigned {
        return Err(conflict("this input is not assigned"));
    }
    r.state = outcome;
    a.inputs.insert(m.input_no, r.clone());
    tx.put_attempt(a.clone());
    settled_event(tx, &t, &a.id, m.input_no, &r, &a.id);
    show_progress(tx, &mut t);
    deliver(tx, &t, &a);
    Ok(())
}

/// What a person says about an input nobody else can account for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputResolution {
    MarkUserSkipped,
    MarkConfirmedApplied,
    /// Gives up on it and queues new text behind it. The old one is never sent again.
    ReplaceWithNewInput(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveUncertainInput {
    pub task: String,
    pub logical_input_id: String,
    pub expected_delivery_no: u64,
    pub choice: InputResolution,
}

impl ResolveUncertainInput {
    pub(super) fn digest(&self) -> Digest32 {
        let (kind, text) = match &self.choice {
            InputResolution::MarkUserSkipped => (1, ""),
            InputResolution::MarkConfirmedApplied => (2, ""),
            InputResolution::ReplaceWithNewInput(t) => (3, t.as_str()),
        };
        Canon::new("wovra/resolve-input/v1")
            .str(&self.task)
            .str(&self.logical_input_id)
            .num(self.expected_delivery_no)
            .num(kind)
            .str(text)
            .finish()
    }
}

pub(super) fn resolve(
    tx: &mut Tx<'_>,
    d: &Device,
    cmd: &str,
    m: &ResolveUncertainInput,
) -> Result<Task, Reject> {
    let mut t = tx.task(&m.task).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such task"))?;
    let e = ledger(tx, &t)
        .into_iter()
        .find(|e| e.logical_input_id == m.logical_input_id)
        .ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such input"))?;
    if e.state != State::Uncertain || e.delivery_no != m.expected_delivery_no {
        return Err(Reject::conflict(&t, "the input changed"));
    }
    let resolved_state = match &m.choice {
        InputResolution::MarkConfirmedApplied => State::Applied,
        InputResolution::MarkUserSkipped | InputResolution::ReplaceWithNewInput(_) => State::UserSkipped,
    };
    if let Some(attempt_id) = &e.attempt {
        let Some((mut a, mut r)) =
            tx.attempt(attempt_id).and_then(|a| a.inputs.get(&e.no).cloned().map(|r| (a, r)))
        else {
            return Err(Reject::conflict(&t, "the input changed"));
        };
        r.state = resolved_state;
        a.inputs.insert(e.no, r.clone());
        tx.put_attempt(a.clone());
        settled_event(tx, &t, &a.id, e.no, &r, cmd);
    } else {
        // Legacy no-delivery `Uncertain` row: persist the operator resolution in a dedicated
        // zero-fence, non-slot-occupying resolution record so no runner Attempt is required and
        // persistence stays 100% backward-compatible with existing `Task` schema (P0 #8).
        let holder_id = format!("{}/input-resolution", t.id);
        let mut holder = tx.attempt(&holder_id).unwrap_or_else(|| Attempt {
            id: holder_id.clone(),
            task: t.id.clone(),
            runner: String::new(),
            epoch: tx.ws().epoch,
            fence: 0,
            phase: Phase::Closed,
            closed: Some(CloseReason::Withdrawn),
            expires_at: 0,
            through_chunk: 0,
            evidence: v1::ProcessEvidence::NeverStarted,
            manifest: String::new(),
            started: false,
            operator_isolated: true,
            inputs: Default::default(),
            host_id: String::new(),
            host_binding_gen: 0,
        });
        let rec = InputRecord {
            state: resolved_state,
            delivery_no: 0,
            logical_input_id: e.logical_input_id.clone(),
            turn_id: String::new(),
            steer_id: String::new(),
        };
        holder.inputs.insert(e.no, rec.clone());
        tx.put_attempt(holder);
        settled_event(tx, &t, "", e.no, &rec, cmd);
    }
    if let InputResolution::ReplaceWithNewInput(text) = &m.choice {
        if text.is_empty() || text.len() > wovra_protocol::MAX_BLOCK_BYTES {
            return Err(Reject::new(ErrorCode::InvalidMessage, "the new text is empty or too long"));
        }
        if is_terminal(t.state) || t.cancel_requested || t.state == TaskState::Verifying {
            return Err(Reject::conflict(&t, "this turn has ended; start a new one"));
        }
        accept(tx, &mut t, d, cmd, text);
    }
    tx.put_task(&t);
    show_progress(tx, &mut t);
    match t.active_attempt.as_ref().and_then(|a| tx.attempt(a)) {
        Some(a) => deliver(tx, &t, &a),
        None => lifecycle::settle(tx, &t.id, cmd),
    }
    lifecycle::dispatch(tx);
    Ok(tx.task(&t.id).unwrap_or(t))
}

/// Takes one more input. The caller saves the task.
pub(super) fn accept(tx: &mut Tx<'_>, t: &mut Task, d: &Device, cmd: &str, text: &str) -> String {
    let block = client::bubble_id(&d.id, cmd);
    tx.user_block(&t.session.clone(), block.clone(), text, cmd);
    let item = InputItem {
        task: t.id.clone(),
        no: t.next_input,
        command_id: cmd.to_owned(),
        text: text.to_owned(),
        logical_input_id: logical_id(&d.id, cmd),
        tracked_by_ledger: true,
    };
    t.next_input += 1;
    tx.emit(
        &Feed::session(&t.session),
        cmd,
        event::Kind::InputProgress(v1::InputProgress {
            task: t.id.clone(),
            input_no: item.no,
            read: false,
            command_id: cmd.to_owned(),
        }),
    );
    tx.log(Change::Input(item));
    block
}
