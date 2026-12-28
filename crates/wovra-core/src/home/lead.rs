//! Turns of a lead: they never edit anything, and end with exactly one structured outcome
//! (ADR-002 §1.2). The turn, the graph it proposes and the budget of both belong to one command.

use super::{tx::Tx, unified::Canon, *};
use wovra_protocol::{
    thaw_lead_outcome,
    v1::{ResultKind, TaskKind, TaskState, event, lead_outcome::Outcome as Lead},
};

/// One command of a user to a Buddy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeadTurn {
    pub task: String,
    pub turn_id: String,
    pub session: String,
    /// One Buddy works on one command at a time.
    pub buddy_id: String,
    /// Plans from scratch, or changes a graph that exists.
    pub replan: bool,
    pub input: String,
    pub base: String,
    pub needs: Vec<String>,
    pub read_paths: Vec<String>,
    pub engine: String,
    pub model: String,
    /// Budget of the whole command, and the part this turn may use.
    pub command_units: u64,
    pub turn_units: u64,
}

impl LeadTurn {
    pub(super) fn digest(&self) -> Digest32 {
        Canon::new("wovra/lead-turn/v1")
            .str(&self.task)
            .str(&self.turn_id)
            .str(&self.session)
            .str(&self.buddy_id)
            .num(self.replan.into())
            .str(&self.input)
            .str(&self.base)
            .list(&self.needs)
            .list(&self.read_paths)
            .str(&self.engine)
            .str(&self.model)
            .num(self.command_units)
            .num(self.turn_units)
            .finish()
    }
}

pub(super) fn start(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &LeadTurn) -> Result<Task, Reject> {
    let invalid = |msg| Reject::new(ErrorCode::InvalidMessage, msg);
    if m.task.is_empty() || m.turn_id.is_empty() || m.buddy_id.is_empty() {
        return Err(invalid("a turn needs a task, a turn id and a Buddy"));
    }
    if m.turn_units == 0 || m.turn_units > m.command_units {
        return Err(invalid("the turn exceeds the budget of its command"));
    }
    if tx.task(&m.task).is_some() {
        return Err(Reject::new(ErrorCode::IdReused, "task id already exists"));
    }
    let (policy, root) = graph::trusted(tx)?;
    let a = graph::Ask {
        write: &[],
        read: &m.read_paths,
        needs: &m.needs,
        engine: &m.engine,
        model: &m.model,
        units: m.turn_units,
    };
    let policy_digest = graph::effective(&policy, "lead", &a)?;
    let parent = graph::open_budget(tx, &d.id, &m.buddy_id, cmd, &policy.pricing_version, m.command_units)?;
    graph::ensure_control(tx, &parent, cmd);
    tx.put_u(UnifiedChange::TaskExt(TaskExt {
        task: m.task.clone(),
        kind: if m.replan { TaskKind::LeadReplan } else { TaskKind::LeadPlan },
        result: ResultKind::StructuredLeadOutcome,
        repo_id: root.repo_id,
        write_paths: vec![],
        read_paths: m.read_paths.clone(),
        verify_cmd: String::new(),
        verify_template_id: String::new(),
        requires_history_access: false,
        mac_only_verify: false,
        engine: m.engine.clone(),
        model: m.model.clone(),
        policy_digest,
        node: None,
        publish_key: None,
        frozen_root: None,
        bound_attempt: String::new(),
        bound_manifest: String::new(),
        expected_result_commit: String::new(),
        attempt_manifest_bindings: Default::default(),
        parent_budget: parent,
        budget_units: m.turn_units,
        turn_id: Some(m.turn_id.clone()),
    }));
    let mut t = Task::new(&m.task, &m.session, &d.id);
    t.submit_command = cmd.to_owned();
    t.input = m.input.clone();
    t.base = if m.base.is_empty() { root.base } else { m.base.clone() };
    t.needs = m.needs.clone();
    lifecycle::requeue(tx, &mut t, "", cmd);
    Ok(t)
}

pub(super) fn is_lead(x: &TaskExt) -> bool {
    matches!(x.kind, TaskKind::LeadPlan | TaskKind::LeadReplan)
}

/// Accepts the outcome of exactly the running attempt, and carries it out with it or not at all.
pub(super) fn outcome(tx: &mut Tx<'_>, d: &Device, m: &v1::LeadOutcomeReport) -> Result<(), Reject> {
    let missing = || Reject::new(ErrorCode::InvalidMessage, "missing binding");
    let binding = m.binding.as_ref().ok_or_else(missing)?;
    let lease = binding.r#ref.as_ref().ok_or_else(missing)?;
    let outcome =
        thaw_lead_outcome(&m.payload).map_err(|e| Reject::new(ErrorCode::InvalidMessage, e.to_string()))?;
    let digest = wovra_protocol::sha256(&m.payload);
    if let Some(seen) = tx.u().lead_outcomes.get(&(lease.task.clone(), binding.turn_id.clone())) {
        let a = exec::known_attempt(tx, d, lease);
        let same = seen.digest == digest
            && seen.attempt == lease.attempt
            && seen.epoch == lease.epoch
            && seen.fence == lease.fence
            && seen.task_rev == binding.task_rev;
        let Some(a) = a.filter(|_| same) else {
            return Err(Reject::new(ErrorCode::IdReused, "this turn already has another outcome"));
        };
        acknowledge(tx, &a);
        return Ok(());
    }
    exec::check_command_deadline(tx, d, lease)?;
    let (mut t, a) = exec::active(tx, d, lease)?;
    let x =
        tx.u().tasks.get(&t.id).cloned().filter(is_lead).ok_or_else(|| {
            Reject::new(ErrorCode::PermissionDenied, "only a lead turn has such an outcome")
        })?;
    if x.turn_id.as_ref() != Some(&binding.turn_id)
        || binding.task_rev != t.rev
        || t.state != TaskState::Running
    {
        return Err(Reject::conflict(&t, "the outcome is not about the current turn"));
    }
    if inputs::waiting(tx, &t) {
        return Err(Reject::new(ErrorCode::ResultUnknown, "an input of this turn is not settled"));
    }
    if tx.has_unresolved_effects(&t.id) || exec::has_open_block(tx, &a.id) {
        return Err(Reject::new(ErrorCode::ResultUnknown, "the turn has loose ends"));
    }

    let before = tx.clone();
    let done = carry_out(tx, &t, &x, &outcome);
    if let Err(r) = done {
        *tx = before;
        return Err(r);
    }
    let record = LeadOutcomeRecord {
        task: t.id.clone(),
        turn_id: binding.turn_id.clone(),
        attempt: a.id.clone(),
        epoch: a.epoch,
        fence: a.fence,
        task_rev: t.rev,
        digest,
        outcome: outcome.clone(),
    };
    tx.put_u(UnifiedChange::LeadOutcome(record));
    tx.emit(
        &Feed::session(&t.session),
        &a.id,
        event::Kind::LeadOutcome(Box::new(v1::LeadOutcomeEvent {
            binding: Some(binding.clone()),
            outcome: Some(outcome),
        })),
    );
    tx.close_attempt(&mut t, CloseReason::Completed);
    tx.transition(&mut t, TaskState::Succeeded, "", &a.id);
    acknowledge(tx, &a);
    Ok(())
}

fn acknowledge(tx: &mut Tx<'_>, a: &Attempt) {
    let ack = v1::CompleteAck { attempt: a.id.clone(), accepted: true, through: a.through_chunk };
    tx.reply(&a.runner, Body::CompleteAck(ack));
}

/// A proposed graph goes through the same admission as one a user creates.
/// P1 #13: Enforces durable duration and clarification bounds on every LeadOutcome.
fn carry_out(tx: &mut Tx<'_>, t: &Task, x: &TaskExt, o: &v1::LeadOutcome) -> Result<(), Reject> {
    let mut ctrl = graph::ensure_control(tx, &x.parent_budget, &t.submit_command);
    graph::check_duration(tx, &ctrl)?;
    match &o.outcome {
        Some(Lead::AskUser(_)) => {
            let max_c = tx
                .u()
                .policy
                .as_ref()
                .map_or(LeadBounds::default().max_clarifications, |p| p.lead_bounds.max_clarifications);
            if ctrl.clarifications >= max_c {
                return Err(Reject::new(ErrorCode::BudgetExceeded, "maximum clarification limit exceeded"));
            }
            ctrl.clarifications += 1;
            tx.put_u(UnifiedChange::CommandControl(ctrl));
            Ok(())
        }
        Some(Lead::ProposeGraph(m)) => {
            let plan =
                m.plan.as_ref().ok_or_else(|| Reject::new(ErrorCode::InvalidMessage, "missing plan"))?;
            let exists = tx.u().graphs.contains_key(&m.graph_id);
            if exists != (x.kind == TaskKind::LeadReplan) {
                let msg = if exists { "graph id already exists" } else { "there is no such graph to change" };
                return Err(Reject::new(ErrorCode::VersionConflict, msg));
            }
            let p = graph::Proposal {
                graph_id: &m.graph_id,
                session: &t.session,
                creator: &t.creator,
                command: &t.submit_command,
                plan,
                parent: Some(x.parent_budget.clone()),
            };
            graph::admit(tx, &p, &t.id).map(|_| ())
        }
        _ => Ok(()),
    }
}
