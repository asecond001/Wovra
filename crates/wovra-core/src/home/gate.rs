//! The one gate every attempt has to pass (ADR-002 §1.3). Requeueing, deciding, resuming,
//! resolving and automatic retries only put a task into the queue; whether it gets a process is
//! decided here and nowhere else.

use super::{tx::Tx, unified::Canon, *};
use std::collections::BTreeSet;
use wovra_protocol::v1::TaskKind;

/// Why a queued task gets no process yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitReason {
    /// An earlier process of this task may still run.
    StopProof,
    CostUnknown,
    EffectUnresolved,
    InputUnsettled,
    /// The graph moved on, was stopped, or its inputs changed.
    GraphNotRunning,
    PathLock,
    GraphConcurrency,
    Budget,
    Policy,
    /// The machine still has a process that is not proven to be gone.
    RunnerSlot,
}

impl WaitReason {
    pub fn text(self) -> &'static str {
        match self {
            WaitReason::StopProof => "waiting for proof that the runner stopped",
            WaitReason::CostUnknown => "the cost of an earlier attempt is unknown",
            WaitReason::EffectUnresolved => "an external action is unresolved",
            WaitReason::InputUnsettled => "it is unknown whether an input took effect",
            WaitReason::GraphNotRunning => "the graph is not running",
            WaitReason::PathLock => "waiting for other work on the same paths",
            WaitReason::GraphConcurrency => "waiting for other work of the graph",
            WaitReason::Budget => "the budget is used up",
            WaitReason::Policy => "not allowed under the current policy",
            WaitReason::RunnerSlot => "waiting for a free runner slot",
        }
    }
}

fn ask<'x>(t: &'x Task, x: &'x TaskExt, units: u64) -> graph::Ask<'x> {
    graph::Ask {
        write: &x.write_paths,
        read: &x.read_paths,
        needs: &t.needs,
        engine: &x.engine,
        model: &x.model,
        units,
    }
}

/// Everything that does not depend on the machine. Returns the units a new attempt gets.
fn task_ready(tx: &Tx<'_>, t: &Task) -> Result<u64, WaitReason> {
    if !t.unproven.is_empty() || tx.attempts_of(&t.id).iter().any(Attempt::occupies_slot) {
        return Err(WaitReason::StopProof);
    }
    if tx.u().budget.cost_unknown(&t.id) {
        return Err(WaitReason::CostUnknown);
    }
    if tx.has_unresolved_effects(&t.id) {
        return Err(WaitReason::EffectUnresolved);
    }
    if inputs::undecided(tx, t) {
        return Err(WaitReason::InputUnsettled);
    }
    let u = tx.u();
    let Some(x) = u.tasks.get(&t.id) else { return Ok(0) };
    // P0 #5: Block dispatch when ANY allowance under this command's parent budget is CostUnknown/overrun.
    if u.budget.parent_has_cost_unknown(&x.parent_budget) {
        return Err(WaitReason::CostUnknown);
    }
    // R4 P1 #10: Refuse downstream dispatch/restarts once expired OR unknown after restart!
    match graph::duration_for_task(tx, &t.id) {
        CommandDurationStatus::Expired | CommandDurationStatus::UnknownAfterRestartPaused => {
            return Err(WaitReason::Budget);
        }
        CommandDurationStatus::Uncapped | CommandDurationStatus::Remaining(_) => {}
    }
    if let Some(n) = &x.node {
        if !graph::node_may_run(tx, n) {
            return Err(WaitReason::GraphNotRunning);
        }
        if let Some(g) = u.graphs.get(&n.graph_id)
            && graph::instances(tx, &g.id) >= graph::concurrency(tx, g)
        {
            return Err(WaitReason::GraphConcurrency);
        }
    }
    if !x.write_paths.is_empty() && graph::path_holder(tx, &t.id, &x.repo_id, &x.write_paths).is_some() {
        return Err(WaitReason::PathLock);
    }
    let units = x.budget_units.saturating_sub(u.budget.committed_for(&t.id));
    let parent = u.budget.parents.get(&x.parent_budget);
    if units == 0 || parent.is_none_or(|p| p.closed || p.free() < units) {
        return Err(WaitReason::Budget);
    }
    let allowed = u
        .policy
        .as_ref()
        .is_some_and(|p| graph::effective(p, "task", &ask(t, x, x.budget_units)) == Ok(x.policy_digest));
    if allowed { Ok(units) } else { Err(WaitReason::Policy) }
}

/// Machines this task may run on, whether or not they are free.
fn eligible(tx: &Tx<'_>, t: &Task) -> Vec<(Device, u32)> {
    let u = tx.u();
    let ext = u.tasks.get(&t.id);
    let reserved = ext
        .and_then(|x| x.node.as_ref())
        .and_then(|n| u.graphs.get(&n.graph_id))
        .and_then(|g| g.reserved_verifier_host.as_deref());
    tx.device_ids()
        .iter()
        .filter_map(|d| tx.device(d))
        .filter(|d| !d.revoked && d.roles.contains(&Role::Execute) && d.access.covers(&t.session))
        .filter(|d| t.pinned_runner.as_ref().is_none_or(|p| *p == d.id))
        .filter(|d| {
            ext.is_none_or(|x| {
                let host = u.host_of(&d.id);
                host.is_some()
                    && (reserved.is_none() || host != reserved)
                    && u.policy
                        .as_ref()
                        .is_some_and(|p| graph::device_allows(p, &d.id, &ask(t, x, x.budget_units)))
            })
        })
        .filter_map(|d| tx.online(&d.id).cloned().map(|l| (d, l)))
        .filter(|(_, l)| tx.base.may_run(t, &l.capabilities))
        .map(|(d, l)| (d, l.slots))
        .collect()
}

pub(super) struct Pass {
    pub runner: String,
    /// Share of the task's budget for this attempt. Zero for tasks without one.
    pub units: u64,
}

pub(super) fn resume_gate(tx: &Tx<'_>, t: &Task) -> Result<Pass, String> {
    let units = task_ready(tx, t).map_err(|w| w.text().to_owned())?;
    let able = eligible(tx, t);
    let free = able
        .iter()
        .map(|(d, slots)| (tx.occupied_slots(&d.id), *slots as usize, d.id.clone()))
        .filter(|(used, slots, _)| used < slots)
        .min();
    if let Some((_, _, runner)) = free {
        return Ok(Pass { runner, units });
    }
    // Say why it waits; never substitute another machine for a pinned one.
    Err(match (tx.base.quarantined(&t.id), &t.pinned_runner) {
        (Some(reason), _) => reason.to_owned(),
        (None, Some(p)) => format!("waiting for {p}"),
        (None, None) if !able.is_empty() => WaitReason::RunnerSlot.text().to_owned(),
        (None, None) => "waiting for an eligible runner".to_owned(),
    })
}

/// Work outside any graph, on the unified core: checked by another machine, publishable by key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSpec {
    pub task: String,
    pub session: String,
    pub text: String,
    pub input: String,
    pub base: String,
    pub needs: Vec<String>,
    pub write_paths: Vec<String>,
    pub read_paths: Vec<String>,
    pub verify_cmd: String,
    pub engine: String,
    pub model: String,
    pub budget_units: u64,
    pub retry_safe: bool,
}

impl TaskSpec {
    pub(super) fn digest(&self) -> Digest32 {
        Canon::new("wovra/task-spec/v2")
            .str(&self.task)
            .str(&self.session)
            .str(&self.text)
            .str(&self.input)
            .str(&self.base)
            .list(&self.needs)
            .list(&self.write_paths)
            .list(&self.read_paths)
            .str(&self.verify_cmd)
            .str(&self.engine)
            .str(&self.model)
            .num(self.budget_units)
            .num(self.retry_safe.into())
            .finish()
    }
}

pub(super) fn submit(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &TaskSpec) -> Result<(Task, String), Reject> {
    if tx.task(&m.task).is_some() || m.task.is_empty() {
        return Err(Reject::new(ErrorCode::IdReused, "task id already exists"));
    }
    let paths = |v: &[String]| v.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
    let (write_paths, read_paths) = (paths(&m.write_paths), paths(&m.read_paths));
    if write_paths.is_empty()
        || write_paths.iter().chain(&read_paths).any(|p| wovra_protocol::validate_relative_path(p).is_err())
    {
        return Err(Reject::new(ErrorCode::InvalidMessage, "a task must name relative paths to edit"));
    }
    let (policy, root) = graph::trusted(tx)?;
    let template = graph::resolve_verify_template(&policy, &m.verify_cmd)?;
    let mut needs = m.needs.clone();
    for req in &template.required_needs {
        if !needs.contains(req) {
            needs.push(req.clone());
        }
    }
    let a = graph::Ask {
        write: &write_paths,
        read: &read_paths,
        needs: &needs,
        engine: &m.engine,
        model: &m.model,
        units: m.budget_units,
    };
    let policy_digest = graph::effective(&policy, "task", &a)?;
    let parent = graph::open_budget(tx, &d.id, "", cmd, &policy.pricing_version, m.budget_units)?;
    // P1 #10: Record durable CommandControlState for standalone commands so duration bounds apply.
    graph::ensure_control(tx, &parent, cmd);
    let ext = TaskExt {
        task: m.task.clone(),
        kind: TaskKind::CodeEdit,
        result: v1::ResultKind::GitArtifact,
        repo_id: root.repo_id.clone(),
        write_paths,
        read_paths,
        verify_cmd: template.command,
        verify_template_id: template.id,
        requires_history_access: template.requires_history_access,
        mac_only_verify: template.mac_only,
        engine: m.engine.clone(),
        model: m.model.clone(),
        policy_digest,
        node: None,
        publish_key: Some(Canon::new("wovra/task-publish-key/v1").str(&d.id).str(cmd).str(&m.task).id("tp")),
        frozen_root: Some(root.clone()),
        bound_attempt: String::new(),
        bound_manifest: String::new(),
        expected_result_commit: String::new(),
        attempt_manifest_bindings: Default::default(),
        parent_budget: parent,
        budget_units: m.budget_units,
        turn_id: None,
    };
    tx.put_u(UnifiedChange::TaskExt(ext));
    let mut t = Task::new(&m.task, &m.session, &d.id);
    t.submit_command = cmd.to_owned();
    t.input = m.input.clone();
    t.base = if m.base.is_empty() { root.base } else { m.base.clone() };
    t.needs = needs;
    t.retry_safe = m.retry_safe;
    let mut block = String::new();
    if !m.text.is_empty() {
        block = client::bubble_id(&d.id, cmd);
        tx.user_block(&m.session, block.clone(), &m.text, cmd);
    }
    lifecycle::requeue(tx, &mut t, "", cmd);
    Ok((t, block))
}
