//! Graphs: admission, plan approval, scheduling, cancellation and replanning (ADR-002 §1.2–1.3).
//!
//! [`admit`] is the only place that writes a plan version. The task alone owns the execution
//! state; a node that has to wait has no task at all, so it holds neither a path nor a slot.

use super::{
    jobs,
    tx::Tx,
    unified::{Canon, weaker},
    *,
};
use crate::incarnation;
use std::collections::{BTreeMap, BTreeSet};
use wovra_protocol::{
    v1::{
        ApprovalState, GraphNodeStatusProto as NodeStatus, GraphStatusProto as GraphStatus, ResultKind,
        TaskKind, TaskState, Verdict, VerificationTrust, event, write_policy::Policy,
    },
    validate::validate_graph_plan,
};

pub const DEFAULT_MAX_DEPTH: u32 = 2;
pub const DEFAULT_MAX_CONCURRENCY: u32 = 3;

/// Result of checking a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanCheck {
    pub budget: u64,
    pub depths: BTreeMap<String, u32>,
    /// Every node after everything it depends on.
    pub order: Vec<String>,
}

fn invalid(msg: impl Into<String>) -> Reject {
    Reject::new(ErrorCode::InvalidMessage, msg)
}
fn denied(msg: impl Into<String>) -> Reject {
    Reject::new(ErrorCode::PermissionDenied, msg)
}

/// Checks a plan by itself: size, ids, paths, budget, cycles, depth and concurrency. The depth
/// limit is the configured one; a plan may ask for less but never for more.
pub fn validate_plan(plan: &v1::GraphPlan, cfg_depth: Option<u32>) -> Result<PlanCheck, Reject> {
    validate_graph_plan(plan).map_err(|e| invalid(e.to_string()))?;
    let mut budget = 0u64;
    for n in &plan.nodes {
        let subset = matches!(n.write_policy.as_ref().and_then(|p| p.policy.as_ref()), Some(Policy::WriteSubset(w)) if !w.allowed_paths.is_empty());
        if n.task_kind != TaskKind::CodeEdit as i32 || !subset {
            return Err(invalid(format!("node {} must edit a named set of paths", n.node_id)));
        }
        if n.deps.iter().collect::<BTreeSet<_>>().len() != n.deps.len() {
            return Err(invalid(format!("node {} names a dependency twice", n.node_id)));
        }
        budget = budget.checked_add(n.budget_units).ok_or_else(|| invalid("node budgets overflow"))?;
    }
    // Kahn's algorithm, taking ready nodes in the order of the plan.
    let mut depths: BTreeMap<String, u32> = BTreeMap::new();
    let mut order: Vec<String> = vec![];
    while order.len() < plan.nodes.len() {
        let ready: Vec<_> = plan
            .nodes
            .iter()
            .filter(|n| !depths.contains_key(&n.node_id) && n.deps.iter().all(|d| depths.contains_key(d)))
            .map(|n| (n.node_id.clone(), 1 + n.deps.iter().map(|d| depths[d]).max().unwrap_or(0)))
            .collect();
        if ready.is_empty() {
            return Err(invalid("the plan contains a cycle"));
        }
        for (id, depth) in ready {
            order.push(id.clone());
            depths.insert(id, depth);
        }
    }
    let configured = cfg_depth.unwrap_or(DEFAULT_MAX_DEPTH).min(wovra_protocol::MAX_GRAPH_DEPTH);
    let limit = if plan.max_depth == 0 { configured } else { configured.min(plan.max_depth) };
    if let Some((id, d)) = depths.iter().find(|(_, d)| **d > limit) {
        return Err(invalid(format!("node {id} has depth {d}, limit {limit}")));
    }
    Ok(PlanCheck { budget, depths, order })
}

/// Whether two sets of paths could touch the same file, on file systems that ignore case too.
pub fn paths_overlap(a: &[String], b: &[String]) -> bool {
    let within = |x: &str, y: &str| x == y || x.strip_prefix(y).is_some_and(|r| r.starts_with('/'));
    a.iter().any(|x| {
        let x = x.to_lowercase();
        b.iter().any(|y| {
            let y = y.to_lowercase();
            within(&x, &y) || within(&y, &x)
        })
    })
}

fn under(path: &str, roots: &BTreeSet<String>) -> bool {
    roots.iter().any(|r| path == r || path.strip_prefix(r.as_str()).is_some_and(|x| x.starts_with('/')))
}

/// What one piece of work asks for.
pub(super) struct Ask<'n> {
    pub write: &'n [String],
    /// Empty: everything in the snapshot.
    pub read: &'n [String],
    pub needs: &'n [String],
    pub engine: &'n str,
    pub model: &'n str,
    pub units: u64,
}

fn layer_allows(l: &PolicyLayer, a: &Ask<'_>) -> Result<(), &'static str> {
    if l.write_roots.as_ref().is_some_and(|r| !a.write.iter().all(|p| under(p, r))) {
        return Err("write paths");
    }
    if l.read_roots.as_ref().is_some_and(|r| a.read.is_empty() || !a.read.iter().all(|p| under(p, r))) {
        return Err("read paths");
    }
    if l.needs.as_ref().is_some_and(|n| !a.needs.iter().all(|x| n.contains(x))) {
        return Err("capabilities");
    }
    if l.models.as_ref().is_some_and(|m| !m.contains(a.model)) {
        return Err("model");
    }
    if l.max_budget_units.is_some_and(|m| a.units > m) {
        return Err("budget");
    }
    Ok(())
}

pub(super) fn device_allows(p: &CorePolicy, device: &str, a: &Ask<'_>) -> bool {
    p.devices.get(device).is_some_and(|l| layer_allows(l, a).is_ok())
}

/// Intersects a request with every policy layer. Going beyond any of them refuses the request
/// instead of quietly narrowing it. Returns the digest of what is in effect.
pub(super) fn effective(p: &CorePolicy, name: &str, a: &Ask<'_>) -> Result<Digest32, Reject> {
    let engine = p
        .engines
        .get(a.engine)
        .ok_or_else(|| denied(format!("{name}: engine {:?} is not allowed", a.engine)))?;
    for (layer, l) in [("workspace", &p.workspace), ("persona", &p.persona), ("engine", engine)] {
        layer_allows(l, a).map_err(|what| denied(format!("{name}: {what} exceed the {layer} policy")))?;
    }
    if !p.devices.keys().any(|d| device_allows(p, d, a)) {
        return Err(denied(format!("{name}: exceeds the policy of every device")));
    }
    Ok(Canon::new("wovra/effective-policy/v1")
        .list(a.write)
        .list(a.read)
        .list(a.needs)
        .str(a.engine)
        .str(a.model)
        .num(a.units)
        .finish())
}

fn node_paths(n: &v1::GraphNodeSpec) -> (Vec<String>, Vec<String>) {
    match n.write_policy.as_ref().and_then(|p| p.policy.as_ref()) {
        Some(Policy::WriteSubset(w)) => {
            let sorted = |v: &[String]| v.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
            (sorted(&w.allowed_paths), sorted(&w.allowed_read_paths))
        }
        _ => (vec![], vec![]),
    }
}

fn spec_digest(n: &v1::GraphNodeSpec) -> Digest32 {
    let (write, read) = node_paths(n);
    let deps: BTreeSet<_> = n.deps.iter().cloned().collect();
    Canon::new("wovra/node-spec/v1")
        .str(&n.node_id)
        .str(&n.title)
        .str(&n.goal)
        .list(&n.non_goals)
        .list(&deps)
        .num(n.task_kind as u64)
        .list(&write)
        .list(&read)
        .num(n.result_kind as u64)
        .str(&n.verify_cmd)
        .num(n.budget_units)
        .str(&n.engine)
        .str(&n.model)
        .list(&n.needs)
        .finish()
}

pub fn plan_digest(p: &v1::GraphPlan) -> Digest32 {
    let c = Canon::new("wovra/graph-plan/v1")
        .str(&p.title)
        .str(&p.goal)
        .str(&p.base)
        .str(&p.target_branch)
        .num(p.budget_units)
        .num(p.max_depth.into())
        .num(p.max_concurrency.into())
        .str(&p.combo_test_cmd)
        .num(p.nodes.len() as u64);
    p.nodes.iter().fold(c, |c, n| c.bytes(&spec_digest(n))).finish()
}

/// Resolves a verification command reference against the workspace's authoritative trusted
/// templates (P0 #3). Raw unverified shell strings are strictly refused.
pub(super) fn resolve_verify_template(
    policy: &CorePolicy,
    verify_ref: &str,
) -> Result<VerifyTemplate, Reject> {
    let key = verify_ref.trim();
    if key.is_empty() {
        return Err(denied("verification command must name a trusted workspace template"));
    }
    if let Some(t) = policy.verify_templates.get(key) {
        return Ok(t.clone());
    }
    if let Some(t) = policy.verify_templates.values().find(|t| t.command == key) {
        return Ok(t.clone());
    }
    Err(denied(format!("verify command {key:?} is not a trusted workspace verification template")))
}

fn trust_policy(p: &CorePolicy, tmpl: &VerifyTemplate) -> Digest32 {
    Canon::new("wovra/trust-policy/v1")
        .num(p.allow_single_host_self_verify.into())
        .num(tmpl.mac_only.into())
        .num(tmpl.requires_history_access.into())
        .str(&tmpl.id)
        .str(&tmpl.command)
        .list(&tmpl.required_needs)
        .finish()
}

/// Digest of exactly the upstream results a node builds on. `None` while one is missing.
fn closure(base: &str, deps: &[String], nodes: &BTreeMap<String, GraphNode>) -> Option<Digest32> {
    let deps: BTreeSet<_> = deps.iter().collect();
    let mut c = Canon::new("wovra/input-closure/v1").str(base).num(deps.len() as u64);
    for d in deps {
        let n = nodes.get(d)?;
        c = c.str(d).str(&n.accepted.as_ref()?.manifest).bytes(&n.closure_digest?);
    }
    Some(c.finish())
}

// ----------------------------------------------------------------- admission

pub(super) struct Proposal<'p> {
    pub graph_id: &'p str,
    pub session: &'p str,
    pub creator: &'p str,
    pub command: &'p str,
    pub plan: &'p v1::GraphPlan,
    /// Budget the plan has to live on. `None`: the command brings its own.
    pub parent: Option<String>,
}

pub(super) fn trusted(tx: &Tx<'_>) -> Result<(CorePolicy, RepoRoot), Reject> {
    let u = tx.u();
    match (&u.policy, &u.repo) {
        (Some(p), Some(r)) => Ok((p.clone(), r.clone())),
        _ => Err(denied("no trusted policy and repository are configured")),
    }
}

/// Opens the budget of a command that brings its own, out of what the workspace has left.
pub(super) fn open_budget(
    tx: &mut Tx<'_>,
    creator: &str,
    buddy: &str,
    command: &str,
    pricing: &str,
    units: u64,
) -> Result<String, Reject> {
    let id = Canon::new("wovra/parent-budget/v1").str(creator).str(command).id("pb");
    let w = tx.ws();
    let free = w.budget_total.saturating_sub(w.budget_reserved).saturating_sub(w.budget_spent);
    if units > free {
        return Err(Reject::new(ErrorCode::BudgetExceeded, format!("needs {units} units, {free} available")));
    }
    tx.budget(|b| b.open_parent(&id, buddy, command, pricing, units)).map_err(budget_reject)?;
    tx.edit_ws(|w| w.budget_reserved += units);
    Ok(id)
}

pub(super) fn budget_reject(e: budget::BudgetError) -> Reject {
    use budget::BudgetError as E;
    let code = match e {
        E::NotFound => ErrorCode::NotFound,
        E::IdReused | E::RequestUsed => ErrorCode::IdReused,
        E::Exceeded | E::Overflow => ErrorCode::BudgetExceeded,
        E::CostUnknown => ErrorCode::ResultUnknown,
        E::BuddyBusy | E::Closed => ErrorCode::VersionConflict,
    };
    Reject::new(code, e.text())
}

/// Ensures a durable `CommandControlState` exists for `parent_budget`.
/// R3 P1 #10: Persists a restart-safe `deadline_wall_ms` computed from `now.wall_ms + max_duration_ms`.
pub(super) fn ensure_control(
    tx: &mut Tx<'_>,
    parent_budget: &str,
    origin_command_id: &str,
) -> CommandControlState {
    if let Some(c) = tx.u().command_controls.get(parent_budget) {
        return c.clone();
    }
    let max_ms = tx
        .u()
        .policy
        .as_ref()
        .map_or(LeadBounds::default().max_duration_ms, |p| p.lead_bounds.max_duration_ms);
    let deadline_wall_ms = if max_ms > 0 { tx.now.wall_ms.saturating_add(max_ms) } else { 0 };
    let ctrl = CommandControlState {
        parent_budget: parent_budget.to_owned(),
        origin_command_id: origin_command_id.to_owned(),
        started_at_mono_ms: tx.now.mono_ms,
        started_at_home_epoch: Some(tx.ws().epoch),
        started_at_wall_ms: tx.now.wall_ms,
        deadline_wall_ms,
        replans: 0,
        clarifications: 0,
        subagents_spawned: 0,
        tool_calls: 0,
        seen_plan_digests: BTreeSet::new(),
        seen_replan_triggers: BTreeSet::new(),
    };
    tx.put_u(UnifiedChange::CommandControl(ctrl.clone()));
    ctrl
}

/// A capped command with no persisted wall deadline requires a start in the current Home epoch.
pub(super) fn duration_for_control(tx: &Tx<'_>, ctrl: &CommandControlState) -> CommandDurationStatus {
    let max_ms = tx
        .u()
        .policy
        .as_ref()
        .map_or(LeadBounds::default().max_duration_ms, |p| p.lead_bounds.max_duration_ms);
    if max_ms == 0 && ctrl.deadline_wall_ms == 0 {
        return CommandDurationStatus::Uncapped;
    }
    if ctrl.deadline_wall_ms == 0 && ctrl.started_at_home_epoch != Some(tx.ws().epoch) {
        return CommandDurationStatus::UnknownAfterRestartPaused;
    }
    let wall_rem = if ctrl.deadline_wall_ms > 0 {
        let wall_deadline = if max_ms > 0 && ctrl.started_at_wall_ms > 0 {
            ctrl.started_at_wall_ms.saturating_add(max_ms).min(ctrl.deadline_wall_ms)
        } else {
            ctrl.deadline_wall_ms
        };
        Some(wall_deadline.saturating_sub(tx.now.wall_ms))
    } else if max_ms > 0 && ctrl.started_at_wall_ms > 0 {
        Some(ctrl.started_at_wall_ms.saturating_add(max_ms).saturating_sub(tx.now.wall_ms))
    } else {
        None
    };
    let mono_rem = if max_ms > 0 && tx.now.mono_ms >= ctrl.started_at_mono_ms {
        Some(ctrl.started_at_mono_ms.saturating_add(max_ms).saturating_sub(tx.now.mono_ms))
    } else {
        None
    };
    let rem = match (wall_rem, mono_rem) {
        (Some(w), Some(m)) => w.min(m),
        (Some(w), None) => w,
        (None, Some(m)) => m,
        (None, None) => return CommandDurationStatus::UnknownAfterRestartPaused,
    };
    if rem == 0 { CommandDurationStatus::Expired } else { CommandDurationStatus::Remaining(rem) }
}

pub(super) fn check_duration(tx: &Tx<'_>, ctrl: &CommandControlState) -> Result<(), Reject> {
    match duration_for_control(tx, ctrl) {
        CommandDurationStatus::Uncapped | CommandDurationStatus::Remaining(_) => Ok(()),
        CommandDurationStatus::Expired => {
            Err(Reject::new(ErrorCode::BudgetExceeded, "command duration limit exceeded"))
        }
        CommandDurationStatus::UnknownAfterRestartPaused => Err(Reject::new(
            ErrorCode::ResultUnknown,
            "command deadline unknown after restart; paused pending reconciliation",
        )),
    }
}

/// R4 P1 #10: Command duration status for `parent_budget` (covers tasks AND child jobs).
pub(super) fn duration_for_budget(tx: &Tx<'_>, parent_budget: &str) -> CommandDurationStatus {
    if parent_budget.is_empty() {
        return CommandDurationStatus::Uncapped;
    }
    let Some(ctrl) = tx.u().command_controls.get(parent_budget) else {
        return CommandDurationStatus::Uncapped;
    };
    duration_for_control(tx, ctrl)
}

/// R4 P1 #10: Command duration status for the command owning `task_id`.
pub(super) fn duration_for_task(tx: &Tx<'_>, task_id: &str) -> CommandDurationStatus {
    let Some(ext) = tx.u().tasks.get(task_id) else {
        return CommandDurationStatus::Uncapped;
    };
    duration_for_budget(tx, &ext.parent_budget)
}

/// Creates a graph, or the next version of one. Every way to a plan ends here, and either all
/// of it happens or, because the caller drops the transaction on an error, none.
pub(super) fn admit(tx: &mut Tx<'_>, p: &Proposal<'_>, cause: &str) -> Result<Graph, Reject> {
    let (policy, repo) = trusted(tx)?;
    let check = validate_plan(p.plan, policy.max_depth)?;
    let max_parallel = policy.max_concurrency.unwrap_or(wovra_protocol::MAX_GRAPH_CONCURRENCY);
    if p.plan.max_concurrency > max_parallel.min(wovra_protocol::MAX_GRAPH_CONCURRENCY) {
        return Err(denied("the plan asks for more parallel work than is allowed"));
    }
    // P0 #3: Resolve combo_test_cmd against trusted workspace verification templates too!
    let _combo_tmpl = resolve_verify_template(&policy, &p.plan.combo_test_cmd)?;
    let new_digest = plan_digest(p.plan);
    let prev = tx.u().graphs.get(p.graph_id).cloned();
    if let Some(g) = &prev {
        if g.finished() || g.status == GraphStatus::CancelRequested || g.session != p.session {
            return Err(Reject::new(ErrorCode::VersionConflict, "the graph can no longer change"));
        }
        // R3 P0 #5: Refuse replanning while ANY allowance under the parent budget is CostUnknown/overrun.
        if tx.u().budget.parent_has_cost_unknown(&g.parent_budget) {
            return Err(conflict(g, "command budget has unresolved unknown cost or overrun"));
        }
        if p.plan.budget_units > g.budget_units {
            return Err(Reject::new(ErrorCode::BudgetExceeded, "a new plan cannot raise the graph budget"));
        }
        // P1 #13: Enforce durable replan bounds and deterministic convergence on duplicate/unchanged plans.
        let mut ctrl = ensure_control(tx, &g.parent_budget, p.command);
        check_duration(tx, &ctrl)?;
        if ctrl.replans >= policy.lead_bounds.max_replans {
            return Err(Reject::new(ErrorCode::BudgetExceeded, "maximum replan limit exceeded"));
        }
        if p.parent.is_some() && (new_digest == g.plan_digest || ctrl.seen_plan_digests.contains(&new_digest))
        {
            return Err(Reject::new(
                ErrorCode::VersionConflict,
                "unchanged or duplicate plan proposal rejected for convergence",
            ));
        }
        ctrl.replans += 1;
        ctrl.seen_plan_digests.insert(new_digest);
        tx.put_u(UnifiedChange::CommandControl(ctrl));
    }
    // A graph keeps the root it started from; another root needs another graph.
    let root = prev.as_ref().map_or(repo, |g| g.root.clone());
    if !p.plan.base.is_empty() && p.plan.base != root.base {
        return Err(Reject::new(ErrorCode::NotFound, "the plan starts from an unknown baseline"));
    }
    if !p.plan.target_branch.is_empty() && p.plan.target_branch != root.target_branch {
        return Err(denied("the plan names another target branch"));
    }
    let version = prev.as_ref().map_or(1, |g| g.version + 1);
    let old = prev.as_ref().map(|g| tx.u().nodes_of(&g.id, g.version)).unwrap_or_default();
    let specs: BTreeMap<&str, &v1::GraphNodeSpec> =
        p.plan.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut new_units = 0u64;
    for id in &check.order {
        let n = specs[id.as_str()];
        // P0 #3: Resolve every node's verify_cmd against trusted workspace verification templates!
        let tmpl = resolve_verify_template(&policy, &n.verify_cmd)?;
        let (write_paths, read_paths) = node_paths(n);
        let mut all_needs = n.needs.clone();
        for req in &tmpl.required_needs {
            if !all_needs.contains(req) {
                all_needs.push(req.clone());
            }
        }
        let ask = Ask {
            write: &write_paths,
            read: &read_paths,
            needs: &all_needs,
            engine: &n.engine,
            model: &n.model,
            units: n.budget_units,
        };
        let policy_digest = effective(&policy, &format!("node {id}"), &ask)?;
        let mut node = GraphNode {
            key: NodeRef {
                graph_id: p.graph_id.to_owned(),
                graph_version: version,
                node_id: id.clone(),
                execution_generation: 1,
            },
            rev: 0,
            task: None,
            depth: check.depths[id],
            write_paths,
            read_paths,
            spec_digest: spec_digest(n),
            closure_digest: closure(&root.base, &n.deps, &nodes),
            policy_digest,
            trust_policy_digest: trust_policy(&policy, &tmpl),
            reused_from_task: None,
            accepted: None,
            waiting_path: false,
        };
        // Reuse needs matching plan inputs, frozen executor provenance, and the originating receipt.
        if let Some(o) = old.get(id)
            && let Some(done) = &o.accepted
            && let Some(task) = tx.task(&done.task)
            && task.state == TaskState::Succeeded
            && task.manifest == done.manifest
            && let Some(origin) = tx.u().tasks.get(&done.task).and_then(|x| x.node.as_ref())
            && origin.graph_id == o.key.graph_id
            && origin.node_id == o.key.node_id
            && jobs::passed_verification(tx, &task, Some((&origin.graph_id, origin.graph_version)))
                .is_some_and(|j| j.expected_result_commit == done.result_commit)
            && {
                let prov = jobs::provenance_of_task(tx, &done.task);
                !prov.is_empty() && !prov.contains("")
            }
            && node.closure_digest.is_some()
            && o.closure_digest == node.closure_digest
            && o.spec_digest == node.spec_digest
            && o.policy_digest == node.policy_digest
            && o.trust_policy_digest == node.trust_policy_digest
        {
            node.reused_from_task = Some(done.task.clone());
            node.accepted = Some(done.clone());
        } else {
            new_units = new_units.checked_add(n.budget_units).ok_or_else(|| invalid("budgets overflow"))?;
        }
        nodes.insert(id.clone(), node);
    }

    let (parent, owns_budget, budget_units) = match (&prev, &p.parent) {
        (Some(g), _) => {
            // Only what earlier versions neither used nor still have locked.
            let u = tx.u();
            let gone =
                u.tasks_of(&g.id).iter().map(|t| u.budget.committed_for(t)).fold(0, u64::saturating_add);
            if gone.checked_add(new_units).is_none_or(|n| n > g.budget_units) {
                return Err(Reject::new(
                    ErrorCode::BudgetExceeded,
                    "the unspent budget does not cover the new plan",
                ));
            }
            (g.parent_budget.clone(), g.owns_budget, g.budget_units)
        }
        (None, Some(id)) => {
            let free = tx.u().budget.parents.get(id).filter(|b| !b.closed).map_or(0, |b| b.free());
            if p.plan.budget_units > free {
                return Err(Reject::new(
                    ErrorCode::BudgetExceeded,
                    "the plan exceeds the budget of its command",
                ));
            }
            let mut ctrl = ensure_control(tx, id, p.command);
            ctrl.seen_plan_digests.insert(new_digest);
            tx.put_u(UnifiedChange::CommandControl(ctrl));
            (id.clone(), false, p.plan.budget_units)
        }
        (None, None) => {
            let id = open_budget(tx, p.creator, "", p.command, &policy.pricing_version, p.plan.budget_units)?;
            let mut ctrl = ensure_control(tx, &id, p.command);
            ctrl.seen_plan_digests.insert(new_digest);
            tx.put_u(UnifiedChange::CommandControl(ctrl));
            (id, true, p.plan.budget_units)
        }
    };
    if let Some(g) = &prev {
        retire(tx, g, cause);
    }
    let mut g = Graph {
        id: p.graph_id.to_owned(),
        session: p.session.to_owned(),
        creator: prev.as_ref().map_or_else(|| p.creator.to_owned(), |g| g.creator.clone()),
        parent_budget: parent,
        budget_units,
        owns_budget,
        version,
        rev: prev.as_ref().map_or(0, |g| g.rev),
        status: GraphStatus::Paused,
        wait: None,
        reason: String::new(),
        plan: p.plan.clone(),
        plan_digest: plan_digest(p.plan),
        approval: None,
        root,
        reserved_verifier_host: None,
        trust: VerificationTrust::Unspecified,
        integration_gen: prev.as_ref().map_or(0, |g| g.integration_gen),
        candidate: None,
    };
    open(tx, &mut g, &nodes, cause);
    for n in nodes.into_values() {
        put_node(tx, &g, n, cause);
    }
    Ok(g)
}

/// Moves an admitted version as far as it may go by itself: it waits for a verifier, then for
/// a person if its size or paths call for one, and only then runs.
fn open(tx: &mut Tx<'_>, g: &mut Graph, nodes: &BTreeMap<String, GraphNode>, cause: &str) {
    match verifier_check(tx, g, nodes) {
        Err(()) => {
            return set(tx, g, GraphStatus::Paused, Some(GraphWait::NoIndependentVerifierAvailable), cause);
        }
        Ok(reserved) => g.reserved_verifier_host = reserved,
    }
    let approved = g.approval.as_ref().is_some_and(|a| a.state == ApprovalState::Approved);
    if !approved && needs_approval(tx, g, nodes) {
        let w = tx.ws().clone();
        tx.edit_ws(|w| w.next_approval_no += 1);
        g.approval = Some(PlanApproval {
            id: format!("ap/{}.{}", incarnation(w.epoch), w.next_approval_no),
            plan_digest: g.plan_digest,
            graph_version: g.version,
            policy_generation: w.policy_generation,
            expires_at_ms: tx.now.wall_ms + w.limits.approval_ttl_ms,
            state: ApprovalState::Pending,
            decided_by: None,
        });
        return set(tx, g, GraphStatus::AwaitingPlanApproval, Some(GraphWait::PlanApproval), cause);
    }
    set(tx, g, GraphStatus::Running, None, cause);
}

fn needs_approval(tx: &Tx<'_>, g: &Graph, nodes: &BTreeMap<String, GraphNode>) -> bool {
    let Some(p) = &tx.u().policy else { return true };
    let restricted: Vec<String> = p.restricted_paths.iter().cloned().collect();
    p.require_plan_approval
        || g.plan.budget_units > p.auto_approve_units
        || nodes.values().any(|n| paths_overlap(&n.write_paths, &restricted))
}

/// Whether the whole graph can be checked by somebody who took no part in it. Returns the host
/// to keep free for that; `None` stands for the single-Mac exception, which this never widens.
fn verifier_check(tx: &Tx<'_>, g: &Graph, nodes: &BTreeMap<String, GraphNode>) -> Result<Option<String>, ()> {
    let specs: BTreeMap<_, _> = g.plan.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
    let mut node_reqs: Vec<(BTreeSet<String>, BTreeSet<String>)> = vec![];
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut all_needs: BTreeSet<String> = BTreeSet::new();
    let policy = tx.u().policy.clone().unwrap_or_default();
    let combo_tmpl = resolve_verify_template(&policy, &g.plan.combo_test_cmd).map_err(|_| ())?;
    all_needs.extend(combo_tmpl.required_needs.iter().cloned());
    let mut all_mac_only = combo_tmpl.mac_only;
    for (id, n) in nodes {
        let spec = specs[id.as_str()];
        let tmpl = resolve_verify_template(&policy, &spec.verify_cmd).map_err(|_| ())?;
        all_mac_only &= tmpl.mac_only;
        let mut node_needs: BTreeSet<String> = spec.needs.iter().cloned().collect();
        node_needs.extend(tmpl.required_needs.iter().cloned());
        all_needs.extend(node_needs.iter().cloned());
        if let Some(a) = &n.accepted {
            // R3 P0 #9: Revalidate originating attempt provenance (never trust stale cached hosts!).
            let live_prov = jobs::provenance_of_task(tx, &a.task);
            if a.executor_hosts.is_empty()
                || a.executor_hosts.contains("")
                || live_prov.is_empty()
                || live_prov.contains("")
            {
                return Err(());
            }
            done.extend(a.executor_hosts.iter().cloned());
            done.extend(live_prov);
            continue;
        }
        let needs_vec: Vec<String> = node_needs.iter().cloned().collect();
        let ask = Ask {
            write: &n.write_paths,
            read: &n.read_paths,
            needs: &needs_vec,
            engine: &spec.engine,
            model: &spec.model,
            units: spec.budget_units,
        };
        let online_for_node = jobs::online_hosts(tx, &g.session, &node_needs);
        let execs: BTreeSet<String> = online_for_node
            .iter()
            .filter(|h| device_allows(&policy, &h.device, &ask))
            .map(|h| h.host_id.clone())
            .collect();
        // R3 P0 #3: Enforce `is_mac == true` whenever the node's template is `mac_only`!
        let n_verifs: BTreeSet<String> = online_for_node
            .iter()
            .filter(|h| {
                h.can_verify
                    && (!tmpl.requires_history_access || h.history_access)
                    && (!tmpl.mac_only || h.is_mac)
            })
            .map(|h| h.host_id.clone())
            .collect();
        node_reqs.push((execs, n_verifs));
    }
    // R3 P0 #3: Graph BuildCandidate & IntegrateGraph ALWAYS require `history_access == true`, AND
    // enforce `is_mac == true` whenever `combo_test_cmd` template is `mac_only`!
    let verifiers: BTreeSet<String> = jobs::online_hosts(tx, &g.session, &all_needs)
        .into_iter()
        .filter(|h| h.can_verify && h.history_access && (!combo_tmpl.mac_only || h.is_mac))
        .map(|h| h.host_id)
        .collect();
    let keeps_working = |v: &String| {
        node_reqs
            .iter()
            .all(|(execs, n_verifs)| execs.iter().any(|he| he != v && n_verifs.iter().any(|nv| nv != he)))
    };
    if let Some(v) = verifiers.iter().find(|v| !done.contains(*v) && keeps_working(v)) {
        return Ok(Some(v.clone()));
    }
    match jobs::only_online_mac(tx, &g.session, &all_needs, true) {
        Some(mac)
            if policy.allow_single_host_self_verify
                && all_mac_only
                && verifiers.iter().all(|v| *v == mac)
                && done.iter().all(|h| *h == mac)
                && node_reqs.iter().all(|(e, nv)| e.contains(&mac) && nv.contains(&mac)) =>
        {
            Ok(None)
        }
        _ => Err(()),
    }
}

// --------------------------------------------------------------------- rows

pub(super) fn set(tx: &mut Tx<'_>, g: &mut Graph, status: GraphStatus, wait: Option<GraphWait>, cause: &str) {
    if g.rev > 0 && g.status == status && g.wait == wait && tx.u().graphs.get(&g.id) == Some(g) {
        return;
    }
    g.status = status;
    g.wait = wait;
    g.reason = wait.map(|w| w.text().to_owned()).unwrap_or_default();
    g.rev += 1;
    tx.emit(
        &Feed::Graph(g.session.clone()),
        cause,
        event::Kind::GraphChanged(v1::GraphChanged {
            graph_id: g.id.clone(),
            session: g.session.clone(),
            graph_version: g.version,
            rev: g.rev,
            status: status as i32,
            title: g.plan.title.clone(),
            plan_digest: g.plan_digest.to_vec(),
            verification_trust: g.trust as i32,
            reason: g.reason.clone(),
        }),
    );
    tx.put_u(UnifiedChange::Graph(g.clone()));
}

pub(super) fn put_node(tx: &mut Tx<'_>, g: &Graph, mut n: GraphNode, cause: &str) {
    n.rev += 1;
    tx.put_u(UnifiedChange::Node(n.clone()));
    announce_node(tx, g, &n, cause);
}

fn announce_node(tx: &mut Tx<'_>, g: &Graph, n: &GraphNode, cause: &str) {
    let Some(spec) = g.plan.nodes.iter().find(|s| s.node_id == n.key.node_id) else { return };
    let task = n.task.as_ref().or(n.reused_from_task.as_ref()).cloned().unwrap_or_default();
    let (status, reason) = node_status(tx, g, n);
    tx.emit(
        &Feed::Graph(g.session.clone()),
        cause,
        event::Kind::GraphNodeChanged(v1::GraphNodeChanged {
            graph_id: g.id.clone(),
            graph_version: n.key.graph_version,
            node_id: n.key.node_id.clone(),
            rev: n.rev,
            status: status as i32,
            execution_generation: n.key.execution_generation,
            task,
            title: spec.title.clone(),
            deps: spec.deps.clone(),
            task_kind: spec.task_kind,
            verification_trust: n.accepted.as_ref().map_or(0, |a| a.trust as i32),
            reason,
        }),
    );
}

/// A projection of the task, never a state of its own.
fn node_status(tx: &Tx<'_>, g: &Graph, n: &GraphNode) -> (NodeStatus, String) {
    if n.accepted.is_some() {
        return (NodeStatus::Succeeded, String::new());
    }
    let Some(t) = n.task.as_ref().and_then(|t| tx.task(t)) else {
        return if ready(g, n, &tx.u().nodes_of(&g.id, g.version)) {
            (NodeStatus::QueuedWaitPath, WaitReason::PathLock.text().to_owned())
        } else {
            (NodeStatus::PendingDeps, String::new())
        };
    };
    let s = match t.state {
        TaskState::Queued => NodeStatus::Queued,
        TaskState::Leased | TaskState::Claimed | TaskState::Running => NodeStatus::Running,
        TaskState::Verifying | TaskState::Succeeded => NodeStatus::Verifying,
        TaskState::Failed => NodeStatus::Failed,
        TaskState::Cancelled => NodeStatus::Cancelled,
        TaskState::Reconciling => NodeStatus::Reconciling,
        _ => NodeStatus::Waiting,
    };
    (s, t.reason)
}

/// Called for every visible change of a task, so that the node shows it too.
pub(super) fn task_changed(tx: &mut Tx<'_>, t: &Task, cause: &str) {
    let Some(key) = tx.u().tasks.get(&t.id).and_then(|x| x.node.clone()) else { return };
    let Some(g) = tx.u().graphs.get(&key.graph_id).cloned() else { return };
    if g.version == key.graph_version
        && let Some(n) = tx.u().nodes.get(&key).cloned()
    {
        put_node(tx, &g, n, cause);
    }
}

fn ready(g: &Graph, n: &GraphNode, nodes: &BTreeMap<String, GraphNode>) -> bool {
    g.plan
        .nodes
        .iter()
        .find(|s| s.node_id == n.key.node_id)
        .is_some_and(|s| s.deps.iter().all(|d| nodes.get(d).is_some_and(|d| d.accepted.is_some())))
}

// --------------------------------------------------------- cancel and replace

/// Takes everything back that an old version could still do. What already runs keeps its slot
/// and its paths until it is proven gone; a publication already sent is left to finish.
fn retire(tx: &mut Tx<'_>, g: &Graph, cause: &str) {
    void_plan_approval(tx, g);
    for (id, n) in tx.u().nodes_of(&g.id, g.version) {
        tx.emit(
            &Feed::Graph(g.session.clone()),
            cause,
            event::Kind::GraphNodeDeleted(v1::GraphNodeDeleted {
                graph_id: g.id.clone(),
                graph_version: g.version,
                node_id: id,
                rev: n.rev + 1,
            }),
        );
    }
    stop_all(tx, g, cause);
}

fn void_plan_approval(tx: &mut Tx<'_>, g: &Graph) {
    if let Some(mut a) = g.approval.clone()
        && matches!(a.state, ApprovalState::Pending | ApprovalState::Approved)
    {
        a.state = ApprovalState::Invalidated;
        tx.put_u(UnifiedChange::Graph(Graph { approval: Some(a), ..g.clone() }));
    }
}

fn stop_all(tx: &mut Tx<'_>, g: &Graph, cause: &str) {
    effects_v2::void_for_graph(tx, &g.id, cause);
    let jobs: Vec<_> = tx
        .u()
        .jobs
        .values()
        .filter(|j| j.graph.as_ref().is_some_and(|(id, _)| *id == g.id))
        .cloned()
        .collect();
    jobs.into_iter().for_each(|j| jobs::seal(tx, j));
    for id in tx.u().tasks_of(&g.id) {
        if let Some(t) = tx.task(&id).filter(|t| !is_terminal(t.state) && !t.cancel_requested) {
            client::cancel_task(tx, t, cause);
        }
    }
}

pub(super) fn cancel(tx: &mut Tx<'_>, mut g: Graph, cause: &str) {
    void_plan_approval(tx, &g);
    if let Some(now) = tx.u().graphs.get(&g.id) {
        g.approval = now.approval.clone();
    }
    set(tx, &mut g, GraphStatus::CancelRequested, Some(GraphWait::StopProof), cause);
    stop_all(tx, &g, cause);
}

/// Nothing of the graph runs, may run, or has an unknown cost or outcome.
/// P0 #5: Checks ALL allowances under `g.parent_budget` (including job allowances), not only tasks!
fn all_settled(tx: &Tx<'_>, g: &Graph) -> bool {
    let u = tx.u();
    !u.budget.parent_has_cost_unknown(&g.parent_budget)
        && u.tasks_of(&g.id).iter().all(|id| {
            tx.task(id).is_none_or(|t| is_terminal(t.state) && t.unproven.is_empty())
                && !u.budget.cost_unknown(id)
        })
        && !u.jobs.values().any(|j| j.occupies_slot() && j.graph.as_ref().is_some_and(|(id, _)| *id == g.id))
        && !effects_v2::unresolved_for_graph(tx, &g.id)
}

// ----------------------------------------------------------------- progress

/// Moves every graph as far as recorded facts allow. Running it again changes nothing.
pub(super) fn advance(tx: &mut Tx<'_>) {
    let ids: Vec<String> = tx.u().graphs.values().filter(|g| !g.finished()).map(|g| g.id.clone()).collect();
    for id in ids {
        let Some(mut g) = tx.u().graphs.get(&id).cloned() else { continue };
        match g.status {
            GraphStatus::CancelRequested if all_settled(tx, &g) => {
                set(tx, &mut g, GraphStatus::Cancelled, None, "");
            }
            GraphStatus::Paused if g.wait == Some(GraphWait::NoIndependentVerifierAvailable) => {
                let nodes = tx.u().nodes_of(&g.id, g.version);
                open(tx, &mut g, &nodes, "");
            }
            GraphStatus::AwaitingPlanApproval => refresh_approval(tx, &mut g),
            GraphStatus::Running => run(tx, &mut g),
            _ => {}
        }
        if g.status == GraphStatus::ReadyToIntegrate {
            integrate(tx, &mut g);
        }
        if g.status == GraphStatus::Integrating {
            integration_result(tx, &mut g);
        }
    }
    close_budgets(tx);
}

fn refresh_approval(tx: &mut Tx<'_>, g: &mut Graph) {
    let Some(a) = g.approval.as_mut().filter(|a| a.state == ApprovalState::Pending) else { return };
    if a.policy_generation != tx.ws().policy_generation {
        // Shown under other permissions; ask again under the current ones.
        a.state = ApprovalState::Invalidated;
        let nodes = tx.u().nodes_of(&g.id, g.version);
        open(tx, g, &nodes, "");
    } else if tx.now.wall_ms >= a.expires_at_ms {
        a.state = ApprovalState::Invalidated;
        set(tx, g, GraphStatus::Paused, Some(GraphWait::PlanApprovalExpired), "");
    }
}

fn run(tx: &mut Tx<'_>, g: &mut Graph) {
    if tx.base.dispatch_paused {
        return;
    }
    // P0 #5: Block graph advancement while ANY allowance under the parent budget is CostUnknown/overrun!
    if tx.u().budget.parent_has_cost_unknown(&g.parent_budget) {
        return;
    }
    let mut nodes = tx.u().nodes_of(&g.id, g.version);
    let (mut failed, mut live) = (false, false);
    for id in nodes.keys().cloned().collect::<Vec<_>>() {
        let mut n = nodes[&id].clone();
        let Some(t) = n.task.as_ref().filter(|_| n.accepted.is_none()).and_then(|t| tx.task(t)) else {
            continue;
        };
        if t.state == TaskState::Succeeded {
            // P0 #4 & #5: Only accept a node once stop proof, ALL parent/task billing, and effects
            // are settled AND this version's verification job passed!
            if !t.unproven.is_empty()
                || tx.u().budget.cost_unknown(&t.id)
                || tx.u().budget.parent_has_cost_unknown(&g.parent_budget)
                || tx.has_unresolved_effects(&t.id)
            {
                live = true;
                continue;
            }
            let Some(job) = jobs::passed_verification(tx, &t, Some((&g.id, g.version))) else {
                live = true;
                continue;
            };
            let executor_hosts = jobs::all_upstream_hosts(tx, &t.id);
            // P0 #9: Never accept a node with missing frozen historical host_id!
            if executor_hosts.is_empty() || executor_hosts.contains("") {
                live = true;
                continue;
            }
            let executor = t
                .last_attempt
                .as_ref()
                .and_then(|a| tx.attempt(a))
                .filter(|a| !a.host_id.is_empty() && a.host_binding_gen > 0)
                .map(|a| a.host_id)
                .unwrap_or_default();
            if executor.is_empty() {
                live = true;
                continue;
            }
            let trust = job.trust();
            n.accepted = Some(NodeAcceptance {
                task: t.id.clone(),
                manifest: t.manifest.clone(),
                result_commit: job.expected_result_commit,
                executor_host: executor,
                executor_hosts,
                trust,
            });
            put_node(tx, g, n.clone(), "");
            n.rev += 1;
            nodes.insert(id, n);
        } else if is_terminal(t.state) {
            failed = true;
        } else {
            live = true;
        }
    }
    if failed && !live {
        return set(tx, g, GraphStatus::Paused, Some(GraphWait::NodeFailed), "");
    }
    if nodes.values().all(|n| n.accepted.is_some()) {
        g.trust = nodes
            .values()
            .filter_map(|n| n.accepted.as_ref())
            .fold(VerificationTrust::Unspecified, |t, a| weaker(t, a.trust));
        return set(tx, g, GraphStatus::ReadyToIntegrate, None, "");
    }
    if failed {
        return;
    }
    // P1 #10: Refuse launching new downstream nodes once the command duration cap has elapsed!
    if let Some(ctrl) = tx.u().command_controls.get(&g.parent_budget)
        && check_duration(tx, ctrl).is_err()
    {
        return;
    }
    let specs = g.plan.nodes.clone();
    for spec in &specs {
        let Some(n) = nodes.get(&spec.node_id) else { continue };
        if n.task.is_some() || n.accepted.is_some() || !ready(g, n, &nodes) {
            continue;
        }
        // P0 #3: Revalidate current trusted verification template BEFORE creating a node task;
        // NEVER fall back to raw plan text if the template was removed or changed via SetPolicy!
        let Some(tmpl) =
            tx.u().policy.as_ref().and_then(|p| resolve_verify_template(p, &spec.verify_cmd).ok())
        else {
            return set(tx, g, GraphStatus::Paused, Some(GraphWait::NoIndependentVerifierAvailable), "");
        };
        // Set 1 to set 2: the node gets a task, and with it its paths, only when they are free.
        if path_holder(tx, "", &g.root.repo_id, &n.write_paths).is_some() {
            if !n.waiting_path {
                let n = GraphNode { waiting_path: true, ..n.clone() };
                put_node(tx, g, n, "");
            }
            continue;
        }
        // P1 #13: Respect durable subagent spawn bound per command.
        let max_sub = tx
            .u()
            .policy
            .as_ref()
            .map_or(LeadBounds::default().max_subagents, |p| p.lead_bounds.max_subagents);
        if let Some(ctrl) = tx.u().command_controls.get(&g.parent_budget)
            && ctrl.subagents_spawned >= max_sub
        {
            continue;
        }
        let n = start_node(tx, g, spec, &tmpl, n.clone(), &nodes);
        nodes.insert(spec.node_id.clone(), n);
    }
}

fn start_node(
    tx: &mut Tx<'_>,
    g: &Graph,
    spec: &v1::GraphNodeSpec,
    tmpl: &VerifyTemplate,
    mut n: GraphNode,
    nodes: &BTreeMap<String, GraphNode>,
) -> GraphNode {
    if let Some(mut ctrl) = tx.u().command_controls.get(&g.parent_budget).cloned() {
        ctrl.subagents_spawned += 1;
        tx.put_u(UnifiedChange::CommandControl(ctrl));
    }
    let mut needs = spec.needs.clone();
    for req in &tmpl.required_needs {
        if !needs.contains(req) {
            needs.push(req.clone());
        }
    }
    let mut salt = 0;
    let id = loop {
        let id = Canon::new("wovra/node-task/v1")
            .str(&g.id)
            .num(g.version)
            .str(&n.key.node_id)
            .num(n.key.execution_generation)
            .num(incarnation(tx.ws().epoch))
            .num(salt)
            .id("t");
        if tx.task(&id).is_none() {
            break id;
        }
        salt += 1;
    };
    n.task = Some(id.clone());
    n.waiting_path = false;
    n.closure_digest = closure(&g.root.base, &spec.deps, nodes);
    tx.put_u(UnifiedChange::TaskExt(TaskExt {
        task: id.clone(),
        kind: TaskKind::CodeEdit,
        result: ResultKind::GitArtifact,
        repo_id: g.root.repo_id.clone(),
        write_paths: n.write_paths.clone(),
        read_paths: n.read_paths.clone(),
        verify_cmd: tmpl.command.clone(),
        verify_template_id: tmpl.id.clone(),
        requires_history_access: tmpl.requires_history_access,
        mac_only_verify: tmpl.mac_only,
        engine: spec.engine.clone(),
        model: spec.model.clone(),
        policy_digest: n.policy_digest,
        node: Some(n.key.clone()),
        publish_key: None,
        frozen_root: None,
        bound_attempt: String::new(),
        bound_manifest: String::new(),
        expected_result_commit: String::new(),
        attempt_manifest_bindings: BTreeMap::new(),
        parent_budget: g.parent_budget.clone(),
        budget_units: spec.budget_units,
        turn_id: None,
    }));
    n.rev += 1;
    tx.put_u(UnifiedChange::Node(n.clone()));
    let mut t = Task::new(&id, &g.session, &g.creator);
    t.input = wovra_protocol::hex(&n.spec_digest);
    t.base = g.root.base.clone();
    t.needs = needs;
    lifecycle::requeue(tx, &mut t, "", &g.id);
    tx.u().nodes.get(&n.key).cloned().unwrap_or(n)
}

/// Set 2: the task or job whose paths would collide, other than `me`.
/// P0 #4 & #5: Retains path locks while ANY task on that path is non-terminal, has unproven stop,
/// has task or parent-level `CostUnknown`/overrun, or has unresolved effects, AND while ANY job
/// occupies a slot OR has a `CostUnknown`/overrun allowance on overlapping paths!
pub(super) fn path_holder(tx: &Tx<'_>, me: &str, repo: &str, paths: &[String]) -> Option<String> {
    let u = tx.u();
    let task = u.tasks.values().find(|x| {
        x.task != me
            && x.repo_id == repo
            && paths_overlap(&x.write_paths, paths)
            && tx.task(&x.task).is_some_and(|t| {
                // Standalone work takes its paths with its first attempt; merely queued, it
                // holds nothing. A node has a task only once its paths were free.
                let admitted = x.node.is_some() || t.last_attempt.is_some();
                admitted
                    && (!is_terminal(t.state)
                        || !t.unproven.is_empty()
                        || u.budget.cost_unknown(&x.task)
                        || u.budget.parent_has_cost_unknown(&x.parent_budget)
                        || tx.has_unresolved_effects(&x.task))
            })
    });
    let job = || {
        u.jobs.values().find(|j| {
            let locked_cost = u.budget.holder_cost_unknown(&j.assignment_id)
                || u.budget.parent_has_cost_unknown(&j.parent_budget);
            (j.occupies_slot() || locked_cost)
                && j.task.as_deref() != Some(me)
                && j.repo_id == repo
                && paths_overlap(&j.paths, paths)
        })
    };
    task.map(|t| t.task.clone()).or_else(|| job().map(|j| j.assignment_id.clone()))
}

/// P0 #4: Shared repo/path conflict gate checked BEFORE assigning ANY verification/build/integration
/// job (`NodeVerify`, `ComposeBaseline`, `BuildCandidate`, `IntegrateGraph`), excluding ONLY the
/// job's own subject!
pub(super) fn job_path_conflict(tx: &Tx<'_>, j: &VerificationJob) -> Option<String> {
    if j.paths.is_empty() {
        return None;
    }
    let u = tx.u();
    let own_task = j.task.as_deref();
    let own_graph = j.graph.as_ref().map(|(gid, _)| gid.as_str());
    let task_conflict = u.tasks.values().find(|x| {
        if own_task == Some(x.task.as_str()) {
            return false;
        }
        if own_task.is_none()
            && own_graph.is_some()
            && x.node.as_ref().is_some_and(|n| Some(n.graph_id.as_str()) == own_graph)
        {
            return false;
        }
        x.repo_id == j.repo_id
            && paths_overlap(&x.write_paths, &j.paths)
            && tx.task(&x.task).is_some_and(|t| {
                let admitted = x.node.is_some() || t.last_attempt.is_some();
                admitted
                    && (!is_terminal(t.state)
                        || !t.unproven.is_empty()
                        || u.budget.cost_unknown(&x.task)
                        || u.budget.parent_has_cost_unknown(&x.parent_budget)
                        || tx.has_unresolved_effects(&x.task))
            })
    });
    if let Some(t) = task_conflict {
        return Some(t.task.clone());
    }
    u.jobs
        .values()
        .find(|other| {
            if other.assignment_id == j.assignment_id {
                return false;
            }
            if own_task.is_some() && other.task.as_deref() == own_task {
                return false;
            }
            if own_task.is_none()
                && own_graph.is_some()
                && other.graph.as_ref().is_some_and(|(gid, _)| Some(gid.as_str()) == own_graph)
            {
                return false;
            }
            let locked_cost = u.budget.holder_cost_unknown(&other.assignment_id)
                || u.budget.parent_has_cost_unknown(&other.parent_budget);
            (other.occupies_slot() || locked_cost)
                && other.repo_id == j.repo_id
                && paths_overlap(&other.paths, &j.paths)
        })
        .map(|other| other.assignment_id.clone())
}

/// Physical instances of a graph, over all versions: what counts against its concurrency.
pub(super) fn instances(tx: &Tx<'_>, graph: &str) -> usize {
    let u = tx.u();
    let mine = |t: &str| u.tasks.get(t).and_then(|x| x.node.as_ref()).is_some_and(|n| n.graph_id == graph);
    tx.slot_attempts().iter().filter(|a| mine(&a.task)).count()
        + u.jobs
            .values()
            .filter(|j| j.occupies_slot() && j.graph.as_ref().is_some_and(|(id, _)| id == graph))
            .count()
}

pub(super) fn concurrency(tx: &Tx<'_>, g: &Graph) -> usize {
    let cap = tx
        .u()
        .policy
        .as_ref()
        .and_then(|p| p.max_concurrency)
        .unwrap_or(wovra_protocol::MAX_GRAPH_CONCURRENCY);
    let asked = if g.plan.max_concurrency == 0 { DEFAULT_MAX_CONCURRENCY } else { g.plan.max_concurrency };
    asked.min(cap).min(wovra_protocol::MAX_GRAPH_CONCURRENCY) as usize
}

/// Condition 3 of the gate: work of a graph runs only for its current, open version, from the
/// very inputs it was admitted with.
pub(super) fn node_may_run(tx: &Tx<'_>, key: &NodeRef) -> bool {
    let u = tx.u();
    let Some(g) = u.graphs.get(&key.graph_id) else { return false };
    let nodes = u.nodes_of(&g.id, g.version);
    let deps = g.plan.nodes.iter().find(|s| s.node_id == key.node_id).map(|s| &s.deps);
    g.version == key.graph_version
        && g.status == GraphStatus::Running
        && nodes.get(&key.node_id).is_some_and(|n| {
            n.key == *key && deps.is_some_and(|d| closure(&g.root.base, d, &nodes) == n.closure_digest)
        })
}

// -------------------------------------------------------------- integration

/// Requires a passing verification of every node under the current version, plus settled
/// stop proofs, ALL parent/graph billing, and effects (P0 #4 & #5).
fn integrate(tx: &mut Tx<'_>, g: &mut Graph) {
    let nodes = tx.u().nodes_of(&g.id, g.version);
    let complete = g.plan.nodes.iter().all(|s| nodes.get(&s.node_id).is_some_and(|n| n.accepted.is_some()));
    if !complete || nodes.len() != g.plan.nodes.len() {
        return;
    }
    if effects_v2::unresolved_for_graph(tx, &g.id) {
        return set(tx, g, GraphStatus::ReadyToIntegrate, Some(GraphWait::PublishUnknown), "");
    }
    let clean = !tx.u().budget.parent_has_cost_unknown(&g.parent_budget)
        && tx.u().tasks_of(&g.id).iter().all(|tid| {
            tx.task(tid).is_none_or(|t| t.unproven.is_empty())
                && !tx.u().budget.cost_unknown(tid)
                && !tx.has_unresolved_effects(tid)
        })
        && !tx
            .u()
            .jobs
            .values()
            .any(|j| j.occupies_slot() && j.graph.as_ref().is_some_and(|(gid, _)| gid == &g.id));
    if !clean {
        return set(tx, g, GraphStatus::ReadyToIntegrate, Some(GraphWait::StopProof), "");
    }
    // P0 #3: Revalidate combo_test_cmd template BEFORE starting integration (never fall back to raw text!).
    if tx.u().policy.as_ref().and_then(|p| resolve_verify_template(p, &g.plan.combo_test_cmd).ok()).is_none()
    {
        return set(tx, g, GraphStatus::Paused, Some(GraphWait::NoIndependentVerifierAvailable), "");
    }
    g.integration_gen += 1;
    g.candidate = None;
    set(tx, g, GraphStatus::Integrating, None, "");
    jobs::queue_for_graph(tx, g, &nodes, JobKind::BuildCandidate, None);
}

fn integration_result(tx: &mut Tx<'_>, g: &mut Graph) {
    // P0 #5: Block integration progression if ANY allowance under the parent budget is CostUnknown/overrun!
    if tx.u().budget.parent_has_cost_unknown(&g.parent_budget) {
        return;
    }
    let mine = |kind| {
        tx.u()
            .jobs
            .values()
            .filter(|j| {
                j.kind == kind
                    && j.graph == Some((g.id.clone(), g.version))
                    && j.integration_gen == g.integration_gen
                    && j.state == JobState::Settled
            })
            .max_by_key(|j| j.job_gen)
            .cloned()
    };
    let (build, test) = (mine(JobKind::BuildCandidate), mine(JobKind::IntegrateGraph));
    if [&build, &test].into_iter().flatten().any(|j| !j.passed()) {
        return set(tx, g, GraphStatus::Conflict, Some(GraphWait::IntegrationFailed), "");
    }
    let Some(build) = build else { return };
    let candidate = build.receipt.as_ref().and_then(|r| r.candidate.clone());
    match test {
        None => {
            let queued = tx.u().jobs.values().any(|j| {
                j.kind == JobKind::IntegrateGraph
                    && j.graph == Some((g.id.clone(), g.version))
                    && j.integration_gen == g.integration_gen
            });
            if !queued {
                let nodes = tx.u().nodes_of(&g.id, g.version);
                jobs::queue_for_graph(tx, g, &nodes, JobKind::IntegrateGraph, candidate);
            }
        }
        Some(test) => {
            // P0 #5: Bind the verified IntegrateGraph test digest and test log object into the candidate!
            let finalized = candidate.map(|mut c| {
                if let Some(r) = &test.receipt {
                    c.test_digest = r.result_digest;
                    c.test_log_object_sha256 = r.log_object_sha256;
                }
                c
            });
            g.candidate = finalized;
            g.trust = weaker(g.trust, weaker(build.trust(), test.trust()));
            set(tx, g, GraphStatus::AwaitingPublishApproval, None, "");
            // It can only fail for a reason that a later, explicit request will name.
            let _ = effects_v2::propose_publish(tx, EffectSubject::Graph(g.id.clone(), g.version), "");
        }
    }
}

/// Returns what a finished command did not use. A command with unknown cost stays open.
fn close_budgets(tx: &mut Tx<'_>) {
    let u = tx.u();
    let idle: Vec<_> = u
        .budget
        .parents
        .values()
        .filter(|p| !p.closed && p.reserved == 0)
        .filter(|p| u.graphs.values().all(|g| g.parent_budget != p.id || g.finished()))
        .filter(|p| {
            !u.jobs.values().any(|j| {
                j.parent_budget == p.id && !matches!(j.state, JobState::Released | JobState::Settled)
            })
        })
        .filter(|p| {
            u.tasks
                .values()
                .filter(|t| t.parent_budget == p.id)
                .all(|t| tx.task(&t.task).is_none_or(|t| is_terminal(t.state) && t.unproven.is_empty()))
        })
        .cloned()
        .collect();
    for p in idle {
        if tx.budget(|b| b.close_parent(&p.id)).is_ok() {
            tx.edit_ws(|w| {
                w.budget_reserved = w.budget_reserved.saturating_sub(p.total);
                w.budget_spent = w.budget_spent.saturating_add(p.spent);
            });
        }
    }
}

// ----------------------------------------------------------------- commands

type Res = Result<(), Reject>;

fn current(tx: &Tx<'_>, id: &str) -> Result<Graph, Reject> {
    tx.u().graphs.get(id).cloned().ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such graph"))
}
fn conflict(g: &Graph, msg: &str) -> Reject {
    Reject { entity: g.id.clone(), current_rev: g.rev, ..Reject::new(ErrorCode::VersionConflict, msg) }
}

fn cancel_mark(graph: &str, creator: &str, command: &str) -> CancelMark {
    CancelMark {
        task: format!("graph:{graph}"),
        creator: creator.to_owned(),
        submit_command: command.to_owned(),
    }
}

pub(super) fn create(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::CreateGraph) -> Res {
    if tx.u().graphs.contains_key(&m.graph_id) {
        return Err(Reject::new(ErrorCode::IdReused, "graph id already exists"));
    }
    if tx.base.cancel_marks.contains(&cancel_mark(&m.graph_id, &d.id, cmd)) {
        return Err(Reject::new(ErrorCode::VersionConflict, "cancelled before it arrived"));
    }
    let plan = m.plan.as_ref().ok_or_else(|| invalid("missing plan"))?;
    let p = Proposal {
        graph_id: &m.graph_id,
        session: &m.session,
        creator: &d.id,
        command: cmd,
        plan,
        parent: None,
    };
    admit(tx, &p, cmd).map(|_| ())
}

/// Online only. Exactly one answer counts, and only for the plan that was shown.
pub(super) fn decide_plan(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::DecideGraphPlan) -> Res {
    let mut g = current(tx, &m.graph_id)?;
    // R3 P0 #5: Block DecideGraphPlan while ANY allowance under the parent budget is CostUnknown/overrun!
    if tx.u().budget.parent_has_cost_unknown(&g.parent_budget) {
        return Err(conflict(&g, "command budget has unresolved unknown cost or overrun"));
    }
    let Some(mut a) = g
        .approval
        .clone()
        .filter(|a| a.state == ApprovalState::Pending && g.status == GraphStatus::AwaitingPlanApproval)
    else {
        return Err(conflict(&g, "already decided or no longer valid"));
    };
    if m.graph_version != g.version
        || a.graph_version != g.version
        || m.plan_digest[..] != a.plan_digest[..]
        || a.plan_digest != g.plan_digest
        || m.expires_at_ms != a.expires_at_ms
    {
        return Err(conflict(&g, "the plan differs from what was shown"));
    }
    if m.policy_generation != a.policy_generation || a.policy_generation != tx.ws().policy_generation {
        return Err(conflict(&g, "permissions changed since it was shown"));
    }
    if tx.now.wall_ms >= a.expires_at_ms {
        return Err(conflict(&g, "approval expired"));
    }
    a.decided_by = Some(d.id.clone());
    if m.verdict != Verdict::Approve as i32 {
        a.state = ApprovalState::Refused;
        g.approval = Some(a);
        set(tx, &mut g, GraphStatus::Failed, None, cmd);
        return Ok(());
    }
    a.state = ApprovalState::Approved;
    g.approval = Some(a);
    let nodes = tx.u().nodes_of(&g.id, g.version);
    // Machines may have gone since the plan was shown.
    open(tx, &mut g, &nodes, cmd);
    Ok(())
}

pub(super) fn cancel_command(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::CancelGraph) -> Res {
    let Some(g) = tx.u().graphs.get(&m.graph_id).cloned() else {
        if m.create_command.is_empty() {
            return Err(Reject::new(ErrorCode::NotFound, "no such graph"));
        }
        tx.log(Change::CancelMark(cancel_mark(&m.graph_id, &d.id, &m.create_command)));
        return Ok(());
    };
    if matches!(g.status, GraphStatus::CancelRequested | GraphStatus::Cancelled) {
        return Ok(());
    }
    // Withdrawing one's own command does not require having seen the revision.
    let own = g.creator == d.id && !m.create_command.is_empty() && m.expected_rev == 0;
    if g.finished() || (!own && m.expected_rev != g.rev) {
        return Err(conflict(&g, "graph changed"));
    }
    cancel(tx, g, cmd);
    Ok(())
}

pub(super) fn replan(tx: &mut Tx<'_>, cmd: &str, m: &v1::TriggerReplan) -> Res {
    let g = current(tx, &m.graph_id)?;
    if m.graph_version != g.version || m.expected_rev != g.rev {
        return Err(conflict(&g, "graph changed"));
    }
    // R3 P0 #5: Block TriggerReplan while ANY allowance under the parent budget is CostUnknown/overrun!
    if tx.u().budget.parent_has_cost_unknown(&g.parent_budget) {
        return Err(conflict(&g, "command budget has unresolved unknown cost or overrun"));
    }
    // P1 #13: Bind TriggerReplan to `(origin_command_id, current_graph_version)` and reject
    // blind unchanged re-admissions when nothing in policy/trust/failure changed!
    let mut ctrl = ensure_control(tx, &g.parent_budget, cmd);
    let trigger_key = (ctrl.origin_command_id.clone(), g.version);
    if !ctrl.seen_replan_triggers.insert(trigger_key) {
        return Err(conflict(&g, "replan already triggered for this command and graph version"));
    }
    let policy_changed = tx.u().policy.as_ref().is_some_and(|pol| {
        let nodes = tx.u().nodes_of(&g.id, g.version);
        g.plan.nodes.iter().any(|spec| {
            let Ok(tmpl) = resolve_verify_template(pol, &spec.verify_cmd) else {
                return true;
            };
            let new_tp = trust_policy(pol, &tmpl);
            nodes.get(&spec.node_id).is_some_and(|n| n.trust_policy_digest != new_tp)
        })
    });
    let reason_non_empty = !m.reason.trim().is_empty();
    let stalled = matches!(g.status, GraphStatus::Paused | GraphStatus::Conflict);
    if !policy_changed && !stalled && !reason_non_empty {
        return Err(conflict(&g, "replan requires a policy change, failure/conflict, or explicit reason"));
    }
    tx.put_u(UnifiedChange::CommandControl(ctrl));
    readmit(tx, &g, cmd)
}

fn readmit(tx: &mut Tx<'_>, g: &Graph, cmd: &str) -> Res {
    let p = Proposal {
        graph_id: &g.id,
        session: &g.session,
        creator: &g.creator,
        command: cmd,
        plan: &g.plan,
        parent: None,
    };
    admit(tx, &p, cmd).map(|_| ())
}

pub(super) fn resolve_conflict(tx: &mut Tx<'_>, cmd: &str, m: &v1::ResolveGraphConflict) -> Res {
    use v1::GraphConflictResolution as Resolution;
    let mut g = current(tx, &m.graph_id)?;
    if m.graph_version != g.version || m.expected_rev != g.rev || g.status != GraphStatus::Conflict {
        return Err(conflict(&g, "graph changed"));
    }
    match Resolution::try_from(m.resolution) {
        Ok(Resolution::RetryIntegration) => set(tx, &mut g, GraphStatus::ReadyToIntegrate, None, cmd),
        Ok(Resolution::Replan) => readmit(tx, &g, cmd)?,
        Ok(Resolution::Abandon) => cancel(tx, g, cmd),
        _ => return Err(invalid("unknown resolution")),
    }
    Ok(())
}
