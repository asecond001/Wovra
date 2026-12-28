//! Effects in two transactions (ADR-002 §2.5): a decision only authorises, and a second
//! transaction checks everything again, uses the authorisation up and allows exactly one send.
//! An authorisation that was used is never used again, whatever became of the send.

use super::{
    tx::Tx,
    unified::{Canon, weaker},
    *,
};
use crate::incarnation;
use wovra_protocol::v1::{
    ApprovalState, EffectKindV2, EffectState, GraphStatusProto as GraphStatus, TaskState, Verdict,
    VerificationTrust, event,
};

fn conflict(msg: &str) -> Reject {
    Reject::new(ErrorCode::VersionConflict, msg)
}
fn not_found() -> Reject {
    Reject::new(ErrorCode::NotFound, "no such action")
}

fn wire_kind(k: EffectKind) -> EffectKindV2 {
    match k {
        EffectKind::ExternalRemote => EffectKindV2::ExternalRemote,
        EffectKind::GitPublish => EffectKindV2::GitPublish,
    }
}

/// Everything the person agreed to. Computed again from the ledger at the moment of use.
/// P0 #6: Includes `candidate_kind`, `integration_gen`, `policy_generation`, `expires_at_ms`,
/// `test_log_object_sha256`, and `publish_ref` (per `m4a-contracts-and-probes.md:1645-1666`).
pub fn binding_digest(e: &EffectV2) -> Digest32 {
    let c = Canon::new("wovra/effect-binding/v2").str(&e.action_id).num(wire_kind(e.kind) as u64);
    let c = match &e.subject {
        EffectSubject::Task(t) => c.str("task").str(t),
        EffectSubject::Graph(g, v) => c.str("graph").str(g).num(*v),
        EffectSubject::TaskPublish(k) => c.str("task-publish").str(k),
    };
    let c = c
        .str(&e.session)
        .str(&e.target)
        .str(&e.expected_old)
        .bytes(&e.params_digest)
        .num(e.trust as u64)
        .num(e.bound_policy_generation)
        .num(e.bound_expires_at_ms);
    match &e.publish {
        Some(b) => c.bytes(&publish_digest(b)),
        None => c.str(""),
    }
    .finish()
}

fn publish_digest(b: &PublishBinding) -> Digest32 {
    let (r, c) = (&b.root, &b.candidate);
    Canon::new("wovra/publish/v2")
        .str(&r.repo_id)
        .str(&r.publisher_device)
        .str(&r.base)
        .str(&r.target_branch)
        .str(&r.expected_target_sha)
        .num(c.integration_gen)
        .str(&c.candidate_kind)
        .str(&c.candidate_sha)
        .bytes(&c.bundle_sha256)
        .bytes(&c.diff_object_sha256)
        .num(c.diff_complete.into())
        .bytes(&c.test_digest)
        .bytes(&c.test_log_object_sha256)
        .str(&c.publish_ref)
        .finish()
}

// --------------------------------------------------------------------- rows

fn task_of(tx: &Tx<'_>, e: &EffectV2) -> String {
    match &e.subject {
        EffectSubject::Task(t) => t.clone(),
        EffectSubject::TaskPublish(k) => tx.u().publishes.get(k).map(|p| p.task.clone()).unwrap_or_default(),
        EffectSubject::Graph(..) => String::new(),
    }
}

fn put(tx: &mut Tx<'_>, e: &EffectV2, cause: &str) {
    if tx.u().effects.get(&e.action_id) == Some(e) {
        return;
    }
    let kind = event::Kind::EffectV2Changed(v1::EffectV2Changed {
        action_id: e.action_id.clone(),
        task: task_of(tx, e),
        kind: wire_kind(e.kind) as i32,
        state: e.state as i32,
        send_gen: e.send_gen,
        receipt: e.receipt.clone(),
    });
    tx.emit(&Feed::ApprovalsSession(e.session.clone()), cause, kind);
    tx.put_u(UnifiedChange::Effect(e.clone()));
}

fn put_approval(tx: &mut Tx<'_>, a: ApprovalV2, e: &EffectV2, cause: &str) {
    let (graph_id, graph_version) = match &e.subject {
        EffectSubject::Graph(g, v) => (g.clone(), *v),
        _ => (String::new(), 0),
    };
    let kind = event::Kind::ApprovalV2Changed(Box::new(v1::ApprovalV2Changed {
        approval: a.id.clone(),
        action_id: a.action_id.clone(),
        task: task_of(tx, e),
        graph_id,
        graph_version,
        state: a.state as i32,
        kind: wire_kind(e.kind) as i32,
        target: e.target.clone(),
        expected_old: e.expected_old.clone(),
        params_digest: e.params_digest.to_vec(),
        policy_generation: a.policy_generation,
        expires_at_ms: a.expires_at_ms,
        verification_trust: e.trust as i32,
    }));
    tx.emit(&Feed::ApprovalsSession(e.session.clone()), cause, kind);
    tx.put_u(UnifiedChange::Approval(a));
}

fn ask(tx: &mut Tx<'_>, e: &mut EffectV2, cause: &str) {
    let w = tx.ws().clone();
    tx.edit_ws(|w| w.next_approval_no += 1);
    let expires_at_ms = tx.now.wall_ms + w.limits.approval_ttl_ms;
    e.bound_policy_generation = w.policy_generation;
    e.bound_expires_at_ms = expires_at_ms;
    let a = ApprovalV2 {
        id: format!("ap/{}.{}", incarnation(w.epoch), w.next_approval_no),
        action_id: e.action_id.clone(),
        binding_digest: binding_digest(e),
        policy_generation: w.policy_generation,
        expires_at_ms,
        state: ApprovalState::Pending,
        decided_by: None,
    };
    e.state = EffectState::Proposed;
    e.approval = Some(a.id.clone());
    put_approval(tx, a, e, cause);
    put(tx, e, cause);
}

fn open_approval(tx: &Tx<'_>, e: &EffectV2) -> Option<ApprovalV2> {
    let a = tx.u().approvals.get(e.approval.as_ref()?)?;
    matches!(a.state, ApprovalState::Pending | ApprovalState::Approved).then(|| a.clone())
}

/// Withdraws what was not used yet. A send that already happened is left alone.
pub(super) fn void(tx: &mut Tx<'_>, mut e: EffectV2, cause: &str) {
    if !matches!(e.state, EffectState::Proposed | EffectState::Authorized) {
        return;
    }
    if let Some(mut a) = open_approval(tx, &e) {
        a.state = ApprovalState::Invalidated;
        put_approval(tx, a, &e, cause);
    }
    e.approval = None;
    e.state = EffectState::Proposed;
    put(tx, &e, cause);
}

fn of_task(tx: &Tx<'_>, task: &str) -> Vec<EffectV2> {
    tx.u()
        .effects
        .values()
        .filter(|e| matches!(&e.subject, EffectSubject::Task(t) if t == task))
        .cloned()
        .collect()
}

pub(super) fn void_for_task(tx: &mut Tx<'_>, task: &str, cause: &str) {
    of_task(tx, task).into_iter().for_each(|e| void(tx, e, cause));
}

fn of_graph(tx: &Tx<'_>, id: &str) -> Vec<EffectV2> {
    let u = tx.u();
    u.effects
        .values()
        .filter(|e| match &e.subject {
            EffectSubject::Graph(g, _) => g == id,
            EffectSubject::Task(t) => {
                u.tasks.get(t).and_then(|t| t.node.as_ref()).is_some_and(|n| n.graph_id == id)
            }
            EffectSubject::TaskPublish(_) => false,
        })
        .cloned()
        .collect()
}

pub(super) fn void_for_graph(tx: &mut Tx<'_>, id: &str, cause: &str) {
    of_graph(tx, id).into_iter().for_each(|e| void(tx, e, cause));
}

pub(super) fn unresolved_for_task(tx: &Tx<'_>, task: &str) -> bool {
    of_task(tx, task).iter().any(|e| effect_unresolved(e.state))
}

pub(super) fn unresolved_for_graph(tx: &Tx<'_>, id: &str) -> bool {
    of_graph(tx, id).iter().any(|e| effect_unresolved(e.state))
}

pub(super) fn pending_for_task(tx: &Tx<'_>, task: &str) -> bool {
    of_task(tx, task).iter().any(|e| open_approval(tx, e).is_some_and(|a| a.state == ApprovalState::Pending))
}

pub(super) fn reissue_for_task(tx: &mut Tx<'_>, task: &str, cause: &str) {
    for mut e in of_task(tx, task) {
        if e.state == EffectState::Proposed {
            void(tx, e.clone(), cause);
            ask(tx, &mut e, cause);
        }
    }
}

/// Every approval given under earlier permissions is void. Publications are asked for again.
pub(super) fn policy_changed(tx: &mut Tx<'_>, cause: &str) {
    for e in tx.u().effects.values().cloned().collect::<Vec<_>>() {
        let had = open_approval(tx, &e).is_some();
        void(tx, e.clone(), cause);
        if had && !matches!(e.subject, EffectSubject::Task(_)) {
            let _ = propose_publish(tx, e.subject, cause);
        }
    }
}

/// The Home that sent these is gone. They may have happened: look, never repeat.
pub(super) fn forget_sends(tx: &mut Tx<'_>) {
    for mut e in tx.u().effects.values().cloned().collect::<Vec<_>>() {
        if e.state == EffectState::Sending {
            e.state = EffectState::Unknown;
            put(tx, &e, "");
        }
    }
}

pub(super) fn expire(tx: &mut Tx<'_>) {
    for e in tx.u().effects.values().cloned().collect::<Vec<_>>() {
        if open_approval(tx, &e).is_some_and(|a| tx.now.wall_ms >= a.expires_at_ms) {
            void(tx, e, "");
        }
    }
}

// --------------------------------------------------------------- publishing

struct Publishable {
    session: String,
    trust: VerificationTrust,
    binding: PublishBinding,
}

/// The one gate for publishing, asked when it is proposed and again when it is used.
fn publishable(tx: &Tx<'_>, s: &EffectSubject) -> Result<Publishable, Reject> {
    let u = tx.u();
    let ready = match s {
        EffectSubject::Task(_) => {
            return Err(Reject::new(ErrorCode::PermissionDenied, "a running task cannot publish"));
        }
        EffectSubject::Graph(id, version) => {
            let g = u.graphs.get(id).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such graph"))?;
            let nodes = u.nodes_of(id, *version);
            let complete = nodes.len() == g.plan.nodes.len() && nodes.values().all(|n| n.accepted.is_some());
            // P0 #4 & #5: Every task, job, AND parent-budget allowance of this graph (across all
            // versions, including BuildCandidate/NodeVerify/IntegrateGraph allowances!) must be
            // settled with zero CostUnknown / overrun / unproven stop / unresolved task effects.
            let graph_clean = !u.budget.parent_has_cost_unknown(&g.parent_budget)
                && u.tasks_of(id).iter().all(|tid| {
                    tx.task(tid).is_none_or(|t| t.unproven.is_empty())
                        && !u.budget.cost_unknown(tid)
                        && !tx.has_unresolved_effects(tid)
                })
                && !u
                    .jobs
                    .values()
                    .any(|j| j.occupies_slot() && j.graph.as_ref().is_some_and(|(gid, _)| gid == id));
            if g.version != *version
                || g.status != GraphStatus::AwaitingPublishApproval
                || !complete
                || !graph_clean
            {
                return Err(conflict("the graph is not ready to be published"));
            }
            let candidate = g.candidate.clone().ok_or_else(|| conflict("there is no candidate"))?;
            if candidate.integration_gen != g.integration_gen {
                return Err(conflict("the candidate is out of date"));
            }
            // R4 P0 #6: Full rebinding of immutable BindTaskManifest + NodeVerify + BuildCandidate
            // + IntegrateGraph receipts (covering reused nodes as well!).
            let all_node_receipts_ok = nodes.values().all(|n| {
                n.accepted.as_ref().is_some_and(|acc| {
                    !acc.result_commit.is_empty()
                        && u.jobs.values().any(|j| {
                            j.kind == JobKind::NodeVerify
                                && j.passed()
                                && j.task.as_ref() == Some(&acc.task)
                                && j.manifest == acc.manifest
                                && !j.expected_result_commit.is_empty()
                                && j.expected_result_commit == acc.result_commit
                                && u.tasks.get(&acc.task).is_some_and(|x| {
                                    x.bound_attempt == j.attempt
                                        && x.bound_manifest == j.manifest
                                        && x.expected_result_commit == acc.result_commit
                                })
                                && j.graph.as_ref().is_some_and(|(gid, v)| gid == id && *v <= *version)
                                && j.receipt.as_ref().is_some_and(|r| {
                                    r.result_commit == acc.result_commit && r.log_object_sha256 != [0; 32]
                                })
                        })
                })
            });
            if !all_node_receipts_ok {
                return Err(conflict("matching NodeVerify receipt is missing"));
            }
            let build = u
                .jobs
                .values()
                .find(|j| {
                    j.kind == JobKind::BuildCandidate
                        && j.passed()
                        && j.graph == Some((id.clone(), *version))
                        && j.integration_gen == g.integration_gen
                        && j.receipt.as_ref().is_some_and(|r| {
                            r.result_commit == candidate.candidate_sha
                                && r.log_object_sha256 != [0; 32]
                                && r.candidate.as_ref().is_some_and(|bc| {
                                    bc.integration_gen == candidate.integration_gen
                                        && bc.candidate_kind == candidate.candidate_kind
                                        && bc.candidate_sha == candidate.candidate_sha
                                        && bc.bundle_sha256 == candidate.bundle_sha256
                                        && bc.diff_object_sha256 == candidate.diff_object_sha256
                                        && bc.diff_complete
                                        && bc.publish_ref == candidate.publish_ref
                                })
                        })
                })
                .ok_or_else(|| conflict("matching BuildCandidate receipt is missing"))?;
            let integ = u
                .jobs
                .values()
                .find(|j| {
                    j.kind == JobKind::IntegrateGraph
                        && j.passed()
                        && j.graph == Some((id.clone(), *version))
                        && j.integration_gen == g.integration_gen
                        && j.receipt.as_ref().is_some_and(|r| {
                            r.result_commit == candidate.candidate_sha
                                && r.result_digest == candidate.test_digest
                                && r.log_object_sha256 == candidate.test_log_object_sha256
                        })
                })
                .ok_or_else(|| conflict("matching IntegrateGraph receipt is missing"))?;
            let trust = weaker(g.trust, weaker(build.trust(), integ.trust()));
            Publishable {
                session: g.session.clone(),
                trust,
                binding: PublishBinding { root: g.root.clone(), candidate },
            }
        }
        EffectSubject::TaskPublish(key) => {
            let p = u.publishes.get(key).ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such result"))?;
            if u.in_graph(&p.task) {
                return Err(Reject::new(
                    ErrorCode::PermissionDenied,
                    "a node is only published with its graph",
                ));
            }
            let ext = u.tasks.get(&p.task).ok_or_else(|| conflict("missing task metadata"))?;
            if u.budget.parent_has_cost_unknown(&ext.parent_budget) {
                return Err(conflict("command budget has unresolved unknown cost or overrun"));
            }
            let t = tx
                .task(&p.task)
                .filter(|t| {
                    t.state == TaskState::Succeeded
                        && t.unproven.is_empty()
                        && !u.budget.cost_unknown(&t.id)
                        && !tx.has_unresolved_effects(&t.id)
                })
                .ok_or_else(|| conflict("the task has not succeeded or has unsettled stop/cost/effects"))?;
            let check = jobs::passed_verification(tx, &t, None)
                .filter(|j| {
                    !p.expected_result_commit.is_empty()
                        && j.expected_result_commit == p.expected_result_commit
                        && ext.bound_attempt == j.attempt
                        && ext.bound_manifest == j.manifest
                        && ext.expected_result_commit == p.expected_result_commit
                        && j.receipt.as_ref().is_some_and(|r| {
                            r.result_commit == p.expected_result_commit && r.log_object_sha256 != [0; 32]
                        })
                })
                .ok_or_else(|| conflict("the result was not verified with complete evidence"))?;
            let candidate = p.candidate.clone().ok_or_else(|| conflict("there is no candidate"))?;
            if candidate.integration_gen != p.integration_gen {
                return Err(conflict("the candidate is out of date"));
            }
            let build = u
                .jobs
                .values()
                .find(|j| {
                    j.kind == JobKind::BuildCandidate
                        && j.passed()
                        && j.publish_key.as_ref() == Some(key)
                        && j.integration_gen == p.integration_gen
                        && j.manifest == t.manifest
                        && j.receipt.as_ref().is_some_and(|r| {
                            r.candidate.as_ref() == Some(&candidate)
                                && r.result_commit == candidate.candidate_sha
                                && r.log_object_sha256 != [0; 32]
                        })
                })
                .ok_or_else(|| conflict("matching BuildCandidate receipt is missing"))?;
            Publishable {
                session: t.session,
                trust: weaker(check.trust(), build.trust()),
                binding: PublishBinding { root: p.root.clone(), candidate },
            }
        }
    };
    let c = &ready.binding.candidate;
    let target_ref = format!("refs/heads/{}", ready.binding.root.target_branch);
    if !c.diff_complete
        || c.candidate_kind.trim().is_empty()
        || c.candidate_sha.is_empty()
        || c.bundle_sha256 == [0; 32]
        || c.diff_object_sha256 == [0; 32]
        || c.test_digest == [0; 32]
        || c.test_log_object_sha256 == [0; 32]
        || c.publish_ref.is_empty()
        || !c.publish_ref.starts_with("refs/heads/wovra/")
        || c.publish_ref == target_ref
    {
        return Err(conflict("the candidate evidence or publish ref is incomplete"));
    }
    if ready.trust == VerificationTrust::Unspecified {
        return Err(conflict("the result was not verified"));
    }
    Ok(ready)
}

/// Proposes the publication of a completed graph or task. Repeating it changes nothing while a
/// question is open.
pub(super) fn propose_publish(tx: &mut Tx<'_>, s: EffectSubject, cause: &str) -> Result<(), Reject> {
    if !tx.active_mode() {
        return Err(Reject::new(ErrorCode::HomeReadOnly, "this Home may not act"));
    }
    let p = publishable(tx, &s)?;
    let params_digest = publish_digest(&p.binding);
    let id = match &s {
        EffectSubject::Graph(g, v) => Canon::new("wovra/publish-action/v2").str("graph").str(g).num(*v),
        EffectSubject::Task(k) | EffectSubject::TaskPublish(k) => {
            Canon::new("wovra/publish-action/v2").str("task").str(k)
        }
    };
    let action_id = id.bytes(&params_digest).id("pub");
    let mut e = match tx.u().effects.get(&action_id).cloned() {
        Some(e) if e.state == EffectState::Authorized || open_approval(tx, &e).is_some() => return Ok(()),
        Some(e) if e.state == EffectState::Proposed => e,
        Some(_) => return Err(conflict("this publication was already decided")),
        None => EffectV2 {
            action_id: action_id.clone(),
            intent_key: action_id,
            canonical_request: None,
            kind: EffectKind::GitPublish,
            subject: s,
            session: p.session,
            target: format!("{}#{}", p.binding.root.repo_id, p.binding.root.target_branch),
            expected_old: p.binding.root.expected_target_sha.clone(),
            params_digest,
            trust: p.trust,
            publish: Some(p.binding),
            state: EffectState::Proposed,
            approval: None,
            bound_policy_generation: 0,
            bound_expires_at_ms: 0,
            send_gen: 0,
            receipt: String::new(),
        },
    };
    ask(tx, &mut e, cause);
    Ok(())
}

// ----------------------------------------------------------------- decision

/// Authorises, and does nothing else. Exactly one answer counts.
pub(super) fn decide(tx: &mut Tx<'_>, d: &Device, cmd: &str, m: &v1::DecideV2) -> Result<(), Reject> {
    let mut a = tx
        .u()
        .approvals
        .get(&m.approval)
        .cloned()
        .ok_or_else(|| Reject::new(ErrorCode::NotFound, "no such approval"))?;
    let mut e = tx.u().effects.get(&a.action_id).cloned().ok_or_else(not_found)?;
    if a.state != ApprovalState::Pending
        || e.state != EffectState::Proposed
        || e.approval.as_ref() != Some(&a.id)
    {
        return Err(conflict("already decided or no longer valid"));
    }
    if m.action_id != e.action_id
        || m.kind != wire_kind(e.kind) as i32
        || m.params_digest[..] != e.params_digest[..]
        || m.expires_at_ms != a.expires_at_ms
        || m.verification_trust != e.trust as i32
        || a.binding_digest != binding_digest(&e)
    {
        return Err(conflict("the action differs from what was shown"));
    }
    if m.policy_generation != a.policy_generation || a.policy_generation != tx.ws().policy_generation {
        return Err(conflict("permissions changed since it was shown"));
    }
    if tx.now.wall_ms >= a.expires_at_ms {
        return Err(conflict("approval expired"));
    }
    let approve = m.verdict == Verdict::Approve as i32;
    // P0 #5: Refuse approving a GitPublish whose parent/graph has any CostUnknown/overrun allowance!
    // (For Task ExternalRemote, approval-before-exit is allowed to transition to Authorized while
    // resume & ConsumeAuthorization strictly enforce stop-proof and settled billing.)
    if approve && e.kind == EffectKind::GitPublish {
        let p = publishable(tx, &e.subject)?;
        if e.publish.as_ref() != Some(&p.binding) || e.trust != p.trust {
            return Err(conflict("the result changed since it was shown"));
        }
    }
    a.state = if approve { ApprovalState::Approved } else { ApprovalState::Refused };
    a.decided_by = Some(d.id.clone());
    e.state = if approve { EffectState::Authorized } else { EffectState::Denied };
    put_approval(tx, a, &e, cmd);
    put(tx, &e, cmd);
    if let EffectSubject::Task(t) = &e.subject
        && let Some(mut t) = tx.task(t).filter(|t| t.state == TaskState::WaitingApproval)
    {
        lifecycle::requeue(tx, &mut t, if approve { "approved" } else { "refused" }, cmd);
    }
    Ok(())
}

/// Uses an authorisation up. Everything that was true when it was given has to be true now.
pub(super) fn consume(tx: &mut Tx<'_>, action_id: &str, cause: &str) -> Result<EffectV2, Reject> {
    if !tx.active_mode() {
        return Err(Reject::new(ErrorCode::HomeReadOnly, "this Home may not act"));
    }
    let mut e = tx.u().effects.get(action_id).cloned().ok_or_else(not_found)?;
    let a = e.approval.as_ref().and_then(|a| tx.u().approvals.get(a)).cloned();
    let (EffectState::Authorized, Some(mut a)) = (e.state, a) else {
        return Err(conflict("there is no unused authorisation"));
    };
    if a.state != ApprovalState::Approved || a.action_id != e.action_id {
        return Err(conflict("there is no unused authorisation"));
    }
    if a.binding_digest != binding_digest(&e) {
        return Err(conflict("the action differs from what was approved"));
    }
    if a.policy_generation != tx.ws().policy_generation {
        return Err(conflict("permissions changed since it was approved"));
    }
    if tx.now.wall_ms >= a.expires_at_ms {
        return Err(conflict("approval expired"));
    }
    let approver = a.decided_by.as_ref().and_then(|d| tx.device(d));
    if !approver
        .is_some_and(|d| !d.revoked && d.roles.contains(&Role::Approve) && d.access.covers(&e.session))
    {
        return Err(Reject::new(ErrorCode::Revoked, "the approver may no longer approve this"));
    }
    match &e.subject {
        EffectSubject::Task(t) => {
            let Some(ext) = tx.u().tasks.get(t) else {
                return Err(conflict("missing task metadata"));
            };
            if lead::is_lead(ext) {
                return Err(Reject::new(
                    ErrorCode::PermissionDenied,
                    "lead turns may not consume external effect authorizations",
                ));
            }
            let running = tx.task(t).is_some_and(|t| {
                t.state == TaskState::Running
                    && !t.cancel_requested
                    && !t.pause_requested
                    && t.unproven.is_empty()
                    && !tx.u().budget.cost_unknown(&t.id)
                    && !tx.u().budget.parent_has_cost_unknown(&ext.parent_budget)
            });
            if !running {
                return Err(conflict("the task is not running or has unsettled stop/cost"));
            }
        }
        s => {
            let p = publishable(tx, s)?;
            if e.publish.as_ref() != Some(&p.binding) || e.trust != p.trust {
                return Err(conflict("the result changed since it was approved"));
            }
            let publisher = tx.device(&p.binding.root.publisher_device);
            if !publisher.is_some_and(|d| {
                !d.revoked && d.roles.contains(&Role::Execute) && d.access.covers(&e.session)
            }) {
                return Err(Reject::new(ErrorCode::Revoked, "the publisher may no longer act"));
            }
        }
    }
    let binding_digest = a.binding_digest;
    a.state = ApprovalState::Consumed;
    e.state = EffectState::Sending;
    e.send_gen += 1;
    put_approval(tx, a, &e, cause);
    put(tx, &e, cause);
    if let EffectSubject::Graph(id, _) = &e.subject
        && let Some(mut g) = tx.u().graphs.get(id).cloned()
    {
        graph::set(tx, &mut g, GraphStatus::Publishing, None, cause);
    }
    tx.act_u(match &e.publish {
        Some(b) => UnifiedAction::Publish {
            device: b.root.publisher_device.clone(),
            authorization: Box::new(PublishAuthorization {
                action_id: e.action_id.clone(),
                send_gen: e.send_gen,
                subject: e.subject.clone(),
                binding: b.clone(),
                binding_digest,
            }),
        },
        None => UnifiedAction::CallRemote { action_id: e.action_id.clone(), send_gen: e.send_gen },
    });
    Ok(e)
}

fn status(e: &EffectV2) -> Body {
    Body::EffectStatus(v1::EffectStatus {
        action_id: e.action_id.clone(),
        state: e.state as i32,
        receipt: e.receipt.clone(),
    })
}

/// P0 #2: Refuse digest-only wire `EffectRequestV2` requests! Wire `v1::EffectRequestV2` carries
/// only a caller-supplied `params_digest` without a typed canonical request payload or non-zero
/// `durable_call_seq`. Callers MUST submit typed canonical requests via `Input::RequestEffectV2`.
pub(super) fn request(tx: &mut Tx<'_>, t: Task, _a: Attempt, m: &v1::EffectRequestV2) -> Result<(), Reject> {
    if tx.u().tasks.get(&t.id).is_some_and(lead::is_lead) {
        return Err(Reject::new(ErrorCode::PermissionDenied, "lead turns may not request external effects"));
    }
    if m.kind != EffectKindV2::ExternalRemote as i32 {
        return Err(Reject::new(
            ErrorCode::PermissionDenied,
            "publishing needs a completed graph or task, not a running one",
        ));
    }
    Err(Reject::new(
        ErrorCode::InvalidMessage,
        "digest-only wire EffectRequestV2 is refused; submit a typed CanonicalEffectRequest with non-zero durable_call_seq",
    ))
}

/// Authoritative typed external effect entry point: rejects lead turns, persists the canonical
/// request, computes `params_digest` and durable `intent_key` inside Home, and enforces two-phase
/// authorization + consumption (ADR-002 §2.5 / P0 #2).
pub(super) fn request_canonical(
    tx: &mut Tx<'_>,
    mut t: Task,
    a: Attempt,
    req: CanonicalEffectRequest,
    checkpoint: &str,
    last_chunk: u64,
    claimed_trust: VerificationTrust,
) -> Result<(), Reject> {
    if req.kind != EffectKind::ExternalRemote {
        return Err(Reject::new(
            ErrorCode::PermissionDenied,
            "publishing needs a completed graph or task, not a running one",
        ));
    }
    let Some(x) = tx.u().tasks.get(&t.id) else {
        return Err(Reject::new(ErrorCode::Unsupported, "this task uses the earlier effect ledger"));
    };
    if lead::is_lead(x) {
        return Err(Reject::new(ErrorCode::PermissionDenied, "lead turns may not request external effects"));
    }
    if req.target.is_empty()
        || req.canonical_payload.is_empty()
        || req.origin_call_id.is_empty()
        || req.durable_call_seq == 0
    {
        return Err(Reject::new(
            ErrorCode::InvalidMessage,
            "canonical effect request requires target, non-empty payload, origin_call_id, and non-zero durable_call_seq",
        ));
    }
    if t.cancel_requested || t.pause_requested {
        lifecycle::order_stop(tx, &t);
        return Ok(());
    }
    if a.phase != Phase::Started || last_chunk != a.through_chunk {
        exec::ack_chunks(tx, &a);
        return Ok(());
    }
    // A runner can lower the trust in its own work, but not raise it.
    let trust = weaker(claimed_trust, jobs::upstream_trust(tx, &t.id));
    let subject = EffectSubject::Task(t.id.clone());
    // Home authoritatively computes params_digest and durable intent_key from the canonical request!
    let params_digest = req.canonical_params_digest();
    let intent_key = req.intent_key(&subject);
    // Reject reusing the same `(subject, origin_call_id, durable_call_seq)` with different parameters!
    let conflicting_origin = tx.u().effects.values().any(|existing| {
        existing.subject == subject
            && existing.canonical_request.as_ref().is_some_and(|c| {
                c.origin_call_id == req.origin_call_id
                    && c.durable_call_seq == req.durable_call_seq
                    && existing.intent_key != intent_key
            })
    });
    if conflicting_origin {
        return Err(Reject::new(
            ErrorCode::IdReused,
            "call identity was reused with different canonical parameters",
        ));
    }
    let mut e = match tx.u().effects.get(&intent_key).cloned() {
        Some(e) => {
            let same = e.kind == EffectKind::ExternalRemote
                && e.subject == subject
                && e.target == req.target
                && e.expected_old == req.expected_old
                && e.params_digest == params_digest
                && e.canonical_request.as_ref() == Some(&req)
                && e.trust == trust;
            if !same {
                return Err(Reject::new(ErrorCode::IdReused, "intent key has different parameters"));
            }
            e
        }
        None => EffectV2 {
            action_id: intent_key.clone(),
            intent_key,
            canonical_request: Some(req.clone()),
            kind: EffectKind::ExternalRemote,
            subject,
            session: t.session.clone(),
            target: req.target,
            expected_old: req.expected_old,
            params_digest,
            trust,
            publish: None,
            state: EffectState::Proposed,
            approval: None,
            bound_policy_generation: 0,
            bound_expires_at_ms: 0,
            send_gen: 0,
            receipt: String::new(),
        },
    };
    t.checkpoint = checkpoint.to_owned();
    if e.state == EffectState::Authorized {
        let before = tx.clone();
        match consume(tx, &e.action_id, &a.id) {
            Ok(e) => {
                tx.put_task(&t);
                tx.reply(&a.runner, status(&e));
                return Ok(());
            }
            // Whatever was missing, only a new decision can supply it.
            Err(_) => *tx = before,
        }
    }
    match e.state {
        EffectState::Proposed | EffectState::Authorized => {
            void(tx, e.clone(), &a.id);
            ask(tx, &mut e, &a.id);
            suspend(tx, &mut t, &e, &a);
        }
        EffectState::Unknown => {
            return Err(Reject::new(ErrorCode::ResultUnknown, "outcome is being checked"));
        }
        _ => tx.reply(&a.runner, status(&e)),
    }
    Ok(())
}

fn suspend(tx: &mut Tx<'_>, t: &mut Task, e: &EffectV2, a: &Attempt) {
    tx.reply(&a.runner, status(e));
    tx.close_attempt(t, CloseReason::Suspended);
    tx.transition(t, TaskState::WaitingApproval, "approval needed", &a.id);
}

// ------------------------------------------------------------------ results

fn sent(tx: &Tx<'_>, action_id: &str, send_gen: u64) -> Result<EffectV2, Reject> {
    let e = tx.u().effects.get(action_id).cloned().ok_or_else(not_found)?;
    if e.send_gen != send_gen || !effect_unresolved(e.state) {
        return Err(conflict("this is not about the current send"));
    }
    Ok(e)
}

/// An answer about exactly one external remote send. `GitPublish` MUST use `PublishReceipt`
/// from the frozen authoritative publisher (P0 #6).
pub(super) fn remote(
    tx: &mut Tx<'_>,
    action_id: &str,
    send_gen: u64,
    outcome: &RemoteOutcome,
) -> Result<(), Reject> {
    let e = sent(tx, action_id, send_gen)?;
    if e.kind == EffectKind::GitPublish {
        return Err(Reject::new(
            ErrorCode::PermissionDenied,
            "git publish must be settled by PublishReceipt from the frozen authoritative publisher",
        ));
    }
    apply_remote_outcome(tx, e, send_gen, outcome)
}

fn apply_remote_outcome(
    tx: &mut Tx<'_>,
    mut e: EffectV2,
    send_gen: u64,
    outcome: &RemoteOutcome,
) -> Result<(), Reject> {
    match outcome {
        RemoteOutcome::Done { receipt } => {
            e.state = EffectState::Done;
            e.receipt = receipt.clone();
        }
        RemoteOutcome::Refused => e.state = EffectState::RejectedByRemote,
        RemoteOutcome::NoResponse => {
            e.state = EffectState::Unknown;
            put(tx, &e, "");
            tx.act_u(UnifiedAction::ProbeRemote { action_id: e.action_id.clone(), send_gen });
            return Ok(());
        }
    }
    finish(tx, e, "");
    Ok(())
}

/// The publisher's receipt, accepted from the frozen publisher only (P0 #6).
pub(super) fn published(
    tx: &mut Tx<'_>,
    d: &Device,
    action_id: &str,
    send_gen: u64,
    binding: &Digest32,
    outcome: &RemoteOutcome,
) -> Result<(), Reject> {
    let e = sent(tx, action_id, send_gen)?;
    let mine = e.kind == EffectKind::GitPublish
        && e.publish.as_ref().is_some_and(|p| p.root.publisher_device == d.id);
    if !mine || *binding != binding_digest(&e) {
        return Err(Reject::new(ErrorCode::PermissionDenied, "not the publisher of this action"));
    }
    if let RemoteOutcome::Done { receipt } = outcome
        && receipt.trim().is_empty()
    {
        return Err(Reject::new(ErrorCode::InvalidMessage, "publish receipt must be non-empty"));
    }
    apply_remote_outcome(tx, e, send_gen, outcome)
}

/// Generic probe handler for `EffectKind::ExternalRemote` only.
/// P0 #7: `EffectKind::GitPublish` MUST NOT be settled by generic `ProbeV2`; it must go through
/// `publish_probed` (`Input::PublishProbe`) authenticated by the frozen authoritative publisher!
pub(super) fn probed(
    tx: &mut Tx<'_>,
    action_id: &str,
    send_gen: u64,
    outcome: &ProbeOutcome,
) -> Result<(), Reject> {
    let e = sent(tx, action_id, send_gen)?;
    if e.kind == EffectKind::GitPublish {
        return Err(Reject::new(
            ErrorCode::PermissionDenied,
            "GitPublish reconciliation must come from the frozen authoritative publisher via PublishProbe",
        ));
    }
    apply_probe_outcome(tx, e, outcome)
}

/// P0 #7: Publisher-authenticated reconciliation probe for `EffectKind::GitPublish`, verifying
/// `(publisher_device, send_gen, binding_digest, publish_ref, candidate_sha, durable_receipt)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_probed(
    tx: &mut Tx<'_>,
    d: &Device,
    action_id: &str,
    send_gen: u64,
    binding: &Digest32,
    publish_ref: &str,
    candidate_sha: &str,
    outcome: &ProbeOutcome,
) -> Result<(), Reject> {
    let e = sent(tx, action_id, send_gen)?;
    let Some(p) = e.publish.as_ref().filter(|_| e.kind == EffectKind::GitPublish) else {
        return Err(Reject::new(ErrorCode::PermissionDenied, "not a git publish effect"));
    };
    if p.root.publisher_device != d.id
        || *binding != binding_digest(&e)
        || publish_ref != p.candidate.publish_ref
        || candidate_sha != p.candidate.candidate_sha
    {
        return Err(Reject::new(
            ErrorCode::PermissionDenied,
            "publish probe does not match frozen publisher, binding, ref, or candidate SHA",
        ));
    }
    if let ProbeOutcome::Found { receipt } = outcome
        && receipt.trim().is_empty()
    {
        return Err(Reject::new(ErrorCode::InvalidMessage, "publish probe Found requires durable receipt"));
    }
    apply_probe_outcome(tx, e, outcome)
}

fn apply_probe_outcome(tx: &mut Tx<'_>, mut e: EffectV2, outcome: &ProbeOutcome) -> Result<(), Reject> {
    if e.state != EffectState::Unknown {
        return Err(conflict("the outcome is not in question"));
    }
    match outcome {
        ProbeOutcome::Found { receipt } => {
            e.state = EffectState::Done;
            e.receipt = receipt.clone();
        }
        // Proven not to have happened. The authorisation is used up all the same.
        ProbeOutcome::ProvenAbsent => absent(&mut e),
        ProbeOutcome::Indeterminate => {
            if let EffectSubject::Task(t) = &e.subject
                && let Some(mut t) = tx.task(t).filter(|t| t.active_attempt.is_some())
            {
                lifecycle::order_stop(tx, &t);
                lifecycle::lease_lost(
                    tx,
                    &mut t,
                    CloseReason::Suspended,
                    "an external action needs checking",
                );
            }
            return Ok(());
        }
    }
    finish(tx, e, "");
    Ok(())
}

fn absent(e: &mut EffectV2) {
    e.state = EffectState::Proposed;
    e.approval = None;
}

pub(super) fn resolve(tx: &mut Tx<'_>, cmd: &str, m: &v1::ResolveEffectV2) -> Result<(), Reject> {
    let mut e = sent(tx, &m.action_id, m.send_gen)?;
    if e.state != EffectState::Unknown {
        return Err(conflict("the outcome is not in question"));
    }
    // R3 P0 #7: Generic ResolveEffectV2 MUST NOT settle EffectKind::GitPublish!
    // Git publish requires an authenticated receipt/probe from the frozen authoritative publisher
    // bound to (send_gen, binding_digest, publish_ref, candidate_sha).
    if e.kind == EffectKind::GitPublish {
        return Err(Reject::new(
            ErrorCode::PermissionDenied,
            "git publish cannot be resolved via generic ResolveEffectV2; require bound receipt from the frozen publisher",
        ));
    }
    if m.happened {
        e.state = EffectState::Done;
        e.receipt = m.receipt.clone();
    } else {
        absent(&mut e);
    }
    finish(tx, e, cmd);
    Ok(())
}

/// Books an established outcome, and lets whatever waited for it go on.
pub(super) fn finish(tx: &mut Tx<'_>, mut e: EffectV2, cause: &str) {
    put(tx, &e, cause);
    match e.subject.clone() {
        EffectSubject::Task(id) => {
            let Some(mut t) = tx.task(&id) else { return };
            match t.active_attempt.as_ref().and_then(|a| tx.attempt(a)) {
                Some(a) if e.state == EffectState::Proposed && !t.cancel_requested && !t.pause_requested => {
                    ask(tx, &mut e, cause);
                    suspend(tx, &mut t, &e, &a);
                }
                Some(a) => tx.reply(&a.runner, status(&e)),
                None => lifecycle::settle(tx, &id, cause),
            }
        }
        EffectSubject::Graph(id, version) => {
            let Some(mut g) = tx.u().graphs.get(&id).cloned().filter(|g| g.version == version) else {
                return;
            };
            match e.state {
                // It is out, whatever was asked for meanwhile.
                EffectState::Done => graph::set(tx, &mut g, GraphStatus::Published, None, cause),
                _ if g.status != GraphStatus::Publishing => {}
                EffectState::Proposed => {
                    graph::set(tx, &mut g, GraphStatus::AwaitingPublishApproval, None, cause);
                    let _ = propose_publish(tx, e.subject, cause);
                }
                _ => graph::set(tx, &mut g, GraphStatus::Conflict, Some(GraphWait::IntegrationFailed), cause),
            }
        }
        EffectSubject::TaskPublish(_) => {
            if e.state == EffectState::Proposed {
                let _ = propose_publish(tx, e.subject, cause);
            }
        }
    }
}
