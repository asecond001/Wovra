//! Verification jobs: node checks, candidate builds and the final integration (ADR-002 §1.6).
//!
//! A queued job occupies nothing. Once issued to a machine it holds exactly one slot there, and
//! keeps it until that instance is proven gone, whatever became of the job in the meantime.

use super::{
    graph,
    tx::{Tx, stopped},
    unified::{Canon, weaker},
    *,
};
use std::collections::{BTreeMap, BTreeSet};
use wovra_protocol::v1::{GraphStatusProto as GraphStatus, ProcessEvidence, TaskState, VerificationTrust};

fn stale() -> Reject {
    Reject::new(ErrorCode::StaleLease, "assignment is not active")
}

/// Hosts that are reachable now, allowed in the session and able to do this work.
pub(super) fn online_hosts(tx: &Tx<'_>, session: &str, needs: &BTreeSet<String>) -> Vec<HostBinding> {
    tx.device_ids()
        .iter()
        .filter_map(|d| tx.device(d))
        .filter(|d| !d.revoked && d.roles.contains(&Role::Execute) && d.access.covers(session))
        .filter(|d| tx.online(&d.id).is_some_and(|l| needs.is_subset(&l.capabilities)))
        .filter_map(|d| tx.u().hosts.get(&d.id).cloned())
        .collect()
}

/// The host, if exactly one physical Mac that could verify this is online. A second one rules
/// the exception out even when it cannot help, for instance because it took part upstream.
pub(super) fn only_online_mac(
    tx: &Tx<'_>,
    session: &str,
    needs: &BTreeSet<String>,
    requires_history_access: bool,
) -> Option<String> {
    let macs: BTreeSet<String> = online_hosts(tx, session, needs)
        .into_iter()
        .filter(|h| h.is_mac && h.can_verify && (!requires_history_access || h.history_access))
        .map(|h| h.host_id)
        .collect();
    if macs.len() == 1 { macs.into_iter().next() } else { None }
}

/// Whether the single-Mac exception holds right now. Asked again at every step of a job.
fn self_verify_allowed(tx: &Tx<'_>, j: &VerificationJob, live_hosts: &BTreeSet<String>, host: &str) -> bool {
    let u = tx.u();
    let independent = online_hosts(tx, &j.session, &j.needs).iter().any(|h| {
        h.can_verify
            && (!j.requires_history_access || h.history_access)
            && (!j.mac_only || h.is_mac)
            && !live_hosts.contains(&h.host_id)
    });
    let known = !live_hosts.contains("") && (j.kind == JobKind::ComposeBaseline || !live_hosts.is_empty());
    u.policy.as_ref().is_some_and(|p| p.allow_single_host_self_verify)
        && j.mac_only
        && known
        && !independent
        && only_online_mac(tx, &j.session, &j.needs, j.requires_history_access).as_deref() == Some(host)
}

fn queue(tx: &mut Tx<'_>, mut j: VerificationJob) {
    j.job_gen += 1;
    j.assignment_id =
        Canon::new("wovra/assignment/v1").str(&j.job_id).num(j.job_gen).num(tx.ws().epoch).id("as");
    j.state = JobState::Queued;
    j.verifier_device.clear();
    j.verifier_host.clear();
    j.verifier_binding_gen = 0;
    j.self_verify = false;
    j.home_epoch = 0;
    j.policy_generation = 0;
    j.expires_at = 0;
    j.evidence = ProcessEvidence::Unspecified;
    j.operator_isolated = false;
    j.claimed = false;
    j.reported = false;
    j.had_indeterminate_release = false;
    j.receipt = None;
    tx.put_u(UnifiedChange::Job(Box::new(j)));
}

fn blank(kind: JobKind, session: &str, repo_id: &str, id: Canon) -> VerificationJob {
    VerificationJob {
        assignment_id: String::new(),
        job_id: id.id("job"),
        job_gen: 0,
        kind,
        session: session.to_owned(),
        graph: None,
        publish_key: None,
        integration_gen: 0,
        task: None,
        attempt: String::new(),
        task_rev: 0,
        manifest: String::new(),
        expected_result_commit: String::new(),
        needs: BTreeSet::new(),
        verify_cmd: String::new(),
        verify_template_id: String::new(),
        requires_history_access: matches!(kind, JobKind::BuildCandidate | JobKind::IntegrateGraph),
        mac_only: false,
        upstream_hosts: BTreeSet::new(),
        upstream_trust: VerificationTrust::Unspecified,
        paths: vec![],
        repo_id: repo_id.to_owned(),
        candidate: None,
        state: JobState::Queued,
        verifier_device: String::new(),
        verifier_host: String::new(),
        verifier_binding_gen: 0,
        self_verify: false,
        home_epoch: 0,
        policy_generation: 0,
        expires_at: 0,
        evidence: ProcessEvidence::Unspecified,
        operator_isolated: false,
        claimed: false,
        reported: false,
        had_indeterminate_release: false,
        parent_budget: String::new(),
        budget_units: 0,
        receipt: None,
    }
}

/// Hosts of every attempt that may have contributed, using ONLY the `(host_id, binding_gen)`
/// FROZEN at lease time (R4 P0 #9: requires EVERY attempt ID indexed in `task_attempts` to resolve
/// to `task` AND requires the exact manifest-producing attempt(s) to exist with non-empty frozen
/// `(host_id, host_binding_gen)` — NEVER silently `filter_map`ping missing attempts!).
fn executors(tx: &Tx<'_>, task: &str, required_attempt: Option<&str>) -> BTreeSet<String> {
    let Ok(attempts) = tx.resolved_attempts_of(task) else {
        return BTreeSet::from([String::new()]);
    };
    let task_last = tx.task(task).and_then(|t| t.last_attempt);
    let bound_att = tx.u().tasks.get(task).map(|x| x.bound_attempt.as_str()).filter(|s| !s.is_empty());
    let required: BTreeSet<&str> =
        required_attempt.into_iter().chain(task_last.as_deref()).chain(bound_att).collect();
    if required.is_empty() {
        return BTreeSet::from([String::new()]);
    }
    for req_id in required {
        let ok = attempts.iter().any(|a| {
            a.id == req_id
                && a.task == task
                && a.evidence != ProcessEvidence::NeverStarted
                && !a.host_id.is_empty()
                && a.host_binding_gen > 0
        });
        if !ok {
            return BTreeSet::from([String::new()]);
        }
    }
    let ran: Vec<_> = attempts.into_iter().filter(|a| a.evidence != ProcessEvidence::NeverStarted).collect();
    if ran.is_empty() {
        return BTreeSet::from([String::new()]);
    }
    ran.into_iter()
        .map(|a| if !a.host_id.is_empty() && a.host_binding_gen > 0 { a.host_id } else { String::new() })
        .collect()
}

fn provenance_inner(
    tx: &Tx<'_>,
    task: &str,
    required_attempt: Option<&str>,
    visited: &mut BTreeSet<String>,
) -> BTreeSet<String> {
    if !visited.insert(task.to_owned()) {
        return BTreeSet::new();
    }
    let mut hosts = executors(tx, task, required_attempt);
    let u = tx.u();
    if let Some(key) = u.tasks.get(task).and_then(|x| x.node.as_ref())
        && let Some(g) = u.graphs.get(&key.graph_id)
        && let Some(spec) = g.plan.nodes.iter().find(|s| s.node_id == key.node_id)
    {
        let nodes = u.nodes_of(&key.graph_id, key.graph_version);
        for dep in &spec.deps {
            if let Some(acc) = nodes.get(dep).and_then(|n| n.accepted.as_ref()) {
                hosts.extend(provenance_inner(tx, &acc.task, None, visited));
                if acc.executor_hosts.is_empty() {
                    hosts.insert(String::new());
                } else {
                    hosts.extend(acc.executor_hosts.iter().cloned());
                }
            }
        }
    }
    hosts
}

/// R3/R4 P0 #9: Authoritative provenance recomputed directly from originating attempts (and
/// transitive upstream accepted nodes' originating attempts). Returns `""` sentinel if ANY indexed
/// or producing attempt is missing or lacks frozen `(host_id, host_binding_gen)`.
pub(super) fn provenance_of_task(tx: &Tx<'_>, task: &str) -> BTreeSet<String> {
    provenance_inner(tx, task, None, &mut BTreeSet::new())
}

/// Complete set of frozen execution hosts for `task` plus all of its transitive upstream graph
/// dependencies (R2/R3/R4 P0 #9: retained across retries and replan reuse; missing host -> `""` sentinel!).
pub(super) fn all_upstream_hosts(tx: &Tx<'_>, task: &str) -> BTreeSet<String> {
    provenance_of_task(tx, task)
}

/// R3/R4 P0 #9: Revalidates a job's cached `upstream_hosts` directly against originating attempts'
/// frozen `(host_id, binding_gen)` provenance before issue, claim, renew, report, or reuse!
fn live_upstream_hosts(tx: &Tx<'_>, j: &VerificationJob) -> BTreeSet<String> {
    let mut hosts = j.upstream_hosts.clone();
    if let Some(tid) = &j.task {
        let req_att = (!j.attempt.is_empty()).then_some(j.attempt.as_str());
        hosts.extend(provenance_inner(tx, tid, req_att, &mut BTreeSet::new()));
    } else if let Some((gid, ver)) = &j.graph {
        let u = tx.u();
        let nodes = u.nodes_of(gid, *ver);
        if nodes.is_empty() {
            hosts.insert(String::new());
        } else {
            for n in nodes.values() {
                if let Some(acc) = &n.accepted {
                    hosts.extend(provenance_of_task(tx, &acc.task));
                    if acc.executor_hosts.is_empty() {
                        hosts.insert(String::new());
                    } else {
                        hosts.extend(acc.executor_hosts.iter().cloned());
                    }
                } else if j.kind != JobKind::ComposeBaseline {
                    hosts.insert(String::new());
                }
            }
        }
    }
    hosts
}

/// The weakest verification among what a node builds on.
pub(super) fn upstream_trust(tx: &Tx<'_>, task: &str) -> VerificationTrust {
    let u = tx.u();
    let Some(key) = u.tasks.get(task).and_then(|x| x.node.as_ref()) else {
        return VerificationTrust::Unspecified;
    };
    let deps = u
        .graphs
        .get(&key.graph_id)
        .and_then(|g| g.plan.nodes.iter().find(|s| s.node_id == key.node_id))
        .map(|s| s.deps.clone());
    let nodes = u.nodes_of(&key.graph_id, key.graph_version);
    deps.unwrap_or_default()
        .iter()
        .filter_map(|d| nodes.get(d)?.accepted.as_ref())
        .fold(VerificationTrust::Unspecified, |t, a| weaker(t, a.trust))
}

/// The check of one task's result, bound to the revision that started verifying.
pub(super) fn queue_verify(tx: &mut Tx<'_>, t: &Task, a: &Attempt) {
    let Some(x) = tx.u().tasks.get(&t.id).cloned() else { return };
    let id = Canon::new("wovra/node-verify/v1").str(&t.id).num(t.rev).str(&a.id).str(&t.manifest);
    let trust = upstream_trust(tx, &t.id);
    let job_budget = tx.u().policy.as_ref().map_or(0, |p| p.verify_job_budget_units);
    // R4 P0 #6: NEVER fall back to `Complete.manifest` as `expected_result_commit`!
    // Leave empty (deferring assignment) unless an immutable `BindTaskManifest` exists for `(attempt, manifest)`.
    let expected_commit = if x.bound_manifest_matches(&a.id, &t.manifest, &x.expected_result_commit) {
        x.expected_result_commit.clone()
    } else {
        String::new()
    };
    let j = VerificationJob {
        graph: x.node.as_ref().map(|n| (n.graph_id.clone(), n.graph_version)),
        task: Some(t.id.clone()),
        attempt: a.id.clone(),
        task_rev: t.rev,
        manifest: t.manifest.clone(),
        expected_result_commit: expected_commit,
        needs: t.needs.iter().cloned().collect(),
        verify_cmd: x.verify_cmd.clone(),
        verify_template_id: x.verify_template_id.clone(),
        requires_history_access: x.requires_history_access,
        mac_only: x.mac_only_verify,
        upstream_hosts: all_upstream_hosts(tx, &t.id),
        upstream_trust: trust,
        paths: x.write_paths.clone(),
        parent_budget: x.parent_budget.clone(),
        budget_units: job_budget,
        ..blank(JobKind::NodeVerify, &t.session, &x.repo_id, id)
    };
    queue(tx, j);
}

pub(super) fn queue_for_graph(
    tx: &mut Tx<'_>,
    g: &Graph,
    nodes: &BTreeMap<String, GraphNode>,
    kind: JobKind,
    candidate: Option<Candidate>,
) {
    // R2 P0 #3: NEVER fall back to raw plan text! Require an authoritative trusted workspace
    // verification template at queue time.
    let Some(policy) = tx.u().policy.as_ref().cloned() else { return };
    let Ok(combo_tmpl) = graph::resolve_verify_template(&policy, &g.plan.combo_test_cmd) else {
        return;
    };
    let accepted = || nodes.values().filter_map(|n| n.accepted.as_ref());
    let id =
        Canon::new("wovra/graph-job/v1").num(kind as u64).str(&g.id).num(g.version).num(g.integration_gen);
    let mut needs: BTreeSet<String> = g.plan.nodes.iter().flat_map(|n| n.needs.iter().cloned()).collect();
    needs.extend(combo_tmpl.required_needs.iter().cloned());
    let mut upstream_hosts: BTreeSet<String> = BTreeSet::new();
    for a in accepted() {
        upstream_hosts.extend(provenance_of_task(tx, &a.task));
        if a.executor_hosts.is_empty() {
            upstream_hosts.insert(String::new());
        } else {
            upstream_hosts.extend(a.executor_hosts.iter().cloned());
        }
    }
    let j = VerificationJob {
        graph: Some((g.id.clone(), g.version)),
        integration_gen: g.integration_gen,
        needs,
        verify_cmd: combo_tmpl.command,
        verify_template_id: combo_tmpl.id,
        requires_history_access: true,
        mac_only: combo_tmpl.mac_only,
        upstream_hosts,
        upstream_trust: accepted().fold(VerificationTrust::Unspecified, |t, a| weaker(t, a.trust)),
        paths: nodes.values().flat_map(|n| n.write_paths.iter().cloned()).collect(),
        candidate,
        parent_budget: g.parent_budget.clone(),
        budget_units: policy.verify_job_budget_units,
        ..blank(kind, &g.session, &g.root.repo_id, id)
    };
    queue(tx, j);
}

/// Builds the candidate of a finished task outside any graph.
pub(super) fn queue_task_build(tx: &mut Tx<'_>, t: &Task, p: &TaskPublish) {
    let Some(x) = tx.u().tasks.get(&t.id).cloned() else { return };
    let Some(check) = passed_verification(tx, t, None) else { return };
    let id = Canon::new("wovra/task-build/v1").str(&p.key).num(p.integration_gen);
    let job_budget = tx.u().policy.as_ref().map_or(0, |pol| pol.verify_job_budget_units);
    let j = VerificationJob {
        publish_key: Some(p.key.clone()),
        integration_gen: p.integration_gen,
        task: Some(t.id.clone()),
        manifest: t.manifest.clone(),
        needs: t.needs.iter().cloned().collect(),
        verify_cmd: x.verify_cmd,
        verify_template_id: x.verify_template_id,
        requires_history_access: true,
        mac_only: x.mac_only_verify,
        upstream_hosts: all_upstream_hosts(tx, &t.id),
        upstream_trust: check.trust(),
        paths: x.write_paths,
        parent_budget: x.parent_budget,
        budget_units: job_budget,
        ..blank(JobKind::BuildCandidate, &t.session, &x.repo_id, id)
    };
    queue(tx, j);
}

/// A passing receipt must still match the task's authoritative producing-attempt binding.
fn verify_authoritative_manifest_binding(task: &Task, ext: &TaskExt, job: &VerificationJob) -> bool {
    ext.task == task.id
        && job.kind == JobKind::NodeVerify
        && job.task.as_ref() == Some(&task.id)
        && task.last_attempt.as_ref() == Some(&job.attempt)
        && job.manifest == task.manifest
        && ext.bound_manifest_matches(&job.attempt, &job.manifest, &job.expected_result_commit)
        && job.passed()
        && job.receipt.as_ref().is_some_and(|r| r.result_commit == job.expected_result_commit)
}

/// A passing verification overrun keeps its budget hold until the manifest binding is valid.
pub(super) fn check_cost_resolution(tx: &Tx<'_>, assignment: &str) -> Result<(), Reject> {
    let u = tx.u();
    if let Some(j) = u.jobs.get(assignment)
        && j.kind == JobKind::NodeVerify
        && j.passed()
        && u.budget
            .allowances
            .get(assignment)
            .is_some_and(|a| a.overrun_detected && a.state != budget::AllowanceState::Settled)
        && !j
            .task
            .as_ref()
            .and_then(|id| tx.task(id).zip(u.tasks.get(id)))
            .is_some_and(|(task, ext)| verify_authoritative_manifest_binding(&task, ext, j))
    {
        return Err(Reject::new(
            ErrorCode::ResultUnknown,
            "verification receipt requires a matching manifest binding",
        ));
    }
    Ok(())
}

/// The settled, passing check of exactly the result this task has now.
pub(super) fn passed_verification(
    tx: &Tx<'_>,
    t: &Task,
    graph: Option<(&str, u64)>,
) -> Option<VerificationJob> {
    let ext = tx.u().tasks.get(&t.id)?;
    tx.u()
        .jobs
        .values()
        .find(|j| {
            j.graph.as_ref().map(|(g, v)| (g.as_str(), *v)) == graph
                && verify_authoritative_manifest_binding(t, ext, j)
        })
        .cloned()
}

/// Whether the outcome of this job would still change anything.
fn wanted(tx: &Tx<'_>, j: &VerificationJob) -> bool {
    let u = tx.u();
    let graph_ok = |status: GraphStatus| {
        j.graph.as_ref().is_none_or(|(id, version)| {
            u.graphs.get(id).is_some_and(|g| g.version == *version && g.status == status)
        })
    };
    match (j.kind, &j.task) {
        (JobKind::NodeVerify, Some(t)) => {
            graph_ok(GraphStatus::Running)
                && tx.task(t).is_some_and(|t| {
                    t.state == TaskState::Verifying
                        && t.rev == j.task_rev
                        && t.last_attempt.as_ref() == Some(&j.attempt)
                        && t.manifest == j.manifest
                })
        }
        (JobKind::BuildCandidate, Some(_)) => j
            .publish_key
            .as_ref()
            .and_then(|k| u.publishes.get(k))
            .is_some_and(|p| p.integration_gen == j.integration_gen && p.candidate.is_none()),
        (JobKind::NodeVerify, None) => false,
        _ => {
            graph_ok(GraphStatus::Integrating)
                && j.graph.as_ref().is_some_and(|(id, _)| {
                    u.graphs.get(id).is_some_and(|g| g.integration_gen == j.integration_gen)
                })
        }
    }
}

/// Withdraws the authority of a job. An issued instance becomes one whose end has to be proven.
pub(super) fn seal(tx: &mut Tx<'_>, mut j: VerificationJob) {
    match j.state {
        JobState::Queued => j.state = JobState::Released,
        JobState::Assigned | JobState::Claimed => {
            j.state = JobState::StopPending;
            j.evidence = ProcessEvidence::Indeterminate;
            tx.act_u(UnifiedAction::CancelJob {
                device: j.verifier_device.clone(),
                assignment_id: j.assignment_id.clone(),
            });
        }
        _ => return,
    }
    tx.put_u(UnifiedChange::Job(Box::new(j)));
}

/// Seals whatever expired, lost its purpose or was issued under other permissions.
pub(super) fn expire(tx: &mut Tx<'_>) {
    let gone: Vec<_> = tx
        .u()
        .jobs
        .values()
        .filter(|j| match j.state {
            JobState::Queued => !wanted(tx, j),
            JobState::Assigned | JobState::Claimed => !current(tx, j),
            _ => false,
        })
        .cloned()
        .collect();
    for j in gone {
        seal(tx, j);
    }
}

/// R2 P0 #3: Revalidates that the job's bound verification template, command, toolchain needs,
/// `mac_only`, and `requires_history_access` are STILL authorized under current workspace policy.
fn template_still_valid(tx: &Tx<'_>, j: &VerificationJob) -> bool {
    let Some(policy) = tx.u().policy.as_ref() else { return false };
    if j.verify_template_id.is_empty() {
        return false;
    }
    let Some(tmpl) = policy.verify_templates.get(&j.verify_template_id) else {
        return false;
    };
    let history_ok = if j.kind == JobKind::NodeVerify {
        j.requires_history_access == tmpl.requires_history_access
    } else {
        j.requires_history_access
    };
    let layer_ok = |l: &PolicyLayer| {
        l.needs.as_ref().is_none_or(|allowed| j.needs.iter().all(|need| allowed.contains(need)))
    };
    tmpl.id == j.verify_template_id
        && tmpl.command == j.verify_cmd
        && tmpl.mac_only == j.mac_only
        && history_ok
        && tmpl.required_needs.iter().all(|need| j.needs.contains(need))
        && layer_ok(&policy.workspace)
        && layer_ok(&policy.persona)
}

fn current(tx: &Tx<'_>, j: &VerificationJob) -> bool {
    let w = tx.ws();
    let verifier = tx.device(&j.verifier_device);
    let host_ok = tx.u().hosts.get(&j.verifier_device).is_some_and(|h| {
        h.host_id == j.verifier_host
            && h.binding_gen == j.verifier_binding_gen
            && h.can_verify
            && (!j.requires_history_access || h.history_access)
            && (!j.mac_only || h.is_mac)
    });
    // R3 P0 #3: Fail-closed live capability evidence — missing/stale heartbeat NEVER authorizes!
    let caps_ok = tx.online(&j.verifier_device).is_some_and(|l| j.needs.is_subset(&l.capabilities));
    // R3 P0 #9: Revalidate originating attempt provenance before Claim/Renew/Report!
    let live_hosts = live_upstream_hosts(tx, j);
    let provenance_ok = !live_hosts.contains("")
        && (j.kind == JobKind::ComposeBaseline || !live_hosts.is_empty())
        && if j.self_verify {
            self_verify_allowed(tx, j, &live_hosts, &j.verifier_host)
        } else {
            !live_hosts.contains(&j.verifier_host)
        };
    // R4 P1 #10: Restart-safe command duration cap (rejects BOTH Expired and UnknownAfterRestartPaused!).
    let within_deadline = matches!(
        graph::duration_for_budget(tx, &j.parent_budget),
        CommandDurationStatus::Uncapped | CommandDurationStatus::Remaining(_)
    );
    // R4 P0 #6: NodeVerify requires a validated immutable BindTaskManifest binding!
    let manifest_bound = j.kind != JobKind::NodeVerify
        || j.task
            .as_ref()
            .and_then(|tid| tx.u().tasks.get(tid))
            .is_some_and(|x| x.bound_manifest_matches(&j.attempt, &j.manifest, &j.expected_result_commit));
    j.home_epoch == w.epoch
        && j.policy_generation == w.policy_generation
        && tx.now.mono_ms < j.expires_at
        && within_deadline
        && verifier
            .is_some_and(|d| !d.revoked && d.roles.contains(&Role::Execute) && d.access.covers(&j.session))
        && host_ok
        && caps_ok
        && provenance_ok
        && manifest_bound
        && template_still_valid(tx, j)
        && wanted(tx, j)
}

/// R2 P0 #4 & #5: Shared stop/cost/effect/repo-path conflict gate checked BEFORE assigning ANY
/// verification/build/integration job (`NodeVerify`, `ComposeBaseline`, `BuildCandidate`,
/// `IntegrateGraph`).
fn job_ready(tx: &Tx<'_>, j: &VerificationJob) -> bool {
    let u = tx.u();
    if !j.parent_budget.is_empty() && u.budget.parent_has_cost_unknown(&j.parent_budget) {
        return false;
    }
    if let Some(tid) = &j.task {
        let Some(t) = tx.task(tid) else { return false };
        if !t.unproven.is_empty() || u.budget.cost_unknown(tid) || tx.has_unresolved_effects(tid) {
            return false;
        }
        // R4 P0 #6: Defer NodeVerify assignment until an immutable BindTaskManifest binds
        // `(task, attempt, manifest, expected_result_commit)`!
        if j.kind == JobKind::NodeVerify {
            let bound_ok = u.tasks.get(tid).is_some_and(|x| {
                x.bound_manifest_matches(&j.attempt, &j.manifest, &j.expected_result_commit)
            });
            if !bound_ok {
                return false;
            }
        }
    }
    if let Some((gid, _)) = &j.graph
        && j.task.is_none()
    {
        let clean = u.tasks_of(gid).iter().all(|tid| {
            tx.task(tid).is_none_or(|t| t.unproven.is_empty())
                && !u.budget.cost_unknown(tid)
                && !tx.has_unresolved_effects(tid)
        });
        if !clean {
            return false;
        }
    }
    // R2 P0 #4: Atomically check repo/path conflicts (excluding ONLY this job's own subject).
    graph::job_path_conflict(tx, j).is_none()
}

/// Issues queued jobs. Independence is judged by physical host, never by certificate.
pub(super) fn assign(tx: &mut Tx<'_>) {
    if tx.base.dispatch_paused {
        return;
    }
    let queued: Vec<_> =
        tx.u().jobs.values().filter(|j| j.state == JobState::Queued && wanted(tx, j)).cloned().collect();
    for mut j in queued {
        // R2 P0 #3: Revalidate current trusted verification template at dispatch; if removed or
        // changed via SetPolicy, pause cleanly instead of assigning!
        if !template_still_valid(tx, &j) {
            if let Some((gid, ver)) = &j.graph
                && let Some(mut g) = tx.u().graphs.get(gid).cloned()
                && g.version == *ver
                && matches!(g.status, GraphStatus::Running | GraphStatus::Integrating)
            {
                graph::set(
                    tx,
                    &mut g,
                    GraphStatus::Paused,
                    Some(GraphWait::NoIndependentVerifierAvailable),
                    "",
                );
            } else if let Some(mut t) = j.task.as_ref().and_then(|t| tx.task(t)).filter(|t| {
                t.state == TaskState::Verifying
                    && t.reason != GraphWait::NoIndependentVerifierAvailable.text()
            }) {
                t.reason = GraphWait::NoIndependentVerifierAvailable.text().to_owned();
                tx.announce(&t, "");
            }
            continue;
        }
        if !job_ready(tx, &j) {
            continue;
        }
        // R4 P1 #10: Clamp child verification job grants strictly to remaining command duration;
        // refuse on BOTH Expired AND UnknownAfterRestartPaused!
        let eff_ttl = match graph::duration_for_budget(tx, &j.parent_budget) {
            CommandDurationStatus::Expired | CommandDurationStatus::UnknownAfterRestartPaused => continue,
            CommandDurationStatus::Remaining(rem) => tx.ws().limits.lease_ttl_ms.min(rem),
            CommandDurationStatus::Uncapped => tx.ws().limits.lease_ttl_ms,
        };
        if let Some((id, _)) = &j.graph
            && let Some(g) = tx.u().graphs.get(id)
            && graph::instances(tx, id) >= graph::concurrency(tx, g)
        {
            continue;
        }
        // R3 P0 #9: Always revalidate `upstream_hosts` against originating attempt provenance!
        let live_hosts = live_upstream_hosts(tx, &j);
        let known =
            !live_hosts.contains("") && (j.kind == JobKind::ComposeBaseline || !live_hosts.is_empty());
        if !known {
            if let Some((gid, ver)) = &j.graph
                && let Some(mut g) = tx.u().graphs.get(gid).cloned()
                && g.version == *ver
                && matches!(g.status, GraphStatus::Running | GraphStatus::Integrating)
            {
                graph::set(
                    tx,
                    &mut g,
                    GraphStatus::Paused,
                    Some(GraphWait::NoIndependentVerifierAvailable),
                    "",
                );
            } else if let Some(mut t) = j.task.as_ref().and_then(|t| tx.task(t)).filter(|t| {
                t.state == TaskState::Verifying
                    && t.reason != GraphWait::NoIndependentVerifierAvailable.text()
            }) {
                t.reason = GraphWait::NoIndependentVerifierAvailable.text().to_owned();
                tx.announce(&t, "");
            }
            continue;
        }
        let hosts = online_hosts(tx, &j.session, &j.needs);
        // R3 P0 #3: Enforce `is_mac == true` whenever template requires `mac_only`!
        let free = |h: &&HostBinding| {
            h.can_verify
                && (!j.requires_history_access || h.history_access)
                && (!j.mac_only || h.is_mac)
                && tx.online(&h.device).is_some_and(|l| tx.occupied_slots(&h.device) < l.slots as usize)
        };
        let independent = hosts
            .iter()
            .filter(free)
            .filter(|h| !live_hosts.contains(&h.host_id))
            .min_by_key(|h| (tx.occupied_slots(&h.device), h.device.clone()));
        let alone =
            || hosts.iter().filter(free).find(|h| self_verify_allowed(tx, &j, &live_hosts, &h.host_id));
        let Some(h) = independent.or_else(alone).cloned() else {
            if let Some(mut t) = j.task.as_ref().and_then(|t| tx.task(t)).filter(|t| {
                t.state == TaskState::Verifying
                    && t.reason != GraphWait::NoIndependentVerifierAvailable.text()
            }) {
                t.reason = GraphWait::NoIndependentVerifierAvailable.text().to_owned();
                tx.announce(&t, "");
            }
            continue;
        };
        // P1 #12: Reserve bounded sub-allowance (or explicit zero-cost accounting entry) from the
        // frozen parent budget BEFORE assigning the job!
        if !j.parent_budget.is_empty() {
            let task_tag = j.task.clone().unwrap_or_else(|| j.job_id.clone());
            if tx
                .budget(|b| {
                    b.grant_job(&j.parent_budget, &j.assignment_id, &task_tag, j.job_gen, j.budget_units)
                })
                .is_err()
            {
                continue;
            }
        }
        let w = tx.ws().clone();
        j.upstream_hosts = live_hosts;
        j.self_verify = j.upstream_hosts.contains(&h.host_id);
        j.state = JobState::Assigned;
        j.verifier_device = h.device.clone();
        j.verifier_host = h.host_id;
        j.verifier_binding_gen = h.binding_gen;
        j.home_epoch = w.epoch;
        j.policy_generation = w.policy_generation;
        j.expires_at = tx.now.mono_ms + eff_ttl;
        tx.act_u(UnifiedAction::LeaseJob { device: h.device, assignment_id: j.assignment_id.clone() });
        tx.put_u(UnifiedChange::Job(Box::new(j)));
    }
}

/// What a verifier says about its assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobMessage {
    /// Before anything is started or downloaded.
    Claim,
    Renew,
    Report {
        result: Box<JobResult>,
        evidence: ProcessEvidence,
    },
    /// The only message that can prove the end of a sealed instance.
    Release {
        evidence: ProcessEvidence,
    },
}

pub(super) fn message(
    tx: &mut Tx<'_>,
    d: &Device,
    assignment: &str,
    job_gen: u64,
    m: &JobMessage,
) -> Result<(), Reject> {
    let mut j = tx
        .u()
        .jobs
        .get(assignment)
        .filter(|j| j.verifier_device == d.id && j.job_gen == job_gen)
        .cloned()
        .ok_or_else(stale)?;
    if let JobMessage::Release { evidence } = m {
        // P0 #10: Once a job has reported execution/failure/Indeterminate, REJECT a contradictory
        // Release(NeverStarted) and keep StopPending (holding physical slot & path locks)!
        if *evidence == ProcessEvidence::NeverStarted
            && (j.reported || j.receipt.is_some() || j.had_indeterminate_release)
        {
            return Err(Reject::new(
                ErrorCode::VersionConflict,
                "contradictory NeverStarted release after execution or indeterminate report",
            ));
        }
        if *evidence == ProcessEvidence::Indeterminate {
            j.had_indeterminate_release = true;
            tx.put_u(UnifiedChange::Job(Box::new(j.clone())));
        }
        release(tx, j, *evidence, false);
        return Ok(());
    }
    if let (JobMessage::Report { result, .. }, Some(seen)) = (m, &j.receipt) {
        // Committed before: confirm it again, and take nothing else from the message.
        return if seen == result.as_ref() {
            Ok(())
        } else {
            Err(Reject::new(ErrorCode::IdReused, "another result was reported"))
        };
    }
    // R4 P1 #10: Refuse Claim/Renew/Report once command duration cap elapsed OR unknown after restart!
    if matches!(j.state, JobState::Assigned | JobState::Claimed) {
        match graph::duration_for_budget(tx, &j.parent_budget) {
            CommandDurationStatus::Expired => {
                seal(tx, j);
                return Err(Reject::new(ErrorCode::BudgetExceeded, "command duration limit exceeded"));
            }
            CommandDurationStatus::UnknownAfterRestartPaused => {
                seal(tx, j);
                return Err(Reject::new(
                    ErrorCode::ResultUnknown,
                    "command deadline unknown after restart; paused pending reconciliation",
                ));
            }
            CommandDurationStatus::Uncapped | CommandDurationStatus::Remaining(_) => {}
        }
    }
    let expected = if *m == JobMessage::Claim { JobState::Assigned } else { JobState::Claimed };
    // A repeated claim is answered, not extended.
    if *m == JobMessage::Claim && j.state == JobState::Claimed && current(tx, &j) {
        return Ok(());
    }
    if j.state != expected {
        return Err(stale());
    }
    if !current(tx, &j) {
        // Before the next tick already: a late message never brings an assignment back.
        seal(tx, j);
        return Err(stale());
    }
    match m {
        JobMessage::Claim | JobMessage::Renew => {
            let eff_ttl = match graph::duration_for_budget(tx, &j.parent_budget) {
                CommandDurationStatus::Expired => {
                    seal(tx, j);
                    return Err(Reject::new(ErrorCode::BudgetExceeded, "command duration limit exceeded"));
                }
                CommandDurationStatus::UnknownAfterRestartPaused => {
                    seal(tx, j);
                    return Err(Reject::new(
                        ErrorCode::ResultUnknown,
                        "command deadline unknown after restart; paused pending reconciliation",
                    ));
                }
                CommandDurationStatus::Remaining(rem) => tx.ws().limits.lease_ttl_ms.min(rem),
                CommandDurationStatus::Uncapped => tx.ws().limits.lease_ttl_ms,
            };
            j.claimed = true;
            j.state = JobState::Claimed;
            j.expires_at = tx.now.mono_ms + eff_ttl;
            tx.put_u(UnifiedChange::Job(Box::new(j)));
        }
        JobMessage::Report { result, evidence } => {
            let gone = *evidence == ProcessEvidence::Stopped;
            if *evidence == ProcessEvidence::NeverStarted {
                return Err(Reject::new(ErrorCode::InvalidMessage, "a result without a run"));
            }
            if result.passed && !gone {
                return Err(Reject::new(ErrorCode::ResultUnknown, "the verifier has not stopped"));
            }
            check_result(tx, &j, result)?;
            j.claimed = true;
            j.reported = true;
            j.receipt = Some((**result).clone());
            j.evidence = *evidence;
            j.state = if gone { JobState::Settled } else { JobState::StopPending };
            // P1 #12: Settle job budget allowance when stopped; lock to CostUnknown if still running/overrun.
            if tx.u().budget.allowances.contains_key(&j.assignment_id) {
                let total = gone.then_some(result.cost_units);
                let _ = tx.budget(|b| b.close(&j.assignment_id, total));
            }
            tx.put_u(UnifiedChange::Job(Box::new(j.clone())));
            settled(tx, &j);
        }
        JobMessage::Release { .. } => {}
    }
    Ok(())
}

/// P0 #5: Job-kind-specific verification receipt evidence validation.
fn check_result(tx: &Tx<'_>, j: &VerificationJob, r: &JobResult) -> Result<(), Reject> {
    let invalid = |msg: &str| Reject::new(ErrorCode::InvalidMessage, msg);
    if !r.passed {
        return Ok(());
    }
    if r.exit_code != 0 || r.result_digest == [0; 32] || r.log_object_sha256 == [0; 32] {
        return Err(invalid(
            "passed job requires exit_code == 0, non-zero result_digest, and log_object_sha256",
        ));
    }
    match j.kind {
        JobKind::NodeVerify => {
            // R3 P0 #6: Strictly compare `r.result_commit` against frozen `expected_result_commit`!
            if r.result_commit.is_empty()
                || j.expected_result_commit.is_empty()
                || r.result_commit != j.expected_result_commit
                || r.candidate.is_some()
            {
                return Err(invalid(
                    "NodeVerify requires result_commit matching expected_result_commit and no candidate",
                ));
            }
        }
        JobKind::ComposeBaseline => {
            if r.result_commit.is_empty() || r.composed_bundle_sha256 == [0; 32] || r.candidate.is_some() {
                return Err(invalid(
                    "ComposeBaseline requires result_commit and non-zero composed_bundle_sha256",
                ));
            }
        }
        JobKind::BuildCandidate => {
            let Some(c) = &r.candidate else {
                return Err(invalid("BuildCandidate requires a Candidate"));
            };
            let target_branch = j
                .graph
                .as_ref()
                .and_then(|(gid, _)| tx.u().graphs.get(gid))
                .map(|g| g.root.target_branch.clone())
                .or_else(|| {
                    j.publish_key
                        .as_ref()
                        .and_then(|k| tx.u().publishes.get(k))
                        .map(|p| p.root.target_branch.clone())
                })
                .unwrap_or_default();
            let target_ref = format!("refs/heads/{target_branch}");
            if c.integration_gen != j.integration_gen
                || c.candidate_kind.trim().is_empty()
                || c.candidate_sha.is_empty()
                || r.result_commit != c.candidate_sha
                || c.bundle_sha256 == [0; 32]
                || c.diff_object_sha256 == [0; 32]
                || !c.diff_complete
                || c.test_digest == [0; 32]
                || c.test_log_object_sha256 == [0; 32]
                || c.publish_ref.is_empty()
                || !c.publish_ref.starts_with("refs/heads/wovra/")
                || c.publish_ref == target_ref
            {
                return Err(invalid("BuildCandidate candidate evidence or publish_ref is incomplete"));
            }
        }
        JobKind::IntegrateGraph => {
            let Some(expected) = &j.candidate else {
                return Err(invalid("IntegrateGraph has no bound candidate"));
            };
            if r.result_commit != expected.candidate_sha {
                return Err(invalid("IntegrateGraph result_commit does not match bound candidate"));
            }
            if let Some(c) = &r.candidate
                && c != expected
            {
                return Err(invalid("IntegrateGraph candidate differs from bound BuildCandidate"));
            }
        }
    }
    Ok(())
}

/// Business follows only from a settled job: it ended, and there is a receipt.
/// R3 P0 #5: If this job's parent budget has any `CostUnknown` / overrun allowance (for example
/// triggered by this report itself), defer business advancement until reconciled!
fn settled(tx: &mut Tx<'_>, j: &VerificationJob) {
    let (JobState::Settled, Some(r)) = (j.state, &j.receipt) else { return };
    if !wanted(tx, j) {
        return;
    }
    if !j.parent_budget.is_empty() && tx.u().budget.parent_has_cost_unknown(&j.parent_budget) {
        return;
    }
    match (j.kind, &j.task) {
        (JobKind::NodeVerify, Some(t)) => {
            if r.passed
                && !tx
                    .task(t)
                    .zip(tx.u().tasks.get(t))
                    .is_some_and(|(task, ext)| verify_authoritative_manifest_binding(&task, ext, j))
            {
                return;
            }
            lifecycle::finish_verification(tx, t, j.task_rev, r.passed);
        }
        (JobKind::BuildCandidate, Some(_)) if r.passed => {
            if let Some(mut p) = j.publish_key.as_ref().and_then(|k| tx.u().publishes.get(k)).cloned() {
                p.candidate = r.candidate.clone();
                let key = p.key.clone();
                tx.put_u(UnifiedChange::TaskPublish(p));
                // It can only fail for a reason that a later, explicit request will name.
                let _ = effects_v2::propose_publish(tx, EffectSubject::TaskPublish(key), "");
            }
        }
        // Graph jobs are picked up when the graph advances.
        _ => {}
    }
}

/// R3 P0 #5: Re-applies deferred business advancement for settled jobs once their parent budget
/// overrun / `CostUnknown` has been reconciled.
pub(super) fn advance_settled(tx: &mut Tx<'_>) {
    let ready: Vec<_> = tx
        .u()
        .jobs
        .values()
        .filter(|j| j.state == JobState::Settled && j.receipt.is_some() && wanted(tx, j))
        .cloned()
        .collect();
    for j in ready {
        settled(tx, &j);
    }
}

/// Proof about an instance, from its own machine or from a person who isolated it.
pub(super) fn release(tx: &mut Tx<'_>, mut j: VerificationJob, evidence: ProcessEvidence, operator: bool) {
    if !j.occupies_slot() {
        return;
    }
    if !stopped(evidence) {
        return seal(tx, j);
    }
    j.evidence = evidence;
    j.operator_isolated = operator;
    j.state = if j.receipt.is_some() { JobState::Settled } else { JobState::Released };
    if tx.u().budget.allowances.contains_key(&j.assignment_id) {
        let total = if evidence == ProcessEvidence::NeverStarted {
            Some(0)
        } else if let Some(r) = &j.receipt {
            Some(r.cost_units)
        } else if j.budget_units == 0 {
            Some(0)
        } else {
            None
        };
        let _ = tx.budget(|b| b.close(&j.assignment_id, total));
    }
    tx.put_u(UnifiedChange::Job(Box::new(j.clone())));
    if j.receipt.is_some() {
        settled(tx, &j);
    } else if wanted(tx, &j) {
        queue(tx, j);
    }
}

/// A new epoch or incarnation: nothing issued before still has authority.
pub(super) fn seal_all(tx: &mut Tx<'_>) {
    let issued: Vec<_> = tx
        .u()
        .jobs
        .values()
        .filter(|j| matches!(j.state, JobState::Assigned | JobState::Claimed))
        .cloned()
        .collect();
    issued.into_iter().for_each(|j| seal(tx, j));
}
