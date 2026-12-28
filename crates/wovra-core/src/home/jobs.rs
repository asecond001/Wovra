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
pub(super) fn only_online_mac(tx: &Tx<'_>, session: &str, needs: &BTreeSet<String>) -> Option<String> {
    let macs: BTreeSet<String> = online_hosts(tx, session, needs)
        .into_iter()
        .filter(|h| h.is_mac && h.can_verify)
        .map(|h| h.host_id)
        .collect();
    if macs.len() == 1 { macs.into_iter().next() } else { None }
}

/// Whether the single-Mac exception holds right now. Asked again at every step of a job.
fn self_verify_allowed(tx: &Tx<'_>, j: &VerificationJob, host: &str) -> bool {
    let u = tx.u();
    let independent = online_hosts(tx, &j.session, &j.needs)
        .iter()
        .any(|h| h.can_verify && !j.upstream_hosts.contains(&h.host_id));
    u.policy
        .as_ref()
        .is_some_and(|p| p.allow_single_host_self_verify && p.mac_only_verify.contains(&j.verify_cmd))
        && !j.upstream_hosts.contains("")
        && !independent
        && only_online_mac(tx, &j.session, &j.needs).as_deref() == Some(host)
}

fn queue(tx: &mut Tx<'_>, mut j: VerificationJob) {
    j.job_gen += 1;
    j.assignment_id =
        Canon::new("wovra/assignment/v1").str(&j.job_id).num(j.job_gen).num(tx.ws().epoch).id("as");
    j.state = JobState::Queued;
    j.verifier_device.clear();
    j.verifier_host.clear();
    j.self_verify = false;
    j.home_epoch = 0;
    j.policy_generation = 0;
    j.expires_at = 0;
    j.evidence = ProcessEvidence::Unspecified;
    j.operator_isolated = false;
    j.receipt = None;
    tx.put_u(UnifiedChange::Job(j));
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
        needs: BTreeSet::new(),
        verify_cmd: String::new(),
        upstream_hosts: BTreeSet::new(),
        upstream_trust: VerificationTrust::Unspecified,
        paths: vec![],
        repo_id: repo_id.to_owned(),
        candidate: None,
        state: JobState::Queued,
        verifier_device: String::new(),
        verifier_host: String::new(),
        self_verify: false,
        home_epoch: 0,
        policy_generation: 0,
        expires_at: 0,
        evidence: ProcessEvidence::Unspecified,
        operator_isolated: false,
        receipt: None,
    }
}

/// Hosts of every attempt that may have contributed. An unbound one counts as unknown, which
/// nobody can be independent of.
fn executors(tx: &Tx<'_>, task: &str) -> BTreeSet<String> {
    tx.attempts_of(task)
        .into_iter()
        .filter(|a| a.evidence != ProcessEvidence::NeverStarted)
        .map(|a| tx.u().host_of(&a.runner).unwrap_or_default().to_owned())
        .collect()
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
    let j = VerificationJob {
        graph: x.node.as_ref().map(|n| (n.graph_id.clone(), n.graph_version)),
        task: Some(t.id.clone()),
        attempt: a.id.clone(),
        task_rev: t.rev,
        manifest: t.manifest.clone(),
        needs: t.needs.iter().cloned().collect(),
        verify_cmd: x.verify_cmd.clone(),
        upstream_hosts: executors(tx, &t.id),
        upstream_trust: trust,
        paths: x.write_paths.clone(),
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
    let accepted = || nodes.values().filter_map(|n| n.accepted.as_ref());
    let id =
        Canon::new("wovra/graph-job/v1").num(kind as u64).str(&g.id).num(g.version).num(g.integration_gen);
    let j = VerificationJob {
        graph: Some((g.id.clone(), g.version)),
        integration_gen: g.integration_gen,
        needs: g.plan.nodes.iter().flat_map(|n| n.needs.iter().cloned()).collect(),
        verify_cmd: g.plan.combo_test_cmd.clone(),
        upstream_hosts: accepted().map(|a| a.executor_host.clone()).collect(),
        upstream_trust: accepted().fold(VerificationTrust::Unspecified, |t, a| weaker(t, a.trust)),
        paths: nodes.values().flat_map(|n| n.write_paths.iter().cloned()).collect(),
        candidate,
        ..blank(kind, &g.session, &g.root.repo_id, id)
    };
    queue(tx, j);
}

/// Builds the candidate of a finished task outside any graph.
pub(super) fn queue_task_build(tx: &mut Tx<'_>, t: &Task, p: &TaskPublish) {
    let Some(x) = tx.u().tasks.get(&t.id).cloned() else { return };
    let Some(check) = passed_verification(tx, t, None) else { return };
    let id = Canon::new("wovra/task-build/v1").str(&p.key).num(p.integration_gen);
    let j = VerificationJob {
        publish_key: Some(p.key.clone()),
        integration_gen: p.integration_gen,
        task: Some(t.id.clone()),
        manifest: t.manifest.clone(),
        needs: t.needs.iter().cloned().collect(),
        verify_cmd: x.verify_cmd,
        upstream_hosts: executors(tx, &t.id),
        upstream_trust: check.trust(),
        paths: x.write_paths,
        ..blank(JobKind::BuildCandidate, &t.session, &x.repo_id, id)
    };
    queue(tx, j);
}

/// The settled, passing check of exactly the result this task has now.
pub(super) fn passed_verification(
    tx: &Tx<'_>,
    t: &Task,
    graph: Option<(&str, u64)>,
) -> Option<VerificationJob> {
    let job = tx.u().jobs.values().find(|j| {
        j.kind == JobKind::NodeVerify
            && j.passed()
            && j.task.as_ref() == Some(&t.id)
            && Some(&j.attempt) == t.last_attempt.as_ref()
            && j.manifest == t.manifest
            && j.graph.as_ref().map(|(g, v)| (g.as_str(), *v)) == graph
    });
    job.cloned()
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
    tx.put_u(UnifiedChange::Job(j));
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

fn current(tx: &Tx<'_>, j: &VerificationJob) -> bool {
    let w = tx.ws();
    let verifier = tx.device(&j.verifier_device);
    j.home_epoch == w.epoch
        && j.policy_generation == w.policy_generation
        && tx.now.mono_ms < j.expires_at
        && verifier
            .is_some_and(|d| !d.revoked && d.roles.contains(&Role::Execute) && d.access.covers(&j.session))
        && tx.u().host_of(&j.verifier_device) == Some(j.verifier_host.as_str())
        && wanted(tx, j)
}

/// Issues queued jobs. Independence is judged by physical host, never by certificate.
pub(super) fn assign(tx: &mut Tx<'_>) {
    if tx.base.dispatch_paused {
        return;
    }
    let queued: Vec<_> =
        tx.u().jobs.values().filter(|j| j.state == JobState::Queued && wanted(tx, j)).cloned().collect();
    for mut j in queued {
        if let Some((id, _)) = &j.graph
            && let Some(g) = tx.u().graphs.get(id)
            && graph::instances(tx, id) >= graph::concurrency(tx, g)
        {
            continue;
        }
        let hosts = online_hosts(tx, &j.session, &j.needs);
        let free = |h: &&HostBinding| {
            h.can_verify
                && tx.online(&h.device).is_some_and(|l| tx.occupied_slots(&h.device) < l.slots as usize)
        };
        let known = !j.upstream_hosts.contains("");
        let independent = hosts
            .iter()
            .filter(free)
            .filter(|h| known && !j.upstream_hosts.contains(&h.host_id))
            .min_by_key(|h| (tx.occupied_slots(&h.device), h.device.clone()));
        let alone = || hosts.iter().filter(free).find(|h| self_verify_allowed(tx, &j, &h.host_id));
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
        let w = tx.ws().clone();
        j.self_verify = j.upstream_hosts.contains(&h.host_id);
        j.state = JobState::Assigned;
        j.verifier_device = h.device.clone();
        j.verifier_host = h.host_id;
        j.home_epoch = w.epoch;
        j.policy_generation = w.policy_generation;
        j.expires_at = tx.now.mono_ms + w.limits.lease_ttl_ms;
        tx.act_u(UnifiedAction::LeaseJob { device: h.device, assignment_id: j.assignment_id.clone() });
        tx.put_u(UnifiedChange::Job(j));
    }
}

/// What a verifier says about its assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobMessage {
    /// Before anything is started or downloaded.
    Claim,
    Renew,
    Report {
        result: JobResult,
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
        release(tx, j, *evidence, false);
        return Ok(());
    }
    if let (JobMessage::Report { result, .. }, Some(seen)) = (m, &j.receipt) {
        // Committed before: confirm it again, and take nothing else from the message.
        return if seen == result {
            Ok(())
        } else {
            Err(Reject::new(ErrorCode::IdReused, "another result was reported"))
        };
    }
    let expected = if *m == JobMessage::Claim { JobState::Assigned } else { JobState::Claimed };
    // A repeated claim is answered, not extended.
    if *m == JobMessage::Claim && j.state == JobState::Claimed && current(tx, &j) {
        return Ok(());
    }
    if j.state != expected {
        return Err(stale());
    }
    if !current(tx, &j) || (j.self_verify && !self_verify_allowed(tx, &j, &j.verifier_host)) {
        // Before the next tick already: a late message never brings an assignment back.
        seal(tx, j);
        return Err(stale());
    }
    match m {
        JobMessage::Claim | JobMessage::Renew => {
            j.state = JobState::Claimed;
            j.expires_at = tx.now.mono_ms + tx.ws().limits.lease_ttl_ms;
            tx.put_u(UnifiedChange::Job(j));
        }
        JobMessage::Report { result, evidence } => {
            let gone = *evidence == ProcessEvidence::Stopped;
            if *evidence == ProcessEvidence::NeverStarted {
                return Err(Reject::new(ErrorCode::InvalidMessage, "a result without a run"));
            }
            if result.passed && !gone {
                return Err(Reject::new(ErrorCode::ResultUnknown, "the verifier has not stopped"));
            }
            check_result(&j, result)?;
            j.receipt = Some(result.clone());
            j.evidence = *evidence;
            j.state = if gone { JobState::Settled } else { JobState::StopPending };
            tx.put_u(UnifiedChange::Job(j.clone()));
            settled(tx, &j);
        }
        JobMessage::Release { .. } => {}
    }
    Ok(())
}

fn check_result(j: &VerificationJob, r: &JobResult) -> Result<(), Reject> {
    let ok = match (j.kind, &r.candidate) {
        (_, None) => !r.passed || j.kind != JobKind::BuildCandidate,
        (JobKind::BuildCandidate, Some(c)) => {
            c.integration_gen == j.integration_gen && !c.candidate_sha.is_empty()
        }
        _ => false,
    };
    if ok { Ok(()) } else { Err(Reject::new(ErrorCode::InvalidMessage, "result does not fit the job")) }
}

/// Business follows only from a settled job: it ended, and there is a receipt.
fn settled(tx: &mut Tx<'_>, j: &VerificationJob) {
    let (JobState::Settled, Some(r)) = (j.state, &j.receipt) else { return };
    if !wanted(tx, j) {
        return;
    }
    match (j.kind, &j.task) {
        (JobKind::NodeVerify, Some(t)) => lifecycle::finish_verification(tx, t, j.task_rev, r.passed),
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
    tx.put_u(UnifiedChange::Job(j.clone()));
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
