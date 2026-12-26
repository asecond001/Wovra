//! Structured redacted runner for all 6 ADR §7.2 fault drills (≥ 100 injections each).
//!
//! Captures `trace_id`, `command_ids`, `attempt_ids`, `epochs`, `fences`, state transitions,
//! and redacted error codes only — never logs prompt text, code bodies, or credentials.

use crate::{scenarios, trace};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use wovra_protocol::v1::{ErrorCode, TaskState, envelope::Body, event::Kind};

/// Strictly redacted structured log entry for one fault-drill iteration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedDrillRun {
    pub trace_id: String,
    pub drill_name: String,
    pub seed: u64,
    pub command_ids: Vec<String>,
    pub attempt_ids: Vec<String>,
    pub epochs: Vec<u64>,
    pub fences: Vec<u64>,
    pub state_transitions: Vec<String>,
    pub redacted_errors: Vec<String>,
    pub passed: bool,
}

/// Summary for one ADR §7.2 drill across `iterations` seeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillSummary {
    pub name: String,
    pub iterations: usize,
    pub passed: usize,
    pub failed: usize,
    pub replay_verified: usize,
    pub observed_error_codes: Vec<String>,
    pub sample_trace_ids: Vec<String>,
    pub sample_runs: Vec<RedactedDrillRun>,
    /// Complete redacted audit trail across all `iterations` runs (P2).
    pub all_runs: Vec<RedactedDrillRun>,
}

/// Aggregate result returned by [`run_all_drills`] (consumed by `wovra drills run` and `m3.drills.run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillsReport {
    pub ok: bool,
    pub total_iterations: usize,
    pub drills: Vec<DrillSummary>,
}

fn task_state_label(code: i32) -> &'static str {
    match TaskState::try_from(code) {
        Ok(TaskState::Queued) => "Queued",
        Ok(TaskState::Leased) => "Leased",
        Ok(TaskState::Claimed) => "Claimed",
        Ok(TaskState::Running) => "Running",
        Ok(TaskState::WaitingInput) => "WaitingInput",
        Ok(TaskState::WaitingApproval) => "WaitingApproval",
        Ok(TaskState::PauseRequested) => "PauseRequested",
        Ok(TaskState::Paused) => "Paused",
        Ok(TaskState::CancelRequested) => "CancelRequested",
        Ok(TaskState::Verifying) => "Verifying",
        Ok(TaskState::Reconciling) => "Reconciling",
        Ok(TaskState::Succeeded) => "Succeeded",
        Ok(TaskState::Failed) => "Failed",
        Ok(TaskState::Cancelled) => "Cancelled",
        _ => "Unspecified",
    }
}

fn error_code_label(code: i32) -> &'static str {
    match ErrorCode::try_from(code) {
        Ok(ErrorCode::VersionConflict) => "VERSION_CONFLICT",
        Ok(ErrorCode::IdReused) => "ID_REUSED",
        Ok(ErrorCode::StaleLease) => "STALE_LEASE",
        Ok(ErrorCode::Revoked) => "REVOKED",
        Ok(ErrorCode::PermissionDenied) => "PERMISSION_DENIED",
        Ok(ErrorCode::HomeReadOnly) => "HOME_READ_ONLY",
        Ok(ErrorCode::BudgetExceeded) => "BUDGET_EXCEEDED",
        Ok(ErrorCode::InvalidMessage) => "INVALID_MESSAGE",
        Ok(ErrorCode::Unsupported) => "UNSUPPORTED",
        _ => "UNSPECIFIED",
    }
}

fn collect_body_metadata(
    body: &Body,
    command_ids: &mut BTreeSet<String>,
    attempt_ids: &mut BTreeSet<String>,
    epochs: &mut BTreeSet<u64>,
    fences: &mut BTreeSet<u64>,
    transitions: &mut Vec<String>,
    redacted_errors: &mut BTreeSet<String>,
) {
    match body {
        Body::Command(c) => {
            if !c.command_id.is_empty() {
                command_ids.insert(c.command_id.clone());
            }
        }
        Body::Accepted(a) => {
            if !a.command_id.is_empty() {
                command_ids.insert(a.command_id.clone());
            }
        }
        Body::Welcome(w) => {
            if let Some(h) = &w.home {
                epochs.insert(h.epoch);
            }
        }
        Body::Lease(l) => {
            if let Some(r) = &l.r#ref {
                attempt_ids.insert(r.attempt.clone());
                epochs.insert(r.epoch);
                fences.insert(r.fence);
            }
        }
        Body::LeaseAck(a) => {
            if let Some(r) = &a.r#ref {
                attempt_ids.insert(r.attempt.clone());
                epochs.insert(r.epoch);
                fences.insert(r.fence);
            }
        }
        Body::Claimed(m) => {
            if let Some(r) = &m.r#ref {
                attempt_ids.insert(r.attempt.clone());
                epochs.insert(r.epoch);
                fences.insert(r.fence);
            }
        }
        Body::Started(m) => {
            if let Some(r) = &m.r#ref {
                attempt_ids.insert(r.attempt.clone());
                epochs.insert(r.epoch);
                fences.insert(r.fence);
            }
        }
        Body::Complete(m) => {
            if let Some(r) = &m.r#ref {
                attempt_ids.insert(r.attempt.clone());
                epochs.insert(r.epoch);
                fences.insert(r.fence);
            }
        }
        Body::Event(ev) => {
            if let Some(Kind::TaskChanged(tc)) = &ev.kind {
                transitions.push(format!("{}:r{}:{}", tc.task, tc.rev, task_state_label(tc.state)));
            }
        }
        Body::Error(e) => {
            // Redacted: code label + ref_id ONLY (never raw error text or payload!).
            redacted_errors.insert(format!("{}:{}", error_code_label(e.code), e.ref_id));
        }
        _ => {}
    }
}

fn summarize_lab(drill_name: &str, seed: u64, lab: &scenarios::Lab) -> RedactedDrillRun {
    let mut command_ids = BTreeSet::new();
    let mut attempt_ids = BTreeSet::new();
    let mut epochs = BTreeSet::new();
    let mut fences = BTreeSet::new();
    let mut transitions = Vec::new();
    let mut redacted_errors = BTreeSet::new();

    if let Some(ws) = lab.state().workspace.as_ref() {
        epochs.insert(ws.epoch);
    }
    for t in lab.state().tasks.values() {
        fences.insert(t.fence);
    }
    for a in lab.state().attempts.values() {
        attempt_ids.insert(a.id.clone());
        epochs.insert(a.epoch);
        fences.insert(a.fence);
    }

    for line in &lab.trace {
        if let trace::TraceInput::Peer { envelope, .. } = &line.input
            && let Some(body) = &envelope.body
        {
            collect_body_metadata(
                body,
                &mut command_ids,
                &mut attempt_ids,
                &mut epochs,
                &mut fences,
                &mut transitions,
                &mut redacted_errors,
            );
        }
        for sent in &line.output {
            if let Some(body) = &sent.envelope.body {
                collect_body_metadata(
                    body,
                    &mut command_ids,
                    &mut attempt_ids,
                    &mut epochs,
                    &mut fences,
                    &mut transitions,
                    &mut redacted_errors,
                );
            }
        }
    }

    RedactedDrillRun {
        trace_id: format!("drill-{drill_name}-seed-{seed}"),
        drill_name: drill_name.to_owned(),
        seed,
        command_ids: command_ids.into_iter().collect(),
        attempt_ids: attempt_ids.into_iter().collect(),
        epochs: epochs.into_iter().collect(),
        fences: fences.into_iter().collect(),
        state_transitions: transitions,
        redacted_errors: redacted_errors.into_iter().collect(),
        passed: true,
    }
}

/// Executes all 6 ADR §7.2 fault drills `iterations_per_drill` times each (clamped to `>= 1`),
/// replaying every trace on the pure state machine and returning redacted structured evidence.
pub fn run_all_drills(iterations_per_drill: usize) -> DrillsReport {
    let iters = iterations_per_drill.max(1);
    let mut summaries = Vec::with_capacity(scenarios::DRILLS.len());
    let mut all_ok = true;
    let mut total_iterations = 0usize;

    for (name, drill_fn) in scenarios::DRILLS {
        let mut passed = 0usize;
        let mut failed = 0usize;
        let mut replay_verified = 0usize;
        let mut observed_errors = BTreeSet::new();
        let mut sample_trace_ids = Vec::new();
        let mut sample_runs = Vec::new();
        let mut all_runs = Vec::with_capacity(iters);

        for seed in 0..iters as u64 {
            total_iterations += 1;
            let trace_id = format!("drill-{name}-seed-{seed}");
            match drill_fn(seed) {
                Ok(lab) => {
                    let replay_ok = lab
                        .jsonl()
                        .and_then(|j| trace::replay(&j))
                        .map(|homes| {
                            homes.values().any(|h| {
                                let mut live = lab.state().clone();
                                let mut h = h.clone();
                                live.liveness.clear();
                                h.liveness.clear();
                                h == live
                            })
                        })
                        .unwrap_or(false);
                    let mut run = summarize_lab(name, seed, &lab);
                    run.passed = replay_ok;
                    for ec in &run.redacted_errors {
                        observed_errors.insert(ec.clone());
                    }
                    if replay_ok {
                        passed += 1;
                        replay_verified += 1;
                        if sample_trace_ids.len() < 3 {
                            sample_trace_ids.push(trace_id);
                            sample_runs.push(run.clone());
                        }
                    } else {
                        failed += 1;
                        all_ok = false;
                    }
                    all_runs.push(run);
                }
                Err(_) => {
                    failed += 1;
                    all_ok = false;
                    all_runs.push(RedactedDrillRun {
                        trace_id,
                        drill_name: name.to_owned(),
                        seed,
                        command_ids: vec![],
                        attempt_ids: vec![],
                        epochs: vec![],
                        fences: vec![],
                        state_transitions: vec![],
                        redacted_errors: vec!["DRILL_EXECUTION_FAILED".into()],
                        passed: false,
                    });
                }
            }
        }
        summaries.push(DrillSummary {
            name: name.to_owned(),
            iterations: iters,
            passed,
            failed,
            replay_verified,
            observed_error_codes: observed_errors.into_iter().collect(),
            sample_trace_ids,
            sample_runs,
            all_runs,
        });
    }

    DrillsReport {
        ok: all_ok,
        total_iterations,
        drills: summaries,
    }
}
