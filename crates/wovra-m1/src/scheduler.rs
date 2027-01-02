//! Graph execution: durable acceptance, fenced attempts, cancellation and crash recovery.
//!
//! One attempt owns one directory whose parts are kept apart: `work` for the engine, `codex`
//! or `agent` for the engine's login and temporary files, `index` and `git` for the host's
//! Git, and `verify` for the check command. The engine's own part is gone before a check
//! command starts.

use crate::{
    adapter::{
        AgentEngineKind, AttemptIdentity, AuthoritativeResumeLaunchState, CutoffGuard, EgressLaunchConfig,
        EgressLaunchRequest, EgressProfile, NormalizedUsageSummary, TurnControl, can_access_private_memory,
    },
    binding,
    codex::{self, RunContext, StreamEvent},
    engine::M1Engine,
    error::{ErrorCode, M1Error, Result, fail},
    fault,
    git_iso::{CandidateRef, Composition, GraphRepo},
    graph::{self, GraphStatus, NodeStatus, TaskGraph, TaskNode},
    isolation::Isolated,
    memory, process,
    sandbox::parse_patterns,
    session::{AuthenticatedSession, WorkerSession},
    store::{self, Artifact, Settlement},
    supervisor::Limits,
    util::{clip, now_wall_ms},
    workdir::{WorkRoot, WorkdirKind},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::Cell,
    collections::hash_map::Entry,
    fs::File,
    io::Read,
    panic::AssertUnwindSafe,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const STOP_DEADLINE: Duration = Duration::from_secs(20);
/// Part of a diff kept in the database, for reading after the private repository is gone.
const STORED_DIFF: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartReceipt {
    pub graph_id: String,
    /// The request is stored; work continues even if the daemon restarts now.
    pub started: bool,
    /// Another client had already started this graph; nothing was claimed twice.
    pub already_running: bool,
}

/// Lets a discard stop one attempt and wait until it has really ended.
#[derive(Default)]
pub(crate) struct AttemptControl {
    cancel: AtomicBool,
    /// Reaches the agent while it works on its prompt.
    turn: TurnControl,
    /// Original stop-line deadline preserved across cutoff & exit proof (P0 #5).
    stop_deadline: Mutex<Option<Instant>>,
    /// Shared idempotent proxy cutoff guard triggered AT stop initiation (BEFORE waiting for exit).
    cutoff_guard: Mutex<Option<CutoffGuard>>,
    done: Mutex<bool>,
    signal: Condvar,
}

impl AttemptControl {
    fn set_cutoff_guard(&self, guard: CutoffGuard) {
        *self.cutoff_guard.lock().unwrap_or_else(PoisonError::into_inner) = Some(guard);
    }

    fn set_default_deadline(&self, deadline: Instant) {
        let mut dl = self.stop_deadline.lock().unwrap_or_else(PoisonError::into_inner);
        *dl = Some(dl.map_or(deadline, |prev| prev.min(deadline)));
    }

    fn stop_deadline(&self) -> Option<Instant> {
        *self.stop_deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finish(&self) {
        *self.done.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.signal.notify_all();
    }

    fn stop(&self, deadline: Instant) -> bool {
        {
            let mut dl = self.stop_deadline.lock().unwrap_or_else(PoisonError::into_inner);
            *dl = Some(dl.map_or(deadline, |prev| prev.min(deadline)));
        }
        // P0 #4: Initiate host proxy cutoff asynchronously AT stop initiation BEFORE waiting!
        if let Some(guard) = self.cutoff_guard.lock().unwrap_or_else(PoisonError::into_inner).clone() {
            guard.trigger_async();
        }
        self.cancel.store(true, Ordering::SeqCst);
        let done = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        let left = deadline.saturating_duration_since(Instant::now());
        *self.signal.wait_timeout_while(done, left, |d| !*d).unwrap_or_else(PoisonError::into_inner).0
    }
}

/// Entry of a running combo test in the list that [`M1Engine::shutdown`] works through.
pub(crate) struct Enlisted<'a> {
    engine: &'a M1Engine,
    id: String,
    control: Arc<AttemptControl>,
}

impl Enlisted<'_> {
    pub(crate) fn cancel(&self) -> &AtomicBool {
        &self.control.cancel
    }
}

impl Drop for Enlisted<'_> {
    fn drop(&mut self) {
        self.engine.controls.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.id);
        self.control.finish();
    }
}

/// The answer to a start request, shared by everyone who asked while it was being stored.
#[derive(Default)]
pub(crate) struct Acceptance {
    result: Mutex<Option<Result<()>>>,
    signal: Condvar,
}

impl Acceptance {
    fn announce(&self, result: Result<()>) {
        *self.result.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
        self.signal.notify_all();
    }

    fn wait(&self) -> Result<()> {
        let guard = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        let done = self.signal.wait_while(guard, |r| r.is_none()).unwrap_or_else(PoisonError::into_inner);
        done.clone().unwrap_or(Ok(()))
    }
}

pub(crate) enum Coordinator {
    /// A start request is being stored; nothing has been promised to anyone yet.
    Accepting(Arc<Acceptance>),
    /// The request is stored. The flag asks for another scheduling round.
    Running { look_again: bool },
}

enum Entered {
    /// This caller stored the request and now has to coordinate the graph.
    First,
    /// Someone else did; the request is stored.
    Joined,
}

struct Claim {
    attempt_id: String,
    token: u64,
    node: TaskNode,
    control: Arc<AttemptControl>,
}

#[derive(Default)]
struct AttemptReport {
    engine_started: Cell<bool>,
    engine_exit_confirmed: bool,
    baseline: Option<String>,
    candidate: Option<String>,
    changed_files: Vec<String>,
    diff: StoredDiff,
    summary: String,
    log: String,
    secrets: Vec<String>,
    usage: Option<NormalizedUsageSummary>,
    egress_profile: Option<EgressProfile>,
    exit_proof: Option<process::ProcessExitProof>,
}

/// Beginning of a diff with the size and completeness of the whole.
#[derive(Clone, Default)]
pub(crate) struct StoredDiff {
    pub text: String,
    pub total: u64,
    /// The whole diff can be read page by page.
    pub complete: bool,
}

impl From<StoredDiff> for Artifact {
    fn from(d: StoredDiff) -> Self {
        Self {
            diff_complete: d.complete || d.total == 0,
            diff: d.text,
            diff_total: d.total,
            ..Self::default()
        }
    }
}

impl M1Engine {
    // ---------------------------------------------------------------- starting

    /// Records the request, then runs the graph on a background thread. Returns only after
    /// the request is stored, also for a caller that merely joined another one's request.
    pub fn start_graph(self: &Arc<Self>, graph_id: &str) -> Result<StartReceipt> {
        self.check_not_draining()?;
        let receipt =
            |already_running| StartReceipt { graph_id: graph_id.into(), started: true, already_running };
        if matches!(self.enter_coordinator(graph_id)?, Entered::Joined) {
            return Ok(receipt(true));
        }
        let engine = Arc::clone(self);
        let id = graph_id.to_owned();
        std::thread::spawn(move || {
            // Failures are stored in the graph's `last_error`, where clients can see them.
            let _ = engine.coordinate(&id, &|_, _| {});
        });
        Ok(receipt(false))
    }

    /// Runs a graph on the calling thread until nothing more can be scheduled.
    pub fn run_graph(&self, graph_id: &str) -> Result<TaskGraph> {
        self.run_graph_with_stream(graph_id, |_, _| {})
    }

    pub fn run_graph_with_stream<F>(&self, graph_id: &str, on_event: F) -> Result<TaskGraph>
    where
        F: Fn(&str, &StreamEvent) + Sync,
    {
        self.check_not_draining()?;
        if matches!(self.enter_coordinator(graph_id)?, Entered::Joined) {
            return fail(ErrorCode::GraphNotStartable, format!("graph {graph_id} is already being run"));
        }
        self.coordinate(graph_id, &on_event)?;
        self.get_graph(graph_id)
    }

    /// Continues every graph whose start was accepted before a restart. One that cannot
    /// continue says so in its `last_error` and holds up neither the others nor the daemon.
    pub fn resume_accepted_graphs(self: &Arc<Self>) -> Result<Vec<String>> {
        self.resume_accepted_graphs_where(|_| true)
    }

    /// Continues accepted graphs matching `allow`, letting higher-level orchestrators isolate
    /// team-owned graphs until their own stopping/approval state has been reconciled (#2).
    pub fn resume_accepted_graphs_where<F>(self: &Arc<Self>, mut allow: F) -> Result<Vec<String>>
    where
        F: FnMut(&TaskGraph) -> bool,
    {
        let ids = store::resumable_ids(&self.db())?;
        let mut resumed = Vec::new();
        for id in ids {
            let g = self.get_graph(&id)?;
            if !allow(&g) || !self.is_bound(&g) || graph::select_ready(&g).is_empty() {
                continue;
            }
            match self.start_graph(&id) {
                Ok(_) => resumed.push(id),
                Err(e) => self.note_error(&id, &e)?,
            }
        }
        Ok(resumed)
    }

    pub(crate) fn note_error(&self, graph_id: &str, e: &M1Error) -> Result<()> {
        store::mutate(&mut self.db(), graph_id, |_, g| {
            g.last_error = Some(e.to_string());
            Ok(())
        })?;
        Ok(())
    }

    fn accept_start(&self, graph_id: &str) -> Result<()> {
        fault::hit("start.accept", graph_id)?;
        let g = self.get_graph(graph_id)?;
        binding::require(&self.db(), &g)?;
        if !g.is_final() {
            self.source(&g)?;
        }
        store::mutate(&mut self.db(), graph_id, |tx, g| {
            self.check_not_draining()?;
            binding::require(tx, g)?;
            g.refresh_status();
            match g.status {
                GraphStatus::Merged | GraphStatus::HandedOff => {
                    return fail(ErrorCode::GraphMerged, "the result of this graph is already published");
                }
                GraphStatus::Running => {}
                other => {
                    return fail(
                        ErrorCode::GraphNotStartable,
                        format!("graph is {other:?}; no node can be started"),
                    );
                }
            }
            g.started_at_ms.get_or_insert_with(now_wall_ms);
            g.last_error = None;
            Ok(())
        })?;
        Ok(())
    }

    /// Has the start request stored exactly once. Whoever asks meanwhile gets the same answer
    /// at the same time; whoever asks later makes the coordinator look again.
    fn enter_coordinator(&self, graph_id: &str) -> Result<Entered> {
        let map = || self.coordinators.lock().unwrap_or_else(PoisonError::into_inner);
        let pending = match map().entry(graph_id.to_owned()) {
            Entry::Occupied(mut e) => match e.get_mut() {
                Coordinator::Running { look_again } => {
                    *look_again = true;
                    return Ok(Entered::Joined);
                }
                Coordinator::Accepting(a) => Err(Arc::clone(a)),
            },
            Entry::Vacant(e) => {
                let a = Arc::<Acceptance>::default();
                e.insert(Coordinator::Accepting(Arc::clone(&a)));
                Ok(a)
            }
        };
        let acceptance = match pending {
            Ok(a) => a,
            Err(other) => return other.wait().map(|()| Entered::Joined),
        };
        // Nobody may wait forever for an answer that a panic swallowed.
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| self.accept_start(graph_id)))
            .unwrap_or_else(|_| fail(ErrorCode::Internal, "storing the start request panicked"));
        if result.is_ok() {
            map().insert(graph_id.into(), Coordinator::Running { look_again: false });
        } else {
            map().remove(graph_id);
        }
        acceptance.announce(result.clone());
        result.map(|()| Entered::First)
    }

    fn abandon_coordinator(&self, graph_id: &str) {
        self.coordinators.lock().unwrap_or_else(PoisonError::into_inner).remove(graph_id);
    }

    /// Leaves unless another start request arrived since the last scheduling round.
    fn leave_coordinator(&self, graph_id: &str) -> bool {
        let mut active = self.coordinators.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(Coordinator::Running { look_again }) = active.get_mut(graph_id)
            && *look_again
        {
            *look_again = false;
            return false;
        }
        active.remove(graph_id);
        true
    }

    fn coordinate(&self, graph_id: &str, on_event: &(dyn Fn(&str, &StreamEvent) + Sync)) -> Result<()> {
        loop {
            let result = self.drain_graph(graph_id, on_event);
            if let Err(e) = &result {
                // The result itself still reaches the caller if this note cannot be stored.
                let _ = self.note_error(graph_id, e);
                self.abandon_coordinator(graph_id);
                return result;
            }
            if self.leave_coordinator(graph_id) {
                return Ok(());
            }
        }
    }

    /// Starts nodes as soon as slots free up and stores each result as it arrives.
    fn drain_graph(&self, graph_id: &str, on_event: &(dyn Fn(&str, &StreamEvent) + Sync)) -> Result<()> {
        std::thread::scope(|scope| {
            let (tx, rx) = mpsc::channel::<Result<()>>();
            let mut running = 0usize;
            let mut first_error = None;
            loop {
                if first_error.is_none() && !self.is_shutting_down() {
                    match self.claim_ready(graph_id) {
                        Ok(claims) => {
                            for claim in claims {
                                running += 1;
                                let tx = tx.clone();
                                scope.spawn(move || {
                                    let _ = tx.send(self.run_claim(graph_id, claim, on_event));
                                });
                            }
                        }
                        Err(e) => first_error = Some(e),
                    }
                }
                if running == 0 {
                    return first_error.map_or(Ok(()), Err);
                }
                let finished =
                    rx.recv().unwrap_or_else(|_| fail(ErrorCode::Internal, "worker thread vanished"));
                running -= 1;
                if let Err(e) = finished {
                    first_error.get_or_insert(e);
                }
            }
        })
    }

    /// Atomically marks ready nodes `Running` under a new fencing token.
    fn claim_ready(&self, graph_id: &str) -> Result<Vec<Claim>> {
        let g = self.get_graph(graph_id)?;
        if !graph::select_ready(&g).is_empty() {
            self.source(&g)?;
        }
        let (_, claims) = store::mutate(&mut self.db(), graph_id, |tx, g| {
            binding::require(tx, g)?;
            g.refresh_status();
            let mut claims = Vec::new();
            for id in graph::select_ready(g) {
                let reserved = store::reserve(tx, g, g.node(&id)?);
                let node = g.node_mut(&id)?;
                if let Err(e) = reserved {
                    node.status = NodeStatus::Failed;
                    node.summary = e.to_string();
                    continue;
                }
                let attempt_id = WorkRoot::new_id(tx, WorkdirKind::Attempt)?;
                node.clear_result();
                node.status = NodeStatus::Running;
                node.run_count += 1;
                node.attempt_token += 1;
                node.attempt_id = Some(attempt_id.clone());
                let engine = node.engine.kind().as_str();
                store::insert_attempt(tx, &attempt_id, graph_id, &id, node.attempt_token, engine)?;
                claims.push(Claim {
                    attempt_id,
                    token: node.attempt_token,
                    node: node.clone(),
                    control: Arc::default(),
                });
            }
            g.refresh_status();
            Ok(claims)
        })?;
        let mut controls = self.controls.lock().unwrap_or_else(PoisonError::into_inner);
        for c in &claims {
            controls.insert(c.attempt_id.clone(), Arc::clone(&c.control));
            c.control.cancel.store(self.is_shutting_down(), Ordering::SeqCst);
        }
        Ok(claims)
    }

    // --------------------------------------------------------------- one attempt

    fn run_claim(
        &self,
        graph_id: &str,
        claim: Claim,
        on_event: &(dyn Fn(&str, &StreamEvent) + Sync),
    ) -> Result<()> {
        let mut report = AttemptReport::default();
        // Record the engine's authoritative deadline up front so `stop_deadline` is ALWAYS
        // preserved across execute, cancel, discard, and teardown (NEVER synthesized as a fresh 5s!).
        claim.control.set_default_deadline(Instant::now() + self.limits.engine_timeout);
        let mut outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            self.execute(graph_id, &claim, &mut report, on_event)
        }))
        .unwrap_or_else(|_| fail(ErrorCode::Internal, "worker thread panicked"));
        let stop_deadline = claim.control.stop_deadline().unwrap_or_else(|| Instant::now() + STOP_DEADLINE);
        let exit_indeterminate =
            matches!(report.exit_proof, Some(crate::process::ProcessExitProof::Indeterminate { .. }));
        if exit_indeterminate {
            // P0 #3: Durably persist unresolved pending-stop state in SQLite — NEVER clear
            // `m1_process` rows, NEVER allow `Completed`, and NEVER reclaim the attempt slot/workdir
            // until positive proof or explicit operator isolation!
            if let Some(crate::process::ProcessExitProof::Indeterminate { reason }) = &report.exit_proof {
                let _ = store::put_pending_stop(
                    &self.db(),
                    &claim.attempt_id,
                    graph_id,
                    &claim.node.id,
                    reason,
                    true,
                );
                outcome = fail(
                    ErrorCode::ProcessUnconfirmed,
                    format!("attempt exit proof is Indeterminate: {reason}"),
                );
            }
        } else if !(report.engine_exit_confirmed
            && matches!(report.exit_proof, Some(crate::process::ProcessExitProof::Stopped)))
            && let Err(e) = self.confirm_attempt_ended(
                &claim.attempt_id,
                !report.engine_exit_confirmed
                    && claim.node.engine.kind() != AgentEngineKind::Scripted
                    && report.engine_started.get(),
                stop_deadline,
                || {
                    if let Some(guard) =
                        claim.control.cutoff_guard.lock().unwrap_or_else(PoisonError::into_inner).clone()
                    {
                        guard.trigger_bounded(stop_deadline)
                    } else {
                        Ok(())
                    }
                },
            )
        {
            outcome = Err(e);
        }
        let unconfirmed =
            exit_indeterminate || matches!(&outcome, Err(e) if e.code() == ErrorCode::ProcessUnconfirmed);
        let stored = self.store_attempt(graph_id, &claim, outcome, report);
        // Only a stored result makes the directory disposable, and only without its processes.
        let reclaimed = if stored.is_ok() && !unconfirmed { self.reclaim(&claim.attempt_id) } else { Ok(()) };
        self.controls.lock().unwrap_or_else(PoisonError::into_inner).remove(&claim.attempt_id);
        claim.control.finish();
        stored.and(reclaimed)
    }

    /// Stores the identity of a child that is waiting to be let go. `phase` is the step of an
    /// attempt that begins with it.
    pub(crate) fn register(
        &self,
        owner: &str,
        child: process::RecordedProcess,
        phase: Option<&str>,
    ) -> Result<()> {
        let mut conn = self.db();
        let tx = conn.transaction()?;
        store::add_process(&tx, owner, &child)?;
        if let Some(phase) = phase {
            store::attempt_phase(&tx, owner, phase)?;
        }
        Ok(tx.commit()?)
    }

    /// Makes sure nothing recorded for `owner` is running any more. The record stays until
    /// that is certain.
    pub(crate) fn confirm_ended(&self, owner: &str) -> Result<()> {
        let recorded = store::processes(&self.db(), owner)?;
        process::stop_owned_before_deadline(owner, &recorded, Instant::now() + STOP_DEADLINE)?;
        store::clear_processes(&self.db(), owner)
    }

    /// Confirms an attempt's host proxy streams are closed and local recorded processes ended
    /// strictly within the preserved `stop_deadline`.
    fn confirm_attempt_ended<F>(
        &self,
        owner: &str,
        spawned_real_engine: bool,
        stop_deadline: Instant,
        close_proxy_streams: F,
    ) -> Result<()>
    where
        F: FnOnce() -> std::result::Result<(), String>,
    {
        close_proxy_streams().map_err(|reason| {
            M1Error::new(
                ErrorCode::ProcessUnconfirmed,
                format!("proxy streams could not be proven closed: {reason}"),
            )
        })?;
        let recorded = store::processes(&self.db(), owner)?;
        if spawned_real_engine && recorded.is_empty() {
            return fail(
                ErrorCode::ProcessUnconfirmed,
                "real engine started without any recorded PID; process exit is unproven",
            );
        }
        process::stop_owned_before_deadline(owner, &recorded, stop_deadline)?;
        store::clear_processes(&self.db(), owner)
    }

    /// Like [`M1Engine::confirm_ended`], but searches even if nothing was recorded.
    pub(crate) fn stop_leftover(&self, owner: &str) -> Result<()> {
        self.stop_leftover_with_spawned(owner, false)
    }

    fn stop_leftover_with_spawned(&self, owner: &str, maybe_spawned_without_record: bool) -> Result<()> {
        let recorded = store::processes(&self.db(), owner)?;
        if maybe_spawned_without_record && recorded.is_empty() {
            return fail(
                ErrorCode::ProcessUnconfirmed,
                "interrupted real engine had no recorded PID; process exit is unproven",
            );
        }
        process::stop_owned_before_deadline(owner, &recorded, Instant::now() + STOP_DEADLINE)?;
        store::clear_processes(&self.db(), owner)
    }

    /// Before the user's decision about an uncertain node counts, its last attempt must have
    /// ended for certain. Then its directory can go as well.
    ///
    /// A graph of another binding is refused before anything is stopped or removed.
    fn settle_uncertain(&self, graph_id: &str, node_id: &str) -> Result<()> {
        let g = self.get_graph(graph_id)?;
        binding::require(&self.db(), &g)?;
        let node = g.node(node_id)?;
        match &node.attempt_id {
            Some(attempt) if node.status == NodeStatus::Reconciling => {
                // P0 #3: Block retry/discard while exit proof remains unresolved Indeterminate!
                // - If durable `m1_pending_stop` requires operator isolation (missing PID after crash,
                //   unclosed proxy cutoff, or unproven descendant coverage), ALWAYS block even if the
                //   workdir vanished and `m1_process` is empty.
                // - If `m1_pending_stop` is a live-process retryable stop (recorded PIDs exist, e.g.
                //   transient `ps` failure), require `stop_leftover` to positively kill & verify all
                //   recorded processes before clearing `m1_pending_stop`!
                let pending = store::get_pending_stop(&self.db(), attempt)?;
                if let Some(rec) = pending {
                    if rec.requires_isolation {
                        return fail(
                            ErrorCode::ProcessUnconfirmed,
                            format!(
                                "attempt {attempt} has durable pending unproven stop; retry/reclaim blocked until explicit isolation: {}",
                                rec.reason
                            ),
                        );
                    }
                    self.stop_leftover(attempt)?;
                    store::delete_pending_stop(&self.db(), attempt)?;
                    self.attempt_exit_proof
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(attempt.clone(), crate::process::ProcessExitProof::Stopped);
                    return self.reclaim(attempt);
                }
                if let Some(crate::process::ProcessExitProof::Indeterminate { reason }) =
                    self.attempt_exit_proof(attempt)
                {
                    return fail(
                        ErrorCode::ProcessUnconfirmed,
                        format!(
                            "attempt {attempt} has unresolved Indeterminate exit proof; retry/reclaim blocked until cutoff and full descendant exit are proven: {reason}"
                        ),
                    );
                }
                self.stop_leftover(attempt)?;
                self.reclaim(attempt)
            }
            _ => Ok(()),
        }
    }

    fn execute(
        &self,
        graph_id: &str,
        claim: &Claim,
        report: &mut AttemptReport,
        on_event: &(dyn Fn(&str, &StreamEvent) + Sync),
    ) -> Result<()> {
        let node = &claim.node;
        let g = self.get_graph(graph_id)?;
        let dir = self
            .work
            .create_named(&self.db(), WorkdirKind::Attempt, graph_id, claim.attempt_id.clone())?
            .path;
        let own = match node.engine.kind() {
            AgentEngineKind::Codex | AgentEngineKind::Scripted => "codex",
            AgentEngineKind::ClaudeCode | AgentEngineKind::Antigravity | AgentEngineKind::AcpStdio => "agent",
        };
        let (work, private, index) = (dir.join("work"), dir.join(own), dir.join("index"));
        for d in [&work, &private, &index] {
            crate::util::create_private_dir(d)?;
        }

        let repo = self.graph_repo(&g)?;
        let upstream = g.upstream_of(&node.id);
        let baseline = match repo.compose(&g.base_commit, &candidates(&g, |n| upstream.contains(&n.id)))? {
            Composition::Clean(commit) => commit,
            Composition::Conflict { message, .. } => {
                return fail(ErrorCode::UpstreamUnavailable, format!("upstream results conflict: {message}"));
            }
        };
        report.baseline = Some(baseline.clone());
        let mut read = parse_patterns(&node.allowed_read_paths)?;
        read.extend(parse_patterns(&node.allowed_paths)?);
        let (tree, snapshot) = repo.materialize(&baseline, &work, &dir.join("git"), &read)?;

        let attempt = AttemptIdentity {
            task_id: node.id.clone(),
            attempt_id: claim.attempt_id.clone(),
            fence: claim.token,
        };
        let asked_model = node.engine.model().map(str::to_owned);
        let resolved_egress = self.adapters.resolve_egress(&EgressLaunchRequest {
            attempt: attempt.clone(),
            engine: node.engine.kind(),
            graph_id: graph_id.to_owned(),
            owner: g.owner.clone(),
            repo_path: std::path::PathBuf::from(&g.repo_path),
            model: asked_model.clone(),
        })?;
        let cutoff_guard =
            resolved_egress.as_ref().map(CutoffGuard::from_egress).unwrap_or_else(CutoffGuard::noop);
        claim.control.set_cutoff_guard(cutoff_guard.clone());
        report.egress_profile = resolved_egress.as_ref().map(EgressLaunchConfig::profile);

        // P0 #1: Derive real authoritative resume launch state from live workspace/persona policy
        // and adapter/egress authority — NEVER substitute `provider_id` for `provider_account_id`,
        // NEVER fabricate `policy_generation = 1`, and NEVER hardcode `accesses_buddy_private = false`!
        let resolved_model: Option<String> = match &node.engine {
            codex::EngineSpec::AcpStdio { .. } => self.adapters.acp.resolved_model().map(str::to_owned),
            _ => asked_model,
        }
        .or_else(|| match resolved_egress.as_ref() {
            Some(EgressLaunchConfig::BrokeredStrict { allowed_models, .. }) if allowed_models.len() == 1 => {
                allowed_models.iter().next().cloned()
            }
            _ => None,
        });

        let provider_account_id: Option<String> = match node.engine.kind() {
            AgentEngineKind::AcpStdio => self.adapters.acp.provider_account_id().map(str::to_owned),
            _ => None,
        };

        let persona = self.persona(&node.policy.persona_id).ok();
        let binding_ok = binding::require(&self.db(), &g).is_ok();
        let memory_rev = self.memory_revision().ok();
        let resume_launch_state = resolved_egress.as_ref().map(|eg| {
            let policy_generation: Option<u64> = match eg {
                EgressLaunchConfig::BrokeredStrict { ephemeral_channel_token, .. } => {
                    Some(ephemeral_channel_token.policy_generation)
                }
                _ => match node.engine.kind() {
                    AgentEngineKind::AcpStdio => self.adapters.acp.policy_generation(),
                    _ => None,
                },
            };
            let live_model_authorized = match (&resolved_model, &persona) {
                (Some(m), Some(p)) => {
                    // P0 #1: Check the ACTUAL resolved model against the current live persona's
                    // allowed models AND the egress allowed models — NEVER fall back to `"acp"`!
                    let persona_ok = p.allowed_models.is_empty() || p.allowed_models.iter().any(|am| am == m);
                    let egress_ok = match eg {
                        EgressLaunchConfig::BrokeredStrict {
                            allowed_models,
                            ephemeral_channel_token,
                            ..
                        } => allowed_models.contains(m) && ephemeral_channel_token.allowed_models.contains(m),
                        _ => true,
                    };
                    persona_ok && egress_ok
                }
                _ => false,
            };
            let accesses_buddy_private: Option<bool> = match node.engine.kind() {
                AgentEngineKind::AcpStdio => self.adapters.acp.accesses_buddy_private(),
                _ => None,
            };
            let live_memory_authorized = binding_ok
                && memory_rev.is_some()
                && persona.is_some()
                && accesses_buddy_private.is_some_and(|priv_mem| {
                    !priv_mem || can_access_private_memory(eg.profile(), true).is_ok()
                });

            AuthoritativeResumeLaunchState {
                account_id: self.engine_config().account_id.clone(),
                workspace_id: self.engine_config().workspace_id.clone(),
                buddy_id: g.buddy_id.clone(),
                device_id: self.device_id().to_owned(),
                engine_identity: node.engine.kind().as_str().to_owned(),
                provider_account_id: provider_account_id.clone(),
                egress_profile: eg.profile(),
                model: resolved_model.clone(),
                policy_generation,
                memory_auth_version: memory_rev.unwrap_or(0),
                baseline_digest: baseline.clone(),
                live_model_authorized,
                live_memory_authorized,
                accesses_buddy_private,
            }
        });
        let engine_deadline =
            claim.control.stop_deadline().unwrap_or_else(|| Instant::now() + self.limits.engine_timeout);
        let staged_attachments =
            crate::adapter::stage_attachments_in_private(&private, node.engine.attachments())?;

        let ran = self.adapters.run_with_result(
            &node.engine,
            &claim.control.turn,
            attempt,
            resolved_egress.clone(),
            resume_launch_state.clone(),
            Some(self.session_registry.clone()),
            Some(engine_deadline),
            Some(cutoff_guard.clone()),
            staged_attachments,
            &mut RunContext {
                work: &work,
                private: &private,
                allowed_write: &node.allowed_paths,
                timeout: self.limits.engine_timeout,
                cancel: &claim.control.cancel,
                // Once the phase is stored, a crash leaves the cost undetermined.
                on_spawn: &mut |child| self.register(&claim.attempt_id, child, Some("engine")),
                started: &report.engine_started,
                on_event: &mut |ev| on_event(&node.id, ev),
                log: &mut report.log,
                secrets: &mut report.secrets,
            },
        );
        // P1 #9 & P0 #5: Capture per-attempt usage, BudgetCertainty, and honest ProcessExitProof
        // on BOTH success AND error paths BEFORE returning any error!
        let attempt_usage =
            ran.as_ref().ok().and_then(|r| r.usage.clone()).or_else(|| claim.control.turn.usage_summary());
        if let Some(usage) = attempt_usage {
            let hard_budget_ok = resolved_egress
                .as_ref()
                .is_some_and(|eg| usage.allows_unattended_hard_budget(eg.profile()).is_ok());
            report.log.push_str(&format!(
                "[usage scope={} mode={:?} in={:?} out={:?} reports={} certainty={:?} hard_budget_allowed={}]\n",
                usage.usage_scope_id,
                usage.mode,
                usage.total_input_tokens,
                usage.total_output_tokens,
                usage.report_count,
                usage.certainty,
                hard_budget_ok,
            ));
            self.attempt_usage
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(claim.attempt_id.clone(), usage.clone());
            report.usage = Some(usage);
        }
        let attempt_exit_proof =
            ran.as_ref().ok().map(|r| r.exit_proof.clone()).or_else(|| claim.control.turn.exit_proof());
        if let Some(proof) = attempt_exit_proof {
            report.log.push_str(&format!("[exit_proof={proof:?}]\n"));
            self.attempt_exit_proof
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(claim.attempt_id.clone(), proof.clone());
            report.exit_proof = Some(proof);
        }
        // P0 #3: If exit_proof is Indeterminate, durably persist `m1_pending_stop`, DO NOT clear
        // `m1_process` rows or advance to Completed; block completion/reclaim/retry across restarts!
        if let Some(crate::process::ProcessExitProof::Indeterminate { reason }) = &report.exit_proof {
            store::put_pending_stop(&self.db(), &claim.attempt_id, graph_id, &claim.node.id, reason, true)?;
            return fail(
                ErrorCode::ProcessUnconfirmed,
                format!("attempt exit proof is Indeterminate: {reason}"),
            );
        }
        // Whatever the engine did: preserve original stop_deadline, close proxy streams & confirm
        // local process exit, then remove its private directory.
        let stop_deadline = claim.control.stop_deadline().unwrap_or(engine_deadline);
        if matches!(report.exit_proof, Some(crate::process::ProcessExitProof::Stopped)) {
            // The adapter already proved proxy cutoff + full descendant tree exit strictly within
            // `stop_deadline`; confirm cached cutoff result and clear recorded process rows without
            // re-scanning `ps` after `stop_deadline`.
            cutoff_guard.trigger_bounded(stop_deadline).map_err(|reason| {
                M1Error::new(
                    ErrorCode::ProcessUnconfirmed,
                    format!("proxy streams could not be proven closed: {reason}"),
                )
            })?;
            store::clear_processes(&self.db(), &claim.attempt_id)?;
        } else {
            self.confirm_attempt_ended(
                &claim.attempt_id,
                node.engine.kind() != AgentEngineKind::Scripted && report.engine_started.get(),
                stop_deadline,
                || cutoff_guard.trigger_bounded(stop_deadline),
            )?;
        }
        report.engine_exit_confirmed = true;
        codex::remove_private(&private)?;
        // P0 #1: NEVER persist a resumable session record for an ephemeral attempt whose `$HOME`
        // was just deleted by `remove_private`! Only explicitly preserved `$HOME` sessions may be
        // stored in `m1_resume_sessions`.
        let turn_result = ran?;
        self.completed_turns.lock().unwrap_or_else(PoisonError::into_inner).insert(claim.attempt_id.clone());
        report.summary = turn_result.summary;

        // The file tree is checked before any command from the repository may run.
        let changes = tree.review(&node.allowed_paths, &snapshot.omitted)?;
        report.changed_files = changes.iter().map(|c| c.path.clone()).collect();
        if !changes.is_empty() {
            let message = format!("wovra({}): {}", node.id, clip(&node.title, 120));
            let commit = repo.commit_changes(&baseline, &changes, &message, &index)?;
            repo.pin(&format!("attempts/{}", claim.attempt_id), &commit)?;
            report.diff = self.read_diff(&repo, &baseline, &commit)?;
            report.candidate = Some(commit);
        }

        if let Some(command) = &node.verify_cmd {
            store::attempt_phase(&self.db(), &claim.attempt_id, "verify")?;
            // Verification sees a clean checkout of the committed candidate, not leftovers.
            let area = dir.join("verify");
            let (checkout, scratch) = (area.join("work"), area.join("scratch"));
            for d in [&area, &checkout, &scratch] {
                crate::util::create_private_dir(d)?;
            }
            let commit = report.candidate.as_deref().unwrap_or(&baseline);
            repo.materialize(commit, &checkout, &dir.join("verify-git"), &read)?;
            let check = Isolated {
                work: &checkout,
                scratch: &scratch,
                denied: &private,
                tag: &claim.attempt_id,
                limits: Limits::new(self.limits.verify_timeout, codex::MAX_LOG_BYTES, codex::MAX_LOG_BYTES),
                cancel: &claim.control.cancel,
            };
            let out = check.run(command, &mut |child| self.register(&claim.attempt_id, child, None))?;
            report.log.push_str(&format!(
                "[verify `{command}` exit={}]\n{}{}",
                out.exit_code, out.stdout, out.stderr
            ));
            if out.exit_code != 0 {
                return fail(ErrorCode::VerifyFailed, format!("verification exited with {}", out.exit_code));
            }
        }
        Ok(())
    }

    /// Computes a diff in the graph's repository and returns the part worth storing.
    pub(crate) fn read_diff(&self, repo: &GraphRepo, from: &str, to: &str) -> Result<StoredDiff> {
        let file = File::open(repo.diff_file(from, to)?)?;
        let total = file.metadata()?.len();
        let mut bytes = Vec::new();
        file.take(STORED_DIFF).read_to_end(&mut bytes)?;
        let text = match String::from_utf8(bytes) {
            Ok(t) => t,
            Err(e) => {
                let valid = e.utf8_error().valid_up_to();
                String::from_utf8_lossy(&e.as_bytes()[..valid]).into_owned()
            }
        };
        Ok(StoredDiff { text, total, complete: total <= self.limits.max_diff_bytes })
    }

    /// Stores one result if the attempt still owns its node.
    fn store_attempt(
        &self,
        graph_id: &str,
        claim: &Claim,
        outcome: Result<()>,
        mut report: AttemptReport,
    ) -> Result<()> {
        if self.is_shutting_down() && matches!(&outcome, Err(e) if e.code() == ErrorCode::ProcessCancelled) {
            // Stopped by the daemon itself: startup recovery decides, exactly as after a crash.
            return fail(ErrorCode::ProcessCancelled, "daemon is shutting down");
        }
        // The last gate: nothing below stores text that has not passed it.
        let clean = |text: &str| codex::redact(text, &report.secrets);
        report.log = clean(&report.log);
        report.summary = clean(&report.summary);
        let outcome = match &report.exit_proof {
            Some(crate::process::ProcessExitProof::Indeterminate { reason }) => Err(M1Error::new(
                ErrorCode::ProcessUnconfirmed,
                clean(&format!("attempt exit proof is Indeterminate: {reason}")),
            )),
            _ => outcome.map_err(|e| M1Error::new(e.code(), clean(e.message()))),
        };
        if report.log.len() > codex::MAX_LOG_BYTES {
            report.log.truncate(report.log.floor_char_boundary(codex::MAX_LOG_BYTES));
            report.log.push_str("\n[log truncated]\n");
        }
        store::mutate(&mut self.db(), graph_id, |tx, g| {
            let node = g.node_mut(&claim.node.id)?;
            if node.attempt_token != claim.token || node.status != NodeStatus::Running {
                return store::finish_attempt(tx, &claim.attempt_id, "superseded", "a newer decision exists");
            }
            // P1 #6: Enforce `BudgetCertainty::VerifiedExact` during actual budget settlement on
            // BOTH success and error paths — real engines with missing or non-exact usage settle as
            // `Unknown` rather than unconditionally consuming reserved budget!
            let settlement = if !report.engine_started.get() {
                Settlement::Release
            } else if claim.node.engine.kind() == AgentEngineKind::Scripted {
                Settlement::Consume
            } else if let Some(usage) = &report.usage {
                let profile = report.egress_profile.unwrap_or(EgressProfile::BrokeredStrict);
                match usage.allows_unattended_hard_budget(profile) {
                    Ok(()) => Settlement::Consume,
                    Err(_) => Settlement::Unknown,
                }
            } else {
                Settlement::Unknown
            };
            store::settle(tx, graph_id, &claim.node.id, settlement)?;
            node.log_total_bytes = report.log.len() as u64;
            node.changed_files.clone_from(&report.changed_files);
            node.diff_total_bytes = report.diff.total;
            node.diff_complete = report.diff.complete || report.diff.total == 0;
            let made =
                Artifact { changed_files: report.changed_files, log: report.log, ..report.diff.into() };
            store::put_artifact(tx, graph_id, &claim.attempt_id, &made)?;
            match &outcome {
                Ok(()) => {
                    node.status = NodeStatus::Completed;
                    node.baseline_commit = report.baseline;
                    node.candidate_commit = report.candidate;
                    node.summary = report.summary;
                    store::finish_attempt(tx, &claim.attempt_id, "completed", "")?;
                }
                Err(e) => {
                    // With a login copy or a process left behind the user has to look first.
                    let uncertain =
                        matches!(e.code(), ErrorCode::CredentialCleanup | ErrorCode::ProcessUnconfirmed);
                    node.status = if uncertain { NodeStatus::Reconciling } else { NodeStatus::Failed };
                    node.candidate_commit = None;
                    node.summary = e.to_string();
                    store::finish_attempt(tx, &claim.attempt_id, "failed", &e.to_string())?;
                }
            }
            g.refresh_status();
            Ok(())
        })?;
        Ok(())
    }

    /// The graph's private repository, created on first use.
    pub(crate) fn graph_repo(&self, g: &TaskGraph) -> Result<GraphRepo> {
        // Two first nodes may arrive together; only one creates the repository.
        let _creating = self.repo_setup.lock().unwrap_or_else(PoisonError::into_inner);
        let source = self.source(g)?;
        let existing = self.work.find(&self.db(), WorkdirKind::GraphRepo, &g.id)?;
        if let Some(dir) = existing {
            let repo = GraphRepo::open(&dir.path);
            if repo.has_commit(&g.base_commit)? {
                return Ok(repo);
            }
            if g.nodes.iter().any(|n| n.candidate_commit.is_some()) {
                return fail(
                    ErrorCode::UpstreamUnavailable,
                    "the graph's private repository lost its base commit",
                );
            }
            // Creation was interrupted before any result existed: start over.
            self.reclaim(&dir.id)?;
        }
        let dir = self.work.create(&self.db(), WorkdirKind::GraphRepo, &g.id)?;
        let created = GraphRepo::create(&dir.path, &source, &g.base_commit);
        if created.is_err() {
            self.reclaim(&dir.id)?;
        }
        created
    }

    /// Puts a message into the running turn of a node. An agent that did not declare this
    /// ability refuses with [`ErrorCode::CapabilityUnsupported`].
    pub fn steer_node(&self, graph_id: &str, node_id: &str, text: &str) -> Result<()> {
        let g = self.get_graph(graph_id)?;
        binding::require(&self.db(), &g)?;
        let attempt = g.node(node_id)?.attempt_id.clone().unwrap_or_default();
        let control = self.controls.lock().unwrap_or_else(PoisonError::into_inner).get(&attempt).cloned();
        match control {
            Some(c) => c.turn.steer(text),
            None => fail(ErrorCode::TurnNotActive, format!("node {node_id} is not running")),
        }
    }

    // -------------------------------------------------------- discard and retry

    /// Drops a node's result. A running attempt is stopped and confirmed dead first, then the
    /// decision is stored; its directory is removed only after that.
    pub fn discard_node(&self, graph_id: &str, node_id: &str) -> Result<TaskGraph> {
        self.settle_uncertain(graph_id, node_id)?;
        let deadline = Instant::now() + STOP_DEADLINE;
        loop {
            let (graph, running) = store::mutate(&mut self.db(), graph_id, |tx, g| {
                binding::require(tx, g)?;
                match g.status {
                    GraphStatus::Merged | GraphStatus::HandedOff => {
                        return fail(ErrorCode::GraphMerged, "a published graph cannot be changed");
                    }
                    GraphStatus::Merging => return fail(ErrorCode::GraphNotReady, "a merge is in progress"),
                    _ => {}
                }
                g.node(node_id)?;
                let downstream = g.downstream_of(node_id);
                let running: Vec<String> = g
                    .nodes
                    .iter()
                    .filter(|n| n.id == node_id || downstream.contains(&n.id))
                    .filter(|n| n.status == NodeStatus::Running)
                    .filter_map(|n| n.attempt_id.clone())
                    .collect();
                if !running.is_empty() {
                    return Ok(running);
                }
                store::settle(tx, graph_id, node_id, Settlement::Release)?;
                let node = g.node_mut(node_id)?;
                node.status = NodeStatus::Discarded;
                node.candidate_commit = None;
                node.baseline_commit = None;
                node.summary = "discarded by user".into();
                for id in &downstream {
                    let n = g.node_mut(id)?;
                    if n.status == NodeStatus::Completed {
                        // Built on a result that no longer exists.
                        n.status = NodeStatus::Blocked;
                        n.candidate_commit = None;
                        n.baseline_commit = None;
                        n.summary = format!("upstream {node_id} was discarded");
                    }
                }
                g.integration = None;
                if g.status == GraphStatus::Conflict {
                    g.status = GraphStatus::Running;
                }
                g.refresh_status();
                if g.is_finished() {
                    WorkRoot::schedule(tx, graph_id)?;
                }
                memory::audit(
                    tx,
                    "user",
                    "node_discard",
                    &format!("{graph_id}/{node_id}"),
                    true,
                    "discarded",
                )?;
                Ok(vec![])
            })?;
            if running.is_empty() {
                self.clean_up(false)?;
                return Ok(graph);
            }
            for attempt in running {
                let control =
                    self.controls.lock().unwrap_or_else(PoisonError::into_inner).get(&attempt).cloned();
                match control {
                    Some(c) if !c.stop(deadline) => {
                        return fail(
                            ErrorCode::StopTimeout,
                            format!("node {node_id} did not stop; nothing was discarded"),
                        );
                    }
                    Some(_) => {}
                    // Claimed but not registered yet, or just finishing.
                    None => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            if Instant::now() >= deadline {
                return fail(
                    ErrorCode::StopTimeout,
                    format!("node {node_id} did not stop; nothing was discarded"),
                );
            }
        }
    }

    /// Queues a failed or uncertain node again, reserving its budget anew.
    pub fn retry_node(&self, graph_id: &str, node_id: &str) -> Result<TaskGraph> {
        self.check_not_draining()?;
        self.settle_uncertain(graph_id, node_id)?;
        let (graph, ()) = store::mutate(&mut self.db(), graph_id, |tx, g| {
            self.check_not_draining()?;
            binding::require(tx, g)?;
            if g.is_final() || g.status == GraphStatus::Merging {
                return fail(ErrorCode::GraphMerged, "a published graph cannot be changed");
            }
            let node = g.node(node_id)?;
            if !matches!(node.status, NodeStatus::Failed | NodeStatus::Reconciling) {
                return fail(
                    ErrorCode::GraphNotStartable,
                    format!("node {node_id} is {:?}, not failed", node.status),
                );
            }
            store::reserve(tx, g, node)?;
            let node = g.node_mut(node_id)?;
            // Until the next attempt is claimed, the last one is still the one that is shown.
            node.status = NodeStatus::Queued;
            node.summary.clear();
            g.integration = None;
            g.status = GraphStatus::Running;
            g.refresh_status();
            Ok(())
        })?;
        Ok(graph)
    }

    /// Identity of a running worker, derived from stored facts only.
    pub fn worker_session(&self, graph_id: &str, node_id: &str) -> Result<AuthenticatedSession> {
        let g = self.get_graph(graph_id)?;
        let node = g.node(node_id)?;
        match (&node.status, &node.attempt_id) {
            (NodeStatus::Running, Some(attempt)) => Ok(AuthenticatedSession::Worker(WorkerSession {
                graph_id: g.id.clone(),
                node_id: node.id.clone(),
                attempt_id: attempt.clone(),
                attempt_token: node.attempt_token,
                buddy_id: g.buddy_id.clone(),
                project_id: g.project_id.clone(),
                allowed_models: node.policy.models.clone(),
            })),
            _ => fail(ErrorCode::PolicyDenied, format!("node {node_id} has no running attempt")),
        }
    }

    // --------------------------------------------------------------- shutdown

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Lists something that runs child processes, so that a shutdown stops it and waits.
    pub(crate) fn enlist(&self, id: &str) -> Enlisted<'_> {
        let control = Arc::<AttemptControl>::default();
        self.controls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_owned(), Arc::clone(&control));
        if self.is_shutting_down() {
            control.cancel.store(true, Ordering::SeqCst);
        }
        Enlisted { engine: self, id: id.to_owned(), control }
    }

    /// Stops all attempts and combo tests and waits for their processes. Their nodes are
    /// settled by recovery.
    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + STOP_DEADLINE;
        // Repeated, because something may have been about to start.
        while Instant::now() < deadline {
            let controls: Vec<_> =
                self.controls.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect();
            if controls.is_empty() {
                return;
            }
            for c in &controls {
                c.cancel.store(true, Ordering::SeqCst);
            }
            for c in controls {
                c.stop(deadline);
            }
        }
    }

    // --------------------------------------------------------------- recovery

    /// Settles attempts left `running` by a crash. Runs once, before clients are served and
    /// while holding the state lock, so no live attempt can be mistaken for a leftover.
    ///
    /// If it cannot be confirmed that an attempt's processes ended, its directory stays and
    /// its node waits for the user instead of being queued again.
    pub(crate) fn recover_attempts(&self) -> Result<()> {
        let leftovers = store::running_attempts(&self.db())?;
        for a in leftovers {
            let real_engine = a.engine != "scripted";
            let free = a.phase == "preparing" || !real_engine;
            let had_recorded_pids = !store::processes(&self.db(), &a.id)?.is_empty();
            let ended = self.stop_leftover_with_spawned(&a.id, !free);
            let unproven_reason = ended.as_ref().err().map(|e| e.message().to_owned());
            // If no PID was recorded for an interrupted real engine, `stop_leftover` can NEVER
            // positively prove exit later — require explicit operator isolation!
            let requires_isolation = !had_recorded_pids && !free;
            store::mutate(&mut self.db(), &a.graph_id, |tx, g| {
                store::finish_attempt(tx, &a.id, "interrupted", &a.phase)?;
                if let Some(reason) = &unproven_reason {
                    // P0 #3: Atomically persist `m1_pending_stop` inside the SAME recovery
                    // transaction whenever stop cannot be proven (e.g. crash before pending_stop)!
                    store::put_pending_stop(tx, &a.id, &a.graph_id, &a.node_id, reason, requires_isolation)?;
                }
                let node = g.node_mut(&a.node_id)?;
                if node.attempt_token != a.token || node.status != NodeStatus::Running {
                    return Ok(());
                }
                if free && ended.is_ok() {
                    node.status = NodeStatus::Queued;
                    node.summary = "interrupted by a restart; queued again".into();
                } else {
                    let (cost, what) = if free {
                        (Settlement::Release, "restart before the engine had cost anything")
                    } else if a.phase == "verify" {
                        (Settlement::Consume, "restart during verification; the engine had finished")
                    } else {
                        (
                            Settlement::Unknown,
                            "restart while the engine was running; cost and progress are unknown",
                        )
                    };
                    store::settle(tx, &a.graph_id, &a.node_id, cost)?;
                    node.status = NodeStatus::Reconciling;
                    let doubt =
                        ended.as_ref().err().map(|e| format!(" {}.", e.message())).unwrap_or_default();
                    node.summary = format!("{what}.{doubt} Retry or discard this node");
                }
                g.refresh_status();
                Ok(())
            })?;
            if let Some(reason) = unproven_reason {
                self.attempt_exit_proof
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(a.id.clone(), crate::process::ProcessExitProof::Indeterminate { reason });
            }
        }
        for kind in [WorkdirKind::Attempt, WorkdirKind::Integration] {
            let dirs = self.work.active(&self.db(), kind)?;
            for (id, graph) in dirs {
                // P0 #3: Never silently clear or reclaim an attempt with a durable pending unproven stop!
                if store::get_pending_stop(&self.db(), &id)?.is_some() {
                    continue;
                }
                match self.stop_leftover(&id) {
                    Ok(()) => self.reclaim(&id)?,
                    Err(e) => match self.note_error(&graph, &e) {
                        Err(missing) if missing.code() == ErrorCode::NotFound => {}
                        other => other?,
                    },
                }
            }
        }
        Ok(())
    }
}

/// Completed candidates accepted by `include`, in dependency order.
pub(crate) fn candidates(g: &TaskGraph, include: impl Fn(&TaskNode) -> bool) -> Vec<CandidateRef> {
    g.topological()
        .into_iter()
        .map(|i| &g.nodes[i])
        .filter(|n| n.status == NodeStatus::Completed && include(n))
        .filter_map(|n| {
            Some(CandidateRef {
                node_id: n.id.clone(),
                baseline: n.baseline_commit.clone()?,
                candidate: n.candidate_commit.clone()?,
            })
        })
        .collect()
}
