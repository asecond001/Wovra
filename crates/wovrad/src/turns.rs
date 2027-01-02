//! Lets the engine a session has chosen answer its messages, one after the other.
//!
//! A message is noted before it is recorded in the conversation and queued once it certainly is;
//! after an interruption in between, the conversation decides. Engine, model and effort are
//! those the session had when it was sent, whatever it is switched to later. The engine's
//! process is always a new one, so its prompt begins with the handoff that waits for it or,
//! without one, with the conversation so far.
//!
//! In a sensitive project a message waits for the user's approval before anything is started.
//!
//! That a turn is not wanted any more is stored first and then acted upon, so it holds in every
//! phase, also while there is nothing to stop yet and over a restart. A session or project is
//! deleted only after whatever was being started or was running for it has ended.
//!
//! A handoff counts as taken over only when the engine it was given to has finished a turn that
//! began with it. A turn that fails before gives it back to the next message.

use crate::{
    EventBus,
    attachments::AttachmentManager,
    egress::EgressManager,
    handoff::{Sources, build_packet, memory_project_id, text_for_delivery},
    model_catalog::{ModelCatalogService, RuntimeTarget},
    provider_auth::ProviderAuthManager,
    redaction::scrub,
    v2_store::{
        ApprovalDecision, ApprovalRecord, NextTurn, ProjectRecord, SessionRecord, TurnLaunch, TurnRecord,
        V2Store, allowed_paths,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use wovra_client::{BubbleState, WovraClient};
use wovra_m1::{
    AgentEngineKind, AuthenticatedSession, EgressProfile, ErrorCode, GraphOwner, M1Engine, M1Error, NewTask,
    NodeStatus, ResumeBoundaryKey, ResumeDecision, SessionResumeGate, UserSession, util::sha256_hex,
};

/// Runner name of messages that are answered here. No runner of a fleet has it.
pub const LOCAL_ENGINE: &str = "local-engine";
/// The one node of a graph made for a message.
const NODE: &str = "worker-1";
/// Room for context and message together; the engine adds its own instructions.
const MAX_PROMPT: usize = 60 * 1024;
const POLL: Duration = Duration::from_millis(100);
/// How long deleting waits for what is still being started or stopped.
const CLOSE_WITHIN: Duration = Duration::from_secs(60);

/// Why a turn starts a new provider session or continues one, stored with the turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResumeRecord {
    /// `fresh_session` or `resume`.
    decision: String,
    reason: String,
    /// What the next turn is compared with.
    key: ResumeBoundaryKey,
}

/// Which sessions somebody is working on, and which are about to be deleted.
#[derive(Default)]
struct Sessions {
    working: HashSet<String>,
    closing: HashMap<String, usize>,
}

pub struct TurnRunner {
    pub store: Arc<V2Store>,
    pub attachments: Arc<AttachmentManager>,
    pub events: Arc<EventBus>,
    pub client: Arc<WovraClient>,
    pub m1: Arc<M1Engine>,
    pub providers: Arc<ProviderAuthManager>,
    pub catalog: Arc<ModelCatalogService>,
    pub egress: Option<Arc<EgressManager>>,
    pub account: String,
    pub workspace_dir: Option<PathBuf>,
    closing: AtomicBool,
    /// Held while a message is noted and recorded.
    accepting: Mutex<()>,
    sessions: Mutex<Sessions>,
    ended: Condvar,
}

/// What a runner works with.
pub struct RunnerParts {
    pub store: Arc<V2Store>,
    pub attachments: Arc<AttachmentManager>,
    pub events: Arc<EventBus>,
    pub client: Arc<WovraClient>,
    pub m1: Arc<M1Engine>,
    pub providers: Arc<ProviderAuthManager>,
    pub catalog: Arc<ModelCatalogService>,
    pub egress: Option<Arc<EgressManager>>,
    pub account: String,
    pub workspace_dir: Option<PathBuf>,
}

/// Nothing is started in these sessions until this is dropped.
pub struct Closed<'a> {
    of: &'a TurnRunner,
    sessions: Vec<String>,
}

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        let mut g = self.of.sessions();
        for s in &self.sessions {
            if let Some(n) = g.closing.get_mut(s) {
                *n -= 1;
                if *n == 0 {
                    g.closing.remove(s);
                }
            }
        }
    }
}

/// Outcome of [`TurnRunner::decide_detailed`]: separates pre-decision validation failures (which
/// return `Err` and leave all state untouched) from post-decision graph start failures (#4).
pub enum DecideOutcome {
    Decided(ApprovalRecord),
    StartFailed { approval: ApprovalRecord, error: M1Error },
}

impl TurnRunner {
    pub fn new(p: RunnerParts) -> Self {
        Self {
            store: p.store,
            attachments: p.attachments,
            events: p.events,
            client: p.client,
            m1: p.m1,
            providers: p.providers,
            catalog: p.catalog,
            egress: p.egress,
            account: p.account,
            workspace_dir: p.workspace_dir,
            closing: AtomicBool::new(false),
            sessions: Mutex::default(),
            accepting: Mutex::default(),
            ended: Condvar::new(),
        }
    }

    /// Starts nothing any more. What runs is taken up again after a restart.
    pub fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether messages of `session` are answered here. `false` is for conversations of the
    /// Home. A session that was deleted, or that cannot be looked up, is neither: its message
    /// must not end up somewhere else.
    pub fn takes(&self, session: &str) -> Result<bool, M1Error> {
        if let Some(s) = self.store.find_session(session)? {
            return Ok(s.runtime_version > 0);
        }
        if self.store.was_deleted(session)? {
            return Err(M1Error::new(
                ErrorCode::NotFound,
                format!("ERR_SESSION_DELETED: session {session:?} was deleted"),
            ));
        }
        Ok(false)
    }

    /// Notes a message, has `record` put it into the conversation, and queues it if it is
    /// there now. If not, the note stays without effect, and sending it again with the same
    /// command goes on from here.
    pub fn accept<T, E>(
        self: &Arc<Self>,
        session: &str,
        turn_id: &str,
        text: &str,
        refused: impl Fn(M1Error) -> E,
        record: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        if self.sessions().closing.contains_key(session) {
            return Err(refused(M1Error::new(
                ErrorCode::NotFound,
                "ERR_SESSION_DELETED: this conversation is being deleted",
            )));
        }
        // One at a time: whether a command is recorded already must not change before it is noted.
        let one = self.accepting.lock().unwrap_or_else(|e| e.into_inner());
        let noted = self.store.find_turn(turn_id).map_err(&refused)?;
        let known = self.recorded(session, turn_id).map_err(&refused)?;
        match (&noted, known) {
            // It is in the conversation and only was not queued. It stays with the engine, model
            // and effort it was sent for, whatever the session runs with by now.
            (Some(t), Some(_)) if t.session_id == session && t.prompt == text => {}
            // It was sent before the session had an engine here. The Home answers it.
            (None, Some(_)) => return record(),
            _ => drop(self.store.stage_turn(session, turn_id, text).map_err(&refused)?),
        }
        let recorded = record()?;
        self.reconcile(session, turn_id).map_err(&refused)?;
        drop(one);
        self.pump(session);
        Ok(recorded)
    }

    /// What became of a command in the conversation. `None` if it is not in there.
    fn recorded(&self, session: &str, turn_id: &str) -> Result<Option<BubbleState>, M1Error> {
        self.client
            .command(session, turn_id)
            .map(|b| b.map(|b| b.state))
            .map_err(|e| M1Error::new(ErrorCode::Storage, format!("the conversation cannot be read: {e}")))
    }

    /// Queues a noted message if the conversation has it, and forgets it if it does not: an
    /// earlier command may have stood in for it, or it was taken back.
    fn reconcile(&self, session: &str, turn_id: &str) -> Result<(), M1Error> {
        let recorded = self.recorded(session, turn_id)?;
        if recorded.is_some_and(|s| !matches!(s, BubbleState::Withdrawn | BubbleState::Rejected)) {
            self.announce(&self.store.activate_turn(turn_id)?);
        } else {
            self.store.drop_staged_turn(turn_id)?;
        }
        Ok(())
    }

    /// Works off what is queued in a session, unless somebody already does.
    pub fn pump(self: &Arc<Self>, session: &str) {
        self.work(session, None);
    }

    /// Like [`Self::pump`], after waiting for a turn that is running already.
    fn work(self: &Arc<Self>, session: &str, running: Option<TurnRecord>) {
        if !self.sessions().working.insert(session.to_owned()) {
            // Whoever works on it looks for the next message before leaving, see `next`.
            return;
        }
        let (this, session) = (Arc::clone(self), session.to_owned());
        thread::spawn(move || {
            if let Some(turn) = running {
                this.recover(&turn);
            }
            while let Some(launch) = this.next(&session) {
                this.run(&launch);
            }
        });
    }

    /// The next message to answer. Without one, the session is not worked on any more; both
    /// under one lock, so that a message queued at this moment is not overlooked.
    fn next(&self, session: &str) -> Option<TurnLaunch> {
        loop {
            let mut g = self.sessions();
            let open = !self.closing.load(Ordering::SeqCst) && !g.closing.contains_key(session);
            let next = if open { self.store.begin_next_turn(session) } else { Ok(NextTurn::Idle) };
            match next {
                Ok(NextTurn::Launch(launch)) => return Some(*launch),
                Ok(NextTurn::AwaitingApproval(turn, approval)) => {
                    drop(g);
                    self.ask(&turn, &approval);
                    // Unless it could never run, the next look finds it waiting.
                }
                idle => {
                    if let Err(e) = idle {
                        eprintln!("wovrad: the next message of {session} cannot be started: {}", e.code());
                    }
                    g.working.remove(session);
                    self.ended.notify_all();
                    return None;
                }
            }
        }
    }

    /// Lets the user know about a message that needs their approval. One that could not run
    /// anyway fails at once instead.
    fn ask(&self, turn: &TurnRecord, approval: &ApprovalRecord) {
        let dir = Path::new(&approval.work_dir);
        let usable = self.store.project_for(&approval.project_id, dir).and_then(|p| {
            allowed_paths(dir)?;
            self.usable(&p, &approval.harness, Some(&approval.model), approval.effort.as_deref())
        });
        if let Err(e) = usable {
            return self.finish(turn, "failed", false, &e.to_string());
        }
        self.announce(turn);
        self.announce_approval(approval);
    }

    /// Says that a question about a message that is over has no answer any more, if there was one.
    fn announce_withdrawn(&self, turn: &TurnRecord) {
        match self.store.approval_of_turn(&turn.turn_id) {
            Ok(Some(a)) if a.state == "invalidated" => self.announce_approval(&a),
            Ok(_) => {}
            // Its state is unknown, so everybody looks for themselves.
            Err(_) => _ = self.events.emit("approval.changed", json!({ "session_id": turn.session_id })),
        }
    }

    pub fn announce_approval(&self, a: &ApprovalRecord) {
        self.events.emit(
            "approval.changed",
            json!({
                "approval_id": a.approval_id,
                "project_id": a.project_id,
                "session_id": a.session_id,
                "state": a.state,
            }),
        );
    }

    /// Checks engine, model and effort, and that `project` lets that engine reach its provider.
    fn usable(
        &self,
        project: &ProjectRecord,
        harness: &str,
        model: Option<&str>,
        effort: Option<&str>,
    ) -> Result<(AgentEngineKind, RuntimeTarget), M1Error> {
        self.catalog.check_for_project(
            &self.store,
            &self.providers,
            self.egress.as_deref(),
            project,
            harness,
            model,
            effort,
        )
    }

    /// Continues after a restart, once the engine has taken up the graphs it had accepted.
    pub fn resume(self: &Arc<Self>) -> Result<(), M1Error> {
        for turn in self.store.staged_turns()? {
            if let Err(e) = self.reconcile(&turn.session_id, &turn.turn_id) {
                // Kept as it is; sending it again or the next start decides.
                eprintln!("wovrad: whether a message was recorded is not known: {}", e.code());
            }
        }
        let mut open = self.store.unfinished_turns()?;
        // A running one holds up the rest of its session, so it goes first.
        open.sort_by_key(|t| t.status != "running");
        for turn in open {
            let session = turn.session_id.clone();
            self.work(&session, (turn.status == "running").then_some(turn));
        }
        Ok(())
    }

    /// Goes on with a turn that was running when the daemon stopped.
    fn recover(&self, turn: &TurnRecord) {
        let Some(graph) = &turn.graph_id else {
            return self.finish(turn, "failed", false, "ERR_INTERRUPTED: stopped before the engine started");
        };
        if turn.cancel_requested {
            self.discard(graph);
        } else {
            // It may have been noted but never started, or be accepted and stuck. Starting is
            // idempotent; a graph that has ended refuses, and then its result counts.
            let ended = self.m1.get_graph(graph).is_ok_and(|g| {
                g.node(NODE).is_ok_and(|n| {
                    !matches!(n.status, NodeStatus::Pending | NodeStatus::Queued | NodeStatus::Running)
                })
            });
            if !ended && let Err(e) = self.m1.start_graph(graph) {
                self.discard(graph);
                let why = format!("ERR_INTERRUPTED: the engine could not be started again: {e}");
                return self.finish(turn, "failed", false, &why);
            }
        }
        self.settle(turn, graph);
    }

    /// Gives up a graph, stopping what runs in it.
    fn discard(&self, graph: &str) {
        if let Err(e) = self.m1.discard_node(graph, NODE) {
            eprintln!("wovrad: a task could not be discarded: {}", e.code());
        }
    }

    /// Takes back a waiting message or stops the engine that works on it. If that is only just
    /// starting, it is stopped as soon as it can be. `false` if there is nothing to stop.
    pub fn cancel(&self, turn_id: &str) -> Result<bool, M1Error> {
        let Some(turn) = self.store.request_cancel(turn_id)? else { return Ok(false) };
        match turn.graph_id.as_deref().filter(|_| turn.status == "running") {
            Some(graph) => self.m1.discard_node(graph, NODE).map(|_| true),
            None => {
                self.announce(&turn);
                self.announce_withdrawn(&turn);
                Ok(true)
            }
        }
    }

    /// Like [`Self::cancel`], and lets what waited behind the message go on.
    pub fn cancel_and_continue(self: &Arc<Self>, turn_id: &str) -> Result<bool, M1Error> {
        let done = self.cancel(turn_id);
        if let Some(turn) = self.store.find_turn(turn_id)? {
            self.pump(&turn.session_id);
        }
        done
    }

    /// Distinguishes pre-decision validation/staleness errors (`Err`) from post-decision M1 graph
    /// start failures (`Ok(DecideOutcome::StartFailed)`) so team orchestration ONLY notifies
    /// `on_approval_start_failed` when an actual committed approval failed to launch (#4).
    /// For team-originated approvals (`approval.team_id.is_some()`), graph launch is coordinated
    /// by `TeamOrchestrator` so unbound `intent` graphs can NEVER be started prematurely (#2).
    pub fn decide_detailed(self: &Arc<Self>, d: &ApprovalDecision) -> Result<DecideOutcome, M1Error> {
        let approval = self.store.decide_approval(d)?;
        self.announce_approval(&approval);
        if approval.team_id.is_some() || approval.team_execution_id.is_some() {
            return Ok(DecideOutcome::Decided(approval));
        }
        if let Some(id) = &approval.turn_id {
            if let Some(turn) = self.store.find_turn(id)? {
                self.announce(&turn);
                self.pump(&turn.session_id);
            }
        } else if let Some(graph) = &approval.graph_id {
            // Round-9 #1: Defense-in-depth — NEVER route a team-owned M1 graph through the ordinary
            // non-team `start_graph`/`discard_node` path even if `v2_approvals.team_id` was cleared!
            match self.m1.get_graph(graph) {
                Ok(g) if g.owner.as_ref().and_then(|o| o.team_id.as_deref()).is_some() => {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_APPROVAL_BINDING_MISMATCH: approval {} targets team-owned graph {graph:?} without valid team binding",
                            approval.approval_id
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.code() == ErrorCode::NotFound => {}
                Err(e) => return Err(e),
            }
            if d.approve {
                // Approved under this policy. If it changes before the start, that is refused.
                let owner = GraphOwner {
                    project_id: approval.project_id.clone(),
                    policy_version: approval.policy_version,
                    team_id: approval.team_id.clone(),
                };
                if let Err(error) =
                    self.m1.set_graph_owner(graph, &owner).and_then(|()| self.m1.start_graph(graph))
                {
                    return Ok(DecideOutcome::StartFailed { approval, error });
                }
            } else {
                self.m1.discard_node(graph, NODE)?;
            }
        }
        Ok(DecideOutcome::Decided(approval))
    }

    /// Changes the policy of a project with `change` and looks again at its messages. Also says
    /// how many waiting ones have ended with it.
    pub fn change_project<T>(
        self: &Arc<Self>,
        project_id: &str,
        change: impl FnOnce() -> Result<T, M1Error>,
    ) -> Result<(T, usize), M1Error> {
        let sessions = self.store.list_sessions(Some(project_id), true)?;
        let mut waiting = Vec::new();
        for s in &sessions {
            waiting.extend(self.store.unfinished_turns_of(&s.session_id)?);
        }
        let done = change()?;
        let mut ended = 0;
        for before in waiting {
            if let Some(now) = self.store.find_turn(&before.turn_id)?
                && now.status != before.status
            {
                ended += usize::from(now.status == "cancelled");
                self.announce(&now);
            }
        }
        for s in &sessions {
            self.pump(&s.session_id);
        }
        Ok((done, ended))
    }

    fn run(&self, launch: &TurnLaunch) {
        self.announce(&launch.turn);
        match self.start(launch) {
            Ok(graph) => self.settle(&launch.turn, &graph),
            // Nothing is wrong with a message that has to be approved once more.
            Err(e) => match self.store.ask_again_after_import(&launch.turn.turn_id) {
                Ok(Some(turn)) => {
                    self.announce(&turn);
                    self.announce_withdrawn(&turn);
                }
                _ => self.finish(&launch.turn, "failed", false, &e.to_string()),
            },
        }
    }

    /// Whether the turn is still to be answered.
    fn check_wanted(&self, turn_id: &str) -> Result<(), M1Error> {
        match self.store.find_turn(turn_id)? {
            Some(t) if !t.cancel_requested => Ok(()),
            _ => Err(M1Error::new(ErrorCode::GraphNotStartable, "ERR_CANCELLED: stopped before it started")),
        }
    }

    /// Checks everything the turn depends on, then starts it. Returns the graph it runs on.
    fn start(&self, l: &TurnLaunch) -> Result<String, M1Error> {
        let s = &l.session;
        let (agent, target) = self.usable(&l.project, &s.harness, s.model.as_deref(), s.effort.as_deref())?;
        self.check_wanted(&l.turn.turn_id)?;
        let resume = self.resume_gate(l, &target.model)?;
        let prompt = self.prompt(l, &resume.reason)?;
        let dir = s.work_dir(&l.project);
        self.store.project_for(&l.project.project_id, &dir)?;
        let allowed_paths = allowed_paths(&dir)?;
        if l.project.is_strict() {
            // What runs is what the user has read, not what became of it since. The prompt is
            // made by now: if nothing was imported until here, nothing of that is in it.
            let imported = self.store.import_revision(&s.session_id)?;
            let approved = self.store.approval_of_turn(&l.turn.turn_id)?.is_some_and(|a| {
                a.state == "approved"
                    && a.import_revision == imported
                    && a.work_dir == dir.display().to_string()
                    && a.allowed_paths == allowed_paths
            });
            if !approved {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_APPROVAL_OUTDATED: the directory, the paths it may change or the imported conversation are not those that were approved",
                ));
            }
        }
        let title: String =
            l.turn.prompt.lines().find(|t| !t.trim().is_empty()).unwrap_or("…").chars().take(80).collect();
        let attachments =
            self.attachments.turn_attachment_refs(&self.store, &s.session_id, &l.turn.turn_id)?;
        let graph = self.m1.create_project_task(
            agent,
            &dir,
            NewTask {
                title,
                prompt,
                allowed_paths,
                model: Some(target.model),
                effort: target.effort,
                buddy_id: None,
                target_branch: None,
                verify_cmd: None,
                combo_test_cmd: None,
                owner: Some(GraphOwner {
                    project_id: l.project.project_id.clone(),
                    policy_version: l.project.policy_version,
                    team_id: None,
                }),
                attachments,
            },
        )?;
        let started =
            match self.store.bind_turn_graph(&l.turn.turn_id, &graph.id, &serde_json::to_string(&resume)?) {
                Ok(true) => self.m1.start_graph(&graph.id).map(drop),
                // Cancelled or deleted while the engine was being prepared.
                Ok(false) => Err(M1Error::new(
                    ErrorCode::GraphNotStartable,
                    "ERR_CANCELLED: stopped before it started",
                )),
                Err(e) => Err(e),
            };
        match started {
            Ok(()) => Ok(graph.id),
            Err(e) => {
                // Nobody will ever start this one.
                self.discard(&graph.id);
                Err(e)
            }
        }
    }

    /// Runs the 12-field boundary check against the last turn an engine finished.
    fn resume_gate(&self, l: &TurnLaunch, model: &str) -> Result<ResumeRecord, M1Error> {
        let (s, p) = (&l.session, &l.project);
        let status = self.providers.status(&s.harness);
        let head = crate::v2_store::inspect_git_head(&s.work_dir(p));
        let key = ResumeBoundaryKey {
            account_id: self.account.clone(),
            workspace_id: format!("{}/{}", self.client.workspace(), p.project_id),
            buddy_id: "buddy-lead".into(),
            session_id: s.session_id.clone(),
            device_id: sha256_hex(self.client.path().to_string_lossy().as_bytes())[..16].to_owned(),
            engine_identity: format!(
                "{}@{}",
                s.harness,
                status.as_ref().and_then(|x| x.version.as_deref()).unwrap_or("unknown")
            ),
            provider_account_id: status
                .and_then(|x| x.account_identity())
                .unwrap_or_else(|| "unnamed".into()),
            egress_profile: if p.is_strict() {
                EgressProfile::BrokeredStrict
            } else {
                EgressProfile::ScopedEgressSubscription
            },
            model: model.to_owned(),
            policy_generation: p.version,
            memory_auth_version: self.m1.memory_revision()?,
            baseline_digest: head.unwrap_or_else(|| "no-commit".into()),
        };
        let prior = l
            .previous
            .as_ref()
            .and_then(|t| serde_json::from_str::<ResumeRecord>(t.resume_decision.as_deref()?).ok());
        let (decision, reason) = match prior {
            None => ("fresh_session", "first turn of this session on a local engine".to_owned()),
            Some(prior) => {
                // First whether it would be allowed, to name the boundary that was crossed. Then
                // whether it is possible: a finished attempt leaves no private home behind.
                let gate = |gone| SessionResumeGate::check_resume(&prior.key, &key, gone);
                match (gate(false), gate(true)) {
                    (ResumeDecision::FreshSessionRequired(why), _)
                    | (_, ResumeDecision::FreshSessionRequired(why)) => ("fresh_session", why),
                    (ResumeDecision::AllowResume { .. }, ResumeDecision::AllowResume { .. }) => {
                        ("resume", "same boundary".to_owned())
                    }
                }
            }
        };
        Ok(ResumeRecord { decision: decision.into(), reason, key })
    }

    /// The handoff or the conversation so far, then the message itself.
    fn prompt(&self, l: &TurnLaunch, reason: &str) -> Result<String, M1Error> {
        let user = AuthenticatedSession::User(UserSession::from_verified_peer(own_uid()));
        let scope = memory_project_id(&l.project, self.client.workspace(), self.workspace_dir.as_deref());
        let sources = Sources {
            store: &self.store,
            client: &*self.client,
            engine: Some(&self.m1),
            user: &user,
            memory_project_id: &scope,
        };
        let context = if let Some(waiting) = &l.handoff {
            text_for_delivery(&sources, &l.project, &l.session, waiting, &l.turn.turn_id)?.ok_or_else(|| {
                M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_HANDOFF_REPLACED: the handoff of this message was replaced meanwhile; send it again",
                )
            })?
        } else {
            let packet = build_packet(&sources, &l.project, &l.session, None, reason, Some(&l.turn.turn_id))?;
            let empty = packet.confirmed_messages == 0 && packet.project_memories.is_empty();
            if empty { String::new() } else { packet.rendered_prompt }
        };
        let message = l.turn.prompt.trim();
        if context.is_empty() {
            return Ok(message.to_owned());
        }
        let context = fit(&context, MAX_PROMPT.saturating_sub(message.len()));
        Ok(format!("{context}\n## Message to answer now\n{message}"))
    }

    /// Waits for the engine and records what came of it.
    fn settle(&self, turn: &TurnRecord, graph: &str) {
        loop {
            // The turn stays `running` then and is taken up again after the restart.
            if self.closing.load(Ordering::SeqCst) {
                return;
            }
            let g = match self.m1.get_graph(graph) {
                Ok(g) => g,
                Err(e) => return self.finish(turn, "failed", false, &e.to_string()),
            };
            let Ok(node) = g.node(NODE) else {
                return self.finish(turn, "failed", false, "ERR_INTERNAL: the task has no worker");
            };
            let ended =
                !matches!(node.status, NodeStatus::Pending | NodeStatus::Queued | NodeStatus::Running);
            if ended {
                let done = node.status == NodeStatus::Completed;
                // A failing check afterwards does not undo that the engine has read everything.
                let confirmed =
                    done || node.attempt_id.as_deref().is_some_and(|a| self.m1.attempt_turn_completed(a));
                let status = match node.status {
                    NodeStatus::Completed => "completed",
                    NodeStatus::Discarded => "cancelled",
                    _ => "failed",
                };
                return self.finish(turn, status, confirmed, &node.summary);
            }
            // A graph that will not go on by itself is not waited for.
            if let Some(why) = g.last_error.as_deref().filter(|_| node.status != NodeStatus::Running) {
                return self.finish(turn, "failed", false, why);
            }
            thread::sleep(POLL);
        }
    }

    fn finish(&self, turn: &TurnRecord, status: &str, confirmed: bool, summary: &str) {
        match self.store.finish_turn(&turn.turn_id, status, confirmed, &scrub(summary)) {
            Ok(turn) => {
                self.announce(&turn);
                self.announce_withdrawn(&turn);
            }
            // The session was deleted while its engine was still working.
            Err(e) if e.code() == ErrorCode::NotFound => {}
            Err(e) => eprintln!("wovrad: the end of a turn could not be stored: {}", e.code()),
        }
    }

    fn announce(&self, turn: &TurnRecord) {
        let handoff_state =
            turn.handoff_id.as_deref().and_then(|id| self.store.handoff_state(id).ok().flatten());
        self.events.emit(
            "session.turn_changed",
            json!({
                "session_id": turn.session_id,
                "turn_id": turn.turn_id,
                "status": turn.status,
                "graph_id": turn.graph_id,
                "handoff_id": turn.handoff_id,
                "handoff_state": handoff_state,
            }),
        );
    }

    /// Stops everything in `sessions` and keeps new work out until the answer is dropped. Comes
    /// back only when nothing of them is being started or running any more.
    pub fn close_sessions(&self, sessions: &[SessionRecord]) -> Result<Closed<'_>, M1Error> {
        let ids: Vec<String> = sessions.iter().map(|s| s.session_id.clone()).collect();
        let closed = {
            let mut g = self.sessions();
            for id in &ids {
                *g.closing.entry(id.clone()).or_default() += 1;
            }
            Closed { of: self, sessions: ids }
        };
        for id in &closed.sessions {
            for turn in self.store.unfinished_turns_of(id)?.iter().rev() {
                self.cancel(&turn.turn_id)?;
            }
        }
        let deadline = Instant::now() + CLOSE_WITHIN;
        let mut g = self.sessions();
        while closed.sessions.iter().any(|s| g.working.contains(s)) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(M1Error::new(
                    ErrorCode::StopTimeout,
                    "ERR_SESSION_BUSY: a message of this conversation did not stop; nothing was deleted",
                ));
            }
            g = self.ended.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        drop(g);
        Ok(closed)
    }
}

/// Shortens `context` to `max` bytes. What goes is in the middle: the start says what this is
/// about and the end is the latest.
fn fit(context: &str, max: usize) -> String {
    const NOTE: &str = "\n[… part of the context is left out here because it does not fit …]\n";
    if context.len() <= max {
        return context.to_owned();
    }
    let room = max.saturating_sub(NOTE.len());
    let head = context.floor_char_boundary(room / 4);
    let mut tail = context.len() - (room - room / 4);
    while !context.is_char_boundary(tail) {
        tail += 1;
    }
    format!("{}{NOTE}{}", &context[..head], &context[tail..])
}

fn own_uid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getuid().as_raw()
    }
    #[cfg(not(unix))]
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_context_that_is_too_long_loses_its_middle() {
        let text = format!("start{}end", "中".repeat(1000));
        let cut = fit(&text, 400);
        assert!(cut.len() <= 400 && cut.starts_with("start") && cut.ends_with("end"), "{cut}");
        assert!(cut.contains("left out"));
        assert_eq!(fit("short", 400), "short");
    }

    #[test]
    fn a_broken_project_policy_is_not_taken_for_none() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(allowed_paths(tmp.path()).unwrap(), ["."]);
        let file = tmp.path().join(".wovra/m3-policy.json");
        std::fs::create_dir(tmp.path().join(".wovra")).unwrap();
        std::fs::write(&file, r#"{"allowed_paths":["src"]}"#).unwrap();
        assert_eq!(allowed_paths(tmp.path()).unwrap(), ["src"]);
        std::fs::write(&file, r#"{"allowed_paths":"src"}"#).unwrap();
        assert_eq!(allowed_paths(tmp.path()).unwrap_err().code(), ErrorCode::PolicyDenied);
    }
}
