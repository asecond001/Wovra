//! Unified `v2.*` RPC dispatcher for Wovra `v0.2.0` (`WovraBridgeV2`):
//! - Multi-project & multi-session registry (`v2.project.*`, `v2.session.*`)
//! - Mid-session Harness/Model/Effort hot-switching + `HandoffContextPacket` (`v2.handoff.*`)
//! - Messages answered by the engine of their session (`v2.turn.*`)
//! - The user's decisions about single tasks of sensitive projects (`v2.approval.*`)
//! - Read-only commands and workers in the project they are asked for (`v2.terminal.*`, `v2.worker.*`)
//! - Provider OAuth auth & quota manager (`v2.provider.*`)
//! - Dynamic `Harness × Model × Effort` catalog & strict alias registry (`v2.catalog.*`, `v2.aliases.*`)
//! - Smooth attended subscription presence lease (`v2.presence.*`)
//! - Cross-platform local interactive PTY (`v2.pty.*`)
//! - First steps, account, devices and the Home with its relay (`v2.onboarding.*`, `v2.home.*`)
//! - Import of conversations from other tools (`v2.import.*`)

use crate::{
    EventBus,
    attachments::{
        AttachmentManager, bind_turn_attachments, get_attachment, list_attachments, sha256s_for_project,
        sha256s_for_session, unbind_unsubmitted_turn_attachments,
    },
    egress::EgressManager,
    git_github,
    handoff::{
        HandoffContextPacket, Sources, Successor, basis_of, build_packet, memory_project_id, renew_packet,
    },
    import_rpc,
    model_catalog::{ModelCatalogService, RuntimeTarget},
    onboarding::OnboardingManager,
    presence::{PresenceReport, SessionPresenceLeaseManager},
    provider_auth::ProviderAuthManager,
    pty_manager::PtyManager,
    role::DaemonRoleMode,
    team_orchestrator::{
        CreateTeamInput, PlanParseInput, RoleBindingInput, SaveTemplateRequest, TeamOrchestrator,
        TeamOrchestratorParts, UserDecisionKind,
    },
    team_store::{PendingInputAction, TeamStore},
    turns::{DecideOutcome, RunnerParts, TurnRunner},
    v2_store::{
        ApprovalDecision, ApprovalRecord, ApprovalRequest, DEFAULT_TASK_BUDGET_USD, NewHandoff,
        NewProjectInput, NewSessionInput, PatchField, ProjectRecord, RuntimeSwitch, SessionRecord,
        SessionSwitchRecord, UpdateProjectInput, UpdateSessionInput, V2Store, default_model_for_harness,
        inspect_git_snapshot, is_conflict,
    },
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use wovra_client::WovraClient;
use wovra_core::home::{Access, Role};
use wovra_import::HostEnv;
use wovra_m1::{
    AuthenticatedSession, ErrorCode, GraphOwner, M1Engine, M1Error, NewTask, TaskGraph, UserSession,
    codex::EngineSpec, util::canonical_path,
};
use wovra_net::{NetError, WorkbenchRpcContext};
use wovra_proxy::{SubscriptionMode, WorkspaceSensitivity};

fn is_onboarding(method: &str) -> bool {
    method.starts_with("v2.onboarding.") || method.starts_with("v2.home.")
}

pub fn is_slow(method: &str) -> bool {
    is_onboarding(method)
        || method.starts_with("v2.git.")
        || method.starts_with("v2.github.")
        || matches!(
            method,
            "v2.provider.status_all"
                | "v2.provider.refresh_quota"
                | "v2.provider.logout"
                | "v2.catalog.list"
                | "v2.catalog.refresh"
                | "v2.project.add"
                | "v2.project.git_status"
                | "v2.project.remove"
                | "v2.project.update"
                | "v2.session.create"
                | "v2.session.delete"
                | "v2.session.update"
                | "v2.session.switch_runtime"
                | "v2.turn.cancel"
                | "v2.approval.decide"
                | "v2.provider.login_start"
                | "v2.provider.login_cancel"
                | "v2.aliases.resolve"
                | "v2.terminal.exec"
                | "v2.worker.create"
                | "v2.pty.spawn"
                | "v2.pty.kill"
                | "v2.import.scan"
                | "v2.import.preview"
                | "v2.import.execute"
                | "v2.team.templates.list"
                | "v2.team.templates.save"
                | "v2.team.templates.delete"
                | "v2.team.plan.parse"
                | "v2.team.create"
                | "v2.team.get"
                | "v2.team.list"
                | "v2.team.worker.messages"
                | "v2.team.worker.steer"
                | "v2.team.worker.pause"
                | "v2.team.worker.discard"
                | "v2.team.user_decision"
                | "v2.team.approve_integration"
                | "v2.team.cancel"
                | "v2.team.resume"
                | "v2.attachment.upload"
                | "v2.attachment.upload_begin"
                | "v2.attachment.upload_chunk"
                | "v2.attachment.upload_finish"
                | "v2.attachment.list"
                | "v2.attachment.read"
                | "v2.attachment.delete"
                | "v2.attachment.bind_turn"
                | "v2.attachment.unbind_turn"
        )
}

/// How often a switch is prepared again when another change comes first.
const SWITCH_ATTEMPTS: usize = 4;
const REMOTE_UPLOAD_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_REMOTE_UPLOADS_PER_DEVICE: usize = 16;
const MAX_REMOTE_UPLOADS_GLOBAL: usize = 256;

struct RemoteUploadOwner {
    device_id: String,
    session_id: String,
    created_at: Instant,
}

/// What the manager works with, made by the daemon.
pub struct Parts {
    pub store: Arc<V2Store>,
    pub team_store: Arc<TeamStore>,
    pub team_worktree_root: PathBuf,
    pub chat_worktree_root: PathBuf,
    pub events: Arc<EventBus>,
    pub client: Arc<WovraClient>,
    pub m1: Option<Arc<M1Engine>>,
    pub providers: Arc<ProviderAuthManager>,
    pub presence: Arc<SessionPresenceLeaseManager>,
    pub egress: Option<Arc<EgressManager>>,
    pub role_mode: DaemonRoleMode,
    pub account: String,
    pub publisher_id: String,
    pub workspace_dir: Option<PathBuf>,
    pub onboarding: Arc<OnboardingManager>,
}

pub struct V2Manager {
    onboarding: Arc<OnboardingManager>,
    store: Arc<V2Store>,
    attachments: Arc<AttachmentManager>,
    providers: Arc<ProviderAuthManager>,
    catalog: Arc<ModelCatalogService>,
    presence: Arc<SessionPresenceLeaseManager>,
    pty: Arc<PtyManager>,
    events: Arc<EventBus>,
    client: Arc<WovraClient>,
    m1: Option<Arc<M1Engine>>,
    /// Answers messages here. `None` where the Home is another computer.
    turns: Option<Arc<TurnRunner>>,
    /// Multi-agent team orchestrator. `None` where the Home is another computer.
    teams: Option<Arc<TeamOrchestrator>>,
    /// Opens tunnels and brokers, and keeps them open for as long as the daemon runs.
    egress: Option<Arc<EgressManager>>,
    /// The memory revision waiting handoffs were last compared with.
    memory_seen: std::sync::Mutex<Option<u64>>,
    /// Tracks `(device_id, session_id, created_at)` ownership for remote mTLS chunked uploads.
    remote_upload_owners: std::sync::Mutex<HashMap<String, RemoteUploadOwner>>,
    role_mode: DaemonRoleMode,
    chat_worktree_root: PathBuf,
    workspace_dir: Option<PathBuf>,
}

impl V2Manager {
    pub fn new(p: Parts) -> Self {
        let catalog = Arc::new(ModelCatalogService::new());
        let attachments = Arc::new(AttachmentManager::new(p.store.data_dir()));
        let turns = p.m1.as_ref().map(|m1| {
            Arc::new(TurnRunner::new(RunnerParts {
                store: Arc::clone(&p.store),
                attachments: Arc::clone(&attachments),
                events: Arc::clone(&p.events),
                client: Arc::clone(&p.client),
                m1: Arc::clone(m1),
                providers: Arc::clone(&p.providers),
                catalog: Arc::clone(&catalog),
                egress: p.egress.clone(),
                account: p.account,
                workspace_dir: p.workspace_dir.clone(),
            }))
        });
        let teams = p.m1.as_ref().map(|m1| {
            Arc::new(TeamOrchestrator::new(TeamOrchestratorParts {
                team_store: Arc::clone(&p.team_store),
                v2_store: Arc::clone(&p.store),
                events: Arc::clone(&p.events),
                m1: Arc::clone(m1),
                providers: Arc::clone(&p.providers),
                catalog: Arc::clone(&catalog),
                egress: p.egress.clone(),
                worktree_root: p.team_worktree_root,
                publisher_id: p.publisher_id,
            }))
        });
        Self {
            onboarding: p.onboarding,
            pty: Arc::new(PtyManager::new(Arc::clone(&p.events))),
            store: p.store,
            attachments,
            providers: p.providers,
            catalog,
            presence: p.presence,
            events: p.events,
            client: p.client,
            m1: p.m1,
            turns,
            teams,
            egress: p.egress,
            memory_seen: std::sync::Mutex::default(),
            remote_upload_owners: std::sync::Mutex::default(),
            role_mode: p.role_mode,
            chat_worktree_root: p.chat_worktree_root,
            workspace_dir: p.workspace_dir,
        }
    }

    pub(crate) fn onboarding(&self) -> &Arc<OnboardingManager> {
        &self.onboarding
    }

    /// Returns ALL graph IDs owned by multi-agent teams so startup recovery isolates them from
    /// generic `M1Engine::resume_accepted_graphs` until team stopping/approval reconciliation finishes (#2, #9).
    pub fn team_graph_ids(&self) -> Result<std::collections::HashSet<String>, M1Error> {
        let mut ids = self.store.list_all_team_approval_graph_ids()?;
        if let Some(t) = &self.teams {
            ids.extend(t.all_known_graph_ids()?);
        }
        Ok(ids)
    }

    /// Rejects direct `m1.graph.*` write RPCs targeting any persistently team-owned graph (#2, #3):
    /// 1. Checks `m1_graph.owner.team_id` (stamped atomically inside M1's insert tx — zero window!).
    /// 2. Checks `v2_approvals` team ownership AND `TeamStore` (`team_graphs` / `team_executions` /
    ///    `team_workers`), FAILING CLOSED by propagating ANY database read error (never `.unwrap_or(false)`!).
    pub fn ensure_not_team_graph_for_direct_write(
        &self,
        engine: &M1Engine,
        graph_id: &str,
    ) -> Result<(), M1Error> {
        match engine.get_graph(graph_id) {
            Ok(g) if g.owner.as_ref().and_then(|o| o.team_id.as_deref()).is_some() => {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_TEAM_GRAPH_MANAGED: graph {graph_id:?} is managed by TeamOrchestrator; use v2.team.* RPCs instead of direct m1.graph.* write methods"
                    ),
                ));
            }
            Ok(_) => {}
            Err(e) if e.code() == ErrorCode::NotFound => {}
            Err(e) => return Err(e),
        }
        let approval_team = self.store.is_team_approval_graph(graph_id)?;
        let store_team = match &self.teams {
            Some(t) => t.is_team_graph(graph_id)?,
            None => false,
        };
        if approval_team || store_team {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_TEAM_GRAPH_MANAGED: graph {graph_id:?} is managed by TeamOrchestrator; use v2.team.* RPCs instead of direct m1.graph.* write methods"
                ),
            ));
        }
        Ok(())
    }

    /// Goes on with messages and multi-agent teams from before a restart, once non-team graphs have resumed.
    pub fn resume_turns(&self) -> Result<(), M1Error> {
        let _ = self.resume_turns_and_teams()?;
        Ok(())
    }

    /// Resumes turns and reconciles/resumes multi-agent teams, returning accepted team graph IDs started (#2).
    pub fn resume_turns_and_teams(&self) -> Result<Vec<String>, M1Error> {
        self.onboarding.start();
        self.turns.as_ref().map_or(Ok(()), TurnRunner::resume)?;
        self.teams.as_ref().map_or(Ok(Vec::new()), TeamOrchestrator::resume)
    }

    pub fn active_team_blockers(&self) -> Result<Vec<Value>, M1Error> {
        self.teams.as_ref().map_or(Ok(Vec::new()), |t| t.active_update_blockers())
    }

    pub fn set_team_stage_hook_for_test(&self, hook: Option<wovra_m1::StageHook>) {
        if let Some(t) = &self.teams {
            t.set_stage_hook_for_test(hook);
        }
    }

    pub fn inject_team_stop_timeout_once_for_test(&self, enabled: bool) {
        if let Some(t) = &self.teams {
            t.inject_stop_timeout_once_for_test(enabled);
        }
    }

    pub fn inject_team_publish_git_signal_once_for_test(&self, enabled: bool) {
        if let Some(t) = &self.teams {
            t.inject_publish_git_signal_once_for_test(enabled);
        }
    }

    pub fn fail_team_repo_identity_for_test(&self, enabled: bool) {
        if let Some(t) = &self.teams {
            t.fail_repo_identity_for_test(enabled);
        }
    }

    pub fn set_team_spellings_for_test(&self, spellings: fn(&std::path::Path) -> [String; 2]) {
        if let Some(t) = &self.teams {
            t.set_spellings_for_test(spellings);
        }
    }

    pub fn enable_team_start_graph_tracking_for_test(&self, enabled: bool) {
        if let Some(t) = &self.teams {
            t.enable_start_graph_tracking_for_test(enabled);
        }
    }

    pub fn team_start_graph_count_for_test(&self, graph_id: &str) -> u64 {
        self.teams.as_ref().map_or(0, |t| t.start_graph_call_count_for_test(graph_id))
    }

    pub fn shutdown(&self) {
        self.onboarding.shutdown();
        if let Some(t) = &self.turns {
            t.close();
        }
        if let Some(t) = &self.teams {
            t.close();
        }
        self.pty.shutdown_all();
    }

    pub fn connection_closed(&self, conn: u64) {
        self.presence.connection_closed(conn);
    }

    /// Whether a new message to `session` is answered by an engine here (`true`) or handed to the
    /// Home, which has it done by `runner` or whoever is free. For a sensitive project the Home
    /// is no way out: nobody would be asked there and nothing would go through the broker.
    pub fn route_message(&self, session: &str, runner: &str) -> Result<bool, M1Error> {
        let local = self.runs_locally(session)? && runner.is_empty();
        if !local && self.store.find_session(session)?.is_some() {
            let (_, project) = self.store.session_and_project(session)?;
            if project.is_strict() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_STRICT_RUNTIME_REQUIRED: this project is sensitive; choose an engine and a model with \
                     a brokered route for this conversation first",
                ));
            }
        }
        Ok(local)
    }

    /// The project new tasks of the workspace itself are for.
    pub fn workspace_owner(&self) -> Result<Option<GraphOwner>, M1Error> {
        let Some(dir) = &self.workspace_dir else { return Ok(None) };
        let dir = canonical_path(dir)?;
        Ok(self.store.project_at(&dir)?.as_ref().map(owner_of))
    }

    /// Whether an engine here answers `session`. An error if that is not known, or the session
    /// is gone: nothing else must get its messages then.
    pub fn runs_locally(&self, session: &str) -> Result<bool, M1Error> {
        self.turns.as_ref().map_or(Ok(false), |t| t.takes(session))
    }

    /// Records a message with `record` and, if it is a `turn` (session, command, text), has the
    /// session's engine answer it.
    pub fn with_turn<T, E>(
        &self,
        turn: Option<(String, String, String)>,
        refused: impl Fn(M1Error) -> E,
        record: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        match (&self.turns, turn) {
            (Some(t), Some((session, command, text))) => t.accept(&session, &command, &text, refused, record),
            _ => record(),
        }
    }

    /// Stops answering a message, if it is answered here.
    pub fn cancel_turn(&self, command: &str) {
        if let Some(Err(e)) = self.turns.as_ref().map(|t| t.cancel_and_continue(command)) {
            eprintln!("wovrad: a message could not be stopped: {}", e.code());
        }
    }

    fn project_dir(&self, project_id: &str, session_id: Option<&str>) -> Result<PathBuf, M1Error> {
        let project = self.open_project(project_id)?;
        self.resolve_session_work_dir(&project, session_id)
    }

    /// Resolves the authoritative working directory for `(project, session_id?)`:
    /// validates that `session_id` belongs to `project` before honoring its `worktree_path`.
    fn resolve_session_work_dir(
        &self,
        project: &ProjectRecord,
        session_id: Option<&str>,
    ) -> Result<PathBuf, M1Error> {
        let Some(sid) = session_id else {
            return Ok(PathBuf::from(&project.repo_path));
        };
        let session = self.store.get_session(sid)?;
        if session.project_id != project.project_id {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "ERR_SESSION_PROJECT_MISMATCH: session {sid:?} does not belong to project {:?}",
                    project.project_id
                ),
            ));
        }
        Ok(session.work_dir(project))
    }

    fn open_project(&self, project_id: &str) -> Result<ProjectRecord, M1Error> {
        let project = self.store.get_project(project_id)?;
        if project.archived {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_PROJECT_ARCHIVED: project {project_id:?} is archived"),
            ));
        }
        Ok(project)
    }

    /// Lets a graph start, unless it is a task of a sensitive project the user has not approved.
    /// Then they are asked, and approving starts it.
    pub fn check_start(&self, engine: &M1Engine, graph_id: &str) -> Result<(), M1Error> {
        let graph = engine.get_graph(graph_id)?;
        let dir = std::path::Path::new(&graph.repo_path);
        let project = match &graph.owner {
            Some(owner) => self.store.project_for(&owner.project_id, dir)?,
            // From before tasks said whose they are. From now on this one does.
            None => match self.store.project_at(dir)? {
                Some(project) => project,
                None => return Ok(()),
            },
        };
        let may_start = || engine.set_graph_owner(graph_id, &owner_of(&project));
        let approval = self.store.approval_of_graph(graph_id)?.filter(|a| a.project_id == project.project_id);
        let valid = |a: &ApprovalRecord| a.policy_version == project.policy_version;
        if !project.is_strict() || approval.as_ref().is_some_and(|a| a.state == "approved" && valid(a)) {
            return may_start();
        }
        let asked = match approval {
            Some(a) if a.state == "pending" && valid(&a) => Some(a),
            _ => self.ask_for(&project, &graph, DEFAULT_TASK_BUDGET_USD)?,
        };
        match asked {
            None => may_start(),
            Some(_) => Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_STRICT_APPROVAL_REQUIRED: this task waits for your approval",
            )),
        }
    }

    /// Call after a task was discarded: a question about it has no answer any more.
    pub fn graph_dropped(&self, graph_id: &str) {
        match self.store.drop_graph_approval(graph_id) {
            Ok(true) => _ = self.events.emit("approval.changed", json!({ "graph_id": graph_id })),
            Ok(false) => {}
            Err(e) => eprintln!("wovrad: an approval could not be withdrawn: {}", e.code()),
        }
    }

    /// Asks the user about a graph of a sensitive project. `None` if it uses no provider.
    fn ask_for(
        &self,
        project: &ProjectRecord,
        graph: &TaskGraph,
        budget_usd: f64,
    ) -> Result<Option<ApprovalRecord>, M1Error> {
        let (engine, model, effort) =
            match graph.nodes.iter().map(|n| &n.engine).find(|e| e.model().is_some()) {
                Some(e) => (e.kind(), e.model(), e.effort()),
                None if graph.nodes.iter().all(|n| matches!(n.engine, EngineSpec::Scripted { .. })) => {
                    return Ok(None);
                }
                None => {
                    return Err(M1Error::new(
                        ErrorCode::InvalidArgument,
                        "ERR_MODEL_REQUIRED: a task of this project needs a model before it can be approved",
                    ));
                }
            };
        // One worker does what the task says. Several have instructions of their own.
        let mut body = graph.goal.clone();
        if graph.nodes.len() > 1 {
            for n in &graph.nodes {
                body.push_str(&format!("\n\n[{}] {}\n{}", n.id, n.title, n.goal));
            }
        }
        let mut allowed: Vec<String> = graph.nodes.iter().flat_map(|n| n.allowed_paths.clone()).collect();
        allowed.sort();
        allowed.dedup();
        let approval = self.store.request_approval(&ApprovalRequest {
            project_id: &project.project_id,
            graph_id: &graph.id,
            title: &graph.title,
            body: &body,
            work_dir: &canonical_path(&graph.repo_path)
                .map_or_else(|_| graph.repo_path.clone(), |dir| dir.display().to_string()),
            allowed_paths: &allowed,
            harness: engine.as_str(),
            model: model.unwrap_or_default(),
            effort,
            budget_usd,
        })?;
        if let Some(t) = &self.turns {
            t.announce_approval(&approval);
        }
        Ok(Some(approval))
    }

    fn sources<'a>(&'a self, user: &'a AuthenticatedSession, scope: &'a str) -> Sources<'a> {
        Sources {
            store: &self.store,
            client: &*self.client,
            engine: self.m1.as_deref(),
            user,
            memory_project_id: scope,
        }
    }

    fn scope_of(&self, project: &ProjectRecord) -> String {
        memory_project_id(project, self.client.workspace(), self.workspace_dir.as_deref())
    }

    /// Writes waiting handoffs again that were made for another directory or other notes than
    /// their session has now. A turn that starts meanwhile looks for itself.
    fn renew_handoffs(&self, user: &AuthenticatedSession, only: Option<&str>) -> Result<(), M1Error> {
        for (session, waiting) in self.store.waiting_handoffs()? {
            if only.is_some_and(|o| o != session) {
                continue;
            }
            let (session, project) = self.store.session_and_project(&session)?;
            let scope = self.scope_of(&project);
            let sources = self.sources(user, &scope);
            if waiting.made_from != basis_of(&sources, &project, &session)
                && renew_packet(&sources, &project, &session, &waiting)?
            {
                self.events.emit(
                    "session.changed",
                    json!({
                        "action": "handoff_renewed",
                        "project_id": project.project_id,
                        "session_id": session.session_id,
                    }),
                );
            }
        }
        Ok(())
    }

    /// Call after anything that may have changed the user's notes or who may read them.
    pub fn memory_changed(&self, user: &AuthenticatedSession) {
        let Some(now) = self.m1.as_ref().and_then(|m| m.memory_revision().ok()) else { return };
        let mut seen = self.memory_seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.replace(now) != Some(now)
            && let Err(e) = self.renew_handoffs(user, None)
        {
            // Every handoff is compared once more when it is delivered.
            *seen = None;
            eprintln!("wovrad: waiting handoffs could not be renewed: {}", e.code());
        }
    }

    fn engine(&self, method: &str) -> Result<&Arc<M1Engine>, M1Error> {
        self.role_mode.check_local_home(method)?;
        self.m1.as_ref().ok_or_else(|| M1Error::new(ErrorCode::Internal, "no workspace engine"))
    }

    fn team_orchestrator(&self, method: &str) -> Result<&Arc<TeamOrchestrator>, M1Error> {
        self.role_mode.check_local_home(method)?;
        self.teams.as_ref().ok_or_else(|| M1Error::new(ErrorCode::Internal, "no team orchestrator"))
    }

    /// Changes what a session runs with. The handoff is written for exactly the state that is
    /// replaced; if that changes meanwhile, everything is prepared again.
    fn switch_runtime(
        &self,
        user: &AuthenticatedSession,
        a: &SwitchRuntimeArgs,
    ) -> Result<(SessionRecord, SessionSwitchRecord, Option<HandoffContextPacket>), M1Error> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.try_switch_runtime(user, a) {
                Err(e) if is_conflict(&e) && attempt < SWITCH_ATTEMPTS => {}
                other => return other,
            }
        }
    }

    fn try_switch_runtime(
        &self,
        user: &AuthenticatedSession,
        a: &SwitchRuntimeArgs,
    ) -> Result<(SessionRecord, SessionSwitchRecord, Option<HandoffContextPacket>), M1Error> {
        let (session, project) = self.store.session_and_project(&a.session_id)?;
        let to = self.requested_target(&project, &session, a)?;
        let effort = to.effort.as_deref();
        let label = format!("{} · {}", to.harness, to.model);
        let label = effort.map_or(label.clone(), |e| format!("{label} ({e})"));
        let switch = RuntimeSwitch {
            source: &session,
            to_harness: &to.harness,
            to_model: Some(&to.model),
            to_effort: effort,
            switch_kind: "model_change",
            // No provider session outlives its turn, and none crosses a change of model.
            fresh_session_required: true,
            handoff: None,
            changed_files_count: 0,
            summary: &format!("已切换至 {label}，下一条消息起生效"),
        };
        // Whoever the conversation was last handed over from is who it still has to be handed over
        // from, if the engine in between never took it over.
        let open = self.store.open_handoff(&session.session_id)?;
        if to.harness == session.harness && open.is_none() {
            let (updated, record) = self.store.record_runtime_switch(&switch)?;
            return Ok((updated, record, None));
        }
        let same_engine = to.harness == session.harness;
        let from = match open.filter(|_| same_engine) {
            Some(h) => SessionRecord { harness: h.from_harness, model: h.from_model, ..session.clone() },
            None => session.clone(),
        };
        let scope = self.scope_of(&project);
        let sources = self.sources(user, &scope);
        let made_from = basis_of(&sources, &project, &session);
        let next = Successor { harness: &to.harness, model: Some(&to.model), effort };
        let reason = format!(
            "SessionResumeGate: engine changes from {} to {}; the new one starts a fresh session with this handoff",
            from.harness, to.harness
        );
        let packet = build_packet(&sources, &project, &from, Some(&next), &reason, None)?;
        let body = serde_json::to_value(&packet)?;
        let files = packet.workspace.changed_files.len();
        let (updated, record) = self.store.record_runtime_switch(&RuntimeSwitch {
            switch_kind: if same_engine { "model_change" } else { "harness_handoff" },
            handoff: Some(NewHandoff {
                id: &packet.handoff_id,
                digest: &packet.digest,
                body: &body,
                from_harness: &from.harness,
                from_model: from.model.as_deref(),
                made_from: &made_from,
            }),
            changed_files_count: files,
            summary: &format!(
                "已切换至 {label}（已备好 {} 条已确认消息与 {files} 个变更文件）",
                packet.confirmed_messages
            ),
            ..switch
        })?;
        Ok((updated, record, Some(packet)))
    }

    /// What the user asked for, if it can be used. Parts that were not named stay as they are
    /// where the new model allows it; nothing that was named is ever replaced.
    fn requested_target(
        &self,
        project: &ProjectRecord,
        session: &SessionRecord,
        a: &SwitchRuntimeArgs,
    ) -> Result<RuntimeTarget, M1Error> {
        let (harness, model, mut effort) = if let Some(alias) = &a.alias {
            let r = self.catalog.resolve_alias(&self.store, &self.providers, alias)?;
            (r.harness, Some(r.model_id), a.effort.clone().or(r.effort))
        } else {
            let harness = a.harness.clone().unwrap_or_else(|| session.harness.clone());
            let kept = if harness == session.harness {
                session.model.clone()
            } else {
                default_model_for_harness(&harness)
            };
            (harness, a.model.clone().or(kept), a.effort.clone())
        };
        if effort.is_none() {
            // Kept if the new model has it. That needs no more than the catalog.
            effort = session.effort.clone().filter(|e| {
                self.catalog
                    .check_target(&self.store, &self.providers, &harness, model.as_deref(), Some(e))
                    .is_ok()
            });
        }
        self.check_runtime(project, &harness, model.as_deref(), effort.as_deref())
    }

    /// Whether an agent of `project` could work with this now, the way the project prescribes.
    fn check_runtime(
        &self,
        project: &ProjectRecord,
        harness: &str,
        model: Option<&str>,
        effort: Option<&str>,
    ) -> Result<RuntimeTarget, M1Error> {
        self.catalog
            .check_for_project(
                &self.store,
                &self.providers,
                self.egress.as_deref(),
                project,
                harness,
                model,
                effort,
            )
            .map(|(_, target)| target)
    }

    pub async fn call(
        self: &Arc<Self>,
        session: &AuthenticatedSession,
        conn_id: u64,
        method: &str,
        params: &str,
    ) -> Result<Value, M1Error> {
        session.require_user()?;
        if is_onboarding(method) {
            return self.onboarding.call(session, method, params).await;
        }
        let this = Arc::clone(self);
        let user_session = session.clone();
        let method = method.to_owned();
        let params = params.to_owned();
        tokio::task::spawn_blocking(move || this.call_blocking(&user_session, conn_id, &method, &params))
            .await
            .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?
    }

    /// Executes a strictly allowlisted `v2.*` workbench RPC received over mTLS 1.3
    /// (`POST /v1/workbench/rpc`) after verifying device roles, session scope, and upload ownership.
    pub async fn call_remote_workbench(
        self: &Arc<Self>,
        ctx: WorkbenchRpcContext,
        method: String,
        params: String,
    ) -> Result<Value, NetError> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || this.call_remote_workbench_blocking(&ctx, &method, &params))
            .await
            .map_err(|e| NetError::Storage(format!("workbench RPC task join failed: {e}")))?
    }

    fn call_remote_workbench_blocking(
        &self,
        ctx: &WorkbenchRpcContext,
        method: &str,
        params: &str,
    ) -> Result<Value, NetError> {
        let req_val: Value = if params.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(params).map_err(|e| NetError::Invalid(format!("parameters: {e}")))?
        };
        let require_role = |role: Role| -> Result<(), NetError> {
            if ctx.roles.contains(&role) {
                Ok(())
            } else {
                Err(NetError::PermissionDenied(format!(
                    "role {role:?} required for workbench RPC {method:?}"
                )))
            }
        };
        let require_approve_or_manage = || -> Result<(), NetError> {
            if ctx.roles.contains(&Role::Approve) || ctx.roles.contains(&Role::Manage) {
                Ok(())
            } else {
                Err(NetError::PermissionDenied(format!(
                    "Approve or Manage role required for workbench RPC {method:?}"
                )))
            }
        };
        let require_session_access = |session_id: &str| -> Result<(), NetError> {
            if ctx.session_access.covers(session_id) {
                Ok(())
            } else {
                Err(NetError::PermissionDenied(format!(
                    "device {:?} is not authorized to access session {session_id:?}",
                    ctx.device_id
                )))
            }
        };
        let require_project_access =
            |project_id: &str, session_id_opt: Option<&str>| -> Result<(), NetError> {
                if let Some(sid) = session_id_opt {
                    require_session_access(sid)?;
                    let sess = self.store.get_session(sid).map_err(map_m1_to_net)?;
                    if sess.project_id != project_id {
                        return Err(NetError::Invalid(format!(
                            "session {sid:?} does not belong to project {project_id:?}"
                        )));
                    }
                    return Ok(());
                }
                match &ctx.session_access {
                    Access::All => Ok(()),
                    Access::Only(_) => {
                        let sessions =
                            self.store.list_sessions(Some(project_id), false).map_err(map_m1_to_net)?;
                        if sessions.iter().any(|s| ctx.session_access.covers(&s.session_id)) {
                            Ok(())
                        } else {
                            Err(NetError::PermissionDenied(format!(
                                "device {:?} is not authorized to access project {project_id:?}",
                                ctx.device_id
                            )))
                        }
                    }
                }
            };
        let ensure_work_dir_isolated_for_only =
            |project: &ProjectRecord,
             target_dir: &Path,
             require_at_least_one_authorized: bool|
             -> Result<(), NetError> {
                if matches!(ctx.session_access, Access::All) {
                    return Ok(());
                }
                let target_canon =
                    canonical_path(target_dir).unwrap_or_else(|_| target_dir.to_path_buf());
                let all_sessions =
                    self.store.list_sessions(Some(&project.project_id), true).map_err(map_m1_to_net)?;
                let mut has_authorized = false;
                for s in all_sessions {
                    let s_dir = s.work_dir(project);
                    let s_canon = canonical_path(&s_dir).unwrap_or(s_dir);
                    if s_canon == target_canon {
                        if !ctx.session_access.covers(&s.session_id) {
                            return Err(NetError::PermissionDenied(format!(
                                "worktree is shared with unauthorized session {:?}",
                                s.session_id
                            )));
                        }
                        has_authorized = true;
                    }
                }
                if require_at_least_one_authorized && !has_authorized {
                    return Err(NetError::PermissionDenied(
                        "worktree has no authorized sessions bound; Access::All required".into(),
                    ));
                }
                Ok(())
            };
        let require_mutating_git_session_scope =
            |project_id: &str, session_id_opt: Option<&str>| -> Result<(), NetError> {
                if matches!(ctx.session_access, Access::All) {
                    return require_project_access(project_id, session_id_opt);
                }
                let sid = session_id_opt.ok_or_else(|| {
                    NetError::PermissionDenied(format!(
                        "scoped device must specify an authorized session_id for {method:?}"
                    ))
                })?;
                require_session_access(sid)?;
                let sess = self.store.get_session(sid).map_err(map_m1_to_net)?;
                if sess.project_id != project_id {
                    return Err(NetError::Invalid(format!(
                        "session {sid:?} does not belong to project {project_id:?}"
                    )));
                }
                let project = self.store.get_project(project_id).map_err(map_m1_to_net)?;
                let work_dir = sess.work_dir(&project);
                ensure_work_dir_isolated_for_only(&project, &work_dir, true)
            };
        let str_field = |key: &str| -> Result<String, NetError> {
            req_val
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| NetError::Invalid(format!("missing required string field {key:?}")))
        };
        let opt_str_field = |key: &str| -> Option<String> {
            req_val
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };

        let internal_user = AuthenticatedSession::User(UserSession::from_verified_peer(0));

        match method {
            // ---------------------------------------------- Read methods (Role::Read)
            "v2.project.list" => {
                require_role(Role::Read)?;
                let mut val = self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)?;
                if let Access::Only(_) = &ctx.session_access
                    && let Some(arr) = val.get_mut("projects").and_then(|p| p.as_array_mut())
                {
                    let all_sessions = self.store.list_sessions(None, false).map_err(map_m1_to_net)?;
                    let allowed_projects: std::collections::HashSet<String> = all_sessions
                        .into_iter()
                        .filter(|s| ctx.session_access.covers(&s.session_id))
                        .map(|s| s.project_id)
                        .collect();
                    arr.retain(|item| {
                        item.get("project_id")
                            .and_then(|v| v.as_str())
                            .is_some_and(|pid| allowed_projects.contains(pid))
                    });
                }
                Ok(val)
            }
            "v2.session.list" => {
                require_role(Role::Read)?;
                let mut val = self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)?;
                if let Access::Only(_) = &ctx.session_access
                    && let Some(arr) = val.get_mut("sessions").and_then(|s| s.as_array_mut())
                {
                    arr.retain(|item| {
                        item.get("session_id")
                            .and_then(|v| v.as_str())
                            .is_some_and(|sid| ctx.session_access.covers(sid))
                    });
                }
                Ok(val)
            }
            "v2.session.switches" | "v2.turn.list" | "v2.attachment.list" => {
                require_role(Role::Read)?;
                let sid = str_field("session_id")?;
                require_session_access(&sid)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.attachment.read" => {
                require_role(Role::Read)?;
                let att_id = str_field("attachment_id")?;
                let att = get_attachment(&self.store, &att_id).map_err(map_m1_to_net)?;
                require_session_access(&att.session_id)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.catalog.list" => {
                require_role(Role::Read)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.git.worktree.list" => {
                require_role(Role::Read)?;
                let pid = str_field("project_id")?;
                let sid = opt_str_field("session_id");
                require_project_access(&pid, sid.as_deref())?;
                let mut val = self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)?;
                if let Access::Only(_) = &ctx.session_access
                    && let Some(wts) = val.get_mut("worktrees").and_then(|w| w.as_array_mut())
                {
                    wts.retain_mut(|wt| {
                        let Some(linked) = wt.get_mut("linked_session_ids").and_then(|l| l.as_array_mut()) else {
                            return false;
                        };
                        linked.retain(|id| id.as_str().is_some_and(|s| ctx.session_access.covers(s)));
                        !linked.is_empty()
                    });
                }
                Ok(val)
            }
            "v2.project.git_status"
            | "v2.git.branches"
            | "v2.github.status"
            | "v2.github.pr.list"
            | "v2.github.pr.get"
            | "v2.github.issue.list"
            | "v2.github.checks" => {
                require_role(Role::Read)?;
                let pid = str_field("project_id")?;
                let sid = opt_str_field("session_id");
                require_project_access(&pid, sid.as_deref())?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }

            // ---------------------------------------------- Write/Submit methods (Role::Submit)
            "v2.session.create" | "v2.git.worktree.create_session" => {
                require_role(Role::Submit)?;
                if !matches!(ctx.session_access, Access::All) {
                    return Err(NetError::PermissionDenied(
                        "scoped device cannot create new sessions; Access::All required".into(),
                    ));
                }
                let pid = str_field("project_id")?;
                require_project_access(&pid, None)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.session.switch_runtime" => {
                require_role(Role::Submit)?;
                let sid = str_field("session_id")?;
                require_session_access(&sid)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.attachment.upload" => {
                require_role(Role::Submit)?;
                let sid = str_field("session_id")?;
                require_session_access(&sid)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.attachment.upload_begin" => {
                require_role(Role::Submit)?;
                let sid = str_field("session_id")?;
                require_session_access(&sid)?;
                {
                    let now = Instant::now();
                    let mut owners =
                        self.remote_upload_owners.lock().unwrap_or_else(|e| e.into_inner());
                    owners.retain(|_, o| now.saturating_duration_since(o.created_at) < REMOTE_UPLOAD_TTL);
                    let dev_count = owners.values().filter(|o| o.device_id == ctx.device_id).count();
                    if dev_count >= MAX_REMOTE_UPLOADS_PER_DEVICE || owners.len() >= MAX_REMOTE_UPLOADS_GLOBAL {
                        return Err(NetError::Invalid("too many concurrent uploads".into()));
                    }
                }
                let val = self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)?;
                if let Some(upload_id) = val.get("upload_id").and_then(|v| v.as_str()) {
                    let mut owners =
                        self.remote_upload_owners.lock().unwrap_or_else(|e| e.into_inner());
                    owners.insert(
                        upload_id.to_owned(),
                        RemoteUploadOwner {
                            device_id: ctx.device_id.clone(),
                            session_id: sid,
                            created_at: Instant::now(),
                        },
                    );
                }
                Ok(val)
            }
            "v2.attachment.upload_chunk" => {
                require_role(Role::Submit)?;
                let upload_id = str_field("upload_id")?;
                let session_id = {
                    let now = Instant::now();
                    let mut owners = self.remote_upload_owners.lock().unwrap_or_else(|e| e.into_inner());
                    owners.retain(|_, o| now.saturating_duration_since(o.created_at) < REMOTE_UPLOAD_TTL);
                    match owners.get(&upload_id) {
                        Some(o) if o.device_id == ctx.device_id => o.session_id.clone(),
                        _ => {
                            return Err(NetError::PermissionDenied(format!(
                                "device {:?} does not own upload {upload_id:?}",
                                ctx.device_id
                            )));
                        }
                    }
                };
                require_session_access(&session_id)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.attachment.upload_finish" => {
                require_role(Role::Submit)?;
                let upload_id = str_field("upload_id")?;
                let session_id = {
                    let now = Instant::now();
                    let mut owners = self.remote_upload_owners.lock().unwrap_or_else(|e| e.into_inner());
                    owners.retain(|_, o| now.saturating_duration_since(o.created_at) < REMOTE_UPLOAD_TTL);
                    match owners.get(&upload_id) {
                        Some(o) if o.device_id == ctx.device_id => o.session_id.clone(),
                        _ => {
                            return Err(NetError::PermissionDenied(format!(
                                "device {:?} does not own upload {upload_id:?}",
                                ctx.device_id
                            )));
                        }
                    }
                };
                require_session_access(&session_id)?;
                let res = self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net);
                let mut owners = self.remote_upload_owners.lock().unwrap_or_else(|e| e.into_inner());
                owners.remove(&upload_id);
                res
            }
            "v2.attachment.delete" => {
                require_role(Role::Submit)?;
                let att_id = str_field("attachment_id")?;
                let att = get_attachment(&self.store, &att_id).map_err(map_m1_to_net)?;
                require_session_access(&att.session_id)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.attachment.bind_turn" | "v2.attachment.unbind_turn" => {
                require_role(Role::Submit)?;
                let sid = str_field("session_id")?;
                require_session_access(&sid)?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.git.worktree.create"
            | "v2.git.checkout"
            | "v2.git.commit"
            | "v2.github.pr.checkout" => {
                require_role(Role::Submit)?;
                let pid = str_field("project_id")?;
                let sid = opt_str_field("session_id");
                require_mutating_git_session_scope(&pid, sid.as_deref())?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.git.worktree.bind_session" => {
                require_role(Role::Submit)?;
                let sid = str_field("session_id")?;
                require_session_access(&sid)?;
                if let Access::Only(_) = &ctx.session_access {
                    let sess = self.store.get_session(&sid).map_err(map_m1_to_net)?;
                    let project = self.store.get_project(&sess.project_id).map_err(map_m1_to_net)?;
                    let main_dir = PathBuf::from(&project.repo_path);
                    let main_canon = canonical_path(&main_dir).unwrap_or_else(|_| main_dir.clone());
                    let requested_wt = opt_str_field("worktree_path");
                    match requested_wt {
                        None => {
                            ensure_work_dir_isolated_for_only(&project, &main_dir, false)?;
                        }
                        Some(raw_path) => {
                            let target_path = PathBuf::from(&raw_path);
                            let target_canon =
                                canonical_path(&target_path).unwrap_or_else(|_| target_path.clone());
                            if target_canon == main_canon {
                                ensure_work_dir_isolated_for_only(&project, &main_dir, false)?;
                            } else {
                                ensure_work_dir_isolated_for_only(&project, &target_path, true)?;
                            }
                        }
                    }
                }
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }

            // ---------------------------------------------- Privileged Git/GitHub mutations (Role::Approve or Role::Manage)
            "v2.git.worktree.remove" => {
                require_approve_or_manage()?;
                let pid = str_field("project_id")?;
                require_project_access(&pid, None)?;
                if let Access::Only(_) = &ctx.session_access {
                    let project = self.store.get_project(&pid).map_err(map_m1_to_net)?;
                    let target_path = str_field("worktree_path")?;
                    ensure_work_dir_isolated_for_only(&project, Path::new(&target_path), true)?;
                }
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.git.push" | "v2.git.pull" | "v2.github.pr.create" => {
                require_approve_or_manage()?;
                let pid = str_field("project_id")?;
                let sid = opt_str_field("session_id");
                require_mutating_git_session_scope(&pid, sid.as_deref())?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }
            "v2.github.pr.merge" => {
                require_approve_or_manage()?;
                if !matches!(ctx.session_access, Access::All) {
                    return Err(NetError::PermissionDenied(
                        "v2.github.pr.merge requires Access::All".into(),
                    ));
                }
                let pid = str_field("project_id")?;
                let sid = opt_str_field("session_id");
                require_project_access(&pid, sid.as_deref())?;
                self.call_blocking(&internal_user, 0, method, params).map_err(map_m1_to_net)
            }

            // ---------------------------------------------- Everything else strictly denied
            _ => Err(NetError::PermissionDenied(format!(
                "workbench RPC method {method:?} is not allowed over remote mTLS"
            ))),
        }
    }

    fn call_blocking(
        &self,
        session: &AuthenticatedSession,
        conn_id: u64,
        method: &str,
        params: &str,
    ) -> Result<Value, M1Error> {
        match method {
            // ---------------------------------------------------------- Projects
            "v2.project.list" => {
                let a: ListProjectsArgs = parse_args(params)?;
                if a.paged || a.after.is_some() {
                    let (projects, next) =
                        self.store.projects_page(a.include_archived, a.after.as_deref(), LIST_BYTES)?;
                    return Ok(json!({ "projects": projects, "next_after": next }));
                }
                let projects = self.store.list_projects(a.include_archived)?;
                Ok(json!({ "projects": projects }))
            }
            "v2.project.add" => {
                let a: AddProjectArgs = parse_args(params)?;
                let project = self.store.add_project(NewProjectInput {
                    name: a.name,
                    repo_path: PathBuf::from(&a.repo_path),
                    sensitivity: a.sensitivity.unwrap_or(WorkspaceSensitivity::Standard),
                    subscription_mode: a.subscription_mode,
                    default_harness: a.default_harness,
                    default_model: a.default_model,
                    default_effort: a.default_effort,
                })?;
                // The latest are enough to go on. One that was archived may have very many.
                let mut sessions = self.store.list_sessions(Some(&project.project_id), false)?;
                sessions.truncate(100);
                self.events
                    .emit("project.changed", json!({ "action": "added", "project_id": project.project_id }));
                Ok(json!({ "project": project, "sessions": sessions }))
            }
            "v2.project.update" => {
                let a: UpdateProjectArgs = parse_args(params)?;
                // #13: Hold project pre-lock (`project_lock -> team_lock -> repo_lock`) across
                // policy update write AND team freeze so `approve_integration` can NEVER interleave
                // between its final policy check and `git update-ref --stdin`!
                let proj_lock = self.teams.as_ref().map(|t| t.project_lock(&a.project_id));
                let _proj_guard = proj_lock.as_ref().map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));

                let before_proj = self.store.get_project(&a.project_id)?;
                let before = before_proj.policy_version;
                let policy_would_change = a.sensitivity.is_some_and(|s| s != before_proj.sensitivity)
                    || a.subscription_mode.is_some_and(|m| m != before_proj.subscription_mode)
                    || a.archived.is_some_and(|ar| ar != before_proj.archived);
                // #11: Refuse policy changes while ANY team under this project holds an unresolved
                // `pending_merge` (including dirty-tree frozen state) so reconciliation can NEVER
                // deadlock on a policy_version mismatch!
                if policy_would_change && let Some(teams) = &self.teams {
                    teams.ensure_no_pending_publish_for_policy_change(&a.project_id)?;
                }

                let patch = UpdateProjectInput {
                    name: a.name,
                    sensitivity: a.sensitivity,
                    subscription_mode: a.subscription_mode,
                    default_harness: a.default_harness,
                    default_model: a.default_model,
                    default_effort: a.default_effort,
                    sort_order: a.sort_order,
                    collapsed: a.collapsed,
                    archived: a.archived,
                    expected_version: a.expected_version,
                };
                // What still runs with a subscription is cut before the project is called
                // sensitive, and nothing new gets one in between. If it does not end, the
                // project stays what it is.
                let restricts =
                    self.store.would_become_strict(&a.project_id, &patch)? || a.archived == Some(true);
                let closed = match &self.egress {
                    Some(e) if restricts => Some(e.close_project(&a.project_id)?),
                    _ => None,
                };
                let change = || {
                    let project = self.store.update_project(&a.project_id, patch)?;
                    drop(closed);
                    Ok(project)
                };
                let (project, cancelled) = match &self.turns {
                    Some(t) => t.change_project(&a.project_id, change)?,
                    None => (change()?, 0),
                };
                if before != project.policy_version {
                    if let Some(teams) = &self.teams {
                        teams.on_project_policy_changed(
                            &project.project_id,
                            project.policy_version,
                            project.is_strict(),
                        );
                    }
                    self.events.emit("approval.changed", json!({ "project_id": project.project_id }));
                }
                self.events.emit(
                    "project.changed",
                    json!({ "action": "updated", "project_id": project.project_id }),
                );
                Ok(json!({ "project": project, "cancelled_messages": cancelled }))
            }
            "v2.project.remove" => {
                let a: ProjectIdArgs = parse_args(params)?;
                // #14: Hold project pre-lock and REFUSE deleting a project while any team holds an
                // unreconciled `pending_merge` publish intent so restart reconciliation never loses repo binding!
                let proj_lock = self.teams.as_ref().map(|t| t.project_lock(&a.project_id));
                let _proj_guard = proj_lock.as_ref().map(|l| l.lock().unwrap_or_else(|e| e.into_inner()));
                let project = self.store.get_project(&a.project_id)?;
                if let Some(teams) = &self.teams {
                    teams.on_project_removed(&a.project_id)?;
                }
                let sessions = self.store.list_sessions(Some(&a.project_id), true)?;
                // Both stay closed until the project is gone.
                let _stopped = self.turns.as_ref().map(|t| t.close_sessions(&sessions)).transpose()?;
                let _cut = self.egress.as_ref().map(|e| e.close_project(&a.project_id)).transpose()?;
                self.pty.kill_project(&a.project_id);
                let att_shas = sha256s_for_project(&self.store, &a.project_id).unwrap_or_default();
                let removed = self.store.remove_project(&a.project_id)?;
                if removed {
                    self.attachments.cleanup_blobs_if_unreferenced(&self.store, &att_shas);
                }
                if let Some(m1) = &self.m1 {
                    m1.forget_project(std::path::Path::new(&project.repo_path))?;
                }
                if removed {
                    self.events
                        .emit("project.changed", json!({ "action": "removed", "project_id": a.project_id }));
                }
                Ok(json!({ "project_id": a.project_id, "removed": removed }))
            }
            "v2.project.git_status" => {
                let a: ProjectGitStatusArgs = parse_args(params)?;
                let project = self.store.get_project(&a.project_id)?;
                let work_dir = self.resolve_session_work_dir(&project, a.session_id.as_deref())?;
                let snap = inspect_git_snapshot(&work_dir);
                Ok(json!({
                    "project_id": project.project_id,
                    "work_dir": work_dir.display().to_string(),
                    "git": snap,
                }))
            }
            // The scope under which notes about a project are stored.
            "v2.project.memory_scope" => {
                let a: ProjectIdArgs = parse_args(params)?;
                let project = self.store.get_project(&a.project_id)?;
                let scope =
                    memory_project_id(&project, self.client.workspace(), self.workspace_dir.as_deref());
                Ok(json!({ "project_id": project.project_id, "memory_project_id": scope }))
            }

            // ---------------------------------------------------------- Sessions
            "v2.session.list" => {
                let a: ListSessionsArgs = parse_args(params)?;
                if a.session_ids.as_ref().is_some_and(|ids| ids.len() > 500) {
                    return Err(M1Error::new(
                        ErrorCode::InvalidArgument,
                        "session_ids has more than 500 IDs",
                    ));
                }
                if a.paged || a.after.is_some() || a.session_ids.is_some() {
                    let (sessions, next) = self.store.sessions_page(
                        a.project_id.as_deref(),
                        a.include_archived,
                        a.session_ids.as_deref(),
                        a.after.as_deref(),
                        LIST_BYTES,
                    )?;
                    return Ok(json!({ "sessions": sessions, "next_after": next }));
                }
                let sessions = self.store.list_sessions(a.project_id.as_deref(), a.include_archived)?;
                Ok(json!({ "sessions": sessions }))
            }
            "v2.session.create" => {
                let a: CreateSessionArgs = parse_args(params)?;
                // Defaults of the project are checked when a message is sent. What is named here
                // is a choice, and has to be possible.
                if a.harness.is_some() || a.model.is_some() || a.effort.is_some() {
                    let project = self.store.get_project(&a.project_id)?;
                    let harness = a.harness.clone().unwrap_or_else(|| project.default_harness.clone());
                    let model = a.model.clone().or_else(|| {
                        if harness == project.default_harness {
                            project.default_model.clone()
                        } else {
                            default_model_for_harness(&harness)
                        }
                    });
                    let effort = a.effort.as_deref().or(project.default_effort.as_deref());
                    self.check_runtime(&project, &harness, model.as_deref(), effort)?;
                }
                let sess = self.store.create_session(NewSessionInput {
                    session_id: a.session_id,
                    project_id: a.project_id,
                    title: a.title,
                    harness: a.harness,
                    model: a.model,
                    effort: a.effort,
                    branch_name: a.branch_name,
                    imported_from: a.imported_from,
                    external_session_id: a.external_session_id,
                })?;
                self.events.emit(
                    "session.changed",
                    json!({
                        "action": "created",
                        "project_id": sess.project_id,
                        "session_id": sess.session_id,
                    }),
                );
                Ok(json!({ "session": sess }))
            }
            "v2.session.update" => {
                let a: UpdateSessionArgs = parse_args(params)?;
                let moved = a.worktree_path != PatchField::Missing;
                let sess = self.store.update_session(
                    &a.session_id,
                    UpdateSessionInput {
                        title: a.title,
                        status: a.status,
                        branch_name: a.branch_name,
                        worktree_path: a.worktree_path,
                        archived: a.archived,
                        expected_version: a.expected_version,
                        touch_turn: a.touch_turn,
                    },
                )?;
                if moved {
                    self.renew_handoffs(session, Some(&sess.session_id))?;
                    // A question about work in the directory before is asked again.
                    self.events.emit("approval.changed", json!({ "session_id": sess.session_id }));
                    if let Some(t) = &self.turns {
                        t.pump(&sess.session_id);
                    }
                }
                self.events.emit(
                    "session.changed",
                    json!({
                        "action": "updated",
                        "project_id": sess.project_id,
                        "session_id": sess.session_id,
                    }),
                );
                Ok(json!({ "session": sess }))
            }
            "v2.session.delete" => {
                let a: SessionIdArgs = parse_args(params)?;
                let existing = self.store.find_session(&a.session_id)?;
                let _stopped = match (&self.turns, &existing) {
                    (Some(t), Some(s)) => Some(t.close_sessions(std::slice::from_ref(s))?),
                    _ => None,
                };
                let att_shas = sha256s_for_session(&self.store, &a.session_id).unwrap_or_default();
                let deleted = self.store.delete_session(&a.session_id)?;
                if deleted {
                    self.attachments.cleanup_blobs_if_unreferenced(&self.store, &att_shas);
                    self.events.emit(
                        "session.changed",
                        json!({
                            "action": "deleted",
                            "project_id": existing.map(|s| s.project_id),
                            "session_id": a.session_id,
                        }),
                    );
                }
                Ok(json!({ "session_id": a.session_id, "deleted": deleted }))
            }
            "v2.session.switch_runtime" => {
                let a: SwitchRuntimeArgs = parse_args(params)?;
                let (updated, switch_rec, handoff_opt) = self.switch_runtime(session, &a)?;
                self.events.emit(
                    "session.runtime_switched",
                    json!({
                        "session_id": updated.session_id,
                        "project_id": updated.project_id,
                        "switch": switch_rec,
                    }),
                );
                Ok(json!({
                    "session": updated,
                    "switch": switch_rec,
                    "handoff": handoff_opt,
                }))
            }
            "v2.session.switches" => {
                let a: SessionSwitchesArgs = parse_args(params)?;
                let limit = a.limit.unwrap_or(50).clamp(1, 199);
                let mut switches = self.store.list_session_switches(&a.session_id, a.before_id, limit + 1)?;
                let has_more = switches.len() > limit;
                switches.drain(..switches.len().saturating_sub(limit));
                Ok(json!({ "switches": switches, "has_more": has_more }))
            }
            "v2.handoff.get" => {
                let a: HandoffIdArgs = parse_args(params)?;
                let packet = self.store.get_handoff_packet(&a.handoff_id)?;
                let state = self.store.handoff_state(&a.handoff_id)?;
                Ok(json!({ "handoff": packet, "state": state }))
            }

            // ---------------------------------------------------------- Turns
            "v2.turn.list" => {
                let a: ListTurnsArgs = parse_args(params)?;
                let limit = a.limit.unwrap_or(50).clamp(1, 200);
                let mut turns = self.store.list_turns(&a.session_id, a.before_ord, limit + 1)?;
                let has_more = turns.len() > limit;
                turns.drain(..turns.len().saturating_sub(limit));
                Ok(json!({
                    "session_id": a.session_id,
                    "turns": turns,
                    "has_more": has_more,
                    "runs_locally": self.runs_locally(&a.session_id)?,
                    "handoff_pending": self.store.has_pending_handoff(&a.session_id)?,
                }))
            }
            "v2.turn.cancel" => {
                let a: TurnIdArgs = parse_args(params)?;
                let cancelled =
                    self.turns.as_ref().map_or(Ok(false), |t| t.cancel_and_continue(&a.turn_id))?;
                Ok(json!({ "turn_id": a.turn_id, "cancelled": cancelled }))
            }

            // ---------------------------------------------------------- Approvals
            "v2.approval.list" => {
                let a: ListApprovalsArgs = parse_args(params)?;
                let approvals = self.store.list_approvals(a.project_id.as_deref(), a.pending_only)?;
                Ok(json!({ "approvals": approvals }))
            }
            // One approval with all of the text it is about.
            "v2.approval.get" => {
                let a: ApprovalIdArgs = parse_args(params)?;
                let (approval, body) = self.store.approval_body(&a.approval_id)?;
                Ok(json!({ "approval": approval, "body": body }))
            }
            // Only a person at this computer gets here: `call` has checked for a user session.
            "v2.approval.decide" => {
                let d: ApprovalDecision = parse_args(params)?;
                let engine = self.engine(method)?;
                let turns =
                    self.turns.as_ref().ok_or_else(|| M1Error::new(ErrorCode::Internal, "no engine"))?;

                // Round-9 #1: Cross-check M1 graph owner, TeamStore registration, and approval
                // execution binding BEFORE mutating `v2_approvals` or touching M1! Any mismatched
                // team approval (including tampered `team_id = NULL`, wrong `team_id`, or wrong
                // `team_execution_id`) is hard-rejected BEFORE `decide_approval` and can NEVER fall
                // through into ordinary non-team `start_graph`/`discard_node`!
                let (existing_approval, _) = self.store.approval_body(&d.approval_id)?;
                let graph_team_owned = if let Some(gid) = existing_approval.graph_id.as_deref() {
                    let m1_team = match engine.get_graph(gid) {
                        Ok(g) => g.owner.as_ref().and_then(|o| o.team_id.as_deref()).is_some(),
                        Err(e) if e.code() == ErrorCode::NotFound => false,
                        Err(e) => return Err(e),
                    };
                    let store_team = match &self.teams {
                        Some(t) => t.is_team_graph(gid)?,
                        None => false,
                    };
                    m1_team || store_team
                } else {
                    false
                };
                let is_team_related = existing_approval.team_id.is_some()
                    || existing_approval.team_execution_id.is_some()
                    || graph_team_owned;
                if is_team_related {
                    let teams = self.teams.as_ref().ok_or_else(|| {
                        M1Error::new(
                            ErrorCode::PolicyDenied,
                            "ERR_APPROVAL_BINDING_MISMATCH: team orchestrator unavailable for team approval",
                        )
                    })?;
                    teams.validate_team_approval_before_decide(&d.approval_id)?;
                }

                // #2 & #4: Pre-decision validation/staleness errors return `Err` without touching
                // any team; team-originated approvals hand off coordinated graph launch to
                // `TeamOrchestrator::on_approval_decided` so unbound `intent` graphs NEVER start early!
                match turns.decide_detailed(&d)? {
                    DecideOutcome::Decided(approval) => {
                        if (is_team_related || approval.team_id.is_some())
                            && let Some(teams) = &self.teams
                        {
                            teams.on_approval_decided(&approval, d.approve)?;
                        }
                        Ok(json!({ "approval": approval }))
                    }
                    DecideOutcome::StartFailed { approval, error } => {
                        if let Some(teams) = &self.teams {
                            teams.on_approval_start_failed(&approval, &error.to_string());
                        }
                        Err(error)
                    }
                }
            }

            // ---------------------------------------------------------- Work in a project
            "v2.terminal.exec" => {
                let a: TerminalExecArgs = parse_args(params)?;
                let engine = self.engine(method)?;
                let dir = self.project_dir(&a.project_id, a.session_id.as_deref())?;
                let out = engine.run_project_terminal(&dir, &a.command)?;
                let mut val = serde_json::to_value(out)?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("work_dir".into(), json!(dir.display().to_string()));
                }
                Ok(val)
            }
            "v2.worker.create" => {
                let a: CreateWorkerArgs = parse_args(params)?;
                let engine = self.engine(method)?;
                let project = self.open_project(&a.project_id)?;
                // Without a model nobody could say what runs, nor approve or pay for it.
                let (agent, target) = self.catalog.check_for_project(
                    &self.store,
                    &self.providers,
                    self.egress.as_deref(),
                    &project,
                    &a.harness,
                    a.model.as_deref(),
                    a.effort.as_deref(),
                )?;
                let dir = std::path::Path::new(&project.repo_path);
                let project = self.store.project_for(&project.project_id, dir)?;
                let graph = engine.create_project_task(
                    agent,
                    dir,
                    NewTask {
                        title: a.title,
                        prompt: a.prompt,
                        allowed_paths: a.allowed_paths,
                        model: Some(target.model),
                        effort: target.effort,
                        buddy_id: a.buddy_id,
                        target_branch: a.target_branch,
                        verify_cmd: a.verify_cmd,
                        combo_test_cmd: a.combo_test_cmd,
                        owner: Some(owner_of(&project)),
                        attachments: Vec::new(),
                    },
                )?;
                let mut detail = engine.detail_of(&graph)?;
                if project.is_strict() {
                    let budget = a.budget_usd.unwrap_or(DEFAULT_TASK_BUDGET_USD);
                    let asked = self.ask_for(&project, &graph, budget);
                    if asked.is_err() {
                        // Nobody could ever approve it.
                        engine.discard_node(&graph.id, "worker-1")?;
                    }
                    detail["approval"] = serde_json::to_value(asked?)?;
                }
                Ok(detail)
            }

            // ---------------------------------------------------------- Providers & Quota
            "v2.provider.status_all" => {
                let a: ProviderStatusArgs = parse_args(params)?;
                let providers = if a.refresh {
                    self.providers.probe_all(a.include_quota)
                } else {
                    self.providers.cached_or_probe_all()
                };
                Ok(json!({ "providers": providers }))
            }
            "v2.provider.login_start" => {
                let a: ProviderLoginArgs = parse_args(params)?;
                let status = self.providers.start_login(&a.provider, a.device_auth)?;
                Ok(json!({ "provider": status }))
            }
            "v2.provider.login_cancel" => {
                let a: LoginCancelArgs = parse_args(params)?;
                let (cancelled, status) =
                    self.providers.cancel_login(&a.provider, a.attempt_id.as_deref())?;
                Ok(json!({ "provider": status, "cancelled": cancelled }))
            }
            // For the desktop's main process, which opens the page. Not passed on to its windows.
            "v2.provider.login_page" => {
                let a: LoginPageArgs = parse_args(params)?;
                Ok(serde_json::to_value(self.providers.login_page(&a.provider, &a.attempt_id)?)?)
            }
            "v2.provider.logout" => {
                let a: ProviderIdArgs = parse_args(params)?;
                let status = self.providers.logout(&a.provider)?;
                Ok(json!({ "provider": status }))
            }
            "v2.provider.refresh_quota" => {
                let a: ProviderRefreshQuotaArgs = parse_args(params)?;
                let providers = self.providers.refresh_quota(a.provider.as_deref())?;
                Ok(json!({ "providers": providers }))
            }

            // ---------------------------------------------------------- Catalog & Aliases
            "v2.catalog.list" => {
                let _: Nothing = parse_args(params)?;
                let catalog = self.catalog.build_catalog(&self.store, &self.providers, false)?;
                Ok(serde_json::to_value(catalog)?)
            }
            "v2.catalog.refresh" => {
                let _: Nothing = parse_args(params)?;
                let catalog = self.catalog.build_catalog(&self.store, &self.providers, true)?;
                self.events.emit("catalog.updated", json!({ "model_count": catalog.models.len() }));
                Ok(serde_json::to_value(catalog)?)
            }
            "v2.aliases.list" => {
                let _: Nothing = parse_args(params)?;
                Ok(json!({ "aliases": self.store.list_aliases()? }))
            }
            "v2.aliases.set" => {
                let a: SetAliasArgs = parse_args(params)?;
                let alias = self.store.set_alias(
                    &a.alias,
                    &a.harness,
                    &a.model_id,
                    a.effort.as_deref(),
                    a.description.as_deref(),
                )?;
                self.events.emit("aliases.changed", json!({ "alias": alias.alias }));
                Ok(json!({ "alias": alias }))
            }
            "v2.aliases.delete" => {
                let a: AliasNameArgs = parse_args(params)?;
                let deleted = self.store.delete_alias(&a.alias)?;
                if deleted {
                    self.events.emit("aliases.changed", json!({ "alias": a.alias, "deleted": true }));
                }
                Ok(json!({ "alias": a.alias, "deleted": deleted }))
            }
            "v2.aliases.resolve" => {
                let a: ResolveAliasArgs = parse_args(params)?;
                let resolved = self.catalog.resolve_alias(&self.store, &self.providers, &a.query)?;
                Ok(serde_json::to_value(resolved)?)
            }

            // ---------------------------------------------------------- Presence
            "v2.presence.status" => {
                let _: Nothing = parse_args(params)?;
                Ok(serde_json::to_value(self.presence.status())?)
            }
            "v2.presence.update" => {
                let a: PresenceUpdateArgs = parse_args(params)?;
                let snap = self.presence.update(
                    conn_id,
                    PresenceReport {
                        online: a.online,
                        screen_locked: a.screen_locked,
                        window_focused: a.window_focused,
                        renew: a.renew,
                    },
                );
                Ok(serde_json::to_value(snap)?)
            }

            // ---------------------------------------------------------- Local Interactive PTY
            "v2.pty.spawn" => {
                // ADR-002 G3: local trusted-user boundary only.
                self.role_mode.check_local_home(method)?;
                let a: PtySpawnArgs = parse_args(params)?;
                let cwd = if let Some(ref pid) = a.project_id {
                    self.project_dir(pid, None)?
                } else if let Some(ref ws) = self.workspace_dir {
                    ws.clone()
                } else {
                    return Err(M1Error::new(
                        ErrorCode::WorkspaceNotConfigured,
                        "no project_id or workspace_dir available for local PTY",
                    ));
                };
                let info = self.pty.spawn(a.project_id, &cwd, a.cols.unwrap_or(100), a.rows.unwrap_or(28))?;
                Ok(json!({ "pty": info }))
            }
            "v2.pty.write" => {
                self.role_mode.check_local_home(method)?;
                let a: PtyWriteArgs = parse_args(params)?;
                let written = self.pty.write(&a.pty_id, a.project_id.as_deref(), &a.data_b64)?;
                Ok(json!({ "pty_id": a.pty_id, "written": written }))
            }
            "v2.pty.resize" => {
                self.role_mode.check_local_home(method)?;
                let a: PtyResizeArgs = parse_args(params)?;
                let info = self.pty.resize(&a.pty_id, a.project_id.as_deref(), a.cols, a.rows)?;
                Ok(json!({ "pty": info }))
            }
            "v2.pty.kill" => {
                self.role_mode.check_local_home(method)?;
                let a: PtyIdArgs = parse_args(params)?;
                let killed = self.pty.kill(&a.pty_id, a.project_id.as_deref())?;
                Ok(json!({ "pty_id": a.pty_id, "killed": killed }))
            }
            // A window that comes back to a terminal gets what was printed meanwhile.
            "v2.pty.attach" => {
                self.role_mode.check_local_home(method)?;
                let a: PtyIdArgs = parse_args(params)?;
                Ok(serde_json::to_value(self.pty.attach(&a.pty_id, a.project_id.as_deref())?)?)
            }
            "v2.pty.list" => {
                self.role_mode.check_local_home(method)?;
                let _: Nothing = parse_args(params)?;
                Ok(json!({ "ptys": self.pty.list() }))
            }

            // ---------------------------------------------------------- Import
            // On a copy of another Home there is no workbench to import to, and the histories of
            // this computer are none of its business. Refused before anything is looked at.
            m if m.starts_with("v2.import.") => {
                self.role_mode.check_local_home(m)?;
                let mut grown = vec![];
                let done = import_rpc::call(
                    &self.store,
                    &self.events,
                    &HostEnv::from_process(),
                    m,
                    params,
                    &mut grown,
                );
                // Also after a failure: what was written before it counts.
                for id in &grown {
                    // A question about the conversation as it was is asked again.
                    self.events.emit("approval.changed", json!({ "session_id": id }));
                    if let Some(t) = &self.turns {
                        t.pump(id);
                    }
                }
                done
            }

            // ---------------------------------------------------------- Git Worktrees & GitHub
            m if m.starts_with("v2.git.") || m.starts_with("v2.github.") => {
                let on_moved = |sid: &str| {
                    self.renew_handoffs(session, Some(sid))?;
                    self.events.emit("approval.changed", json!({ "session_id": sid }));
                    if let Some(t) = &self.turns {
                        t.pump(sid);
                    }
                    Ok(())
                };
                let ctx = git_github::GitGithubCtx {
                    store: &self.store,
                    events: &self.events,
                    chat_worktree_root: &self.chat_worktree_root,
                    role_mode: self.role_mode,
                    on_session_worktree_moved: &on_moved,
                };
                git_github::call(&ctx, m, params)
            }

            // ---------------------------------------------------------- Multi-Agent Teams
            "v2.team.templates.list" => {
                let a: TeamTemplatesListArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                Ok(json!({ "templates": orch.list_templates(a.project_id.as_deref())? }))
            }
            "v2.team.templates.save" => {
                let a: TeamTemplateSaveArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                let tpl = orch.save_template(SaveTemplateRequest {
                    template_id: a.template_id,
                    project_id: a.project_id,
                    name: a.name,
                    description: a.description.unwrap_or_default(),
                    role_bindings: a.role_bindings,
                    loop_policy: a.loop_policy,
                    max_review_rounds: a.max_review_rounds,
                })?;
                Ok(json!({ "template": tpl }))
            }
            "v2.team.templates.delete" => {
                let a: TeamTemplateDeleteArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                let deleted = orch.delete_template(&a.template_id, &a.project_id)?;
                Ok(json!({ "template_id": a.template_id, "deleted": deleted }))
            }
            "v2.team.plan.parse" => {
                let a: PlanParseInput = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                Ok(serde_json::to_value(orch.parse_plan(&a)?)?)
            }
            "v2.team.create" => {
                let a: CreateTeamInput = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                orch.create_team(a)
            }
            "v2.team.get" => {
                let a: TeamIdArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                orch.get_team(&a.team_id)
            }
            "v2.team.list" => {
                let a: TeamListArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                let offset = a.offset.unwrap_or(0);
                let limit = a.limit.unwrap_or(50);
                let page = orch.list_teams_page(
                    a.project_id.as_deref(),
                    a.session_id.as_deref(),
                    a.statuses.as_deref(),
                    a.cursor.as_ref(),
                    offset,
                    limit,
                )?;
                Ok(serde_json::to_value(page)?)
            }
            "v2.team.worker.messages" => {
                let a: TeamWorkerMessagesArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                let messages = orch.list_worker_messages(&a.worker_id, a.after_id, a.limit.unwrap_or(200))?;
                Ok(json!({ "worker_id": a.worker_id, "messages": messages }))
            }
            "v2.team.worker.steer" => {
                let a: TeamWorkerSteerArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                orch.steer_worker(&a.worker_id, &a.message)
            }
            "v2.team.worker.pause" => {
                let a: TeamWorkerPauseArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                let worker = orch.pause_worker(&a.worker_id, a.resume)?;
                Ok(json!({ "worker": worker }))
            }
            "v2.team.worker.discard" => {
                let a: TeamWorkerDiscardArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                orch.discard_worker(&a.worker_id, a.reason.as_deref())
            }
            "v2.team.user_decision" => {
                let a: TeamUserDecisionArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                let team =
                    orch.user_decision(&a.team_id, a.decision, a.feature_id.as_deref(), a.note.as_deref())?;
                Ok(json!({ "team": team }))
            }
            "v2.team.integration.diff" => {
                let a: TeamIntegrationDiffArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                orch.get_integration_diff(
                    &a.team_id,
                    &a.candidate_sha,
                    a.offset.unwrap_or(0),
                    a.limit.unwrap_or(64 * 1024),
                )
            }
            "v2.team.approve_integration" => {
                let a: TeamApproveIntegrationArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                orch.approve_integration(
                    &a.team_id,
                    &a.candidate_sha,
                    &a.expected_target_sha,
                    &a.test_digest,
                    a.policy_version,
                )
            }
            "v2.team.cancel" => {
                let a: TeamCancelArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                let team = orch.cancel_team(&a.team_id, a.reason.as_deref())?;
                Ok(json!({ "team": team }))
            }
            "v2.team.resume" => {
                let a: TeamResumeArgs = parse_args(params)?;
                let orch = self.team_orchestrator(method)?;
                orch.resume_team(&a.team_id, a.role_bindings, a.pending_input_action)
            }

            // ---------------------------------------------------------- File & Picture Attachments
            "v2.attachment.upload" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentUploadArgs = parse_args(params)?;
                let att = self.attachments.upload_direct(
                    &self.store,
                    &a.session_id,
                    &a.filename,
                    a.mime_type.as_deref(),
                    &a.data_b64,
                )?;
                self.events.emit(
                    "attachment.changed",
                    json!({
                        "action": "uploaded",
                        "session_id": att.session_id,
                        "attachment_id": att.attachment_id,
                    }),
                );
                Ok(json!({ "attachment": att }))
            }
            "v2.attachment.upload_begin" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentUploadBeginArgs = parse_args(params)?;
                let res = self.attachments.upload_begin(
                    &self.store,
                    &a.session_id,
                    &a.filename,
                    a.mime_type.as_deref(),
                    a.total_bytes,
                )?;
                Ok(serde_json::to_value(res)?)
            }
            "v2.attachment.upload_chunk" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentUploadChunkArgs = parse_args(params)?;
                let res = self.attachments.upload_chunk(&a.upload_id, a.offset, &a.data_b64)?;
                Ok(serde_json::to_value(res)?)
            }
            "v2.attachment.upload_finish" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentUploadFinishArgs = parse_args(params)?;
                let att = self.attachments.upload_finish(
                    &self.store,
                    &a.upload_id,
                    a.expected_sha256.as_deref(),
                )?;
                self.events.emit(
                    "attachment.changed",
                    json!({
                        "action": "uploaded",
                        "session_id": att.session_id,
                        "attachment_id": att.attachment_id,
                    }),
                );
                Ok(json!({ "attachment": att }))
            }
            "v2.attachment.list" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentListArgs = parse_args(params)?;
                let items =
                    list_attachments(&self.store, &a.session_id, a.turn_id.as_deref(), a.staged_only)?;
                Ok(json!({ "attachments": items }))
            }
            "v2.attachment.read" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentReadArgs = parse_args(params)?;
                let chunk =
                    self.attachments.read_chunk(&self.store, &a.attachment_id, a.offset, a.limit)?;
                Ok(serde_json::to_value(chunk)?)
            }
            "v2.attachment.delete" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentIdArgs = parse_args(params)?;
                let deleted = self.attachments.delete_staged(&self.store, &a.attachment_id)?;
                self.events.emit(
                    "attachment.changed",
                    json!({
                        "action": "deleted",
                        "session_id": deleted.session_id,
                        "attachment_id": deleted.attachment_id,
                    }),
                );
                Ok(json!({ "attachment_id": deleted.attachment_id, "deleted": true }))
            }
            "v2.attachment.bind_turn" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentBindTurnArgs = parse_args(params)?;
                let bound =
                    bind_turn_attachments(&self.store, &a.session_id, &a.turn_id, &a.attachment_ids)?;
                self.events.emit(
                    "attachment.changed",
                    json!({
                        "action": "bound",
                        "session_id": a.session_id,
                        "turn_id": a.turn_id,
                        "count": bound.len(),
                    }),
                );
                Ok(json!({ "attachments": bound }))
            }
            "v2.attachment.unbind_turn" => {
                self.role_mode.check_local_home(method)?;
                let a: AttachmentUnbindTurnArgs = parse_args(params)?;
                let count = unbind_unsubmitted_turn_attachments(&self.store, &a.session_id, &a.turn_id)?;
                if count > 0 {
                    self.events.emit(
                        "attachment.changed",
                        json!({
                            "action": "unbound",
                            "session_id": a.session_id,
                            "turn_id": a.turn_id,
                            "count": count,
                        }),
                    );
                }
                Ok(json!({ "unbound": count }))
            }

            other => Err(M1Error::new(ErrorCode::NotFound, format!("unknown v2 method {other:?}"))),
        }
    }
}

fn map_m1_to_net(e: M1Error) -> NetError {
    match e.code() {
        ErrorCode::NotFound => NetError::NotFound(e.to_string()),
        ErrorCode::PolicyDenied
        | ErrorCode::MemoryUnauthorized
        | ErrorCode::PathDenied
        | ErrorCode::UserSessionRequired => NetError::PermissionDenied(e.to_string()),
        ErrorCode::VersionConflict => NetError::VersionConflict { current_rev: 0, message: e.to_string() },
        ErrorCode::InvalidArgument
        | ErrorCode::WorkspaceNotConfigured
        | ErrorCode::BudgetExceeded
        | ErrorCode::ProcessTimeout => NetError::Invalid(e.to_string()),
        ErrorCode::Storage | ErrorCode::Io | ErrorCode::Internal => NetError::Storage(e.to_string()),
        _ => NetError::Invalid(e.to_string()),
    }
}

fn owner_of(project: &ProjectRecord) -> GraphOwner {
    GraphOwner {
        project_id: project.project_id.clone(),
        policy_version: project.policy_version,
        team_id: None,
    }
}

pub(crate) fn parse_args<T: DeserializeOwned>(params: &str) -> Result<T, M1Error> {
    let text = if params.trim().is_empty() { "{}" } else { params };
    serde_json::from_str(text)
        .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, format!("parameters: {e}")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalIdArgs {
    approval_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListProjectsArgs {
    #[serde(default)]
    include_archived: bool,
    /// See [`ListSessionsArgs`].
    #[serde(default)]
    paged: bool,
    #[serde(default)]
    after: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddProjectArgs {
    repo_path: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    sensitivity: Option<WorkspaceSensitivity>,
    #[serde(default)]
    subscription_mode: Option<SubscriptionMode>,
    #[serde(default)]
    default_harness: Option<String>,
    #[serde(default)]
    default_model: Option<String>,
    #[serde(default)]
    default_effort: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateProjectArgs {
    project_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    sensitivity: Option<WorkspaceSensitivity>,
    #[serde(default)]
    subscription_mode: Option<SubscriptionMode>,
    #[serde(default)]
    default_harness: Option<String>,
    #[serde(default)]
    default_model: PatchField<String>,
    #[serde(default)]
    default_effort: PatchField<String>,
    #[serde(default)]
    expected_version: Option<u64>,
    #[serde(default)]
    sort_order: Option<i64>,
    #[serde(default)]
    collapsed: Option<bool>,
    #[serde(default)]
    archived: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectIdArgs {
    project_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectGitStatusArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListSessionsArgs {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    include_archived: bool,
    /// Only as many as fit an answer, by their IDs, which do not change: what is there all the
    /// time is on just one page, whatever happens to it meanwhile. The next page is the one
    /// `after` the `next_after` of this. Without it there is one answer, which may be too large.
    #[serde(default)]
    paged: bool,
    #[serde(default)]
    after: Option<String>,
    /// Only these, if they still exist. Always paged.
    #[serde(default)]
    session_ids: Option<Vec<String>>,
}

/// Bytes of a page of projects or sessions.
const LIST_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSessionArgs {
    project_id: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    effort: Option<String>,
    #[serde(default)]
    branch_name: Option<String>,
    #[serde(default)]
    imported_from: Option<String>,
    #[serde(default)]
    external_session_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateSessionArgs {
    session_id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    branch_name: PatchField<String>,
    #[serde(default)]
    worktree_path: PatchField<String>,
    #[serde(default)]
    archived: Option<bool>,
    #[serde(default)]
    expected_version: Option<u64>,
    #[serde(default)]
    touch_turn: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionIdArgs {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchRuntimeArgs {
    session_id: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    effort: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSwitchesArgs {
    session_id: String,
    #[serde(default)]
    before_id: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffIdArgs {
    handoff_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderStatusArgs {
    #[serde(default)]
    refresh: bool,
    #[serde(default)]
    include_quota: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderLoginArgs {
    provider: String,
    #[serde(default)]
    device_auth: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnIdArgs {
    turn_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalExecArgs {
    project_id: String,
    command: String,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWorkerArgs {
    project_id: String,
    title: String,
    prompt: String,
    allowed_paths: Vec<String>,
    harness: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    effort: Option<String>,
    #[serde(default)]
    buddy_id: Option<String>,
    #[serde(default)]
    target_branch: Option<String>,
    #[serde(default)]
    verify_cmd: Option<String>,
    #[serde(default)]
    combo_test_cmd: Option<String>,
    /// The most it may cost, for a project whose tasks need approval.
    #[serde(default)]
    budget_usd: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListTurnsArgs {
    session_id: String,
    /// Only turns before this one, by its `ord`.
    #[serde(default)]
    before_ord: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListApprovalsArgs {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    pending_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginCancelArgs {
    provider: String,
    #[serde(default)]
    attempt_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginPageArgs {
    provider: String,
    attempt_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderIdArgs {
    provider: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderRefreshQuotaArgs {
    #[serde(default)]
    provider: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAliasArgs {
    alias: String,
    harness: String,
    model_id: String,
    #[serde(default)]
    effort: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasNameArgs {
    alias: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveAliasArgs {
    query: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PresenceUpdateArgs {
    #[serde(default)]
    online: Option<bool>,
    #[serde(default)]
    screen_locked: Option<bool>,
    #[serde(default)]
    window_focused: Option<bool>,
    #[serde(default)]
    renew: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PtySpawnArgs {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PtyWriteArgs {
    pty_id: String,
    #[serde(default)]
    project_id: Option<String>,
    data_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PtyResizeArgs {
    pty_id: String,
    #[serde(default)]
    project_id: Option<String>,
    cols: u16,
    rows: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PtyIdArgs {
    pty_id: String,
    #[serde(default)]
    project_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamTemplatesListArgs {
    #[serde(default)]
    project_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamTemplateSaveArgs {
    #[serde(default)]
    template_id: Option<String>,
    project_id: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    role_bindings: std::collections::BTreeMap<String, RoleBindingInput>,
    #[serde(default)]
    loop_policy: Option<String>,
    #[serde(default)]
    max_review_rounds: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamTemplateDeleteArgs {
    template_id: String,
    project_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamIdArgs {
    team_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamListArgs {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    statuses: Option<Vec<crate::team_store::TeamRunStatus>>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    cursor: Option<crate::team_store::TeamListCursor>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamWorkerMessagesArgs {
    worker_id: String,
    #[serde(default)]
    after_id: Option<i64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamWorkerSteerArgs {
    worker_id: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamWorkerPauseArgs {
    worker_id: String,
    #[serde(default)]
    resume: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamWorkerDiscardArgs {
    worker_id: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamUserDecisionArgs {
    team_id: String,
    decision: UserDecisionKind,
    #[serde(default)]
    feature_id: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamIntegrationDiffArgs {
    team_id: String,
    candidate_sha: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamApproveIntegrationArgs {
    team_id: String,
    candidate_sha: String,
    expected_target_sha: String,
    test_digest: String,
    policy_version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamResumeArgs {
    team_id: String,
    #[serde(default)]
    role_bindings: Option<std::collections::BTreeMap<String, RoleBindingInput>>,
    #[serde(default)]
    pending_input_action: Option<PendingInputAction>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeamCancelArgs {
    team_id: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentUploadArgs {
    session_id: String,
    filename: String,
    #[serde(default)]
    mime_type: Option<String>,
    data_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentUploadBeginArgs {
    session_id: String,
    filename: String,
    #[serde(default)]
    mime_type: Option<String>,
    total_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentUploadChunkArgs {
    upload_id: String,
    offset: u64,
    data_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentUploadFinishArgs {
    upload_id: String,
    #[serde(default)]
    expected_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentListArgs {
    session_id: String,
    #[serde(default)]
    turn_id: Option<String>,
    #[serde(default)]
    staged_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentReadArgs {
    attachment_id: String,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentIdArgs {
    attachment_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentBindTurnArgs {
    session_id: String,
    turn_id: String,
    attachment_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachmentUnbindTurnArgs {
    session_id: String,
    turn_id: String,
}
