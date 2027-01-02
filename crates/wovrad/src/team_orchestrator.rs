//! Real LLM Lead orchestrator & structured Review Gate loop for Wovra Phase 6.
//!
//! Hardened invariants (ADR-002 + Astra Review 17-item closure):
//! - Natural-language alias & explicit `harness/model` parsing with unresolved-slot hard stop
//! - Strict no-silent-fallback preflight (auth, sensitivity, API key, known 0% quota interception)
//!   and recoverable `v2.team.resume` re-check flow
//! - Real LLM Lead structured tool contract (`create_team_plan`, `spawn_worker`,
//!   `send_to_worker`, `read_worker_report`, `propose_integration`) with strict validation
//! - Atomic worker/execution/approval binding in `TeamStore` (`team_executions`), zero blind
//!   graph recreation or double billing, and conditional CAS team transitions
//! - Byte-lossless Git bundle artifact transfer (`M1Engine::export_node_bundle`) into unique
//!   `worker_id`-bound worktrees (no `git add -A`, no UTF-8 display-diff patching)
//! - Strict `ReadOnlySnapshot` reviewer enforcement & strict Review JSON parsing (`findings`
//!   required, single clean JSON object, P0/P1 forced `CHANGES_REQUESTED`, bounded rounds)
//! - Real `loop_policy` execution (`per_feature_review`, `compete_and_select`, `parallel_and_verify`)
//! - Isolated combo-test verification gate (`test_digest` + complete diff + `policy_version`)
//!   and single-publisher atomic CAS `git update-ref` merge with startup crash reconciliation

use crate::{
    EventBus,
    egress::EgressManager,
    events::{TEAM_UPDATED, TEAM_WORKER_MESSAGE, TEAM_WORKER_UPDATED},
    model_catalog::ModelCatalogService,
    provider_auth::{ProviderAuthManager, QuotaStatus},
    redaction::{scrub, scrub_value},
    team_store::{
        CollaborationTemplate, DEFAULT_MAX_REVIEW_ROUNDS, ExpectedTeam, FeatureAdvance, FeatureCommitRef,
        FeatureWorkerSlot, HARD_MAX_REVIEW_ROUNDS, IntegrationProposal, MissingProviderDetail,
        NewExecutionIntentInput, NewTeamFeatureInput, NewTeamRunInput, NewTeamWorkerInput, OwnedBranchRecord,
        PendingInputAction, ProposalSnapshot, ReviewClaim, ReviewFinding, ReviewReport, ReviewVerdict,
        RoleRuntimeBinding, SCRUB_KEEP_KEYS, SaveTemplateInput, TeamExecutionRecord, TeamFeature,
        TeamFeatureStatus, TeamGeneration, TeamRun, TeamRunStatus, TeamStore, TeamWorker, TeamWorkerMessage,
        TeamWorkerStatus, UnresolvedRoleSlot, WorkspaceMode, WorktreeOwnershipUpdate,
        compute_publish_binding_digest, validate_loop_policy,
    },
    v2_store::{
        ApprovalRecord, ApprovalRequest, DEFAULT_TASK_BUDGET_USD, MAX_TASK_BUDGET_USD, NewSessionInput,
        ProjectRecord, V2Store, allowed_paths, inspect_git_snapshot,
    },
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use wovra_m1::{
    AgentEngineKind, ErrorCode, GraphOwner, M1Engine, M1Error, NewTask, NodeStatus, StageHook,
    git_iso::MAX_DIFF_BYTES,
    isolation::ISOLATION_LABEL,
    now_wall_ms,
    util::{
        canonical_path, ensure_private_dir, is_respelled, names_below, normalize_windows_drive_path,
        sha256_hex,
    },
};

const NODE: &str = "worker-1";
/// What a team may be in while it is driven, also with an approval that has just been asked for.
const DRIVEN: [TeamRunStatus; 3] =
    [TeamRunStatus::Planning, TeamRunStatus::Running, TeamRunStatus::AwaitingApproval];
const POLL_INTERVAL: Duration = Duration::from_millis(60);
const READONLY_SENTINEL: &str = ".wovra-readonly-sentinel";
const MAX_DIFF_IN_PROMPT: usize = 32 * 1024;
const MAX_DIFF_PAGE_BYTES: u64 = 256 * 1024;
const MAX_LEAD_PLANNING_ROUNDS: u32 = 6;
const MAX_STEER_CAS_RETRIES: usize = 5;
const PUBLISH_AUTH_TTL_MS: u64 = 5 * 60 * 1000;
const MAX_STDERR_BYTES: usize = 64 * 1024;
const READONLY_ROLES: &[&str] = &["lead", "reviewer"];
/// Explicit verification trust level recorded in `PendingTeamMerge` / `PublishReceipt` (#12).
pub const VERIFICATION_TRUST_LOCAL_SANDBOX: &str = "verified_candidate_local_sandbox";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBindingInput {
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub harness: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureInput {
    #[serde(default)]
    pub feature_id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanParseInput {
    pub project_id: String,
    pub goal: String,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub loop_policy: Option<String>,
    #[serde(default)]
    pub combo_test_cmd: Option<String>,
    #[serde(default)]
    pub role_bindings: Option<BTreeMap<String, RoleBindingInput>>,
    #[serde(default)]
    pub features: Option<Vec<FeatureInput>>,
    #[serde(default)]
    pub max_review_rounds: Option<u32>,
    #[serde(default)]
    pub budget_cap_usd: Option<f64>,
    #[serde(default)]
    pub target_branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTeamInput {
    pub project_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub goal: String,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub loop_policy: Option<String>,
    #[serde(default)]
    pub combo_test_cmd: Option<String>,
    #[serde(default)]
    pub role_bindings: Option<BTreeMap<String, RoleBindingInput>>,
    #[serde(default)]
    pub features: Option<Vec<FeatureInput>>,
    #[serde(default)]
    pub max_review_rounds: Option<u32>,
    #[serde(default)]
    pub budget_cap_usd: Option<f64>,
    #[serde(default)]
    pub target_branch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParsedFeatureSpec {
    pub feature_id: String,
    pub title: String,
    pub description: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParsedTeamPlan {
    pub project_id: String,
    pub goal: String,
    pub template_id: Option<String>,
    pub target_branch: String,
    pub loop_policy: String,
    pub combo_test_cmd: Option<String>,
    pub max_review_rounds: u32,
    pub budget_cap_usd: f64,
    pub role_bindings: BTreeMap<String, RoleRuntimeBinding>,
    #[serde(default)]
    pub required_roles: Vec<String>,
    #[serde(default)]
    pub unresolved_roles: Vec<UnresolvedRoleSlot>,
    pub features: Vec<ParsedFeatureSpec>,
    pub preflight_ok: bool,
    pub requires_approval: bool,
    pub missing_providers: Vec<MissingProviderDetail>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UserDecisionKind {
    ContinueOneRound,
    FinishOrchestration,
    AcceptCandidate,
    SelectCandidate,
    ReconcilePublish,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum LeadToolCall {
    CreateTeamPlan {
        features: Vec<ParsedFeatureSpec>,
        #[serde(default)]
        role_bindings: BTreeMap<String, RoleRuntimeBinding>,
        /// Optional: when omitted by the Lead LLM, inherits the team's user-confirmed `loop_policy` (#10).
        #[serde(default)]
        loop_policy: Option<String>,
    },
    SpawnWorker {
        name: String,
        role: String,
        #[serde(default)]
        feature_id: Option<String>,
        harness: String,
        model: String,
        #[serde(default)]
        effort: Option<String>,
        workspace_mode: WorkspaceMode,
        brief: String,
    },
    SendToWorker {
        worker_id: String,
        message: String,
    },
    ReadWorkerReport {
        worker_id: String,
    },
    ProposeIntegration {
        target_branch: String,
    },
}

/// Parsed Lead tool call batch supporting both single/array calls and explicit multi-turn
/// `await_tool_results: true` feedback requests (#5).
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedLeadToolBatch {
    pub calls: Vec<LeadToolCall>,
    pub await_tool_results: bool,
}

#[derive(Default)]
struct DriverState {
    running: HashSet<String>,
    wake_again: HashSet<String>,
}

fn default_loop_policy() -> String {
    "per_feature_review".to_owned()
}

pub struct TeamOrchestratorParts {
    pub team_store: Arc<TeamStore>,
    pub v2_store: Arc<V2Store>,
    pub events: Arc<EventBus>,
    pub m1: Arc<M1Engine>,
    pub providers: Arc<ProviderAuthManager>,
    pub catalog: Arc<ModelCatalogService>,
    pub egress: Option<Arc<EgressManager>>,
    pub worktree_root: PathBuf,
    pub publisher_id: String,
}

#[derive(Debug, Clone)]
pub struct SaveTemplateRequest {
    pub template_id: Option<String>,
    pub project_id: String,
    pub name: String,
    pub description: String,
    pub role_bindings: BTreeMap<String, RoleBindingInput>,
    pub loop_policy: Option<String>,
    pub max_review_rounds: Option<u32>,
}

pub struct TeamOrchestrator {
    team_store: Arc<TeamStore>,
    v2_store: Arc<V2Store>,
    events: Arc<EventBus>,
    m1: Arc<M1Engine>,
    providers: Arc<ProviderAuthManager>,
    catalog: Arc<ModelCatalogService>,
    egress: Option<Arc<EgressManager>>,
    worktree_root: PathBuf,
    publisher_id: String,
    closing: AtomicBool,
    driver_state: Mutex<DriverState>,
    ended: Condvar,
    /// Lock ordering invariant (deadlock-free, #13):
    /// ALWAYS acquire `project_lock` -> `team_lock` -> `repo_lock`.
    project_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    team_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    repo_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Optional deterministic stage hook for tests (`before_git_cas`, `after_git_cas`,
    /// `after_bundle_landed`, `after_model_completed`, `after_approval_created_before_bind`,
    /// `before_steer_bind`, `during_combo_test`, `after_begin_discard_stop`).
    stage_hook: Mutex<Option<StageHook>>,
    /// Test-only fault injection flag to simulate M1 `StopTimeout` during two-phase worker stop (#2).
    fail_stop_once: AtomicBool,
    /// Test-only fault injection flag to simulate abnormal signal exit (`code=None`) on Git publish tx (Round-8 #5).
    fail_publish_git_signal_once: AtomicBool,
    /// Test-only: as if nobody could say which directory the repository is.
    fail_repo_identity: AtomicBool,
    /// Opt-in per-graph `m1.start_graph` observer for tests (`None` in production — zero memory growth, Round-9 #4).
    start_graph_calls: Mutex<Option<HashMap<String, u64>>>,
}

impl TeamOrchestrator {
    pub fn new(p: TeamOrchestratorParts) -> Self {
        Self {
            team_store: p.team_store,
            v2_store: p.v2_store,
            events: p.events,
            m1: p.m1,
            providers: p.providers,
            catalog: p.catalog,
            egress: p.egress,
            worktree_root: normalize_windows_drive_path(&p.worktree_root),
            publisher_id: p.publisher_id,
            closing: AtomicBool::new(false),
            driver_state: Mutex::default(),
            ended: Condvar::new(),
            project_locks: Mutex::default(),
            team_locks: Mutex::default(),
            repo_locks: Mutex::default(),
            stage_hook: Mutex::default(),
            fail_stop_once: AtomicBool::new(false),
            fail_publish_git_signal_once: AtomicBool::new(false),
            fail_repo_identity: AtomicBool::new(false),
            start_graph_calls: Mutex::new(None),
        }
    }

    /// Returns all graph IDs known to `TeamStore` for startup isolation from generic M1 resume (#2, #9).
    pub fn all_known_graph_ids(&self) -> Result<HashSet<String>, M1Error> {
        self.team_store.all_known_graph_ids()
    }

    /// Returns `true` if `graph_id` is persistently owned by `TeamStore` (#2, #9).
    pub fn is_team_graph(&self, graph_id: &str) -> Result<bool, M1Error> {
        self.team_store.is_team_graph(graph_id)
    }

    /// Test-only opt-in switch to observe `m1.start_graph` invocations without retaining per-graph
    /// entries in production (Round-9 #4).
    pub fn enable_start_graph_tracking_for_test(&self, enabled: bool) {
        let mut guard = self.start_graph_calls.lock().unwrap_or_else(|e| e.into_inner());
        *guard = enabled.then(HashMap::new);
    }

    /// Test-only helper returning how many times `TeamOrchestrator` invoked `m1.start_graph` for `graph_id` (#5).
    pub fn start_graph_call_count_for_test(&self, graph_id: &str) -> u64 {
        self.start_graph_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|m| m.get(graph_id).copied())
            .unwrap_or(0)
    }

    fn m1_start_graph_counted(&self, graph_id: &str) -> Result<wovra_m1::StartReceipt, M1Error> {
        if let Some(map) = self.start_graph_calls.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            *map.entry(graph_id.to_owned()).or_insert(0) += 1;
        }
        self.m1.start_graph(graph_id)
    }

    /// Test-only hook invoked at key persistence/Git boundaries so tests can deterministically
    /// inject faults, crashes, or concurrent drift.
    pub fn set_stage_hook_for_test(&self, hook: Option<StageHook>) {
        *self.stage_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// Test-only fault injector: makes the next `stop_graphs_confirmed` fail with `ERR_STOP_TIMEOUT`.
    pub fn inject_stop_timeout_once_for_test(&self, enabled: bool) {
        self.fail_stop_once.store(enabled, Ordering::SeqCst);
    }

    /// Test-only fault injector: simulates signal exit (`code=None`) on `git update-ref --stdin` (Round-8 #5).
    pub fn inject_publish_git_signal_once_for_test(&self, enabled: bool) {
        self.fail_publish_git_signal_once.store(enabled, Ordering::SeqCst);
    }

    /// Test-only: makes every check fail that a repository is the directory it was.
    pub fn fail_repo_identity_for_test(&self, enabled: bool) {
        self.fail_repo_identity.store(enabled, Ordering::SeqCst);
    }

    /// Test-only: see [`TeamStore::set_spellings_for_test`].
    pub fn set_spellings_for_test(&self, spellings: fn(&Path) -> [String; 2]) {
        self.team_store.set_spellings_for_test(spellings);
    }

    fn fire_stage_hook(&self, stage: &str) {
        let hook = self.stage_hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(h) = hook {
            h(stage);
        }
    }

    pub fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut st = self.driver_state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.running.is_empty() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            st = self.ended.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Startup recovery (#2, #12):
    /// 0. Reconciles any worker interrupted in `stopping` FIRST (BEFORE `intent` executions!) so
    ///    a stopping worker's unstarted `intent` can NEVER be launched on restart (#2).
    /// 1. Reconciles interrupted `intent` executions & bidirectional orphan `v2_approvals` across DBs.
    /// 2. Reconciles pending ADR-002 §1.6 atomic merge intents (checking full authorization bundle,
    ///    `publish_ref`, target history, and main worktree index/HEAD consistency).
    /// 3. Reconciles `awaiting_approval` teams against live `V2Store` approvals.
    /// 4. Resumes active planning/running teams.
    pub fn resume(self: &Arc<Self>) -> Result<Vec<String>, M1Error> {
        let mut resumed_graphs = Vec::new();
        let mut resumed_set: HashSet<String> = HashSet::new();
        // Round-8 #6: Deduplicate across `intent`, `starting`, `awaiting_approval`, and `running`
        // scans by `execution_id` so an execution started in an earlier phase is NEVER launched a
        // second time if its coordinator thread has not scheduled yet!
        let mut handled_execs: HashSet<String> = HashSet::new();
        // 0a. Reconcile ALL teams interrupted in team-wide `stopping` FIRST (#1)!
        for st_team in self.team_store.list_stopping_teams()? {
            let why = format!(
                "ERR_STOP_INTERRUPTED_RECONCILING: team {:?} was interrupted while stopping; manual reconciliation required",
                st_team.team_id
            );
            if let Ok(frozen) =
                self.team_store.mark_team_stop_failed_reconciling(&st_team.team_id, None, &why)
            {
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            }
        }
        // 0b. Reconcile ALL `stopping` workers FIRST so interrupted stops freeze into `awaiting_user`
        //     BEFORE `list_intent_executions()` or accepted-graph resume can touch any graph (#1, #2)!
        for w in self.team_store.list_all_stopping_workers()? {
            let why = format!(
                "ERR_STOP_INTERRUPTED_RECONCILING: worker {:?} was interrupted while stopping (graph={:?}); manual reconciliation required",
                w.worker_id, w.active_graph_id
            );
            if let Ok((sw, frozen)) =
                self.team_store.mark_stop_failed_reconciling(&w.worker_id, Some(w.stop_gen), &why)
            {
                self.emit_worker_updated(&sw, "stop_reconciling");
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            }
        }

        // 1a. Reconcile any cross-DB interrupted `intent` executions (#2, #3, Round-8 #6).
        for intent_exec in self.team_store.list_intent_executions()? {
            handled_execs.insert(intent_exec.execution_id.clone());
            match self.reconcile_intent_execution(&intent_exec) {
                Ok(true) => {
                    if resumed_set.insert(intent_exec.graph_id.clone()) {
                        resumed_graphs.push(intent_exec.graph_id.clone());
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    eprintln!(
                        "wovrad: intent execution reconciliation failed for {}: {e}",
                        intent_exec.execution_id
                    );
                }
            }
        }

        // 1a-bis. Reconcile any execution interrupted mid-`starting` (after atomic claim, before
        //         `mark_execution_running`) via the unified `starting`/`running` path (#1, #3, Round-8 #6)!
        for starting_exec in self.team_store.list_starting_executions()? {
            if !handled_execs.insert(starting_exec.execution_id.clone()) {
                continue;
            }
            match self.reconcile_claimed_or_running_execution(&starting_exec) {
                Ok(true) => {
                    if resumed_set.insert(starting_exec.graph_id.clone()) {
                        resumed_graphs.push(starting_exec.graph_id.clone());
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    eprintln!(
                        "wovrad: starting execution reconciliation failed for {}: {e}",
                        starting_exec.execution_id
                    );
                }
            }
        }

        // 1b. Team-isolated orphan-approval sweep (#3): ONLY inspect approvals stamped with `team_id`
        //     so ordinary non-team project graphs/approvals are NEVER touched!
        if let Ok(open_approvals) = self.v2_store.list_open_team_approvals() {
            for app in open_approvals {
                let Some(gid) = app.graph_id.as_deref() else { continue };
                let exec = self.team_store.find_execution_by_graph_id(gid)?;
                let orphan = match exec {
                    None => true,
                    Some(ref e) => {
                        let team = self.team_store.get_team(&e.team_id).ok();
                        !matches!(e.status.as_str(), "intent" | "pending_approval" | "starting" | "running")
                            || team.as_ref().is_none_or(|t| {
                                t.status.is_terminal()
                                    || matches!(t.status, TeamRunStatus::Paused | TeamRunStatus::Stopping)
                            })
                    }
                };
                if orphan {
                    let _ = self.m1.discard_node(gid, NODE);
                    let _ = self.v2_store.drop_approval_by_id(&app.approval_id);
                    self.events.emit("approval.changed", json!({ "graph_id": gid }));
                }
            }
        }

        for team in self.team_store.resumable_teams()? {
            // Re-check for any remaining `stopping` workers on this team (#2).
            let stopping = self.team_store.list_stopping_workers(&team.team_id)?;
            if !stopping.is_empty() {
                continue;
            }

            // 2. Reconcile any interrupted atomic CAS publish intent first (#10, #12, #14).
            if team.pending_merge.is_some() {
                if let Err(e) = self.reconcile_pending_merge(&team) {
                    eprintln!("wovrad: pending team merge reconciliation failed for {}: {e}", team.team_id);
                    // The user can have it tried again only from there.
                    let why = format!("ERR_MERGE_RECONCILE_AMBIGUOUS: {e}");
                    if let Ok(frozen) = self.team_store.freeze_pending_merge_ambiguous(&team.team_id, &why) {
                        self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                    }
                }
                continue;
            }

            // 3. Reconcile `awaiting_approval` against live V2Store approvals (#2, #3, Round-8 #1/#6).
            if team.status == TeamRunStatus::AwaitingApproval {
                match self.reconcile_awaiting_approval(&team) {
                    Ok(Some((eid, gid))) => {
                        handled_execs.insert(eid);
                        if resumed_set.insert(gid.clone()) {
                            resumed_graphs.push(gid);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("wovrad: approval reconciliation failed for {}: {e}", team.team_id);
                    }
                }
                continue;
            }

            // 4. Resume genuinely active planning/running teams (#1, #2, Round-8 #6):
            //    ONLY here (after ALL stopping/intent/starting/approval reconciliation!) do we resume
            //    accepted M1 graphs (`started_at_ms.is_some()`, node Pending/Queued, 0 attempts) for
            //    active workers via the unified `reconcile_claimed_or_running_execution` gate —
            //    skipping any `execution_id` already handled above!
            if team.status.is_active() {
                if let Ok(project) = self.open_project(&team.project_id) {
                    if project.policy_version != team.policy_version {
                        self.freeze_team_for_policy_change(
                            &team.team_id,
                            project.policy_version,
                            project.is_strict(),
                        );
                        continue;
                    }
                    if let Ok(running_execs) = self.team_store.list_running_executions(&team.team_id) {
                        for exec in running_execs {
                            if !handled_execs.insert(exec.execution_id.clone()) {
                                continue;
                            }
                            match self.reconcile_claimed_or_running_execution(&exec) {
                                Ok(true) => {
                                    if resumed_set.insert(exec.graph_id.clone()) {
                                        resumed_graphs.push(exec.graph_id.clone());
                                    }
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    eprintln!(
                                        "wovrad: running execution reconciliation failed for {}: {e}",
                                        exec.execution_id
                                    );
                                }
                            }
                        }
                    }
                }
                self.spawn_driver(&team.team_id);
            }
        }
        // Round-8 #7: Reclaim any cleaned unbound worktrees/branches left behind by terminal teams
        // (e.g. a Failed/Cancelled team whose dirty worktree was preserved on rollback and later cleaned).
        self.reclaim_terminal_team_unbound_resources();
        Ok(resumed_graphs)
    }

    /// Reconciles an execution left in `intent` across a crash between `TeamStore` and `V2Store` (#2).
    /// Strictly enforces:
    /// - Never starts a graph for a `stopping`/terminal/paused worker or policy-mismatched project.
    /// - Verifies `(team_id, team_execution_id, graph_id, project_id, policy_version)` binding and
    ///   pending input CAS before finalizing.
    /// - `finalize_execution_intent` CAS MUST succeed before `set_graph_owner`/`start_graph`!
    /// - `used` approvals NEVER call `start_graph` (already launched previously).
    fn reconcile_intent_execution(self: &Arc<Self>, exec: &TeamExecutionRecord) -> Result<bool, M1Error> {
        let team = match self.team_store.get_team(&exec.team_id) {
            Ok(t) => t,
            Err(_) => {
                let _ = self.m1.discard_node(&exec.graph_id, NODE);
                self.drop_graph_approval(&exec.graph_id);
                return Ok(false);
            }
        };
        if team.status.is_terminal() || team.status == TeamRunStatus::Paused {
            let _ = self.m1.discard_node(&exec.graph_id, NODE);
            self.drop_graph_approval(&exec.graph_id);
            let _ = self.team_store.cancel_execution(&exec.execution_id);
            return Ok(false);
        }
        let worker = match self.team_store.get_worker(&exec.worker_id) {
            Ok(w) => w,
            Err(_) => {
                let _ = self.m1.discard_node(&exec.graph_id, NODE);
                self.drop_graph_approval(&exec.graph_id);
                let _ = self.team_store.cancel_execution(&exec.execution_id);
                return Ok(false);
            }
        };
        if worker.status == TeamWorkerStatus::Stopping {
            // Stopping workers are frozen for reconciliation — NEVER start or cancel their graph here!
            return Ok(false);
        }
        if worker.status.is_terminal() || worker.status == TeamWorkerStatus::Paused {
            let _ = self.m1.discard_node(&exec.graph_id, NODE);
            self.drop_graph_approval(&exec.graph_id);
            let _ = self.team_store.cancel_execution(&exec.execution_id);
            return Ok(false);
        }

        let project = self.open_project(&team.project_id)?;
        let maybe_app = self.v2_store.approval_of_graph(&exec.graph_id)?;
        let app_binding_matches = |app: &ApprovalRecord| -> bool {
            app.project_id == project.project_id
                && app.policy_version == project.policy_version
                && app.team_id.as_deref() == Some(exec.team_id.as_str())
                && app.team_execution_id.as_deref() == Some(exec.execution_id.as_str())
                && app.graph_id.as_deref() == Some(exec.graph_id.as_str())
        };
        match maybe_app {
            Some(app)
                if app.state == "pending"
                    && app_binding_matches(&app)
                    && project.is_strict()
                    && project.policy_version == team.policy_version =>
            {
                let (_, max_input) = self.team_store.list_pending_worker_inputs(&exec.worker_id)?;
                let snap_max = exec.steer_ids.last().copied().unwrap_or(0);
                if max_input > snap_max {
                    let _ = self.m1.discard_node(&exec.graph_id, NODE);
                    self.drop_graph_approval(&exec.graph_id);
                    let _ = self.team_store.cancel_execution(&exec.execution_id);
                } else if let Ok((_, awaiting)) = self.team_store.finalize_execution_intent(
                    &exec.execution_id,
                    project.policy_version,
                    Some(&app.approval_id),
                    snap_max,
                    true,
                ) {
                    self.emit_team_updated(&awaiting, "awaiting_approval_reconciled");
                }
            }
            Some(app) if app.state == "approved" => {
                // #2: Verify strict policy + policy_version + approval binding + input CAS BEFORE launch!
                let (_, max_input) = self.team_store.list_pending_worker_inputs(&exec.worker_id)?;
                let snap_max = exec.steer_ids.last().copied().unwrap_or(0);
                if !app_binding_matches(&app)
                    || !project.is_strict()
                    || project.policy_version != team.policy_version
                    || max_input > snap_max
                {
                    let _ = self.m1.discard_node(&exec.graph_id, NODE);
                    self.drop_graph_approval(&exec.graph_id);
                    let _ = self.team_store.cancel_execution(&exec.execution_id);
                    if project.policy_version != team.policy_version
                        && let Ok(paused) = self.team_store.transition_team_status_cas(
                            &team.team_id,
                            Some(team.version),
                            &[],
                            TeamRunStatus::Paused,
                            Some("ERR_POLICY_CHANGED: project security policy changed before intent launch"),
                        )
                    {
                        self.emit_team_updated(&paused, "policy_changed");
                    }
                    return Ok(false);
                }
                // #3: Finalize `intent -> pending_approval` THEN atomically claim `pending_approval -> starting`
                // so ONLY the single winning claimer calls `set_graph_owner` + `start_graph`!
                let Ok((bound_exec, _)) = self.team_store.finalize_execution_intent(
                    &exec.execution_id,
                    project.policy_version,
                    Some(&app.approval_id),
                    snap_max,
                    true,
                ) else {
                    let _ = self.m1.discard_node(&exec.graph_id, NODE);
                    self.drop_graph_approval(&exec.graph_id);
                    return Ok(false);
                };
                let Ok((claimed_exec, claimed_team)) = self.team_store.claim_approval_for_start_cas(
                    &bound_exec.execution_id,
                    &app.approval_id,
                    &bound_exec.graph_id,
                    project.policy_version,
                ) else {
                    return Ok(false);
                };
                let owner = GraphOwner {
                    project_id: project.project_id.clone(),
                    policy_version: project.policy_version,
                    team_id: Some(team.team_id.clone()),
                };
                if let Err(e) = self
                    .m1
                    .set_graph_owner(&claimed_exec.graph_id, &owner)
                    .and_then(|()| self.m1_start_graph_counted(&claimed_exec.graph_id))
                {
                    self.fail_claimed_approval_start(&claimed_exec, &app, &e.to_string());
                    return Ok(false);
                }
                let _ = self.team_store.mark_execution_running(&claimed_exec.execution_id);
                self.emit_team_updated(&claimed_team, "approval_granted");
                return Ok(true);
            }
            Some(app) if app.state == "used" => {
                // `used` means graph launch already happened previously — bind & mark running ONLY,
                // NEVER call `start_graph` again (#2, #5)!
                let snap_max = exec.steer_ids.last().copied().unwrap_or(0);
                if app_binding_matches(&app)
                    && project.is_strict()
                    && project.policy_version == team.policy_version
                    && self
                        .team_store
                        .finalize_execution_intent(
                            &exec.execution_id,
                            project.policy_version,
                            Some(&app.approval_id),
                            snap_max,
                            false,
                        )
                        .is_ok()
                {
                    let _ = self
                        .team_store
                        .promote_used_approval_execution_running_cas(&exec.execution_id, &app.approval_id);
                } else {
                    let why = format!(
                        "ERR_EXECUTION_RECONCILING: used approval {} could not be bound cleanly for intent {}",
                        app.approval_id, exec.execution_id
                    );
                    let awaiting = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
                }
            }
            _ => {
                // Graph never started or approval was rejected/invalidated/missing: safely discard unstarted intent!
                let graph_started = self
                    .m1
                    .get_graph(&exec.graph_id)
                    .ok()
                    .and_then(|g| g.node(NODE).ok().map(|n| n.status))
                    .is_some_and(|st| st != NodeStatus::Pending);
                if graph_started {
                    let why = format!(
                        "ERR_EXECUTION_RECONCILING: intent graph {} was already started before crash",
                        exec.graph_id
                    );
                    let awaiting = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
                } else {
                    let _ = self.m1.discard_node(&exec.graph_id, NODE);
                    self.drop_graph_approval(&exec.graph_id);
                    let _ = self.team_store.cancel_execution(&exec.execution_id);
                }
            }
        }
        Ok(false)
    }

    /// Unified startup reconciliation for `starting` and `running` executions (#1):
    /// - HighSensitivity / approval-bound executions with node `Pending`/`Queued` and ZERO prior
    ///   attempts resume ONCE **only** when the bound approval is still `approved` (unconsumed) and
    ///   matches `(team_id, execution_id, graph_id, approval_id)` + current `policy_version`.
    /// - A `used` approval with an unstarted/pending node is **NEVER** re-launched automatically —
    ///   it freezes into `reconciling` / `awaiting_user` (`ERR_APPROVAL_ALREADY_USED_RECONCILING`).
    /// - Nodes with prior attempts (`run_count > 0 || attempt_token > 0 || attempt_id.is_some()`)
    ///   still in `Pending`/`Queued`, missing graphs, or policy mismatches freeze reconciling.
    /// - Already-started/terminal nodes advance `starting -> running` so the driver collects results.
    fn reconcile_claimed_or_running_execution(&self, exec: &TeamExecutionRecord) -> Result<bool, M1Error> {
        let Ok(team) = self.team_store.get_team(&exec.team_id) else {
            return Ok(false);
        };
        if team.status.is_terminal() || matches!(team.status, TeamRunStatus::Paused | TeamRunStatus::Stopping)
        {
            return Ok(false);
        }
        let Ok(worker) = self.team_store.get_worker(&exec.worker_id) else {
            return Ok(false);
        };
        if worker.status.is_terminal()
            || matches!(worker.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping)
        {
            return Ok(false);
        }
        let project = self.open_project(&team.project_id)?;
        let Ok(graph) = self.m1.get_graph(&exec.graph_id) else {
            let why = format!(
                "ERR_EXECUTION_RECONCILING: {} graph {} missing after restart",
                exec.status, exec.graph_id
            );
            let awaiting = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
            self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
            return Ok(false);
        };
        let Ok(node) = graph.node(NODE) else {
            let why = format!(
                "ERR_EXECUTION_RECONCILING: {} graph {} missing worker node after restart",
                exec.status, exec.graph_id
            );
            let awaiting = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
            self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
            return Ok(false);
        };

        let is_unrun_queue = matches!(node.status, NodeStatus::Pending | NodeStatus::Queued);
        if !is_unrun_queue {
            if exec.status == "starting" {
                let _ = self.team_store.mark_execution_running(&exec.execution_id);
            }
            return Ok(false);
        }

        // Node is still Pending/Queued after restart: verify policy, zero prior attempts, and approval state!
        if project.policy_version != team.policy_version {
            let why = "ERR_POLICY_CHANGED: project policy changed while execution was starting/running";
            let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, why)?;
            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            return Ok(false);
        }

        let has_attempts = node.run_count > 0 || node.attempt_token > 0 || node.attempt_id.is_some();
        if has_attempts {
            let why = format!(
                "ERR_EXECUTION_ATTEMPT_RECONCILING: graph {} node already recorded prior attempt (run_count={}, attempt_token={}) before restart; refusing automatic re-launch",
                exec.graph_id, node.run_count, node.attempt_token
            );
            let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            return Ok(false);
        }

        // `running` executions in M1 must have been accepted (`started_at_ms.is_some()`); a `running`
        // row whose graph was never accepted is an anomaly and freezes for reconciliation.
        if exec.status == "running" && graph.started_at_ms.is_none() {
            let why = format!(
                "ERR_EXECUTION_RECONCILING: running execution {} has unaccepted graph {} (started_at_ms=None)",
                exec.execution_id, exec.graph_id
            );
            let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            return Ok(false);
        }

        let requires_strict_approval = project.is_strict() || exec.approval_id.is_some();
        let bound_approval = if requires_strict_approval {
            let Some(app) = self.v2_store.approval_of_graph(&exec.graph_id)? else {
                let why = format!(
                    "ERR_APPROVAL_RECONCILING: strict execution {} missing approval record for graph {}",
                    exec.execution_id, exec.graph_id
                );
                let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                return Ok(false);
            };
            let ownership_ok = app.project_id == project.project_id
                && app.policy_version == project.policy_version
                && project.is_strict()
                && app.team_id.as_deref() == Some(team.team_id.as_str())
                && app.team_execution_id.as_deref() == Some(exec.execution_id.as_str())
                && app.graph_id.as_deref() == Some(exec.graph_id.as_str())
                && exec.approval_id.as_deref() == Some(app.approval_id.as_str());
            if !ownership_ok {
                let why = format!(
                    "ERR_APPROVAL_BINDING_MISMATCH: approval {} does not match execution {} / graph {}",
                    app.approval_id, exec.execution_id, exec.graph_id
                );
                let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                return Ok(false);
            }
            match app.state.as_str() {
                "approved" => Some(app),
                "used" => {
                    // #1: NEVER re-launch a `used` approval automatically!
                    let why = format!(
                        "ERR_APPROVAL_ALREADY_USED_RECONCILING: approval {} is already `used` while graph {} node is {:?}; refusing automatic re-launch",
                        app.approval_id, exec.graph_id, node.status
                    );
                    let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    return Ok(false);
                }
                other => {
                    let why = format!(
                        "ERR_APPROVAL_RECONCILING: approval {} is in state {other:?} during startup recovery",
                        app.approval_id
                    );
                    let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    return Ok(false);
                }
            }
        } else {
            None
        };

        let owner = GraphOwner {
            project_id: project.project_id.clone(),
            policy_version: project.policy_version,
            team_id: Some(team.team_id.clone()),
        };
        if let Err(e) = self
            .m1
            .set_graph_owner(&exec.graph_id, &owner)
            .and_then(|()| self.m1_start_graph_counted(&exec.graph_id))
        {
            if let Some(app) = bound_approval.as_ref() {
                self.fail_claimed_approval_start(exec, app, &e.to_string());
            } else {
                let why = format!("ERR_APPROVAL_START_FAILED: {e}");
                let _ = self.m1.discard_node(&exec.graph_id, NODE);
                if let Ok((w, awaiting)) = self.team_store.fail_execution_and_advance(
                    &exec.execution_id,
                    TeamWorkerStatus::Waiting,
                    Some(&json!({ "error": scrub(&why) })),
                    None,
                    Some((TeamRunStatus::AwaitingUser, Some(&why))),
                    None,
                ) {
                    self.emit_worker_updated(&w, "approval_start_failed");
                    self.emit_team_updated(&awaiting, "approval_start_failed");
                }
            }
            return Ok(false);
        }
        let _ = self.team_store.mark_execution_running(&exec.execution_id);
        Ok(true)
    }

    /// Reconciles an interrupted ADR-002 §1.6 single-publisher publish intent on startup OR on
    /// explicit `user_decision(ReconcilePublish)` (#12, #13, #14):
    /// 1. Acquires `project_lock` -> `team_lock` -> `repo_lock` so reconciliation is serialized
    ///    with policy update, project remove, cancel, and publish.
    /// 2. Re-verifies the FULL authorization bundle (`publisher_id`, `project_id`, canonical `repo_path`,
    ///    `policy_version`, `verification_trust`, `expires_at_ms > recorded_at_ms`, and proposal match)!
    /// 3. Uses `git_lookup_ref_strict` (`git for-each-ref` exact refname match) to distinguish missing ref
    ///    vs Git execution error (NEVER clears an intent on Git error!).
    /// 4. Checks independent `publish_ref` (`refs/heads/wovra/<team_id>-g<send_gen>`) and main
    ///    worktree/index cleanliness: if dirty, freezes `awaiting_user` preserving `pending_merge`;
    ///    once cleaned, second restart or `ReconcilePublish` deterministically converges to `completed`
    ///    with the SAME `(publish_auth_id, send_gen)` without re-publishing!
    fn reconcile_pending_merge(&self, team: &TeamRun) -> Result<TeamRun, M1Error> {
        let plock = self.project_lock(&team.project_id);
        let _pguard = plock.lock().unwrap_or_else(|e| e.into_inner());
        let tlock = self.team_lock(&team.team_id);
        let _tguard = tlock.lock().unwrap_or_else(|e| e.into_inner());

        let fresh = self.team_store.get_team(&team.team_id)?;
        let Some(intent) = fresh.pending_merge.as_ref() else {
            return Ok(fresh);
        };
        let project = self.open_project(&fresh.project_id)?;
        let repo_dir = PathBuf::from(&project.repo_path);
        let canon_repo = self.proven_repo(&repo_dir).ok();
        let rlock = self.repo_lock(&project.repo_path);
        let _rguard = rlock.lock().unwrap_or_else(|e| e.into_inner());

        // #10 & #12: Re-verify FULL persisted authorization bundle against BOTH `pending_merge_json`
        // AND the independent `team_publish_authorizations` ledger (publish_auth_id, send_gen,
        // unique `publish_auth_id`-derived `publish_ref`, consumed_at_ms, binding_digest, state)!
        let expected_pub_ref =
            format!("refs/heads/wovra/{}-g{}-{}", fresh.team_id, intent.send_gen, intent.publish_auth_id);
        let expected_target_ref = format!("refs/heads/{}", intent.target_branch);
        let recomputed_digest = compute_publish_binding_digest(
            &intent.publish_auth_id,
            &fresh.team_id,
            intent.send_gen,
            &intent.publisher_id,
            &intent.project_id,
            &intent.repo_path,
            &intent.target_branch,
            &intent.target_ref,
            &intent.publish_ref,
            &intent.expected_target_sha,
            &intent.candidate_sha,
            &intent.test_digest,
            &intent.diff_object_sha256,
            &intent.verification_trust,
            intent.policy_version,
            intent.expires_at_ms,
            intent.consumed_at_ms,
        );
        let auth_row = self.team_store.get_publish_authorization(&fresh.team_id, intent.send_gen)?;
        let auth_matches = auth_row.as_ref().is_some_and(|a| {
            a.publish_auth_id == intent.publish_auth_id
                && a.send_gen == intent.send_gen
                && a.publisher_id == intent.publisher_id
                && a.project_id == intent.project_id
                && a.repo_path == intent.repo_path
                && a.target_branch == intent.target_branch
                && a.target_ref == intent.target_ref
                && a.publish_ref == intent.publish_ref
                && a.expected_target_sha == intent.expected_target_sha
                && a.candidate_sha == intent.candidate_sha
                && a.test_digest == intent.test_digest
                && a.diff_object_sha256 == intent.diff_object_sha256
                && a.verification_trust == intent.verification_trust
                && a.policy_version == intent.policy_version
                && a.expires_at_ms == intent.expires_at_ms
                && a.consumed_at_ms == intent.consumed_at_ms
                && a.binding_digest == recomputed_digest
                && intent.binding_digest == recomputed_digest
                && matches!(a.state.as_str(), "issued" | "tx_attempted")
        });
        let prop_matches = fresh.integration_proposal.as_ref().is_some_and(|p| {
            p.target_branch == intent.target_branch
                && p.candidate_sha == intent.candidate_sha
                && p.expected_target_sha == intent.expected_target_sha
                && p.test_digest.as_deref() == Some(intent.test_digest.as_str())
                && p.diff_object_sha256 == intent.diff_object_sha256
                && p.policy_version == intent.policy_version
                && p.diff_complete
                && p.tests_run
                && p.tests_passed
        });
        if intent.publisher_id != self.publisher_id
            || intent.project_id != fresh.project_id
            // It is part of what was signed, so one of an earlier version keeps its spelling. It
            // counts only if that is certainly the same directory, whatever Git can still read.
            || !canon_repo.is_some_and(|now| is_respelled(Path::new(&intent.repo_path), &now))
            || intent.policy_version != project.policy_version
            || intent.verification_trust != VERIFICATION_TRUST_LOCAL_SANDBOX
            || intent.expires_at_ms <= intent.recorded_at_ms
            || intent.send_gen == 0
            || intent.send_gen != fresh.publish_send_gen
            || intent.publish_ref != expected_pub_ref
            || intent.target_branch != fresh.target_branch
            || intent.target_ref != expected_target_ref
            || !intent.publish_ref_absent_verified
            || !auth_matches
            || !prop_matches
        {
            let frozen = self.team_store.freeze_pending_merge_ambiguous(
                &fresh.team_id,
                &format!(
                    "ERR_PUBLISH_BINDING_MISMATCH: persisted publish authorization ({}, gen={}/{}, pub_ref={:?}, target={:?}/{:?}, publisher={}, project={}, repo={}, trust={}, policy_v={}, ledger_ok={}) does not match current daemon/project/ledger/proposal state; manual reconciliation required",
                    intent.publish_auth_id,
                    intent.send_gen,
                    fresh.publish_send_gen,
                    intent.publish_ref,
                    intent.target_branch,
                    intent.target_ref,
                    intent.publisher_id,
                    intent.project_id,
                    intent.repo_path,
                    intent.verification_trust,
                    intent.policy_version,
                    auth_matches,
                ),
            )?;
            self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
            return Ok(frozen);
        }
        let auth = auth_row.expect("verified by auth_matches");

        let publish_lookup = match git_lookup_ref_strict(&repo_dir, &intent.publish_ref) {
            Ok(v) => v,
            Err(e) => {
                let frozen = self.team_store.freeze_pending_merge_ambiguous(
                    &fresh.team_id,
                    &format!("ERR_GIT_READ_FAILED: cannot inspect publish_ref {:?}: {e}", intent.publish_ref),
                )?;
                self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                return Ok(frozen);
            }
        };
        let target_lookup = match git_lookup_ref_strict(&repo_dir, &intent.target_ref) {
            Ok(v) => v,
            Err(e) => {
                let frozen = self.team_store.freeze_pending_merge_ambiguous(
                    &fresh.team_id,
                    &format!("ERR_GIT_READ_FAILED: cannot inspect target_ref {:?}: {e}", intent.target_ref),
                )?;
                self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                return Ok(frozen);
            }
        };
        let RefLookup::Exists(actual_target) = target_lookup else {
            let frozen = self.team_store.freeze_pending_merge_ambiguous(
                &fresh.team_id,
                &format!("ERR_TARGET_BRANCH_MISSING: target ref {:?} no longer exists", intent.target_ref),
            )?;
            self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
            return Ok(frozen);
        };

        // #10: If `auth.state == "issued"`, our daemon crashed BEFORE invoking `git update-ref --stdin`!
        // Any pre-existing or externally created `publish_ref` MUST freeze (`ERR_PUBLISH_REF_EXTERNAL_CONFLICT`)
        // and NEVER fabricate a completed `PublishReceipt`!
        if auth.state == "issued" {
            return match publish_lookup {
                RefLookup::Exists(ext_sha) => {
                    let frozen = self.team_store.freeze_pending_merge_ambiguous(
                        &fresh.team_id,
                        &format!(
                            "ERR_PUBLISH_REF_EXTERNAL_CONFLICT: publish_ref {:?} exists at {ext_sha} even though authorization {} never attempted git update-ref; refusing to fabricate PublishReceipt",
                            intent.publish_ref, auth.publish_auth_id
                        ),
                    )?;
                    self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                    Ok(frozen)
                }
                RefLookup::Missing => {
                    let note = (actual_target != intent.expected_target_sha).then(|| {
                        format!(
                            "ERR_TARGET_BRANCH_DRIFT: branch {:?} moved from {} to {} before publish committed",
                            intent.target_branch, intent.expected_target_sha, actual_target
                        )
                    });
                    let cleared = self.team_store.clear_pending_merge(&fresh.team_id, note.as_deref())?;
                    self.emit_team_updated(&cleared, "pending_merge_cleared");
                    Ok(cleared)
                }
            };
        }

        match publish_lookup {
            RefLookup::Exists(pub_sha) if pub_sha == intent.candidate_sha => {
                // #6: `auth.state == "tx_attempted"` ALONE cannot distinguish a crash BEFORE
                // `git update-ref --stdin` (followed by an external actor creating `publish_ref`)
                // from our own daemon's atomic transaction! Require matching authorization-bound
                // reflog proof written atomically by `git update-ref --create-reflog -m <tag>`!
                let expected_tag = publish_reflog_tag(&auth.publish_auth_id, &auth.binding_digest);
                match verify_publish_reflog_evidence(
                    &repo_dir,
                    &intent.publish_ref,
                    &intent.candidate_sha,
                    &expected_tag,
                ) {
                    Ok(true) => {}
                    Ok(false) => {
                        let frozen = self.team_store.freeze_pending_merge_ambiguous(
                            &fresh.team_id,
                            &format!(
                                "ERR_PUBLISH_EVIDENCE_INSUFFICIENT: publish_ref {:?} at {pub_sha} lacks matching daemon reflog proof for auth {} (gen={}); refusing to fabricate PublishReceipt",
                                intent.publish_ref, auth.publish_auth_id, auth.send_gen
                            ),
                        )?;
                        self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                        return Ok(frozen);
                    }
                    Err(e) => {
                        let frozen = self.team_store.freeze_pending_merge_ambiguous(
                            &fresh.team_id,
                            &format!(
                                "ERR_PUBLISH_EVIDENCE_INSUFFICIENT: failed to verify reflog proof for {:?}: {e}",
                                intent.publish_ref
                            ),
                        )?;
                        self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                        return Ok(frozen);
                    }
                }

                // Verify target ref is either still at `expected_target_sha` OR moved forward cleanly.
                let target_ok = actual_target == intent.expected_target_sha
                    || actual_target == intent.candidate_sha
                    || git_is_ancestor(&repo_dir, &intent.expected_target_sha, &actual_target)?;
                if !target_ok {
                    let frozen = self.team_store.freeze_pending_merge_ambiguous(
                        &fresh.team_id,
                        &format!(
                            "ERR_MERGE_RECONCILE_AMBIGUOUS: publish_ref {:?} points to {} but target {:?} diverged to {}",
                            intent.publish_ref, pub_sha, intent.target_branch, actual_target
                        ),
                    )?;
                    self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                    return Ok(frozen);
                }

                // Verify main worktree/index cleanliness if target_branch is checked out here!
                // If dirty -> freeze `awaiting_user` preserving `pending_merge` so once user cleans
                // it, restart or `user_decision(reconcile_publish)` deterministically converges (#14)!
                let is_clean = git_current_branch(&repo_dir).and_then(|on| {
                    Ok(on.as_ref() != Some(&intent.target_branch) || is_git_worktree_clean(&repo_dir)?)
                });
                let problem = match is_clean {
                    Ok(true) => None,
                    Ok(false) => Some("main working tree/index is dirty; clean working tree".to_owned()),
                    Err(e) => Some(format!("cannot inspect main working tree/index: {e}; repair it")),
                };
                if let Some(problem) = problem {
                    let frozen = self.team_store.freeze_pending_merge_ambiguous(
                        &fresh.team_id,
                        &format!(
                            "ERR_MERGE_RECONCILE_AMBIGUOUS: {problem} and restart or call user_decision(reconcile_publish) to converge"
                        ),
                    )?;
                    self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                    return Ok(frozen);
                }

                if let Some(mut prop) = fresh.integration_proposal.clone() {
                    prop.approved_at_ms = Some(prop.approved_at_ms.unwrap_or_else(now_wall_ms));
                    prop.merged_sha = Some(auth.candidate_sha.clone());
                    prop.publish_ref = Some(auth.publish_ref.clone());
                    prop.publish_auth_id = Some(auth.publish_auth_id.clone());
                    prop.publisher_id = Some(auth.publisher_id.clone());
                    prop.send_gen = Some(auth.send_gen);
                    let completed = self.team_store.finalize_pending_merge(
                        &fresh.team_id,
                        &auth.publish_auth_id,
                        auth.send_gen,
                        &prop,
                    )?;
                    self.cleanup_team_worktrees(
                        &repo_dir,
                        &fresh.project_id,
                        &fresh.team_id,
                        Some(&prop.candidate_branch),
                    );
                    self.emit_team_updated(&completed, "completed_reconciled");
                    return Ok(completed);
                }
                Ok(fresh)
            }
            RefLookup::Exists(unexpected_sha) => {
                let frozen = self.team_store.freeze_pending_merge_ambiguous(
                    &fresh.team_id,
                    &format!(
                        "ERR_MERGE_RECONCILE_AMBIGUOUS: publish_ref {:?} points to unexpected SHA {unexpected_sha} (expected {})",
                        intent.publish_ref, intent.candidate_sha
                    ),
                )?;
                self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                Ok(frozen)
            }
            RefLookup::Missing => {
                // #6: `auth.state == "tx_attempted"` means our daemon ALREADY entered the Git
                // publish boundary before crashing — `publish_ref` being missing cannot distinguish
                // "never committed" from "committed and externally deleted/pruned". NEVER clear
                // `pending_merge` or allow automatic re-publish; freeze for explicit manual audit!
                let frozen = self.team_store.freeze_pending_merge_ambiguous(
                    &fresh.team_id,
                    &format!(
                        "ERR_PUBLISH_OUTCOME_UNKNOWN: authorization {} (gen={}) reached tx_attempted before restart, but publish_ref {:?} is missing (target={actual_target}); refusing automatic clear or re-publish",
                        auth.publish_auth_id, auth.send_gen, intent.publish_ref
                    ),
                )?;
                self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
                Ok(frozen)
            }
        }
    }

    fn reconcile_awaiting_approval(
        self: &Arc<Self>,
        team: &TeamRun,
    ) -> Result<Option<(String, String)>, M1Error> {
        let project = self.open_project(&team.project_id)?;
        if project.policy_version != team.policy_version || !project.is_strict() {
            for exec in self.team_store.list_open_executions(&team.team_id)? {
                self.revoke_execution_and_approval(&exec);
            }
            let paused = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::AwaitingApproval],
                TeamRunStatus::Paused,
                Some("ERR_POLICY_CHANGED: project security policy changed while awaiting approval; call v2.team.resume to re-confirm"),
            )?;
            self.emit_team_updated(&paused, "policy_changed");
            return Ok(None);
        }

        // Round-8 #1: Look up the exact `pending_approval` execution bound to `team.approval_id`!
        let Some(bound_app_id) = team.approval_id.as_deref() else {
            if let Ok(paused) = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::AwaitingApproval],
                TeamRunStatus::Paused,
                Some("ERR_APPROVAL_MISSING: team awaiting_approval has no approval_id; call v2.team.resume"),
            ) {
                self.emit_team_updated(&paused, "approval_missing");
            }
            return Ok(None);
        };
        let open = self.team_store.list_open_executions(&team.team_id)?;
        let Some(exec) = open
            .into_iter()
            .find(|e| e.status == "pending_approval" && e.approval_id.as_deref() == Some(bound_app_id))
        else {
            // No matching pending_approval execution left — pause cleanly so team never strands (#3).
            if let Ok(paused) = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::AwaitingApproval],
                TeamRunStatus::Paused,
                Some(
                    "ERR_APPROVAL_MISSING: no matching pending_approval execution found; call v2.team.resume",
                ),
            ) {
                self.emit_team_updated(&paused, "approval_missing");
            }
            return Ok(None);
        };
        let Some(approval) = self.v2_store.approval_of_graph(&exec.graph_id)? else {
            self.revoke_execution_and_approval(&exec);
            if let Ok(paused) = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::AwaitingApproval],
                TeamRunStatus::Paused,
                Some("ERR_APPROVAL_MISSING: approval record missing; call v2.team.resume"),
            ) {
                self.emit_team_updated(&paused, "approval_missing");
            }
            return Ok(None);
        };

        // Round-8 #1: Unified 6-way ownership + policy verification for team, execution, graph,
        // approval_id, project_id, and policy_version. On ANY mismatch, freeze reconciling preserving
        // active_graph_id / stopping worker (NEVER silently return Ok(()) or launch!).
        let ownership_ok = approval.approval_id == bound_app_id
            && approval.project_id == project.project_id
            && approval.policy_version == project.policy_version
            && project.is_strict()
            && approval.team_id.as_deref() == Some(team.team_id.as_str())
            && approval.team_execution_id.as_deref() == Some(exec.execution_id.as_str())
            && approval.graph_id.as_deref() == Some(exec.graph_id.as_str());

        match approval.state.as_str() {
            "pending" => {
                if !ownership_ok {
                    // Round-9 #1, Round-10 #1 & Round-11 #1: Propagate DB errors from conditional
                    // pending invalidation instead of swallowing them; freeze conditionally ONLY
                    // after `pending -> invalidated` CAS succeeds!
                    if self.drop_pending_approval_id(&approval.approval_id)? {
                        let why = format!(
                            "ERR_APPROVAL_BINDING_MISMATCH: pending approval {} ownership mismatch (team={:?}, exec={:?}, graph={:?}, project={}, policy_v={}); invalidated pending approval and froze team",
                            approval.approval_id,
                            approval.team_id,
                            approval.team_execution_id,
                            approval.graph_id,
                            approval.project_id,
                            approval.policy_version
                        );
                        if let Some(frozen) = self.team_store.mark_execution_reconciling_if_expected(
                            &exec.execution_id,
                            &["pending_approval"],
                            Some(&approval.approval_id),
                            Some(team.version),
                            &why,
                        )? {
                            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                        }
                    }
                }
                Ok(None)
            }
            "approved" => {
                if !ownership_ok {
                    let why = format!(
                        "ERR_APPROVAL_BINDING_MISMATCH: approved approval {} ownership mismatch (team={:?}, exec={:?}, graph={:?}, project={}, policy_v={}); refusing launch",
                        approval.approval_id,
                        approval.team_id,
                        approval.team_execution_id,
                        approval.graph_id,
                        approval.project_id,
                        approval.policy_version
                    );
                    let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    return Ok(None);
                }
                let has_attempts = self.m1.get_graph(&exec.graph_id).ok().and_then(|g| {
                    g.node(NODE)
                        .ok()
                        .map(|n| n.run_count > 0 || n.attempt_token > 0 || n.attempt_id.is_some())
                });
                if has_attempts != Some(false) {
                    let why = format!(
                        "ERR_EXECUTION_ATTEMPT_RECONCILING: graph {} missing or already recorded prior attempt during awaiting_approval recovery",
                        exec.graph_id
                    );
                    let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    return Ok(None);
                }
                // #3: Single-tx atomic claim `pending_approval -> starting` so ONLY the winner starts!
                let Ok((claimed_exec, claimed_team)) = self.team_store.claim_approval_for_start_cas(
                    &exec.execution_id,
                    &approval.approval_id,
                    &exec.graph_id,
                    project.policy_version,
                ) else {
                    return Ok(None);
                };
                let owner = GraphOwner {
                    project_id: project.project_id.clone(),
                    policy_version: project.policy_version,
                    team_id: Some(team.team_id.clone()),
                };
                if let Err(e) = self
                    .m1
                    .set_graph_owner(&claimed_exec.graph_id, &owner)
                    .and_then(|()| self.m1_start_graph_counted(&claimed_exec.graph_id))
                {
                    self.fail_claimed_approval_start(&claimed_exec, &approval, &e.to_string());
                    return Ok(None);
                }
                let _ = self.team_store.mark_execution_running(&claimed_exec.execution_id);
                self.emit_team_updated(&claimed_team, "approval_reconciled");
                self.spawn_driver(&team.team_id);
                Ok(Some((claimed_exec.execution_id, claimed_exec.graph_id)))
            }
            "used" => {
                if !ownership_ok {
                    let why = format!(
                        "ERR_APPROVAL_BINDING_MISMATCH: used approval {} ownership mismatch (team={:?}, exec={:?}, graph={:?}); freezing reconciling",
                        approval.approval_id, approval.team_id, approval.team_execution_id, approval.graph_id
                    );
                    let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    return Ok(None);
                }
                // #1: A `used` approval MUST NEVER call `start_graph` again!
                // If the M1 node is still Pending/Queued (or missing), freeze reconciling instead.
                let node_status =
                    self.m1.get_graph(&exec.graph_id).ok().and_then(|g| g.node(NODE).ok().map(|n| n.status));
                if node_status.is_none()
                    || matches!(node_status, Some(NodeStatus::Pending | NodeStatus::Queued))
                {
                    let why = format!(
                        "ERR_APPROVAL_ALREADY_USED_RECONCILING: approval {} is already `used` while graph {} node is {:?}; refusing automatic re-launch",
                        approval.approval_id, exec.graph_id, node_status
                    );
                    let frozen = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    return Ok(None);
                }
                let resume_status = if exec.phase == "planning" && !team.planning_completed {
                    TeamRunStatus::Planning
                } else {
                    TeamRunStatus::Running
                };
                if let Ok(updated) = self.team_store.set_team_approval_cas(
                    &team.team_id,
                    Some(team.version),
                    &[TeamRunStatus::AwaitingApproval],
                    resume_status,
                    None,
                ) {
                    let _ = self.team_store.promote_used_approval_execution_running_cas(
                        &exec.execution_id,
                        &approval.approval_id,
                    );
                    self.emit_team_updated(&updated, "approval_reconciled");
                    self.spawn_driver(&team.team_id);
                }
                Ok(None)
            }
            "rejected" => {
                let _ = self.cancel_team(&team.team_id, Some("ERR_APPROVAL_REJECTED: approval rejected"));
                Ok(None)
            }
            "invalidated" => {
                if !ownership_ok {
                    // Round-12 P2: If a mismatched approval was invalidated in Stage 1 and Stage 2
                    // freeze failed before restart, converge to `reconciling` / `awaiting_user`
                    // (preserving the graph for inspection) instead of discarding to `Paused`!
                    let why = format!(
                        "ERR_APPROVAL_BINDING_MISMATCH: invalidated approval {} ownership mismatch (team={:?}, exec={:?}, graph={:?}, project={}, policy_v={}); froze team for reconciliation",
                        approval.approval_id,
                        approval.team_id,
                        approval.team_execution_id,
                        approval.graph_id,
                        approval.project_id,
                        approval.policy_version
                    );
                    if let Some(frozen) = self.team_store.mark_execution_reconciling_if_expected(
                        &exec.execution_id,
                        &["pending_approval"],
                        Some(&approval.approval_id),
                        Some(team.version),
                        &why,
                    )? {
                        self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    }
                    return Ok(None);
                }
                self.revoke_execution_and_approval(&exec);
                if let Ok(paused) = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    Some(team.version),
                    &[TeamRunStatus::AwaitingApproval],
                    TeamRunStatus::Paused,
                    Some("ERR_APPROVAL_OUTDATED: pending approval was invalidated; call v2.team.resume"),
                ) {
                    self.emit_team_updated(&paused, "approval_invalidated");
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    pub fn active_update_blockers(&self) -> Result<Vec<Value>, M1Error> {
        let active = self.team_store.active_running_teams()?;
        Ok(active
            .into_iter()
            .map(|t| {
                json!({
                    "kind": "v2_team",
                    "id": t.team_id,
                    "status": t.status.as_str(),
                    "detail": format!("team {} ({})", t.team_id, clip_str(&t.goal, 60)),
                })
            })
            .collect())
    }

    // ------------------------------------------------------------------ Templates

    pub fn list_templates(&self, project_id: Option<&str>) -> Result<Vec<CollaborationTemplate>, M1Error> {
        if let Some(pid) = project_id {
            let _ = self.open_project(pid)?;
        }
        self.team_store.list_templates(project_id)
    }

    pub fn save_template(&self, req: SaveTemplateRequest) -> Result<CollaborationTemplate, M1Error> {
        let _ = self.open_project(&req.project_id)?;
        let loop_policy = req.loop_policy.unwrap_or_else(default_loop_policy);
        validate_loop_policy(&loop_policy)?;
        let mut resolved = BTreeMap::new();
        for (role, spec) in req.role_bindings {
            let role_key = normalize_role_name(&role)?;
            let binding = self.resolve_binding_syntax(&spec)?;
            resolved.insert(role_key, binding);
        }
        self.team_store.save_template(SaveTemplateInput {
            template_id: req.template_id,
            project_id: req.project_id,
            name: req.name,
            description: req.description,
            role_bindings: resolved,
            loop_policy,
            max_review_rounds: req.max_review_rounds.unwrap_or(DEFAULT_MAX_REVIEW_ROUNDS),
        })
    }

    pub fn delete_template(&self, template_id: &str, project_id: &str) -> Result<bool, M1Error> {
        let _ = self.open_project(project_id)?;
        self.team_store.delete_template(template_id, project_id)
    }

    // ------------------------------------------------------------------ Plan Parse & Preflight

    pub fn parse_plan(&self, input: &PlanParseInput) -> Result<ParsedTeamPlan, M1Error> {
        let project = self.open_project(&input.project_id)?;
        let goal = input.goal.trim();
        if goal.is_empty() {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "team goal must not be empty"));
        }
        let max_review_rounds = input.max_review_rounds.unwrap_or(DEFAULT_MAX_REVIEW_ROUNDS);
        if max_review_rounds == 0 || max_review_rounds > HARD_MAX_REVIEW_ROUNDS {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("max_review_rounds must be between 1 and {HARD_MAX_REVIEW_ROUNDS}"),
            ));
        }
        let budget_cap_usd = input.budget_cap_usd.unwrap_or(DEFAULT_TASK_BUDGET_USD);
        if !budget_cap_usd.is_finite() || budget_cap_usd <= 0.0 || budget_cap_usd > MAX_TASK_BUDGET_USD {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("budget_cap_usd must be in (0, {MAX_TASK_BUDGET_USD}]"),
            ));
        }

        // 1. Seed from template strictly scoped to this project (#16).
        let template = match input.template_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(tid) => Some(self.team_store.get_template_for_project(tid, &project.project_id)?),
            None => None,
        };
        let loop_policy = input
            .loop_policy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| template.as_ref().map(|t| t.loop_policy.clone()))
            .unwrap_or_else(default_loop_policy);
        validate_loop_policy(&loop_policy)?;

        let effective_rounds = input
            .max_review_rounds
            .or_else(|| template.as_ref().map(|t| t.max_review_rounds))
            .unwrap_or(DEFAULT_MAX_REVIEW_ROUNDS);

        let mut raw_bindings: BTreeMap<String, RoleBindingInput> = BTreeMap::new();
        if let Some(tpl) = &template {
            for (role, rb) in &tpl.role_bindings {
                raw_bindings.insert(
                    role.clone(),
                    RoleBindingInput {
                        alias: rb.alias.clone(),
                        harness: Some(rb.harness.clone()),
                        model: Some(rb.model.clone()),
                        effort: rb.effort.clone(),
                    },
                );
            }
        }

        // 2. Parse natural-language role-model mentions (`alias` AND explicit `harness/model`)
        //    plus detect unresolved model slots so review/roles are NEVER silently dropped (#8, Round-10 P2 #2).
        let aliases = self.v2_store.list_aliases()?;
        let catalog_models: HashSet<String> = self
            .catalog
            .build_catalog(&self.v2_store, &self.providers, false)
            .map(|c| {
                c.models
                    .into_iter()
                    .map(|m| {
                        format!("{}/{}", m.harness.to_ascii_lowercase(), m.model_id.to_ascii_lowercase())
                    })
                    .collect()
            })
            .unwrap_or_default();
        let nl_parsed = parse_nl_roles_strict_with_catalog(goal, &aliases, &catalog_models);
        for (role, alias_or_spec) in nl_parsed.bindings {
            if let Some((h, m)) = alias_or_spec.split_once('/') {
                raw_bindings.insert(
                    role,
                    RoleBindingInput {
                        alias: None,
                        harness: Some(h.to_owned()),
                        model: Some(m.to_owned()),
                        effort: None,
                    },
                );
            } else {
                raw_bindings.insert(
                    role,
                    RoleBindingInput { alias: Some(alias_or_spec), harness: None, model: None, effort: None },
                );
            }
        }

        // 3. Apply explicit role_bindings overrides.
        if let Some(explicit) = &input.role_bindings {
            for (role, spec) in explicit {
                let key = normalize_role_name(role)?;
                raw_bindings.insert(key, spec.clone());
            }
        }

        // 4. Collect unresolved & ambiguous NL slots ONLY if not explicitly satisfied by explicit bindings (#7).
        let mut missing_providers = Vec::new();
        let mut unresolved_roles = Vec::new();
        let mut required_roles_set: HashSet<String> = raw_bindings.keys().cloned().collect();
        for (role, token, reason) in nl_parsed.unresolved {
            required_roles_set.insert(role.clone());
            if input.role_bindings.as_ref().is_some_and(|m| m.contains_key(&role)) {
                continue;
            }
            unresolved_roles.push(UnresolvedRoleSlot {
                role: role.clone(),
                token: Some(token.clone()),
                reason: reason.clone(),
            });
            missing_providers.push(MissingProviderDetail {
                role: role.clone(),
                alias: Some(token.clone()),
                harness: "unknown".into(),
                model: token,
                effort: None,
                reason,
                required_action: Some("configure_alias".into()),
            });
        }
        if nl_parsed.review_requested {
            required_roles_set.insert("reviewer".into());
            if !raw_bindings.contains_key("reviewer")
                && !missing_providers.iter().any(|m| m.role == "reviewer")
            {
                let reason =
                    "ERR_UNRESOLVED_REVIEWER: goal requested review but no reviewer model could be resolved"
                        .to_owned();
                unresolved_roles.push(UnresolvedRoleSlot {
                    role: "reviewer".into(),
                    token: None,
                    reason: reason.clone(),
                });
                missing_providers.push(MissingProviderDetail {
                    role: "reviewer".into(),
                    alias: None,
                    harness: "unknown".into(),
                    model: String::new(),
                    effort: None,
                    reason,
                    required_action: Some("specify_reviewer".into()),
                });
            }
        }

        // 5. Default implementer & lead only when nothing unresolved blocked them.
        if !raw_bindings.keys().any(|r| !is_readonly_role(r))
            && !missing_providers.iter().any(|m| !is_readonly_role(&m.role))
        {
            let def_model = project
                .default_model
                .clone()
                .or_else(|| crate::v2_store::default_model_for_harness(&project.default_harness))
                .unwrap_or_else(|| "gemini-4-neon-high".into());
            raw_bindings.insert(
                "implementer".into(),
                RoleBindingInput {
                    alias: None,
                    harness: Some(project.default_harness.clone()),
                    model: Some(def_model),
                    effort: project.default_effort.clone(),
                },
            );
        }
        if !raw_bindings.contains_key("lead") {
            let lead_src = raw_bindings
                .get("implementer")
                .or_else(|| raw_bindings.iter().find(|(r, _)| !is_readonly_role(r)).map(|(_, v)| v))
                .or_else(|| raw_bindings.values().next())
                .cloned();
            if let Some(src) = lead_src {
                raw_bindings.insert("lead".into(), src);
            }
        }

        // 6. Strict resolution & preflight (including known 0% quota check!) against EVERY role.
        let mut role_bindings = BTreeMap::new();
        for (role, spec) in raw_bindings {
            match self.resolve_and_preflight_role(&project, &role, &spec, false) {
                Ok(binding) => {
                    role_bindings.insert(role, binding);
                }
                Err(boxed) => {
                    let (partial_binding, missing) = *boxed;
                    role_bindings.insert(role, partial_binding);
                    missing_providers.push(missing);
                }
            }
        }

        // 7. Determine writer role whitelist & features (#7).
        let default_impl_role = if role_bindings.contains_key("implementer") {
            "implementer".to_owned()
        } else {
            role_bindings
                .keys()
                .find(|r| !is_readonly_role(r))
                .cloned()
                .unwrap_or_else(|| "implementer".into())
        };

        // #17: Scrub `goal` BEFORE deriving/truncating default features so secrets are never split,
        // and scrub explicit `FeatureInput` titles & descriptions as well!
        let scrubbed_goal = scrub(goal);
        let features = match &input.features {
            Some(list) if !list.is_empty() => {
                let mut seen = HashSet::new();
                let mut out = Vec::with_capacity(list.len());
                for (i, f) in list.iter().enumerate() {
                    let fid = f
                        .feature_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("feature-{}", i + 1));
                    if !seen.insert(fid.clone()) {
                        return Err(M1Error::new(
                            ErrorCode::InvalidArgument,
                            format!("duplicate feature_id {fid:?}"),
                        ));
                    }
                    let title = f.title.trim();
                    if title.is_empty() {
                        return Err(M1Error::new(
                            ErrorCode::InvalidArgument,
                            format!("feature {fid:?} title must not be empty"),
                        ));
                    }
                    let role = match f.role.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        Some(r) => normalize_role_name(r)?,
                        None => default_impl_role.clone(),
                    };
                    if is_readonly_role(&role) || !unresolved_roles.iter().any(|u| u.role == role) {
                        validate_writer_role(&role, &role_bindings)?;
                    }
                    let clean_title = scrub(title);
                    let clean_desc = f
                        .description
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(scrub)
                        .unwrap_or_else(|| clean_title.clone());
                    out.push(ParsedFeatureSpec {
                        feature_id: fid,
                        title: clean_title,
                        description: clean_desc,
                        role,
                    });
                }
                out
            }
            _ => {
                if loop_policy == "parallel_and_verify"
                    && role_bindings.contains_key("frontend")
                    && role_bindings.contains_key("backend")
                {
                    vec![
                        ParsedFeatureSpec {
                            feature_id: "feature-frontend".into(),
                            title: format!("Frontend: {}", clip_str(&scrubbed_goal, 60)),
                            description: scrubbed_goal.clone(),
                            role: "frontend".into(),
                        },
                        ParsedFeatureSpec {
                            feature_id: "feature-backend".into(),
                            title: format!("Backend: {}", clip_str(&scrubbed_goal, 60)),
                            description: scrubbed_goal.clone(),
                            role: "backend".into(),
                        },
                    ]
                } else if loop_policy == "compete_and_select"
                    && role_bindings.contains_key("candidate_a")
                    && role_bindings.contains_key("candidate_b")
                {
                    vec![
                        ParsedFeatureSpec {
                            feature_id: "candidate-a".into(),
                            title: format!("Candidate A: {}", clip_str(&scrubbed_goal, 60)),
                            description: scrubbed_goal.clone(),
                            role: "candidate_a".into(),
                        },
                        ParsedFeatureSpec {
                            feature_id: "candidate-b".into(),
                            title: format!("Candidate B: {}", clip_str(&scrubbed_goal, 60)),
                            description: scrubbed_goal.clone(),
                            role: "candidate_b".into(),
                        },
                    ]
                } else {
                    parse_nl_features(&scrubbed_goal, &default_impl_role)
                }
            }
        };

        for role in role_bindings.keys() {
            required_roles_set.insert(role.clone());
        }
        for f in &features {
            required_roles_set.insert(f.role.clone());
        }
        let mut required_roles: Vec<String> = required_roles_set.into_iter().collect();
        required_roles.sort();

        let repo_path = Path::new(&project.repo_path);
        let snap = inspect_git_snapshot(repo_path);
        if !snap.is_git_repo {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("project {:?} is not a Git repository", project.repo_path),
            ));
        }
        let project_combo = self.m1.project_combo_test_cmd(repo_path)?;
        let raw_combo_test_cmd = input
            .combo_test_cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or(project_combo);

        let requires_approval = project.is_strict();
        let target_branch = input
            .target_branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or(snap.branch)
            .or(project.default_branch)
            .unwrap_or_else(|| "main".into());

        Ok(ParsedTeamPlan {
            project_id: project.project_id,
            goal: scrub(goal),
            template_id: template.map(|t| t.template_id),
            target_branch,
            loop_policy,
            combo_test_cmd: raw_combo_test_cmd.as_deref().map(scrub),
            max_review_rounds: effective_rounds,
            budget_cap_usd,
            role_bindings,
            required_roles,
            unresolved_roles,
            features,
            preflight_ok: missing_providers.is_empty(),
            requires_approval,
            missing_providers,
        })
    }

    // ------------------------------------------------------------------ Team Lifecycle

    pub fn create_team(self: &Arc<Self>, input: CreateTeamInput) -> Result<Value, M1Error> {
        let project = self.open_project(&input.project_id)?;
        // Enforce session ownership; if omitted and project has no active session, create one
        // specifically for this project — scrub goal BEFORE truncating so secrets are never split (#15, #16).
        let session_id = match input.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(sid) => {
                let sess = self.v2_store.get_session(sid)?;
                if sess.project_id != project.project_id {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!("session {sid:?} does not belong to project {:?}", project.project_id),
                    ));
                }
                sess.session_id
            }
            None => {
                let sessions = self.v2_store.list_sessions(Some(&project.project_id), false)?;
                if let Some(first) = sessions.first() {
                    first.session_id.clone()
                } else {
                    let scrubbed_goal = scrub(input.goal.trim());
                    let created_sess = self.v2_store.create_session(NewSessionInput {
                        session_id: None,
                        project_id: project.project_id.clone(),
                        title: Some(format!("Team: {}", clip_str(&scrubbed_goal, 48))),
                        harness: None,
                        model: None,
                        effort: None,
                        branch_name: None,
                        imported_from: None,
                        external_session_id: None,
                    })?;
                    created_sess.session_id
                }
            }
        };

        // Keep raw combo_test_cmd for sandbox execution; `TeamRun` display copies are scrubbed on read (#15).
        let raw_combo_cmd = input
            .combo_test_cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| self.m1.project_combo_test_cmd(Path::new(&project.repo_path)).ok().flatten());

        let parsed = self.parse_plan(&PlanParseInput {
            project_id: input.project_id,
            goal: input.goal,
            template_id: input.template_id,
            loop_policy: input.loop_policy,
            combo_test_cmd: input.combo_test_cmd,
            role_bindings: input.role_bindings,
            features: input.features,
            max_review_rounds: input.max_review_rounds,
            budget_cap_usd: input.budget_cap_usd,
            target_branch: input.target_branch,
        })?;

        let features: Vec<NewTeamFeatureInput> = parsed
            .features
            .iter()
            .map(|f| NewTeamFeatureInput {
                feature_id: f.feature_id.clone(),
                title: f.title.clone(),
                description: f.description.clone(),
                role: f.role.clone(),
            })
            .collect();

        // Strict preflight gate: NEVER silently downgrade!
        if !parsed.preflight_ok {
            let team = self.team_store.create_team(NewTeamRunInput {
                project_id: project.project_id,
                policy_version: project.policy_version,
                session_id,
                goal: parsed.goal,
                template_id: parsed.template_id,
                loop_policy: parsed.loop_policy,
                combo_test_cmd: raw_combo_cmd,
                role_bindings: parsed.role_bindings,
                required_roles: parsed.required_roles,
                unresolved_roles: parsed.unresolved_roles,
                features,
                max_review_rounds: parsed.max_review_rounds,
                budget_cap_usd: parsed.budget_cap_usd,
                target_branch: parsed.target_branch,
                status: TeamRunStatus::AwaitingAuth,
                missing_providers: parsed.missing_providers,
                approval_id: None,
            })?;
            self.emit_team_updated(&team, "awaiting_auth");
            return Ok(json!({
                "team": team,
                "workers": [],
                "preflight_ok": false,
            }));
        }

        // Verify target branch exists in repository before creating active team.
        let repo_dir = Path::new(&project.repo_path);
        let _ = git_rev_parse_branch(repo_dir, &parsed.target_branch)?;

        let team = self.team_store.create_team(NewTeamRunInput {
            project_id: project.project_id.clone(),
            policy_version: project.policy_version,
            session_id,
            goal: parsed.goal,
            template_id: parsed.template_id,
            loop_policy: parsed.loop_policy,
            combo_test_cmd: raw_combo_cmd,
            role_bindings: parsed.role_bindings.clone(),
            required_roles: parsed.required_roles,
            unresolved_roles: parsed.unresolved_roles,
            features,
            max_review_rounds: parsed.max_review_rounds,
            budget_cap_usd: parsed.budget_cap_usd,
            target_branch: parsed.target_branch,
            status: TeamRunStatus::Planning,
            missing_providers: Vec::new(),
            approval_id: None,
        })?;

        let lead_rb =
            parsed.role_bindings.get("lead").or_else(|| parsed.role_bindings.values().next()).ok_or_else(
                || M1Error::new(ErrorCode::InvalidArgument, "no role bindings available for lead"),
            )?;
        let lead_worker = self.team_store.create_worker(NewTeamWorkerInput {
            team_id: team.team_id.clone(),
            feature_id: None,
            name: format!("Lead ({})", lead_rb.alias.as_deref().unwrap_or(&lead_rb.model)),
            role: "lead".into(),
            harness: lead_rb.harness.clone(),
            model: lead_rb.model.clone(),
            effort: lead_rb.effort.clone(),
            workspace_mode: WorkspaceMode::ReadOnlySnapshot,
            worktree_path: None,
            branch_name: None,
            status: TeamWorkerStatus::Pending,
        })?;
        self.emit_worker_updated(&lead_worker, "created");
        self.emit_team_updated(&team, "created");

        self.spawn_driver(&team.team_id);

        let workers = self.team_store.list_workers(&team.team_id)?;
        let current = self.team_store.get_team(&team.team_id)?;
        Ok(json!({
            "team": current,
            "workers": workers,
            "preflight_ok": true,
        }))
    }

    /// Re-runs strict preflight (including live provider + quota refresh + required/unresolved role
    /// slot verification) for a team suspended in `awaiting_auth` or `paused` (#7, #9).
    /// NEVER silently drops an unresolved required role (such as `reviewer`)!
    pub fn resume_team(
        self: &Arc<Self>,
        team_id: &str,
        role_bindings_override: Option<BTreeMap<String, RoleBindingInput>>,
        pending_input_action: Option<PendingInputAction>,
    ) -> Result<Value, M1Error> {
        let mut team = self.team_store.get_team(team_id)?;
        // Round-12 P2: If Stage-1 invalidated a mismatched approval and Stage-2 team-DB freeze
        // failed, calling `v2.team.resume` reconciles the stranded `pending_approval` online
        // without requiring a daemon restart!
        if team.status == TeamRunStatus::AwaitingApproval
            && let Some(aid) = team.approval_id.clone()
            && let Ok((app, _)) = self.v2_store.approval_body(&aid)
            && app.state == "invalidated"
        {
            if let Some(reconciled_err) = self.reconcile_invalidated_pending_execution(&app)? {
                return Err(reconciled_err);
            }
            team = self.team_store.get_team(team_id)?;
        }
        if !matches!(team.status, TeamRunStatus::AwaitingAuth | TeamRunStatus::Paused) {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("team {team_id:?} is in status {:?}, not awaiting_auth or paused", team.status),
            ));
        }
        let project = self.open_project(&team.project_id)?;

        // Refresh provider auth + quota live so restored login/quota is seen immediately.
        let _ = self.providers.probe_all(true);

        let mut effective_bindings = team.role_bindings.clone();
        let mut missing = Vec::new();
        let mut explicitly_supplied: HashSet<String> = HashSet::new();

        // Allow user to explicitly supply bindings for unresolved/missing roles on resume (#7).
        if let Some(overrides) = role_bindings_override {
            for (role, spec) in overrides {
                let role_key = normalize_role_name(&role)?;
                explicitly_supplied.insert(role_key.clone());
                match self.resolve_and_preflight_role(&project, &role_key, &spec, true) {
                    Ok(binding) => {
                        effective_bindings.insert(role_key, binding);
                    }
                    Err(boxed) => {
                        let (partial, miss) = *boxed;
                        effective_bindings.insert(role_key, partial);
                        missing.push(miss);
                    }
                }
            }
        }

        // #7: Check ALL persisted `unresolved_roles` — any still not explicitly supplied MUST stay blocked!
        for slot in &team.unresolved_roles {
            if !explicitly_supplied.contains(&slot.role) {
                missing.push(MissingProviderDetail {
                    role: slot.role.clone(),
                    alias: slot.token.clone(),
                    harness: "unknown".into(),
                    model: slot.token.clone().unwrap_or_default(),
                    effort: None,
                    reason: slot.reason.clone(),
                    required_action: Some(if slot.role == "reviewer" {
                        "specify_reviewer".into()
                    } else {
                        "configure_alias".into()
                    }),
                });
            }
        }

        // #7: Check ALL persisted `required_roles` — every required role MUST have a valid binding!
        for req_role in &team.required_roles {
            if !effective_bindings.contains_key(req_role) && !missing.iter().any(|m| m.role == *req_role) {
                missing.push(MissingProviderDetail {
                    role: req_role.clone(),
                    alias: None,
                    harness: "unknown".into(),
                    model: String::new(),
                    effort: None,
                    reason: format!(
                        "ERR_UNRESOLVED_ROLE_BINDING: required role {req_role:?} still has no resolved binding"
                    ),
                    required_action: Some(if req_role == "reviewer" {
                        "specify_reviewer".into()
                    } else {
                        "configure_alias".into()
                    }),
                });
            }
        }

        for (role, rb) in &effective_bindings {
            if missing.iter().any(|m| m.role == *role) {
                continue;
            }
            if let Err(e) = self.ensure_runtime_allowed(&project, rb, true) {
                missing.push(MissingProviderDetail {
                    role: role.clone(),
                    alias: rb.alias.clone(),
                    harness: rb.harness.clone(),
                    model: rb.model.clone(),
                    effort: rb.effort.clone(),
                    reason: e.to_string(),
                    required_action: action_for_error(&e.to_string(), &rb.harness),
                });
            }
        }
        if !missing.is_empty() {
            let suspended = self.team_store.suspend_for_auth_cas(
                team_id,
                Some(team.version),
                &missing,
                "ERR_PREFLIGHT_FAILED: required roles, providers, or quotas are still unavailable",
            )?;
            self.emit_team_updated(&suspended, "awaiting_auth");
            return Ok(json!({
                "team": suspended,
                "preflight_ok": false,
                "missing_providers": missing,
            }));
        }

        // Verify target branch exists before resuming.
        let repo_dir = Path::new(&project.repo_path);
        let _ = git_rev_parse_branch(repo_dir, &team.target_branch)?;

        // #10: If rebinding a role that owns a `Fixing` feature with a prior `commit_sha`, verify
        // that commit is still reachable in Git so replacement worker can safely branch from it!
        for feat in &team.features {
            if feat.status == TeamFeatureStatus::Fixing
                && team.role_bindings.get(&feat.role) != effective_bindings.get(&feat.role)
                && let Some(sha) = feat.commit_sha.as_deref()
            {
                let check = run_git(repo_dir, &["cat-file", "-e", &format!("{sha}^{{commit}}")], None)?;
                if !check.success() {
                    return Err(M1Error::new(
                        ErrorCode::Git,
                        format!(
                            "ERR_REBIND_MIGRATION_UNSAFE: feature {:?} prior commit {sha} is unreachable in repo; cannot safely replace implementer",
                            feat.feature_id
                        ),
                    ));
                }
            }
        }

        // #8 & #10: Use persisted `team.planning_completed` (never prematurely mark round-2 planning
        // done!) and atomically retire superseded workers on role rebind while checking no open
        // executions block rebind!
        let next_status =
            if team.planning_completed { TeamRunStatus::Running } else { TeamRunStatus::Planning };
        let (resumed, retired_workers) = self.team_store.resume_after_preflight_cas(
            team_id,
            team.version,
            project.policy_version,
            &effective_bindings,
            next_status,
            pending_input_action,
        )?;
        for rw in retired_workers {
            self.emit_worker_updated(&rw, "superseded");
        }

        // Ensure a non-terminal Lead worker exists matching the active `lead` binding!
        let workers = self.team_store.list_workers(team_id)?;
        let has_active_lead = workers.iter().any(|w| w.role == "lead" && !w.status.is_terminal());
        if !has_active_lead
            && let Some(lead_rb) =
                effective_bindings.get("lead").or_else(|| effective_bindings.values().next())
        {
            let lw = self.team_store.create_worker(NewTeamWorkerInput {
                team_id: team.team_id.clone(),
                feature_id: None,
                name: format!("Lead ({})", lead_rb.alias.as_deref().unwrap_or(&lead_rb.model)),
                role: "lead".into(),
                harness: lead_rb.harness.clone(),
                model: lead_rb.model.clone(),
                effort: lead_rb.effort.clone(),
                workspace_mode: WorkspaceMode::ReadOnlySnapshot,
                worktree_path: None,
                branch_name: None,
                status: TeamWorkerStatus::Pending,
            })?;
            self.emit_worker_updated(&lw, "created");
        }

        self.emit_team_updated(&resumed, "resumed");
        self.spawn_driver(team_id);

        Ok(json!({
            "team": resumed,
            "preflight_ok": true,
            "missing_providers": [],
        }))
    }

    pub fn get_team(&self, team_id: &str) -> Result<Value, M1Error> {
        let team = self.team_store.get_team(team_id)?;
        let workers = self.team_store.list_workers(team_id)?;
        let tool_calls = self.team_store.list_tool_calls(team_id)?;
        Ok(json!({
            "team": team,
            "workers": workers,
            "tool_calls": tool_calls,
        }))
    }

    #[allow(dead_code)]
    pub fn list_teams(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TeamRun>, M1Error> {
        self.team_store.list_teams(project_id, session_id, limit)
    }

    pub fn list_teams_page(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        statuses: Option<&[TeamRunStatus]>,
        cursor: Option<&crate::team_store::TeamListCursor>,
        offset: usize,
        limit: usize,
    ) -> Result<crate::team_store::TeamListPage, M1Error> {
        self.team_store.list_teams_page_budgeted(
            project_id,
            session_id,
            statuses,
            cursor,
            offset,
            limit,
            crate::team_store::MAX_TEAM_LIST_RESPONSE_BYTES,
        )
    }

    // ------------------------------------------------------------------ Worker Intervention

    pub fn list_worker_messages(
        &self,
        worker_id: &str,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<TeamWorkerMessage>, M1Error> {
        let _ = self.team_store.get_worker(worker_id)?;
        self.team_store.list_worker_messages(worker_id, after_id, limit)
    }

    /// Single-transaction `user_steer` (#6):
    /// Atomically verifies deliverable phase (rejecting terminal/stopping workers AND Lead/worker
    /// on its final running model call), inserts the redacted steer, and if an unstarted
    /// `intent`/`pending_approval` execution exists, revokes it & transitions `team_runs` in ONE
    /// SQLite transaction before stopping graphs and waking the driver!
    pub fn steer_worker(self: &Arc<Self>, worker_id: &str, message: &str) -> Result<Value, M1Error> {
        let out = self.team_store.steer_worker_tx(worker_id, message)?;
        self.emit_worker_message(&out.message);
        for gid in &out.graphs_to_stop {
            let _ = self.m1.discard_node(gid, NODE);
            self.drop_graph_approval(gid);
        }
        for aid in &out.approvals_to_drop {
            self.drop_approval_id(aid);
        }
        if out.reapproval_triggered {
            self.emit_team_updated(&out.team, "steer_invalidated_approval");
        }
        if out.reapproval_triggered || out.reschedule_needed {
            self.spawn_driver(&out.team.team_id);
        }
        Ok(json!({
            "message": out.message,
            "worker": out.worker,
            "reapproval_triggered": out.reapproval_triggered,
        }))
    }

    /// Two-phase pause / resume (#2, #5):
    /// Pause persists `status = 'stopping'` FIRST, confirms M1 stop succeeded (freezing in
    /// `awaiting_user` without clearing graph/worktree if stop fails/times out), and then
    /// atomically settles to `paused` with scoped `active_execution_id` clearing!
    pub fn pause_worker(self: &Arc<Self>, worker_id: &str, resume: bool) -> Result<TeamWorker, M1Error> {
        if resume {
            let (updated, next_team) = self.team_store.resume_paused_worker_cas(worker_id)?;
            let msg = self.team_store.append_worker_message(
                worker_id,
                &updated.team_id,
                "system",
                "user",
                "Worker resumed by user.",
                true,
            )?;
            self.emit_worker_message(&msg);
            self.emit_worker_updated(&updated, "resumed");
            self.emit_team_updated(&next_team, "resumed");
            if next_team.status.is_active() {
                self.spawn_driver(&next_team.team_id);
            }
            return Ok(updated);
        }

        let (stopping_w, _, graphs_to_stop, approvals_to_drop) =
            self.team_store.begin_stop_worker_cas(worker_id, false)?;
        self.emit_worker_updated(&stopping_w, "stopping");
        self.fire_stage_hook("after_begin_pause_stop");
        if let Err(e) = self.stop_graphs_confirmed(&graphs_to_stop) {
            let why = format!("ERR_STOP_TIMEOUT_RECONCILING: failed to confirm worker stop: {e}");
            let (sw, frozen) =
                self.team_store.mark_stop_failed_reconciling(worker_id, Some(stopping_w.stop_gen), &why)?;
            self.emit_worker_updated(&sw, "stop_reconciling");
            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            return Err(e);
        }

        // #3: Enforce `stop_gen` + `stopped_graphs` CAS BEFORE dropping approvals so a delayed
        // pause superseded by policy freeze + resume NEVER cancels a newer execution!
        let (updated, next_team) =
            self.team_store.finish_pause_worker_cas(worker_id, stopping_w.stop_gen, &graphs_to_stop)?;
        for gid in &graphs_to_stop {
            self.drop_graph_approval(gid);
        }
        for aid in &approvals_to_drop {
            self.drop_approval_id(aid);
        }
        let msg = self.team_store.append_worker_message(
            worker_id,
            &updated.team_id,
            "system",
            "user",
            "Worker paused by user.",
            true,
        )?;
        self.emit_worker_message(&msg);
        self.emit_worker_updated(&updated, "paused");
        self.emit_team_updated(
            &next_team,
            if next_team.status == TeamRunStatus::Paused { "paused" } else { "worker_paused" },
        );
        Ok(updated)
    }

    /// Two-phase discard (#2, #5, #15):
    /// 1. Pre-verifies worktree ownership/cleanliness.
    /// 2. Atomically persists `stopping` (freezing dispatch & bumping version) and collects ALL
    ///    open executions/approvals on this worker AND its feature.
    /// 3. Confirms M1 stop succeeded — on timeout/failure freezes `awaiting_user` preserving graph & worktree!
    /// 4. Atomically finishes discard in SQLite, removes worktree & branch via CAS `update-ref -d`,
    ///    and actively wakes the driver (`spawn_driver`) if the team transitioned out of `awaiting_approval`!
    pub fn discard_worker(self: &Arc<Self>, worker_id: &str, reason: Option<&str>) -> Result<Value, M1Error> {
        let worker_before = self.team_store.get_worker(worker_id)?;
        let team_before = self.team_store.get_team(&worker_before.team_id)?;
        let project = self.v2_store.get_project(&team_before.project_id).ok();

        if let Some(wt) = worker_before.worktree_path.as_deref()
            && Path::new(wt).exists()
        {
            let repo_dir = worker_before
                .worktree_repo_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| project.as_ref().map(|p| PathBuf::from(&p.repo_path)))
                .ok_or_else(|| {
                    M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_WORKTREE_OWNERSHIP_MISMATCH: cannot verify repository ownership for worker worktree",
                    )
                })?;
            let branch = worker_before.branch_name.as_deref().ok_or_else(|| {
                M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: worker worktree has no bound branch_name",
                )
            })?;
            self.verify_worktree_ownership(
                &repo_dir,
                &team_before.project_id,
                &team_before.team_id,
                &worker_before,
                Path::new(wt),
                branch,
                true,
            )?;
        }

        // Phase 1: persist `stopping` BEFORE stopping M1 (#2).
        let (stopping_w, _, graphs_to_stop, approvals_to_drop) =
            self.team_store.begin_stop_worker_cas(worker_id, true)?;
        self.emit_worker_updated(&stopping_w, "stopping");
        self.fire_stage_hook("after_begin_discard_stop");

        // Phase 2: confirm M1 actually stopped every graph before settling or deleting worktree!
        if let Err(e) = self.stop_graphs_confirmed(&graphs_to_stop) {
            let why =
                format!("ERR_STOP_TIMEOUT_RECONCILING: failed to confirm worker stop before discard: {e}");
            let (sw, frozen) =
                self.team_store.mark_stop_failed_reconciling(worker_id, Some(stopping_w.stop_gen), &why)?;
            self.emit_worker_updated(&sw, "stop_reconciling");
            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            return Err(e);
        }

        // Phase 3: single-tx discard settlement enforcing `stop_gen` + `stopped_graphs` CAS (#2, #3, #5).
        let note = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|r| format!("Worker discarded by user: {r}"))
            .unwrap_or_else(|| "Worker discarded by user; isolated worktree cleaned up.".to_owned());
        let (mut updated, next_team, proposal_invalidated) = self.team_store.finish_discard_worker_cas(
            worker_id,
            stopping_w.stop_gen,
            &graphs_to_stop,
            &note,
        )?;
        for gid in &graphs_to_stop {
            self.drop_graph_approval(gid);
        }
        for aid in &approvals_to_drop {
            self.drop_approval_id(aid);
        }

        // Phase 4: checked worktree & CAS branch cleanup (#15).
        let mut worktree_removed = false;
        if let Some(wt) = worker_before.worktree_path.as_deref() {
            let repo_dir = worker_before
                .worktree_repo_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| project.as_ref().map(|p| PathBuf::from(&p.repo_path)));
            worktree_removed = self.cleanup_worktree_checked(
                repo_dir.as_deref(),
                &team_before.project_id,
                &team_before.team_id,
                &worker_before,
                Path::new(wt),
                worker_before.branch_name.as_deref(),
            )?;
            if worktree_removed {
                updated = self.team_store.clear_worker_worktree_metadata(worker_id)?;
            }
        }
        if proposal_invalidated
            && let Some(prop) = &team_before.integration_proposal
            && let Some(proj) = &project
        {
            let _ = self.delete_owned_branch_cas(
                Path::new(&proj.repo_path),
                &team_before.project_id,
                &team_before.team_id,
                None,
                &prop.candidate_branch,
            );
        }

        let msg = self.team_store.append_worker_message(
            worker_id,
            &worker_before.team_id,
            "system",
            "user",
            &note,
            true,
        )?;
        self.emit_worker_message(&msg);
        self.emit_worker_updated(&updated, "discarded");
        self.emit_team_updated(
            &next_team,
            if proposal_invalidated { "proposal_invalidated" } else { "feature_discarded" },
        );

        // #5: Actively wake the driver if discarding unblocked the team (e.g. `awaiting_approval` -> `running`)!
        if next_team.status.is_active() {
            self.spawn_driver(&next_team.team_id);
        }

        Ok(json!({
            "worker": updated,
            "worktree_removed": worktree_removed,
            "proposal_invalidated": proposal_invalidated,
        }))
    }

    // ------------------------------------------------------------------ User Decision & Integration

    pub fn user_decision(
        self: &Arc<Self>,
        team_id: &str,
        decision: UserDecisionKind,
        feature_id: Option<&str>,
        note: Option<&str>,
    ) -> Result<TeamRun, M1Error> {
        let team = self.team_store.get_team(team_id)?;
        if decision == UserDecisionKind::Cancel {
            return self.cancel_team(team_id, note);
        }
        if !matches!(team.status, TeamRunStatus::AwaitingUser | TeamRunStatus::Paused) {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("team {team_id:?} is in status {:?}, not awaiting_user", team.status),
            ));
        }

        if decision == UserDecisionKind::ReconcilePublish {
            if team.pending_merge.is_none() {
                return Err(M1Error::new(
                    ErrorCode::InvalidArgument,
                    "ERR_NO_PENDING_PUBLISH: team has no pending publish intent to reconcile",
                ));
            }
            return self.reconcile_pending_merge(&team);
        }

        if decision == UserDecisionKind::SelectCandidate {
            let winner_id = feature_id.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                M1Error::new(
                    ErrorCode::InvalidArgument,
                    "feature_id is required for select_candidate decision",
                )
            })?;
            // #10: Enforce `compete_and_select`, `awaiting_user`, all candidates finished, and winner `Passed` inside CAS tx!
            let updated = self.team_store.set_selected_feature_cas(team_id, team.version, winner_id)?;
            self.emit_team_updated(&updated, "candidate_selected");
            self.spawn_driver(team_id);
            return Ok(updated);
        }

        // #6: Explicit unlock / finish when suspended at Lead `orchestrate_sub_round` cap (`ERR_LEAD_MAX_TURNS`)!
        if decision == UserDecisionKind::FinishOrchestration {
            if !team.planning_completed || !team.lead_step_pending {
                return Err(M1Error::new(
                    ErrorCode::InvalidArgument,
                    "ERR_NO_PENDING_ORCHESTRATION: team has no pending Lead orchestration turn to finish",
                ));
            }
            let updated = self.team_store.finish_lead_orchestration_cas(team_id, team.version)?;
            self.emit_team_updated(&updated, "user_finish_orchestration");
            self.spawn_driver(team_id);
            return Ok(updated);
        }

        if team.planning_completed
            && team.lead_step_pending
            && team.orchestrate_sub_round >= team.orchestrate_sub_round_cap
            && decision == UserDecisionKind::ContinueOneRound
        {
            let (updated, steer_msg) =
                self.team_store.extend_orchestrate_sub_round_cap_cas(team_id, team.version, 1, note)?;
            if let Some(m) = steer_msg {
                self.emit_worker_message(&m);
            }
            self.emit_team_updated(&updated, "user_continue_orchestrate");
            self.spawn_driver(team_id);
            return Ok(updated);
        }

        // If planning itself was paused (e.g. invalid Lead tool call or reconciling Lead),
        // `continue_one_round` lets the user retry Lead planning with optional steer note!
        if !team.planning_completed && decision == UserDecisionKind::ContinueOneRound {
            if let Some(lead) = self
                .team_store
                .list_workers(team_id)?
                .into_iter()
                .rev()
                .find(|w| w.role == "lead" && !w.status.is_terminal())
                && let Some(text) = note.map(str::trim).filter(|s| !s.is_empty())
            {
                let msg = self.team_store.append_worker_message(
                    &lead.worker_id,
                    team_id,
                    "user_steer",
                    "user",
                    text,
                    false,
                )?;
                self.emit_worker_message(&msg);
            }
            let updated = self.team_store.transition_team_status_cas(
                team_id,
                Some(team.version),
                &[TeamRunStatus::AwaitingUser, TeamRunStatus::Paused],
                TeamRunStatus::Planning,
                None,
            )?;
            self.emit_team_updated(&updated, "user_retry_planning");
            self.spawn_driver(team_id);
            return Ok(updated);
        }

        let target_feature = match feature_id {
            Some(fid) => team
                .features
                .iter()
                .find(|f| f.feature_id == fid)
                .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("feature {fid:?} not found")))?
                .clone(),
            None => team
                .features
                .iter()
                .find(|f| f.status == TeamFeatureStatus::AwaitingUser)
                .or_else(|| team.features.iter().find(|f| f.status != TeamFeatureStatus::Passed))
                .ok_or_else(|| {
                    M1Error::new(ErrorCode::InvalidArgument, "no awaiting feature found for decision")
                })?
                .clone(),
        };

        match decision {
            UserDecisionKind::ContinueOneRound => {
                // If awaiting due to reconciling interruption (current_round < max_rounds), allow retry without burning an extra cap.
                let next_max = if target_feature.current_round >= target_feature.max_rounds {
                    if target_feature.max_rounds >= HARD_MAX_REVIEW_ROUNDS {
                        return Err(M1Error::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "ERR_MAX_REVIEW_ROUNDS_HARD_CAP: feature {:?} already reached hard cap ({HARD_MAX_REVIEW_ROUNDS} rounds)",
                                target_feature.feature_id
                            ),
                        ));
                    }
                    target_feature.max_rounds + 1
                } else {
                    target_feature.max_rounds
                };
                if let Some(wid) = target_feature.implementer_worker_id.as_deref()
                    && let Some(text) = note.map(str::trim).filter(|s| !s.is_empty())
                {
                    let msg = self.team_store.append_worker_message(
                        wid,
                        team_id,
                        "user_steer",
                        "user",
                        text,
                        false,
                    )?;
                    self.emit_worker_message(&msg);
                }
                let next_feat_status = if target_feature.commit_sha.is_some() {
                    TeamFeatureStatus::Fixing
                } else {
                    TeamFeatureStatus::Implementing
                };
                let t1 = self.team_store.update_feature_cas(
                    team_id,
                    ExpectedTeam::Version(team.version),
                    &target_feature.feature_id,
                    next_feat_status,
                    None,
                    Some(next_max),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )?;
                let updated = self.team_store.transition_team_status_cas(
                    team_id,
                    Some(t1.version),
                    &[TeamRunStatus::AwaitingUser, TeamRunStatus::Paused],
                    TeamRunStatus::Running,
                    None,
                )?;
                self.emit_team_updated(&updated, "user_continue_one_round");
                self.spawn_driver(team_id);
                Ok(updated)
            }
            UserDecisionKind::AcceptCandidate => {
                if target_feature.commit_sha.is_none() {
                    return Err(M1Error::new(
                        ErrorCode::InvalidArgument,
                        format!("feature {:?} has no candidate commit to accept", target_feature.feature_id),
                    ));
                }
                if team.loop_policy == "compete_and_select" {
                    let updated = self.team_store.set_selected_feature_cas(
                        team_id,
                        team.version,
                        &target_feature.feature_id,
                    )?;
                    self.emit_team_updated(&updated, "candidate_selected");
                    self.spawn_driver(team_id);
                    return Ok(updated);
                }
                let t1 = self.team_store.update_feature_cas(
                    team_id,
                    ExpectedTeam::Version(team.version),
                    &target_feature.feature_id,
                    TeamFeatureStatus::Passed,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )?;
                let updated = self.team_store.transition_team_status_cas(
                    team_id,
                    Some(t1.version),
                    &[TeamRunStatus::AwaitingUser, TeamRunStatus::Paused],
                    TeamRunStatus::Running,
                    None,
                )?;
                self.emit_team_updated(&updated, "user_accept_candidate");
                self.spawn_driver(team_id);
                Ok(updated)
            }
            UserDecisionKind::SelectCandidate
            | UserDecisionKind::FinishOrchestration
            | UserDecisionKind::ReconcilePublish
            | UserDecisionKind::Cancel => unreachable!(),
        }
    }

    /// Bounded paginated reader for the exact fixed-SHA candidate diff (`v2.team.integration.diff`) (#11).
    pub fn get_integration_diff(
        &self,
        team_id: &str,
        candidate_sha: &str,
        offset: u64,
        limit: u64,
    ) -> Result<Value, M1Error> {
        let team = self.team_store.get_team(team_id)?;
        let proposal = team
            .integration_proposal
            .as_ref()
            .ok_or_else(|| M1Error::new(ErrorCode::NotFound, "team has no integration_proposal"))?;
        if proposal.candidate_sha != candidate_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_CANDIDATE_MISMATCH: expected candidate_sha {}, got {candidate_sha}",
                    proposal.candidate_sha
                ),
            ));
        }
        if !proposal.diff_complete {
            return Err(M1Error::new(
                ErrorCode::DiffIncomplete,
                format!(
                    "ERR_DIFF_INCOMPLETE: candidate diff exceeded reviewable limit ({MAX_DIFF_BYTES} bytes)"
                ),
            ));
        }
        let page_limit = limit.clamp(1, MAX_DIFF_PAGE_BYTES);
        let project = self.open_project(&team.project_id)?;
        let repo_dir = PathBuf::from(&project.repo_path);
        let range = format!("{}..{}", proposal.expected_target_sha, proposal.candidate_sha);
        let (chunk, total_bytes, sha256) =
            read_git_diff_page(&repo_dir, &range, offset, page_limit, MAX_DIFF_BYTES)?;
        if !proposal.diff_object_sha256.is_empty() && sha256 != proposal.diff_object_sha256 {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_DIFF_DIGEST_MISMATCH: repository diff bytes changed unexpectedly",
            ));
        }
        let next_offset = offset.saturating_add(chunk.len() as u64);
        let has_more = next_offset < total_bytes;
        Ok(json!({
            "team_id": team.team_id,
            "candidate_sha": proposal.candidate_sha,
            "expected_target_sha": proposal.expected_target_sha,
            "diff_object_sha256": sha256,
            "diff_complete": true,
            "offset": offset,
            "limit": page_limit,
            "chunk_bytes": chunk.len(),
            "total_bytes": total_bytes,
            "has_more": has_more,
            "next_offset": next_offset,
            "chunk_b64": base64::engine::general_purpose::STANDARD.encode(&chunk),
        }))
    }

    /// Single-publisher atomic CAS publication per ADR-002 §1.6 (#11, #12, #13, #14):
    /// - Serialized under `team_lock` -> `repo_lock` alongside `cancel_team`, `on_project_policy_changed`,
    ///   and `reconcile_pending_merge`.
    /// - Enforces combo-test passed, complete diff, mandatory `policy_version`, and full approval binding.
    /// - Freezes `(publish_auth_id, real publisher_id, send_gen, verification_trust, expires_at_ms, publish_ref)`
    ///   in `PendingTeamMerge` BEFORE Git.
    /// - Executes ONE atomic `git update-ref --stdin` transaction strictly per ADR-002 §1.6:
    ///   `start` -> `verify refs/heads/<target> <expected_old>` -> `create refs/heads/wovra/<team>-g<gen> <cand>`
    ///   -> `prepare` -> `commit` (leaving `target_branch` and user working tree untouched!).
    /// - Permanently preserves `PublishReceipt` on `TeamRun` after completion!
    pub fn approve_integration(
        &self,
        team_id: &str,
        candidate_sha: &str,
        expected_target_sha: &str,
        test_digest: &str,
        expected_policy_version: u64,
    ) -> Result<Value, M1Error> {
        let project_id = self.team_store.get_team(team_id)?.project_id;
        // #13: Global lock order `project_lock -> team_lock -> repo_lock` serializes publish
        // deterministically against `v2.project.update`, `v2.project.remove`, and `cancel_team`!
        let plock = self.project_lock(&project_id);
        let _pguard = plock.lock().unwrap_or_else(|e| e.into_inner());
        let tlock = self.team_lock(team_id);
        let _tguard = tlock.lock().unwrap_or_else(|e| e.into_inner());

        let team = self.team_store.get_team(team_id)?;
        if team.status != TeamRunStatus::AwaitingIntegration {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("team {team_id:?} is in status {:?}, not awaiting_integration", team.status),
            ));
        }
        let mut proposal = team
            .integration_proposal
            .clone()
            .ok_or_else(|| M1Error::new(ErrorCode::Internal, "team has no integration_proposal"))?;

        // #11: Gate on combo test passed + complete diff + full approval binding including mandatory `policy_version`!
        if !proposal.tests_run || !proposal.tests_passed {
            return Err(M1Error::new(
                ErrorCode::ComboTestRequired,
                "ERR_COMBO_TEST_REQUIRED: candidate has no passed combo test and cannot be approved",
            ));
        }
        if !proposal.diff_complete {
            return Err(M1Error::new(
                ErrorCode::DiffIncomplete,
                format!(
                    "ERR_DIFF_INCOMPLETE: candidate diff ({} bytes) exceeded reviewable limit ({MAX_DIFF_BYTES} bytes)",
                    proposal.diff_total_bytes
                ),
            ));
        }
        let Some(expected_digest) = proposal.test_digest.as_deref() else {
            return Err(M1Error::new(
                ErrorCode::ComboTestRequired,
                "ERR_COMBO_TEST_REQUIRED: candidate has no test_digest",
            ));
        };
        if expected_digest != test_digest {
            return Err(M1Error::new(
                ErrorCode::ApprovalBindingMismatch,
                format!(
                    "ERR_APPROVAL_BINDING_MISMATCH: expected test_digest {expected_digest}, got {test_digest}"
                ),
            ));
        }
        if proposal.candidate_sha != candidate_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_CANDIDATE_MISMATCH: expected candidate_sha {}, got {candidate_sha}",
                    proposal.candidate_sha
                ),
            ));
        }
        if proposal.expected_target_sha != expected_target_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_TARGET_BRANCH_DRIFT: proposal expected_target_sha {}, caller sent {expected_target_sha}",
                    proposal.expected_target_sha
                ),
            ));
        }

        let project = self.open_project(&team.project_id)?;
        if project.policy_version != proposal.policy_version
            || expected_policy_version != proposal.policy_version
        {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_POLICY_CHANGED: project policy_version is {}, proposal was verified under {}, caller passed {expected_policy_version}",
                    project.policy_version, proposal.policy_version
                ),
            ));
        }

        let repo_dir = PathBuf::from(&project.repo_path);
        let rlock = self.repo_lock(&project.repo_path);
        let _rguard = rlock.lock().unwrap_or_else(|e| e.into_inner());

        // Re-check project policy under both locks to eliminate policy-flip races (#13).
        let fresh_project = self.open_project(&team.project_id)?;
        if fresh_project.policy_version != proposal.policy_version {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_POLICY_CHANGED: project policy_version changed to {} before publish",
                    fresh_project.policy_version
                ),
            ));
        }

        let target_ref = format!("refs/heads/{}", proposal.target_branch);
        let canon_repo = self.proven_repo(&repo_dir)?;
        let candidate_ref = format!("refs/heads/{}", proposal.candidate_branch);
        let candidate = self.owned_branch(&canon_repo, &team.project_id, team_id, None, &candidate_ref)?;
        if candidate.expected_sha != candidate_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {:?} is registered at {}, not at the approved {candidate_sha}",
                    proposal.candidate_branch, candidate.expected_sha
                ),
            ));
        }
        let checked_out_in = find_worktree_for_branch(&repo_dir, &target_ref)?;
        let checked_out_in_main = match checked_out_in {
            Some(wt) if wt == canon_repo => true,
            Some(other_wt) => {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!(
                        "ERR_TARGET_CHECKED_OUT_ELSEWHERE: branch {:?} is checked out in another worktree ({})",
                        proposal.target_branch,
                        other_wt.display()
                    ),
                ));
            }
            None => false,
        };

        if checked_out_in_main && !is_git_worktree_clean(&repo_dir)? {
            return Err(M1Error::new(
                ErrorCode::Git,
                "ERR_WORKING_TREE_DIRTY: main working tree or index has uncommitted changes; clean it before approving integration",
            ));
        }

        // #10: Prove neither the generation namespace (`refs/heads/wovra/<team_id>-g<gen>` / `-g<gen>-*`)
        // nor the unique `publish_auth_id`-derived `publish_ref` exists before invoking Git!
        let next_send_gen = self.team_store.peek_next_publish_send_gen(team_id)?;
        let gen_prefix = format!("refs/heads/wovra/{team_id}-g{next_send_gen}");
        if let RefLookup::Exists(preexisting_sha) = git_lookup_ref_strict(&repo_dir, &gen_prefix)? {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_PUBLISH_REF_ALREADY_EXISTS: publish ref {gen_prefix:?} already exists at {preexisting_sha}; refusing to record publish intent"
                ),
            ));
        }

        // Freeze single-publisher authorization, real per-device publisher_id, project_id, canonical
        // repo_path, monotonic `send_gen`, explicit verification trust level, expiry, pre-absence
        // proof, independent `team_publish_authorizations` row (`state = 'issued'`), and unique
        // `publish_auth_id`-derived `publish_ref` BEFORE Git (ADR-002 §1.6, #10, #12).
        let (_locked_team, intent) = self.team_store.begin_pending_merge(
            team_id,
            team.version,
            proposal.policy_version,
            next_send_gen,
            true,
            &self.publisher_id,
            &team.project_id,
            &canon_repo.display().to_string(),
            &proposal.target_branch,
            &target_ref,
            expected_target_sha,
            candidate_sha,
            test_digest,
            &proposal.diff_object_sha256,
            VERIFICATION_TRUST_LOCAL_SANDBOX,
            PUBLISH_AUTH_TTL_MS,
        )?;

        // Deterministic hook for tests to simulate concurrent drift, cancel, external ref creation,
        // or policy flip right before atomic CAS!
        self.fire_stage_hook("before_git_cas");

        // Re-verify project policy, auth expiry, and exact `intent.publish_ref` absence BEFORE
        // advancing ledger state to `tx_attempted` and mutating Git (#10, #12, #13).
        let policy_now = self.open_project(&team.project_id)?.policy_version;
        if policy_now != intent.policy_version {
            let msg = format!(
                "ERR_POLICY_CHANGED: project policy_version changed from {} to {policy_now} before Git publish",
                intent.policy_version
            );
            let _ = self.team_store.clear_pending_merge(team_id, Some(&msg));
            return Err(M1Error::new(ErrorCode::VersionConflict, msg));
        }
        if now_wall_ms() > intent.expires_at_ms {
            let msg = "ERR_PUBLISH_AUTH_EXPIRED: one-shot publish authorization expired before Git commit";
            let _ = self.team_store.clear_pending_merge(team_id, Some(msg));
            return Err(M1Error::new(ErrorCode::VersionConflict, msg));
        }
        if let RefLookup::Exists(ext_sha) = git_lookup_ref_strict(&repo_dir, &intent.publish_ref)? {
            let msg = format!(
                "ERR_PUBLISH_REF_EXTERNAL_CONFLICT: publish ref {:?} appeared externally at {ext_sha} before git update-ref",
                intent.publish_ref
            );
            let frozen = self.team_store.freeze_pending_merge_ambiguous(team_id, &msg)?;
            self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
            return Err(M1Error::new(ErrorCode::PolicyDenied, msg));
        }

        // #6 & #10: Mark durable authorization `tx_attempted` right before invoking `git update-ref --stdin`!
        self.team_store.mark_publish_tx_attempted(team_id, &intent.publish_auth_id, intent.send_gen)?;

        // Deterministic hook for tests to simulate crash AFTER `tx_attempted` BEFORE Git update-ref (#6)!
        self.fire_stage_hook("after_mark_publish_tx_attempted");

        // Single atomic `git update-ref --create-reflog -m <tag> --stdin` transaction strictly per
        // ADR-002 §1.6 (#6, #12): ONLY `verify` target ref at `expected_target_sha` AND `create`
        // independent `publish_ref` with authorization-bound reflog proof!
        let reflog_tag = publish_reflog_tag(&intent.publish_auth_id, &intent.binding_digest);
        let tx_stdin = format!(
            "start\nverify {} {}\ncreate {} {}\nprepare\ncommit\n",
            target_ref, expected_target_sha, intent.publish_ref, candidate_sha
        );
        let upd = if self.fail_publish_git_signal_once.swap(false, Ordering::SeqCst) {
            GitOut {
                code: None,
                stdout: String::new(),
                stderr: "simulated signal termination (SIGKILL) during git update-ref".into(),
            }
        } else {
            run_git(
                &repo_dir,
                &["update-ref", "--create-reflog", "-m", &reflog_tag, "--stdin"],
                Some(tx_stdin.as_bytes()),
            )?
        };
        if !upd.success() {
            let post_lookup = git_lookup_ref_strict(&repo_dir, &intent.publish_ref);
            let target_lookup = git_lookup_ref_strict(&repo_dir, &intent.target_ref);
            // Round-8 #5 (ADR-002 §1.6): ONLY clear `pending_merge` and report `ERR_TARGET_BRANCH_DRIFT`
            // when Git exited cleanly with a normal non-zero exit code (`code.is_some()`), `publish_ref`
            // is provably `Missing`, AND `target_ref` PROVABLY moved away from `expected_target_sha`!
            // Signal exit (`code=None`), unchanged target SHA, or unreadable/present ref MUST freeze
            // `ERR_PUBLISH_OUTCOME_UNKNOWN` preserving `pending_merge` and blocking re-publish!
            if upd.code.is_some()
                && matches!(post_lookup, Ok(RefLookup::Missing))
                && let Ok(RefLookup::Exists(actual)) = &target_lookup
                && actual != expected_target_sha
            {
                let msg = format!(
                    "ERR_TARGET_BRANCH_DRIFT: atomic update-ref transaction failed for {:?} (expected {expected_target_sha}, actual {actual}): {}",
                    proposal.target_branch,
                    upd.stderr.trim()
                );
                let _ = self.team_store.clear_pending_merge(team_id, Some(&msg));
                return Err(M1Error::new(ErrorCode::VersionConflict, msg));
            }
            let unknown_msg = format!(
                "ERR_PUBLISH_OUTCOME_UNKNOWN: git update-ref exited abnormally or without proven target drift (code={:?}, publish_ref={post_lookup:?}, target_ref={target_lookup:?}, expected_target={expected_target_sha}): {}; preserving pending_merge and refusing automatic clear/re-publish",
                upd.code,
                upd.stderr.trim()
            );
            let frozen = self.team_store.freeze_pending_merge_ambiguous(team_id, &unknown_msg)?;
            self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
            return Err(M1Error::new(ErrorCode::Internal, unknown_msg));
        }

        // Deterministic hook for tests to simulate crash AFTER Git CAS succeeded, BEFORE SQLite writeback!
        self.fire_stage_hook("after_git_cas");

        let pub_lookup = git_lookup_ref_strict(&repo_dir, &intent.publish_ref)?;
        let reflog_ok = pub_lookup == RefLookup::Exists(proposal.candidate_sha.clone())
            && verify_publish_reflog_evidence(
                &repo_dir,
                &intent.publish_ref,
                &proposal.candidate_sha,
                &reflog_tag,
            )?;
        if !reflog_ok {
            let frozen = self.team_store.freeze_pending_merge_ambiguous(
                team_id,
                &format!(
                    "ERR_MERGE_RECONCILE_AMBIGUOUS: post-publish check saw publish_ref={pub_lookup:?} / reflog_ok=false, expected {}",
                    proposal.candidate_sha
                ),
            )?;
            self.emit_team_updated(&frozen, "merge_reconcile_ambiguous");
            return Err(M1Error::new(
                ErrorCode::Internal,
                "post-publish verification ambiguous; frozen for user reconciliation",
            ));
        }

        proposal.approved_at_ms = Some(now_wall_ms());
        proposal.merged_sha = Some(proposal.candidate_sha.clone());
        proposal.publish_ref = Some(intent.publish_ref.clone());
        proposal.publish_auth_id = Some(intent.publish_auth_id.clone());
        proposal.publisher_id = Some(intent.publisher_id.clone());
        proposal.send_gen = Some(intent.send_gen);
        let updated = self.team_store.finalize_pending_merge(
            team_id,
            &intent.publish_auth_id,
            intent.send_gen,
            &proposal,
        )?;

        self.cleanup_team_worktrees(&repo_dir, &team.project_id, team_id, Some(&proposal.candidate_branch));
        self.emit_team_updated(&updated, "completed");

        Ok(json!({
            "team": updated,
            "merged_sha": proposal.candidate_sha,
            "publish_ref": intent.publish_ref,
            "publish_auth_id": intent.publish_auth_id,
            "publisher_id": intent.publisher_id,
            "send_gen": intent.send_gen,
            "target_branch": proposal.target_branch,
        }))
    }

    /// Two-phase serialized CAS team cancellation (#1, #13, #15):
    /// 1. Acquires `team_lock` and atomically persists `stopping` on active workers FIRST
    ///    (refusing if `Completed`/`Failed` or if a `pending_merge` publish transaction is active).
    /// 2. Confirms M1 stopped EVERY graph via `stop_graphs_confirmed` — on `StopTimeout`/error,
    ///    freezes team in `awaiting_user` (`mark_team_stop_failed_reconciling`), preserves
    ///    `stopping` workers & `active_graph_id`, NEVER cleans up worktrees, and returns `Err`!
    /// 3. Drops approvals and atomically settles team into `cancelled` via `finish_cancel_team_cas`.
    /// 4. Performs checked worktree + CAS branch cleanup!
    pub fn cancel_team(&self, team_id: &str, reason: Option<&str>) -> Result<TeamRun, M1Error> {
        let tlock = self.team_lock(team_id);
        let _tguard = tlock.lock().unwrap_or_else(|e| e.into_inner());

        let team_before = self.team_store.get_team(team_id)?;
        let workers_before = self.team_store.list_workers(team_id)?;
        let err_msg = reason.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("cancelled by user");

        // Phase 1: persist team-wide `stopping` BEFORE touching M1 (#1).
        let Some((stopping_team, graphs_to_stop, approvals_to_drop)) =
            self.team_store.begin_cancel_team_stop_cas(team_id)?
        else {
            return self.team_store.get_team(team_id);
        };
        let stop_version = stopping_team.version;
        self.fire_stage_hook("after_begin_cancel_stop");

        // Phase 2: confirm M1 actually stopped every graph before cancelling or deleting worktrees (#1)!
        if let Err(e) = self.stop_graphs_confirmed(&graphs_to_stop) {
            let why = format!("ERR_STOP_TIMEOUT_RECONCILING: failed to confirm team cancel stop: {e}");
            let frozen = self.team_store.mark_team_stop_failed_reconciling(team_id, None, &why)?;
            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            return Err(e);
        }
        for gid in &graphs_to_stop {
            self.drop_graph_approval(gid);
        }
        for aid in &approvals_to_drop {
            self.drop_approval_id(aid);
        }

        // Phase 3: single-tx cancel settlement verifying Phase-1 `stop_version` & `graphs_to_stop` (#1, #13).
        // If Phase 3 ever hits a conflict, explicitly reconcile into `awaiting_user` (never leave team in `stopping`!).
        let updated =
            match self.team_store.finish_cancel_team_cas(team_id, stop_version, &graphs_to_stop, err_msg) {
                Ok(t) => t,
                Err(e) => {
                    let why = format!("ERR_CANCEL_PHASE2_CONFLICT_RECONCILING: {e}");
                    if let Ok(frozen) = self.team_store.mark_team_stop_failed_reconciling(team_id, None, &why)
                    {
                        self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                    }
                    return Err(e);
                }
            };

        // Phase 4: re-read settled worker list AFTER Phase 3 so no late-bound worktree is missed (#12, #15).
        let workers_after = self.team_store.list_workers(team_id).unwrap_or(workers_before);
        let project = self.v2_store.get_project(&team_before.project_id).ok();
        let repo_dir = project.as_ref().map(|p| PathBuf::from(&p.repo_path));
        for worker in workers_after {
            if let Some(wt) = worker.worktree_path.as_deref() {
                let owner_repo =
                    worker.worktree_repo_path.as_deref().map(PathBuf::from).or_else(|| repo_dir.clone());
                if self
                    .cleanup_worktree_checked(
                        owner_repo.as_deref(),
                        &team_before.project_id,
                        team_id,
                        &worker,
                        Path::new(wt),
                        worker.branch_name.as_deref(),
                    )
                    .unwrap_or_else(|e| self.report_kept_worktree(&worker, &e))
                {
                    let _ = self.team_store.clear_worker_worktree_metadata(&worker.worker_id);
                }
            }
            if worker.status == TeamWorkerStatus::Cancelled {
                self.emit_worker_updated(&worker, "cancelled");
            }
        }
        if let Some(dir) = repo_dir.as_deref() {
            if let Some(prop) = &team_before.integration_proposal {
                let _ = self.delete_owned_branch_cas(
                    dir,
                    &team_before.project_id,
                    team_id,
                    None,
                    &prop.candidate_branch,
                );
            }
            // Round-8 #7: Reclaim any persistently registered unbound worktrees/branches left after a
            // failed `bind_worker_worktree` rollback!
            self.reclaim_unbound(team_id);
        }

        self.emit_team_updated(&updated, "cancelled");
        Ok(updated)
    }

    /// Shared two-phase policy-change freeze used by BOTH `on_project_policy_changed` AND
    /// polling/driver policy-drift detection (#1, #2, #13)!
    fn freeze_team_for_policy_change(&self, team_id: &str, new_policy_version: u64, is_strict: bool) {
        let reason = if is_strict {
            "ERR_POLICY_CHANGED: project switched to high sensitivity; subscription workers frozen, call v2.team.resume to re-confirm"
        } else {
            "ERR_POLICY_CHANGED: project policy changed while team was active/awaiting approval; call v2.team.resume to re-confirm"
        };
        let tlock = self.team_lock(team_id);
        let _tguard = tlock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(Some((stopping_team, graphs, approvals))) =
            self.team_store.begin_policy_freeze_stop_cas(team_id, new_policy_version)
        else {
            return;
        };
        let stop_version = stopping_team.version;
        self.fire_stage_hook("after_begin_policy_freeze_stop");
        if let Err(e) = self.stop_graphs_confirmed(&graphs) {
            let why = format!("ERR_STOP_TIMEOUT_RECONCILING: policy freeze stop failed: {e}");
            if let Ok(frozen) =
                self.team_store.mark_team_stop_failed_reconciling(team_id, Some(new_policy_version), &why)
            {
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            }
            return;
        }
        for gid in &graphs {
            self.drop_graph_approval(gid);
        }
        for aid in &approvals {
            self.drop_approval_id(aid);
        }
        let updated = match self.team_store.finish_policy_freeze_cas(
            team_id,
            stop_version,
            &graphs,
            new_policy_version,
            reason,
        ) {
            Ok(Some(t)) => t,
            Ok(None) => return,
            Err(e) => {
                // #1: NEVER silently return leaving team stuck in `stopping`! Reconcile explicitly.
                let why = format!("ERR_POLICY_FREEZE_PHASE2_CONFLICT_RECONCILING: {e}");
                if let Ok(frozen) =
                    self.team_store.mark_team_stop_failed_reconciling(team_id, Some(new_policy_version), &why)
                {
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                }
                return;
            }
        };
        if let Ok(workers) = self.team_store.list_workers(team_id) {
            for w in workers {
                if w.status == TeamWorkerStatus::Paused {
                    self.emit_worker_updated(&w, "frozen_policy_change");
                }
            }
        }
        self.emit_team_updated(&updated, "policy_frozen");
    }

    /// Called by `V2Manager` (while holding `project_lock`) BEFORE mutating project security policy (#11):
    /// refuses policy changes while any team under `project_id` holds an unresolved `pending_merge`!
    pub fn ensure_no_pending_publish_for_policy_change(&self, project_id: &str) -> Result<(), M1Error> {
        if let Some(tid) = self.team_store.has_pending_merge_for_project(project_id)? {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_PENDING_PUBLISH_BLOCKS_POLICY_CHANGE: cannot change security policy of project {project_id:?} while team {tid:?} has an unresolved pending publish; reconcile it first"
                ),
            ));
        }
        Ok(())
    }

    /// Called by `V2Manager` (while holding `project_lock`) on ANY policy change
    /// (`Standard -> HighSensitivity` OR `HighSensitivity -> Standard`).
    /// Uses two-phase stop (`freeze_team_for_policy_change`) so `StopTimeout` freezes into
    /// `awaiting_user` AND never resets any `reconciling`/`stopping` worker back to `paused` (#1, #13)!
    pub fn on_project_policy_changed(&self, project_id: &str, new_policy_version: u64, is_strict: bool) {
        let Ok(teams) = self.team_store.active_teams_for_project(project_id) else {
            return;
        };
        for team in teams {
            self.freeze_team_for_policy_change(&team.team_id, new_policy_version, is_strict);
        }
    }

    /// Called by `V2Manager` BEFORE deleting a project (while holding `project_lock`, #14):
    /// refuses removal if ANY team under `project_id` has an unresolved `pending_merge` intent
    /// (including teams frozen in `awaiting_user` due to dirty working tree), then cancels active
    /// teams propagating any stop-timeout/cancellation failure!
    pub fn on_project_removed(&self, project_id: &str) -> Result<(), M1Error> {
        if let Some(tid) = self.team_store.has_pending_merge_for_project(project_id)? {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_PENDING_PUBLISH_BLOCKS_DELETE: cannot remove project {project_id:?} while team {tid:?} has an unresolved pending publish; reconcile it first"
                ),
            ));
        }
        for team in self.team_store.active_teams_for_project(project_id)? {
            self.cancel_team(&team.team_id, Some("project removed"))?;
        }
        Ok(())
    }

    /// Conditionally invalidates a genuinely mismatched `pending` approval (`WHERE state = 'pending'`)
    /// and ONLY if that CAS wins (`Ok(true)`) conditionally freezes a matching `intent`/`pending_approval`
    /// execution & team into `reconciling`/`awaiting_user` (Round-10 #1, Round-11 #1):
    /// - Propagates ALL SQLite read/write errors (`Err(e)`) instead of swallowing them into `Ok(false)`,
    ///   so a write failure NEVER falls through into `turns.decide_detailed` (never approving, rejecting,
    ///   or cancelling the team) and remains cleanly retryable!
    /// - Returns `Ok(false)` ONLY when the CAS actually ran and matched 0 rows (e.g. a concurrent valid
    ///   `v2.approval.decide` already transitioned `state` out of `pending`).
    /// - NEVER touches `approved`/`used`/`rejected` approvals and NEVER overwrites `starting`/`running`
    ///   or terminal executions!
    fn freeze_mismatched_pending_approval(
        &self,
        approval: &ApprovalRecord,
        expected_target: Option<(&str, &str, Option<&str>, u64)>,
        why: &str,
    ) -> Result<bool, M1Error> {
        if !self.drop_pending_approval_id(&approval.approval_id)? {
            return Ok(false);
        }
        if let Some((exec_id, exec_status, exp_aid, team_ver)) = expected_target {
            if matches!(exec_status, "intent" | "pending_approval")
                && let Some(frozen) = self.team_store.mark_execution_reconciling_if_expected(
                    exec_id,
                    &[exec_status],
                    exp_aid,
                    Some(team_ver),
                    why,
                )?
            {
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            }
        } else if let Some((exec, team)) = self
            .team_store
            .find_pending_execution_for_approval(&approval.approval_id, approval.graph_id.as_deref())?
        {
            let exp_aid =
                if exec.status == "pending_approval" { Some(approval.approval_id.as_str()) } else { None };
            if let Some(frozen) = self.team_store.mark_execution_reconciling_if_expected(
                &exec.execution_id,
                &[exec.status.as_str()],
                exp_aid,
                Some(team.version),
                why,
            )? {
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            }
        }
        Ok(true)
    }

    /// Online conditional reconciliation for an ALREADY-`invalidated` approval whose execution is
    /// still stranded in `intent`/`pending_approval` (e.g., Stage-1 `v2_approvals -> invalidated`
    /// succeeded, then Stage-2 `teams_v2.db` freeze hit a transient write error, Round-12 P2):
    /// - Strictly NEVER touches `approved`/`rejected`/`used` approvals or `starting`/`running`/terminal
    ///   executions (`find_pending_execution_for_approval` + `mark_execution_reconciling_if_expected`).
    /// - Propagates any DB read/write error so retries stay safe and deterministic.
    /// - Returns `Ok(Some(err))` when a stranded execution was conditionally frozen into
    ///   `reconciling` / `awaiting_user` (converging online WITHOUT requiring a daemon restart!).
    fn reconcile_invalidated_pending_execution(
        &self,
        approval: &ApprovalRecord,
    ) -> Result<Option<M1Error>, M1Error> {
        if approval.state != "invalidated" {
            return Ok(None);
        }
        let Some((exec, team)) = self
            .team_store
            .find_pending_execution_for_approval(&approval.approval_id, approval.graph_id.as_deref())?
        else {
            return Ok(None);
        };
        let still_bound = match exec.status.as_str() {
            "pending_approval" => {
                exec.approval_id.as_deref() == Some(approval.approval_id.as_str())
                    && team.status == TeamRunStatus::AwaitingApproval
                    && team.approval_id.as_deref() == Some(approval.approval_id.as_str())
            }
            "intent" => team.status.is_active(),
            _ => false,
        };
        if !still_bound {
            return Ok(None);
        }
        let m1_owner_mismatch = approval.graph_id.as_deref().is_some_and(|gid| {
            self.m1
                .get_graph(gid)
                .ok()
                .and_then(|g| g.owner.and_then(|o| o.team_id))
                .is_some_and(|m1_tid| Some(m1_tid.as_str()) != approval.team_id.as_deref())
        });
        let ownership_mismatch = approval.team_id.as_deref() != Some(exec.team_id.as_str())
            || approval.team_execution_id.as_deref() != Some(exec.execution_id.as_str())
            || approval.graph_id.as_deref() != Some(exec.graph_id.as_str())
            || approval.project_id != team.project_id
            || m1_owner_mismatch;
        let exp_aid =
            if exec.status == "pending_approval" { Some(approval.approval_id.as_str()) } else { None };
        let why = if ownership_mismatch {
            format!(
                "ERR_APPROVAL_BINDING_MISMATCH: reconciled invalidated approval {} stranded on {:?} execution {} (team={:?}, exec={:?}, graph={:?})",
                approval.approval_id,
                exec.status,
                exec.execution_id,
                approval.team_id,
                approval.team_execution_id,
                approval.graph_id
            )
        } else {
            format!(
                "ERR_APPROVAL_OUTDATED: reconciled invalidated approval {} stranded on {:?} execution {}",
                approval.approval_id, exec.status, exec.execution_id
            )
        };
        if let Some(frozen) = self.team_store.mark_execution_reconciling_if_expected(
            &exec.execution_id,
            &[exec.status.as_str()],
            exp_aid,
            Some(team.version),
            &why,
        )? {
            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
            let code = if ownership_mismatch { ErrorCode::PolicyDenied } else { ErrorCode::VersionConflict };
            return Ok(Some(M1Error::new(code, why)));
        }
        Ok(None)
    }

    /// Cross-checks M1 graph owner, `TeamStore` execution/team binding (read in ONE consistent
    /// SQLite transaction), and live `v2_approvals` state BEFORE `v2.approval.decide` commits any
    /// decision (Round-9 #1, Round-10 #1, Round-11 #1, Round-12 P2):
    /// - Already-decided approvals (`state != "pending"`) return `ERR_APPROVAL_OUTDATED` (after
    ///   reconciling any `invalidated` approval left stranded by a Stage-2 freeze write failure)
    ///   with ZERO mutation to `approved`/`starting`/`running` executions or M1!
    /// - Legitimate `intent -> pending_approval` handoffs are read atomically in ONE transaction
    ///   (`load_execution_and_team_by_graph_id`) so cross-read skew can NEVER misclassify a valid binding.
    /// - Once any mismatch is detected, `handle_mismatch` NEVER returns `Ok(())` and NEVER falls through
    ///   to `turns.decide_detailed`.
    pub fn validate_team_approval_before_decide(&self, approval_id: &str) -> Result<(), M1Error> {
        self.fire_stage_hook("after_approval_read_before_validate");
        let (approval, _) = self.v2_store.approval_body(approval_id)?;
        if approval.state != "pending" {
            if approval.state == "invalidated"
                && let Some(err) = self.reconcile_invalidated_pending_execution(&approval)?
            {
                return Err(err);
            }
            return Ok(());
        }
        let handle_mismatch = |detail: String,
                               expected_target: Option<(&str, &str, Option<&str>, u64)>|
         -> Result<(), M1Error> {
            // Re-check live approval state (propagating any DB error): if a concurrent valid decide
            // already transitioned this approval out of `pending`, return `ERR_APPROVAL_OUTDATED`
            // directly without touching M1, TeamStore, or `turns.decide_detailed`!
            let (latest, _) = self.v2_store.approval_body(approval_id)?;
            if latest.state != "pending" {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_APPROVAL_OUTDATED: this request is {} already", latest.state),
                ));
            }
            let msg = format!("ERR_APPROVAL_BINDING_MISMATCH: {detail}");
            let dropped = self.freeze_mismatched_pending_approval(&approval, expected_target, &msg)?;
            if !dropped {
                // CAS matched 0 rows: confirm live state actually left `pending` before reporting
                // `ERR_APPROVAL_OUTDATED`, and NEVER fall through to `turns.decide_detailed`!
                let (after, _) = self.v2_store.approval_body(approval_id)?;
                if after.state != "pending" {
                    return Err(M1Error::new(
                        ErrorCode::VersionConflict,
                        format!("ERR_APPROVAL_OUTDATED: this request is {} already", after.state),
                    ));
                }
            }
            Err(M1Error::new(ErrorCode::PolicyDenied, msg))
        };

        let Some(tid) = approval.team_id.as_deref() else {
            return handle_mismatch(
                format!(
                    "approval {} is team-related (exec={:?}, graph={:?}) but missing team_id",
                    approval.approval_id, approval.team_execution_id, approval.graph_id
                ),
                None,
            );
        };
        let Some(eid) = approval.team_execution_id.as_deref() else {
            return handle_mismatch(
                format!("approval {} for team {tid:?} is missing team_execution_id", approval.approval_id),
                None,
            );
        };
        let Some(gid) = approval.graph_id.as_deref() else {
            return handle_mismatch(
                format!("approval {} for team {tid:?} is missing graph_id", approval.approval_id),
                None,
            );
        };
        let graph = match self.m1.get_graph(gid) {
            Ok(g) => g,
            Err(e) => {
                return handle_mismatch(
                    format!("graph {gid:?} for approval {} could not be loaded: {e}", approval.approval_id),
                    None,
                );
            }
        };
        if let Some(m1_tid) = graph.owner.as_ref().and_then(|o| o.team_id.as_deref())
            && m1_tid != tid
        {
            return handle_mismatch(
                format!(
                    "approval {} team_id {tid:?} contradicts M1 graph owner team_id {m1_tid:?}",
                    approval.approval_id
                ),
                None,
            );
        }

        // Single consistent SQLite read of BOTH execution and owning team so `intent -> pending_approval`
        // or `pending_approval -> starting` can NEVER be split across two transactions!
        self.fire_stage_hook("before_validate_load_exec_and_team");
        let Some((exec, maybe_team)) = self.team_store.load_execution_and_team_by_graph_id(gid)? else {
            return handle_mismatch(
                format!(
                    "approval {} graph {gid:?} has no execution record in TeamStore",
                    approval.approval_id
                ),
                None,
            );
        };
        let exec_target = maybe_team.as_ref().map(|t| {
            (exec.execution_id.as_str(), exec.status.as_str(), exec.approval_id.as_deref(), t.version)
        });
        if exec.team_id != tid || exec.execution_id != eid {
            return handle_mismatch(
                format!(
                    "approval {} binding ({tid:?}, {eid:?}) contradicts TeamStore execution ({:?}, {:?})",
                    approval.approval_id, exec.team_id, exec.execution_id
                ),
                exec_target,
            );
        }
        let Some(team) = maybe_team else {
            return handle_mismatch(
                format!("team {tid:?} for approval {} not found", approval.approval_id),
                None,
            );
        };
        if team.project_id != approval.project_id {
            return handle_mismatch(
                format!(
                    "approval {} project {:?} contradicts team project {:?}",
                    approval.approval_id, approval.project_id, team.project_id
                ),
                Some((&exec.execution_id, &exec.status, exec.approval_id.as_deref(), team.version)),
            );
        }
        if team.policy_version != approval.policy_version {
            // If the live project's policy_version actually moved (legitimate policy change in flight),
            // let `decide_approval` reject cleanly with `ERR_APPROVAL_OUTDATED` instead of freezing!
            if let Ok(proj) = self.open_project(&team.project_id)
                && proj.policy_version != approval.policy_version
            {
                return Ok(());
            }
            return handle_mismatch(
                format!(
                    "approval {} policy v{} contradicts team policy v{}",
                    approval.approval_id, approval.policy_version, team.policy_version
                ),
                Some((&exec.execution_id, &exec.status, exec.approval_id.as_deref(), team.version)),
            );
        }
        match exec.status.as_str() {
            "pending_approval" => {
                if exec.approval_id.as_deref() != Some(approval.approval_id.as_str())
                    || team.status != TeamRunStatus::AwaitingApproval
                    || team.approval_id.as_deref() != Some(approval.approval_id.as_str())
                {
                    return handle_mismatch(
                        format!(
                            "approval {} is not the active bound approval for team {tid:?} (status={:?}, team.approval_id={:?}, exec.approval_id={:?})",
                            approval.approval_id, team.status, team.approval_id, exec.approval_id
                        ),
                        Some((
                            &exec.execution_id,
                            "pending_approval",
                            exec.approval_id.as_deref(),
                            team.version,
                        )),
                    );
                }
            }
            "intent" => {
                // Valid pre-bind window (`after_approval_created_before_bind`) ONLY while team is active!
                if !team.status.is_active() {
                    return handle_mismatch(
                        format!(
                            "intent execution {eid:?} for approval {} belongs to non-active team {tid:?} ({:?})",
                            approval.approval_id, team.status
                        ),
                        Some((&exec.execution_id, "intent", None, team.version)),
                    );
                }
            }
            other => {
                // If another concurrent decide already moved the approval out of `pending` and claimed
                // `starting`/`running`, `handle_mismatch` detects `latest.state != "pending"` (and
                // `drop_pending_approval_id` fails CAS) and returns `Ok(())` -> `ERR_APPROVAL_OUTDATED`.
                // Otherwise (rogue/corrupted `pending` row pointing to an already-progressed execution),
                // ONLY the rogue `pending` approval row is invalidated without clobbering the execution!
                return handle_mismatch(
                    format!(
                        "execution {eid:?} for approval {} is in non-decidable status {other:?}",
                        approval.approval_id
                    ),
                    None,
                );
            }
        }
        Ok(())
    }

    /// Called by `V2Manager` after `v2.approval.decide` records a decision on a team-stamped
    /// approval (`approval.team_id.is_some()`, #2):
    /// - Coordinates graph launch ONLY after verifying the execution is already bound
    ///   (`pending_approval`), matches `(team.approval_id, project.policy_version, team_execution_id)`.
    /// - If the execution is still in `intent` (not yet finalized), returns `Ok(())` without
    ///   starting the graph so `create_and_start_worker_graph` / `reconcile_intent_execution` owns
    ///   launch strictly after `finalize_execution_intent` CAS!
    /// - On `set_graph_owner`/`start_graph` error, invokes `on_approval_start_failed` and returns `Err`.
    pub fn on_approval_decided(
        self: &Arc<Self>,
        approval: &ApprovalRecord,
        approved: bool,
    ) -> Result<(), M1Error> {
        let Some(team) = self.team_store.find_team_by_approval(&approval.approval_id)? else {
            return Ok(());
        };
        // Only act if this approval is the CURRENT bound approval of the team!
        // (An unbound `intent` execution has not set `team.approval_id` yet, so it is safely
        // handed off to `create_and_start_worker_graph` / `reconcile_intent_execution`!)
        if team.status != TeamRunStatus::AwaitingApproval
            || team.approval_id.as_deref() != Some(approval.approval_id.as_str())
        {
            return Ok(());
        }
        if !approved {
            let _ = self.cancel_team(&team.team_id, Some("ERR_APPROVAL_REJECTED: approval rejected by user"));
            return Ok(());
        }

        let open_exec = self.team_store.list_open_executions(&team.team_id)?.into_iter().find(|e| {
            e.status == "pending_approval"
                && e.approval_id.as_deref() == Some(approval.approval_id.as_str())
                && approval.team_id.as_deref() == Some(team.team_id.as_str())
                && approval.team_execution_id.as_deref() == Some(e.execution_id.as_str())
        });
        let Some(exec) = open_exec else {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_APPROVAL_BINDING_MISMATCH: approval {} failed execution ownership match for team {:?}",
                    approval.approval_id, team.team_id
                ),
            ));
        };
        if approval.graph_id.as_deref() != Some(exec.graph_id.as_str()) {
            let msg = format!(
                "ERR_APPROVAL_GRAPH_MISMATCH: approval graph_id {:?} does not match bound execution graph {:?}",
                approval.graph_id, exec.graph_id
            );
            self.on_approval_start_failed(approval, &msg);
            return Err(M1Error::new(ErrorCode::VersionConflict, msg));
        }

        let project = self.open_project(&team.project_id)?;
        if !project.is_strict()
            || project.policy_version != team.policy_version
            || approval.project_id != project.project_id
            || approval.policy_version != project.policy_version
        {
            self.freeze_team_for_policy_change(&team.team_id, project.policy_version, project.is_strict());
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_POLICY_CHANGED: project security policy changed before approval launch",
            ));
        }

        // #3: Single-tx atomic claim `pending_approval -> starting`!
        // ONLY the single thread that wins this CAS may call `set_graph_owner` + `start_graph`,
        // eliminating double-start AND ensuring any concurrent `steer`/stop treats it as started!
        let (claimed_exec, claimed_team) = match self.team_store.claim_approval_for_start_cas(
            &exec.execution_id,
            &approval.approval_id,
            &exec.graph_id,
            project.policy_version,
        ) {
            Ok(pair) => pair,
            Err(_) => return Ok(()),
        };
        self.fire_stage_hook("after_claim_before_start_graph");

        let owner = GraphOwner {
            project_id: project.project_id.clone(),
            policy_version: project.policy_version,
            team_id: Some(team.team_id.clone()),
        };
        if let Err(e) = self
            .m1
            .set_graph_owner(&claimed_exec.graph_id, &owner)
            .and_then(|()| self.m1_start_graph_counted(&claimed_exec.graph_id))
        {
            self.fail_claimed_approval_start(&claimed_exec, approval, &e.to_string());
            return Err(e);
        }

        let _ = self.team_store.mark_execution_running(&claimed_exec.execution_id);
        self.emit_team_updated(&claimed_team, "approval_granted");
        self.spawn_driver(&team.team_id);
        Ok(())
    }

    /// Settles a claimed `starting` execution whose `set_graph_owner`/`start_graph` failed (#3).
    fn fail_claimed_approval_start(
        &self,
        exec: &TeamExecutionRecord,
        approval: &ApprovalRecord,
        err_msg: &str,
    ) {
        let _ = self.m1.discard_node(&exec.graph_id, NODE);
        self.drop_approval_id(&approval.approval_id);

        if classify_auth_error(err_msg).is_some() {
            let w = self.team_store.get_worker(&exec.worker_id).ok();
            let harness = w.as_ref().map(|x| x.harness.clone()).unwrap_or_else(|| "provider".into());
            let model = w.as_ref().map(|x| x.model.clone()).unwrap_or_default();
            let role = w.as_ref().map(|x| x.role.clone()).unwrap_or_else(|| "runtime".into());
            let missing = vec![MissingProviderDetail {
                role,
                alias: None,
                harness: harness.clone(),
                model,
                effort: w.and_then(|x| x.effort),
                reason: err_msg.to_owned(),
                required_action: action_for_error(err_msg, &harness),
            }];
            if let Ok((w, auth_team)) = self.team_store.fail_execution_and_advance(
                &exec.execution_id,
                TeamWorkerStatus::Waiting,
                Some(&json!({ "error": scrub(err_msg) })),
                None,
                None,
                Some((&missing, err_msg)),
            ) {
                self.emit_worker_updated(&w, "awaiting_auth");
                self.emit_team_updated(&auth_team, "awaiting_auth");
                return;
            }
        }

        let err_detail = format!("ERR_APPROVAL_START_FAILED: {err_msg}");
        if let Ok((w, updated)) = self.team_store.fail_execution_and_advance(
            &exec.execution_id,
            TeamWorkerStatus::Waiting,
            Some(&json!({ "error": scrub(&err_detail) })),
            None,
            Some((TeamRunStatus::AwaitingUser, Some(&err_detail))),
            None,
        ) {
            self.emit_worker_updated(&w, "approval_start_failed");
            self.emit_team_updated(&updated, "approval_start_failed");
        }
    }

    /// Called by `V2Manager` ONLY when `turns.decide_detailed(&d)` succeeded in recording the
    /// decision but `set_graph_owner`/`start_graph` failed (#4). Strictly matches current
    /// `(approval_id, graph_id, execution_id)`, drops the approval so it never stays pending,
    /// and atomically settles the execution + transitions the team!
    pub fn on_approval_start_failed(&self, approval: &ApprovalRecord, err_msg: &str) {
        let Ok(Some(team)) = self.team_store.find_team_by_approval(&approval.approval_id) else {
            return;
        };
        if team.status != TeamRunStatus::AwaitingApproval
            || team.approval_id.as_deref() != Some(approval.approval_id.as_str())
        {
            return;
        }
        let open_exec =
            self.team_store.list_open_executions(&team.team_id).unwrap_or_default().into_iter().find(|e| {
                e.approval_id.as_deref() == Some(approval.approval_id.as_str())
                    && approval.team_execution_id.as_deref().is_none_or(|te| te == e.execution_id)
            });
        let Some(exec) = open_exec else {
            return;
        };

        let _ = self.m1.discard_node(&exec.graph_id, NODE);
        self.drop_approval_id(&approval.approval_id);

        if classify_auth_error(err_msg).is_some() {
            let w = self.team_store.get_worker(&exec.worker_id).ok();
            let harness = w.as_ref().map(|x| x.harness.clone()).unwrap_or_else(|| "provider".into());
            let model = w.as_ref().map(|x| x.model.clone()).unwrap_or_default();
            let role = w.as_ref().map(|x| x.role.clone()).unwrap_or_else(|| "runtime".into());
            let missing = vec![MissingProviderDetail {
                role,
                alias: None,
                harness: harness.clone(),
                model,
                effort: w.and_then(|x| x.effort),
                reason: err_msg.to_owned(),
                required_action: action_for_error(err_msg, &harness),
            }];
            if let Ok((w, auth_team)) = self.team_store.fail_execution_and_advance(
                &exec.execution_id,
                TeamWorkerStatus::Waiting,
                Some(&json!({ "error": scrub(err_msg) })),
                None,
                None,
                Some((&missing, err_msg)),
            ) {
                self.emit_worker_updated(&w, "awaiting_auth");
                self.emit_team_updated(&auth_team, "awaiting_auth");
                return;
            }
        }

        let err_detail = format!("ERR_APPROVAL_START_FAILED: {err_msg}");
        if let Ok((w, updated)) = self.team_store.fail_execution_and_advance(
            &exec.execution_id,
            TeamWorkerStatus::Waiting,
            Some(&json!({ "error": scrub(&err_detail) })),
            None,
            Some((TeamRunStatus::AwaitingUser, Some(&err_detail))),
            None,
        ) {
            self.emit_worker_updated(&w, "approval_start_failed");
            self.emit_team_updated(&updated, "approval_start_failed");
        }
    }

    // ------------------------------------------------------------------ Background Driver

    /// Spawns or re-arms the team driver with atomic exit handoff under `driver_state` mutex (#2):
    /// a wakeup arriving while the driver is finishing NEVER gets dropped!
    fn spawn_driver(self: &Arc<Self>, team_id: &str) {
        let _ = self.team_store.set_needs_resume(team_id, true);
        {
            let mut st = self.driver_state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.running.insert(team_id.to_owned()) {
                st.wake_again.insert(team_id.to_owned());
                return;
            }
            st.wake_again.remove(team_id);
        }
        let this = Arc::clone(self);
        let tid = team_id.to_owned();
        thread::spawn(move || {
            loop {
                let _ = this.team_store.take_needs_resume(&tid);
                let mut seen = None;
                let superseded = match this.drive_team(&tid, &mut seen) {
                    Ok(()) => false,
                    Err(e) => this.settle_driver_error(&tid, seen, &e),
                };
                // Atomic exit check under `driver_state` lock: re-loop if a wakeup arrived during exit!
                let mut st = this.driver_state.lock().unwrap_or_else(|e| e.into_inner());
                let woken = st.wake_again.remove(&tid);
                let persisted_wake = !this.closing.load(Ordering::SeqCst)
                    && this.team_store.take_needs_resume(&tid).unwrap_or(false);
                if (woken || persisted_wake || superseded) && !this.closing.load(Ordering::SeqCst) {
                    continue;
                }
                st.running.remove(&tid);
                this.ended.notify_all();
                drop(st);
                this.fire_stage_hook("after_driver_exit");
                break;
            }
        });
    }

    /// The result of `read`, or of writing what follows from it. As long as the storage fails, nobody
    /// knows whether something still holds, so whoever asks waits until that is known or the daemon
    /// ends.
    fn once_storage_works<T>(&self, read: impl Fn() -> Result<T, M1Error>) -> Result<T, M1Error> {
        let mut pause = POLL_INTERVAL;
        loop {
            match read() {
                Err(e) if e.code() == ErrorCode::Storage && !self.closing.load(Ordering::SeqCst) => {
                    if pause == POLL_INTERVAL {
                        eprintln!("wovrad: the state of a team is not known, trying again: {e}");
                        self.fire_stage_hook("team_state_unknown");
                    }
                    thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_secs(1));
                }
                res => return res,
            }
        }
    }

    /// Fails or suspends a team for what went wrong when it was driven at the generation `seen`.
    /// Returns whether it is of another one by now, or `seen` is not known: then this says nothing
    /// about the team, which has to be driven again. If it was right, it goes wrong again.
    fn settle_driver_error(&self, team_id: &str, seen: Option<TeamGeneration>, e: &M1Error) -> bool {
        let why = e.to_string();
        // That a reviewer has changed something does not show again. It counts as long as the team.
        let is_final = e.message().contains("ERR_READONLY_VIOLATION");
        loop {
            // The generation is read after the version, so nothing can come in between unnoticed.
            let read = || Ok((self.team_store.get_team(team_id)?, self.team_store.team_generation(team_id)?));
            let Ok((team, now)) = self.once_storage_works(read) else { return false };
            if !team.status.is_active() {
                return false;
            }
            if seen.is_none_or(|s| s.team != now.team || (s.workers != now.workers && !is_final)) {
                eprintln!("wovrad: team {team_id} is driven again, as it was changed meanwhile: {why}");
                return true;
            }
            let (settled, action) = if is_auth_or_quota_error(&why) {
                let missing = vec![MissingProviderDetail {
                    role: "runtime".into(),
                    alias: None,
                    harness: "provider".into(),
                    model: String::new(),
                    effort: None,
                    reason: why.clone(),
                    required_action: action_for_error(&why, "provider"),
                }];
                let suspend =
                    || self.team_store.suspend_for_auth_cas(team_id, Some(team.version), &missing, &why);
                (self.once_storage_works(suspend), "awaiting_auth")
            } else {
                let fail = || {
                    self.team_store.transition_team_status_cas(
                        team_id,
                        Some(team.version),
                        &[TeamRunStatus::Planning, TeamRunStatus::Running],
                        TeamRunStatus::Failed,
                        Some(&why),
                    )
                };
                (self.once_storage_works(fail), "failed")
            };
            match settled {
                Ok(team) => self.emit_team_updated(&team, action),
                Err(e) if e.code() == ErrorCode::VersionConflict => continue,
                Err(_) => {}
            }
            return false;
        }
    }

    /// Whether what `worker` was given for `team`, both as they were then, does not count any more:
    /// one of them was stopped, even if it goes on by now, or the policy changed. Whoever did that
    /// also has the team driven again if it goes on. Fails if that cannot be found out, which is
    /// neither a yes nor a no.
    fn is_superseded(&self, team: &TeamRun, worker: &TeamWorker) -> Result<bool, M1Error> {
        let read =
            || Ok((self.team_store.get_team(&team.team_id)?, self.team_store.get_worker(&worker.worker_id)?));
        let (team_now, worker_now) = self.once_storage_works(read)?;
        Ok(!team_now.status.is_active()
            || team_now.policy_version != team.policy_version
            || !worker_now.is_dispatchable()
            || worker_now.stop_gen != worker.stop_gen)
    }

    /// The result of what `worker` was given, unless that failed only because it was superseded.
    fn unless_superseded(
        &self,
        team: &TeamRun,
        worker: &TeamWorker,
        res: Result<bool, M1Error>,
    ) -> Result<bool, M1Error> {
        match res {
            // That a reviewer has changed something is reported in any case. And if it is not known
            // whether it was superseded, whoever settles the error finds that out.
            Err(e)
                if !e.message().contains("ERR_READONLY_VIOLATION")
                    && matches!(self.is_superseded(team, worker), Ok(true)) =>
            {
                eprintln!("wovrad: worker {} was stopped meanwhile: {e}", worker.worker_id);
                Ok(false)
            }
            // What it has done is of something else. That is for the user to look at.
            Err(e) if e.message().contains("ERR_EXECUTION_OWNERSHIP_MISMATCH") => {
                let freeze = || self.team_store.freeze_mismatched_worker(worker, &e.to_string());
                if let Some(frozen) = self.once_storage_works(freeze)? {
                    self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                }
                Ok(false)
            }
            res => res,
        }
    }

    /// Sets `seen` to the generation of the team that is driven, for what may go wrong.
    fn drive_team(self: &Arc<Self>, team_id: &str, seen: &mut Option<TeamGeneration>) -> Result<(), M1Error> {
        loop {
            if self.closing.load(Ordering::SeqCst) {
                return Ok(());
            }
            *seen = None;
            let generation = self.team_store.team_generation(team_id)?;
            let team = self.team_store.get_team(team_id)?;
            *seen = Some(generation);
            if !team.status.is_active() {
                return Ok(());
            }
            let project = self.open_project(&team.project_id)?;
            if project.policy_version != team.policy_version {
                self.freeze_team_for_policy_change(
                    &team.team_id,
                    project.policy_version,
                    project.is_strict(),
                );
                return Ok(());
            }
            self.fire_stage_hook("before_driver_step");

            if team.status == TeamRunStatus::Planning {
                if !self.run_planning_phase(&team, &project)? {
                    return Ok(());
                }
                continue;
            }

            // #8: When an Implementer or Reviewer report arrives, hand structured results to the
            // real Lead model (`phase = "orchestrate"`) to read reports and decide next tool calls
            // while preserving all deterministic Review Gate / round limit / CAS safety gates!
            if team.lead_step_pending {
                if !self.run_lead_orchestrate_turn(&team, &project)? {
                    return Ok(());
                }
                continue;
            }

            // Dispatch by persisted `loop_policy` (#11).
            match team.loop_policy.as_str() {
                "parallel_and_verify" => {
                    if !self.step_parallel_and_verify(&team, &project)? {
                        return Ok(());
                    }
                }
                "compete_and_select" => {
                    if !self.step_compete_and_select(&team, &project)? {
                        return Ok(());
                    }
                }
                "per_feature_review" => {
                    if !self.step_per_feature_review(&team, &project)? {
                        return Ok(());
                    }
                }
                other => {
                    let failed = self.team_store.transition_team_status_cas(
                        team_id,
                        Some(team.version),
                        &[TeamRunStatus::Running],
                        TeamRunStatus::Failed,
                        Some(&format!("ERR_UNSUPPORTED_LOOP_POLICY: {other}")),
                    )?;
                    self.emit_team_updated(&failed, "failed");
                    return Ok(());
                }
            }
        }
    }

    fn step_per_feature_review(&self, team: &TeamRun, project: &ProjectRecord) -> Result<bool, M1Error> {
        let next_feature = team
            .features
            .iter()
            .find(|f| !matches!(f.status, TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled))
            .cloned();

        let Some(feature) = next_feature else {
            return self.finalize_and_propose_integration(team, project);
        };

        self.advance_single_feature(team, project, &feature)
    }

    /// `compete_and_select`: runs each competing candidate through implement + review, then pauses
    /// in `awaiting_user` for explicit winner selection (`selected_feature_id`) — NEVER mixing all
    /// competing candidates into one cherry-pick! (#11)
    fn step_compete_and_select(&self, team: &TeamRun, project: &ProjectRecord) -> Result<bool, M1Error> {
        let next_feature = team
            .features
            .iter()
            .find(|f| !matches!(f.status, TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled))
            .cloned();

        if let Some(feature) = next_feature {
            return self.advance_single_feature(team, project, &feature);
        }

        let passed: Vec<&TeamFeature> =
            team.features.iter().filter(|f| f.status == TeamFeatureStatus::Passed).collect();
        if passed.is_empty() {
            let failed = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::Running],
                TeamRunStatus::Failed,
                Some("no passed candidate available in compete_and_select"),
            )?;
            self.emit_team_updated(&failed, "failed");
            return Ok(false);
        }
        // #9: Require `selected_feature_id` to be present AND point to a `Passed` candidate
        // (even if only 1 Passed candidate remains, or if a previous winner was discarded)!
        let selected_valid =
            team.selected_feature_id.as_deref().is_some_and(|sid| passed.iter().any(|f| f.feature_id == sid));
        if !selected_valid {
            let names: Vec<&str> = passed.iter().map(|f| f.feature_id.as_str()).collect();
            let awaiting = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::Running],
                TeamRunStatus::AwaitingUser,
                Some(&format!(
                    "ERR_COMPETE_SELECTION_REQUIRED: competing candidate(s) passed ({}); call v2.team.user_decision with decision=\"select_candidate\" and feature_id",
                    names.join(", ")
                )),
            )?;
            self.emit_team_updated(&awaiting, "awaiting_candidate_selection");
            return Ok(false);
        }

        self.finalize_and_propose_integration(team, project)
    }

    /// `parallel_and_verify`: launches independent pending/implementing features concurrently on
    /// separate isolated worktree threads, then runs unified review + combo-test verification! (#3, #7, #11)
    fn step_parallel_and_verify(
        self: &Arc<Self>,
        team: &TeamRun,
        project: &ProjectRecord,
    ) -> Result<bool, M1Error> {
        let to_implement: Vec<TeamFeature> = team
            .features
            .iter()
            .filter(|f| matches!(f.status, TeamFeatureStatus::Pending | TeamFeatureStatus::Implementing))
            .cloned()
            .collect();

        if to_implement.len() > 1 && !project.is_strict() {
            let expected_policy_version = team.policy_version;
            let mut handles = Vec::with_capacity(to_implement.len());
            for feat in to_implement {
                let this = Arc::clone(self);
                let tid = team.team_id.clone();
                let proj_snapshot = project.clone();
                handles.push(thread::spawn(move || {
                    this.fire_stage_hook("before_parallel_worker_dispatch");
                    // #3: Re-read BOTH fresh team and fresh project before dispatching!
                    // If a policy freeze or pause occurred while this thread was queued, exit cleanly!
                    let cur_team = this.team_store.get_team(&tid)?;
                    if !cur_team.status.is_active() || cur_team.policy_version != expected_policy_version {
                        return Ok(false);
                    }
                    let fresh_proj = this.open_project(&cur_team.project_id)?;
                    if fresh_proj.policy_version != expected_policy_version
                        || fresh_proj.is_strict() != proj_snapshot.is_strict()
                    {
                        return Ok(false);
                    }
                    match this.run_implement_or_fix(&cur_team, &fresh_proj, &feat) {
                        Ok(p) => Ok(p),
                        Err(e) if is_team_superseded_error(&e) => Ok(false),
                        Err(e) => Err(e),
                    }
                }));
            }
            let mut any_progressed = false;
            let mut first_err: Option<M1Error> = None;
            // #3: ALWAYS join EVERY spawned thread before returning any error!
            for h in handles {
                match h.join() {
                    Ok(Ok(progressed)) => any_progressed |= progressed,
                    Ok(Err(e)) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                    Err(_) => {
                        if first_err.is_none() {
                            first_err =
                                Some(M1Error::new(ErrorCode::Internal, "parallel worker thread panicked"));
                        }
                    }
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }
            return Ok(any_progressed);
        }

        // #7: Under strict/serial mode or when 1 pending/implementing item remains, ALWAYS exhaust
        // all pending/implementing items BEFORE reviewing any already-`Reviewing` feature!
        if let Some(next_impl) = to_implement.first() {
            return self.run_implement_or_fix(team, project, next_impl);
        }

        self.step_per_feature_review(team, project)
    }

    fn advance_single_feature(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
    ) -> Result<bool, M1Error> {
        match feature.status {
            TeamFeatureStatus::Pending | TeamFeatureStatus::Implementing | TeamFeatureStatus::Fixing => {
                self.run_implement_or_fix(team, project, feature)
            }
            TeamFeatureStatus::Reviewing => self.run_review_gate(team, project, feature),
            TeamFeatureStatus::AwaitingUser => {
                let paused = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    Some(team.version),
                    &[TeamRunStatus::Running],
                    TeamRunStatus::AwaitingUser,
                    feature.error.as_deref(),
                )?;
                self.emit_team_updated(&paused, "awaiting_user");
                Ok(false)
            }
            TeamFeatureStatus::Failed => {
                let failed = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    Some(team.version),
                    &[TeamRunStatus::Running],
                    TeamRunStatus::Failed,
                    feature.error.as_deref(),
                )?;
                self.emit_team_updated(&failed, "failed");
                Ok(false)
            }
            TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled => Ok(true),
        }
    }

    /// Real LLM Lead planning phase (#5, #6, #7):
    /// - Consumes any `user_steer` sent to Lead.
    /// - Requires valid structured JSON `LeadToolCall` output (`create_team_plan` + optional
    ///   `spawn_worker` / `send_to_worker` / `read_worker_report` / `propose_integration`).
    /// - Non-JSON or invalid tool arguments pause the team with `ERR_INVALID_LEAD_TOOL_CALL`
    ///   instead of silently faking success!
    fn run_planning_phase(&self, team: &TeamRun, project: &ProjectRecord) -> Result<bool, M1Error> {
        let lead_rb = team
            .role_bindings
            .get("lead")
            .or_else(|| team.role_bindings.values().next())
            .ok_or_else(|| M1Error::new(ErrorCode::Internal, "missing lead binding"))?;
        if !self.check_runtime_or_suspend(team, project, "lead", lead_rb)? {
            return Ok(false);
        }

        let workers = self.team_store.list_workers(&team.team_id)?;
        let lead_worker =
            match workers.into_iter().rev().find(|w| w.role == "lead" && !w.status.is_terminal()) {
                Some(w) => {
                    if matches!(w.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping) {
                        return Ok(false);
                    }
                    w
                }
                None => self.team_store.create_worker(NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: None,
                    name: format!("Lead ({})", lead_rb.alias.as_deref().unwrap_or(&lead_rb.model)),
                    role: "lead".into(),
                    harness: lead_rb.harness.clone(),
                    model: lead_rb.model.clone(),
                    effort: lead_rb.effort.clone(),
                    workspace_mode: WorkspaceMode::ReadOnlySnapshot,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                })?,
            };

        // #8: Derive planning round from persisted `team.planning_round` (or active execution round)
        // so pausing/restarting on turn 2 resumes accurately at round 2!
        let planning_round = self
            .team_store
            .active_execution_for_worker(&lead_worker.worker_id)?
            .filter(|e| e.phase == "planning")
            .map(|e| e.round)
            .unwrap_or(team.planning_round + 1);
        if planning_round > MAX_LEAD_PLANNING_ROUNDS {
            let why = format!(
                "ERR_LEAD_MAX_TURNS: Lead exceeded {MAX_LEAD_PLANNING_ROUNDS} planning turns without finalizing"
            );
            let awaiting = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::Planning],
                TeamRunStatus::AwaitingUser,
                Some(&why),
            )?;
            self.emit_team_updated(&awaiting, "awaiting_user");
            return Ok(false);
        }

        let prev_calls = self.team_store.list_tool_calls(&team.team_id)?;
        let prev_tool_results_section =
            format_previous_tool_results(&prev_calls, &team.pending_lead_tool_results);

        let feature_json: Vec<Value> = team
            .features
            .iter()
            .map(|f| {
                json!({
                    "feature_id": f.feature_id,
                    "title": f.title,
                    "description": f.description,
                    "role": f.role,
                })
            })
            .collect();

        // #4: Steer CAS retry loop so any steer arriving between prompt snapshot and bind triggers rebuild!
        let (exec, result) = {
            let mut attempt = 0usize;
            loop {
                let (steers, max_steer_id) =
                    self.team_store.list_pending_worker_inputs(&lead_worker.worker_id)?;
                let steer_ids: Vec<i64> = steers.iter().map(|m| m.id).collect();
                let steer_section = format_worker_inputs_section(&steers);

                let prompt = format!(
                    "[WOVRA_TEAM_ROLE=lead]\n[WOVRA_TEAM_PHASE=planning]\n[WOVRA_TEAM_ACTION=plan]\n[WOVRA_TEAM_ROUND={}]\n[WOVRA_TEAM_ID={}]\n\
                     You are the Lead orchestrator (ReadOnlySnapshot). Goal:\n{}\n\n\
                     Loop Policy: {}\n\
                     Validated role bindings (immutable, no silent fallback):\n{}\n\n\
                     Initial features:\n{}{}{}\n\n\
                     Emit ONLY a valid JSON tool call, JSON array of tool calls, or {{\"tool_calls\":[...],\"await_tool_results\":true}}:\n\
                     {{\"tool\":\"create_team_plan\",\"features\":[{{\"feature_id\":\"...\",\"title\":\"...\",\"description\":\"...\",\"role\":\"implementer\"}}],\"role_bindings\":{{}},\"loop_policy\":\"{}\"}}\n",
                    planning_round,
                    team.team_id,
                    scrub(&team.goal),
                    team.loop_policy,
                    serde_json::to_string_pretty(&team.role_bindings)?,
                    serde_json::to_string_pretty(&feature_json)?,
                    prev_tool_results_section,
                    steer_section,
                    team.loop_policy,
                );

                match self.execute_worker_turn(
                    team,
                    project,
                    &lead_worker,
                    None,
                    "planning",
                    planning_round,
                    Path::new(&project.repo_path),
                    &prompt,
                    &steer_ids,
                    max_steer_id,
                    WorkspaceMode::ReadOnlySnapshot,
                    Takes::Any,
                ) {
                    Ok(WorkerTurnOutcome::Completed(e, out)) => break (*e, out),
                    Ok(WorkerTurnOutcome::WaitingForApproval)
                    | Ok(WorkerTurnOutcome::Paused)
                    | Ok(WorkerTurnOutcome::Stopped) => return Ok(false),
                    Ok(WorkerTurnOutcome::Failed(e, why)) => {
                        return self.handle_execution_failure(
                            team,
                            &lead_worker,
                            &e,
                            None,
                            &why,
                            "planning_failed",
                        );
                    }
                    Err(e) if is_steer_cas_conflict(&e) && attempt < MAX_STEER_CAS_RETRIES => {
                        attempt += 1;
                        continue;
                    }
                    Err(e) => return self.unless_superseded(team, &lead_worker, Err(e)),
                }
            }
        };

        let msg = self.team_store.append_worker_message(
            &lead_worker.worker_id,
            &team.team_id,
            "worker_to_lead",
            "lead",
            &result.summary,
            true,
        )?;
        self.emit_worker_message(&msg);

        // #5 & #6: Strict Lead tool call parsing & validation — non-JSON or malformed tool calls MUST
        // pause with ERR_INVALID_LEAD_TOOL_CALL rather than silently succeeding!
        let already_planned =
            prev_calls.iter().any(|tc| tc.tool_name == "create_team_plan" && tc.status == "completed");
        let batch = match parse_lead_tool_calls_strict(&result.summary) {
            Ok(b)
                if already_planned
                    || b.calls.iter().any(|c| matches!(c, LeadToolCall::CreateTeamPlan { .. })) =>
            {
                b
            }
            Ok(_) => {
                let why = "ERR_INVALID_LEAD_TOOL_CALL: Lead planning output must include a `create_team_plan` tool call";
                self.team_store.record_tool_call(
                    &team.team_id,
                    "create_team_plan",
                    &json!({ "raw": scrub(&result.summary) }),
                    Some(&json!({ "error": why })),
                    "failed",
                )?;
                let (w, awaiting) = match self.team_store.settle_lead_turn_cas(
                    &exec.execution_id,
                    &json!({ "phase": "planning", "error": why }),
                    team.planning_round,
                    false,
                    0,
                    false,
                    None,
                    &team.pending_lead_tool_results,
                    Some((TeamRunStatus::AwaitingUser, Some(why))),
                ) {
                    Ok(pair) => pair,
                    Err(e) if is_execution_stale_error(&e) => return Ok(false),
                    Err(e) => return Err(e),
                };
                self.emit_worker_updated(&w, "invalid_lead_tool");
                self.emit_team_updated(&awaiting, "awaiting_user");
                return Ok(false);
            }
            Err(e) => {
                let why = e.to_string();
                self.team_store.record_tool_call(
                    &team.team_id,
                    "lead_tool_parse",
                    &json!({ "raw": scrub(&result.summary) }),
                    Some(&json!({ "error": &why })),
                    "failed",
                )?;
                let (w, awaiting) = match self.team_store.settle_lead_turn_cas(
                    &exec.execution_id,
                    &json!({ "phase": "planning", "error": &why }),
                    team.planning_round,
                    false,
                    0,
                    false,
                    None,
                    &team.pending_lead_tool_results,
                    Some((TeamRunStatus::AwaitingUser, Some(&why))),
                ) {
                    Ok(pair) => pair,
                    Err(e) if is_execution_stale_error(&e) => return Ok(false),
                    Err(e) => return Err(e),
                };
                self.emit_worker_updated(&w, "invalid_lead_tool");
                self.emit_team_updated(&awaiting, "awaiting_user");
                return Ok(false);
            }
        };

        // #7: Execute each Lead tool call in a single-tx idempotent unit keyed by `(exec.execution_id, call_seq)`.
        let mut turn_results = Vec::with_capacity(batch.calls.len());
        for (seq, call) in batch.calls.iter().enumerate() {
            match self.execute_lead_tool_call_with_seq(
                &team.team_id,
                project,
                call,
                Some((&exec.execution_id, seq as i64)),
            ) {
                Ok(res) => {
                    turn_results.push(json!({
                        "execution_id": exec.execution_id,
                        "call_seq": seq,
                        "tool": lead_tool_name(call),
                        "result": res,
                    }));
                }
                Err(e) => {
                    let why = format!("ERR_INVALID_LEAD_TOOL_CALL: {e}");
                    let (w, awaiting) = match self.team_store.settle_lead_turn_cas(
                        &exec.execution_id,
                        &json!({ "phase": "planning", "error": &why }),
                        team.planning_round,
                        false,
                        0,
                        false,
                        None,
                        &team.pending_lead_tool_results,
                        Some((TeamRunStatus::AwaitingUser, Some(&why))),
                    ) {
                        Ok(pair) => pair,
                        Err(e) if is_execution_stale_error(&e) => return Ok(false),
                        Err(e) => return Err(e),
                    };
                    self.emit_worker_updated(&w, "invalid_lead_tool");
                    self.emit_team_updated(&awaiting, "awaiting_user");
                    return Ok(false);
                }
            }
        }

        // #8: Persist exact `planning_round`, `planning_completed` (`false` while `await_tool_results`!),
        // and `pending_lead_tool_results` so pause/restart on planning round 2 resumes accurately!
        let planning_completed = !batch.await_tool_results;
        let next_status =
            if batch.await_tool_results { TeamRunStatus::Planning } else { TeamRunStatus::Running };
        let (updated_lead, next_team) = match self.team_store.settle_lead_turn_cas(
            &exec.execution_id,
            &json!({
                "phase": "planning",
                "round": planning_round,
                "await_tool_results": batch.await_tool_results,
                "summary": scrub(&result.summary),
            }),
            planning_round,
            planning_completed,
            0,
            false,
            batch.await_tool_results.then_some("planning_tool_results"),
            &turn_results,
            Some((next_status, None)),
        ) {
            Ok(pair) => pair,
            Err(e) if is_execution_stale_error(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        self.emit_worker_updated(
            &updated_lead,
            if batch.await_tool_results { "lead_tool_turn" } else { "planned" },
        );
        self.emit_team_updated(
            &next_team,
            if batch.await_tool_results { "planning_continue" } else { "running" },
        );
        Ok(true)
    }

    /// Real LLM Lead orchestration turn triggered when Implementer or Reviewer reports arrive (#8):
    /// Hands structured worker & review reports to Lead so Lead actually reads reports and emits
    /// next tool calls (`read_worker_report` / `spawn_worker` / `send_to_worker` / `propose_integration`),
    /// while ALL deterministic Review Gate / round cap / CAS safety gates remain enforced!
    fn run_lead_orchestrate_turn(&self, team: &TeamRun, project: &ProjectRecord) -> Result<bool, M1Error> {
        let lead_rb = team
            .role_bindings
            .get("lead")
            .or_else(|| team.role_bindings.values().next())
            .ok_or_else(|| M1Error::new(ErrorCode::Internal, "missing lead binding"))?;
        if !self.check_runtime_or_suspend(team, project, "lead", lead_rb)? {
            return Ok(false);
        }

        let workers = self.team_store.list_workers(&team.team_id)?;
        let lead_worker =
            match workers.iter().rev().find(|w| w.role == "lead" && !w.status.is_terminal()).cloned() {
                Some(w) => {
                    if matches!(w.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping) {
                        return Ok(false);
                    }
                    w
                }
                None => self.team_store.create_worker(NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: None,
                    name: format!("Lead ({})", lead_rb.alias.as_deref().unwrap_or(&lead_rb.model)),
                    role: "lead".into(),
                    harness: lead_rb.harness.clone(),
                    model: lead_rb.model.clone(),
                    effort: lead_rb.effort.clone(),
                    workspace_mode: WorkspaceMode::ReadOnlySnapshot,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                })?,
            };

        let orch_round = self
            .team_store
            .active_execution_for_worker(&lead_worker.worker_id)?
            .filter(|e| e.phase == "orchestrate")
            .map(|e| e.round)
            .unwrap_or(lead_worker.current_round + 1);
        let trigger = team.lead_trigger.as_deref().unwrap_or("worker_report");

        // #6 & #7: Track true orchestrate sub-turns against persisted `team.orchestrate_sub_round_cap`
        // (independent of how many tool calls occurred in a single turn, and preserved across restarts!).
        if team.orchestrate_sub_round >= team.orchestrate_sub_round_cap {
            let why = "ERR_LEAD_MAX_TURNS: Lead exceeded orchestrate subturn limit without advancing";
            let awaiting = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::Running],
                TeamRunStatus::AwaitingUser,
                Some(why),
            )?;
            self.emit_team_updated(&awaiting, "awaiting_user");
            return Ok(false);
        }

        let reports_snapshot: Vec<Value> = workers
            .iter()
            .filter(|w| w.role != "lead")
            .map(|w| {
                json!({
                    "worker_id": w.worker_id,
                    "role": w.role,
                    "feature_id": w.feature_id,
                    "status": w.status,
                    "current_round": w.current_round,
                    "report": w.report_json,
                })
            })
            .collect();
        let features_snapshot: Vec<Value> = team
            .features
            .iter()
            .map(|f| {
                json!({
                    "feature_id": f.feature_id,
                    "role": f.role,
                    "status": f.status,
                    "current_round": f.current_round,
                    "max_rounds": f.max_rounds,
                    "implementer_worker_id": f.implementer_worker_id,
                    "reviewer_worker_id": f.reviewer_worker_id,
                    "commit_sha": f.commit_sha,
                    "latest_review": f.latest_review,
                })
            })
            .collect();
        let prev_calls = self.team_store.list_tool_calls(&team.team_id)?;
        let prev_tool_results_section =
            format_previous_tool_results(&prev_calls, &team.pending_lead_tool_results);

        let (exec, result) = {
            let mut attempt = 0usize;
            loop {
                let (steers, max_steer_id) =
                    self.team_store.list_pending_worker_inputs(&lead_worker.worker_id)?;
                let steer_ids: Vec<i64> = steers.iter().map(|m| m.id).collect();
                let steer_section = format_worker_inputs_section(&steers);

                let prompt = format!(
                    "[WOVRA_TEAM_ROLE=lead]\n[WOVRA_TEAM_PHASE=orchestrate]\n[WOVRA_TEAM_ACTION=orchestrate]\n\
                     [WOVRA_TEAM_TRIGGER={}]\n[WOVRA_TEAM_ROUND={}]\n[WOVRA_TEAM_ID={}]\n\
                     You are the Lead orchestrator (ReadOnlySnapshot). Goal:\n{}\n\n\
                     Loop Policy: {}\nTarget Branch: {}\nSelected Feature: {:?}\n\n\
                     [Features Status]\n{}\n\n\
                     [Latest Worker & Review Reports]\n{}{}{}\n\n\
                     Inspect worker/review reports and emit ONLY valid JSON tool call(s) (`read_worker_report`, `spawn_worker`, `send_to_worker`, or `propose_integration` when all active features passed) or {{\"tool_calls\":[...],\"await_tool_results\":true}}.\n",
                    trigger,
                    orch_round,
                    team.team_id,
                    scrub(&team.goal),
                    team.loop_policy,
                    team.target_branch,
                    team.selected_feature_id,
                    serde_json::to_string_pretty(&features_snapshot)?,
                    serde_json::to_string_pretty(&reports_snapshot)?,
                    prev_tool_results_section,
                    steer_section,
                );

                match self.execute_worker_turn(
                    team,
                    project,
                    &lead_worker,
                    None,
                    "orchestrate",
                    orch_round,
                    Path::new(&project.repo_path),
                    &prompt,
                    &steer_ids,
                    max_steer_id,
                    WorkspaceMode::ReadOnlySnapshot,
                    Takes::Any,
                ) {
                    Ok(WorkerTurnOutcome::Completed(e, out)) => break (*e, out),
                    Ok(WorkerTurnOutcome::WaitingForApproval)
                    | Ok(WorkerTurnOutcome::Paused)
                    | Ok(WorkerTurnOutcome::Stopped) => return Ok(false),
                    Ok(WorkerTurnOutcome::Failed(e, why)) => {
                        return self.handle_execution_failure(
                            team,
                            &lead_worker,
                            &e,
                            None,
                            &why,
                            "orchestrate_failed",
                        );
                    }
                    Err(e) if is_steer_cas_conflict(&e) && attempt < MAX_STEER_CAS_RETRIES => {
                        attempt += 1;
                        continue;
                    }
                    Err(e) => return self.unless_superseded(team, &lead_worker, Err(e)),
                }
            }
        };

        let msg = self.team_store.append_worker_message(
            &lead_worker.worker_id,
            &team.team_id,
            "worker_to_lead",
            "lead",
            &result.summary,
            true,
        )?;
        self.emit_worker_message(&msg);

        let batch = match parse_lead_tool_calls_strict(&result.summary) {
            Ok(b) if !b.calls.iter().any(|c| matches!(c, LeadToolCall::CreateTeamPlan { .. })) => b,
            Ok(_) => {
                let why =
                    "ERR_INVALID_LEAD_TOOL_CALL: create_team_plan is not allowed during orchestrate phase";
                self.team_store.record_tool_call(
                    &team.team_id,
                    "lead_orchestrate",
                    &json!({ "raw": scrub(&result.summary) }),
                    Some(&json!({ "error": why })),
                    "failed",
                )?;
                let (w, awaiting) = match self.team_store.settle_lead_turn_cas(
                    &exec.execution_id,
                    &json!({ "phase": "orchestrate", "error": why }),
                    team.planning_round,
                    true,
                    0,
                    false,
                    None,
                    &team.pending_lead_tool_results,
                    Some((TeamRunStatus::AwaitingUser, Some(why))),
                ) {
                    Ok(pair) => pair,
                    Err(e) if is_execution_stale_error(&e) => return Ok(false),
                    Err(e) => return Err(e),
                };
                self.emit_worker_updated(&w, "invalid_lead_tool");
                self.emit_team_updated(&awaiting, "awaiting_user");
                return Ok(false);
            }
            Err(e) => {
                let why = e.to_string();
                self.team_store.record_tool_call(
                    &team.team_id,
                    "lead_orchestrate_parse",
                    &json!({ "raw": scrub(&result.summary) }),
                    Some(&json!({ "error": &why })),
                    "failed",
                )?;
                let (w, awaiting) = match self.team_store.settle_lead_turn_cas(
                    &exec.execution_id,
                    &json!({ "phase": "orchestrate", "error": &why }),
                    team.planning_round,
                    true,
                    0,
                    false,
                    None,
                    &team.pending_lead_tool_results,
                    Some((TeamRunStatus::AwaitingUser, Some(&why))),
                ) {
                    Ok(pair) => pair,
                    Err(e) if is_execution_stale_error(&e) => return Ok(false),
                    Err(e) => return Err(e),
                };
                self.emit_worker_updated(&w, "invalid_lead_tool");
                self.emit_team_updated(&awaiting, "awaiting_user");
                return Ok(false);
            }
        };

        let mut turn_results = Vec::with_capacity(batch.calls.len());
        let mut proposed_integration = false;
        for (seq, call) in batch.calls.iter().enumerate() {
            if matches!(call, LeadToolCall::ProposeIntegration { .. }) {
                proposed_integration = true;
            }
            match self.execute_lead_tool_call_with_seq(
                &team.team_id,
                project,
                call,
                Some((&exec.execution_id, seq as i64)),
            ) {
                Ok(res) => {
                    turn_results.push(json!({
                        "phase": "orchestrate",
                        "execution_id": exec.execution_id,
                        "call_seq": seq,
                        "tool": lead_tool_name(call),
                        "result": res,
                    }));
                }
                Err(e) => {
                    let why = format!("ERR_INVALID_LEAD_TOOL_CALL: {e}");
                    let (w, awaiting) = match self.team_store.settle_lead_turn_cas(
                        &exec.execution_id,
                        &json!({ "phase": "orchestrate", "error": &why }),
                        team.planning_round,
                        true,
                        0,
                        false,
                        None,
                        &team.pending_lead_tool_results,
                        Some((TeamRunStatus::AwaitingUser, Some(&why))),
                    ) {
                        Ok(pair) => pair,
                        Err(e) if is_execution_stale_error(&e) => return Ok(false),
                        Err(e) => return Err(e),
                    };
                    self.emit_worker_updated(&w, "invalid_lead_tool");
                    self.emit_team_updated(&awaiting, "awaiting_user");
                    return Ok(false);
                }
            }
        }

        let keep_lead_pending = batch.await_tool_results && !proposed_integration;
        let next_sub_round = if keep_lead_pending { team.orchestrate_sub_round + 1 } else { 0 };
        let (updated_lead, next_team) = match self.team_store.settle_lead_turn_cas(
            &exec.execution_id,
            &json!({
                "phase": "orchestrate",
                "round": orch_round,
                "trigger": trigger,
                "await_tool_results": keep_lead_pending,
                "summary": scrub(&result.summary),
            }),
            team.planning_round,
            true,
            next_sub_round,
            keep_lead_pending,
            keep_lead_pending.then_some("orchestrate_tool_results"),
            &turn_results,
            None,
        ) {
            Ok(pair) => pair,
            Err(e) if is_execution_stale_error(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        self.emit_worker_updated(&updated_lead, "orchestrated");
        self.emit_team_updated(&next_team, "orchestrated");
        Ok(!proposed_integration && next_team.status.is_active())
    }

    /// Validates, executes, and persists ALL 5 Lead tool calls (#5, #6, #7, #10).
    pub fn execute_lead_tool_call(
        &self,
        team_id: &str,
        project: &ProjectRecord,
        call: &LeadToolCall,
    ) -> Result<Value, M1Error> {
        self.execute_lead_tool_call_with_seq(team_id, project, call, None)
    }

    fn execute_lead_tool_call_with_seq(
        &self,
        team_id: &str,
        project: &ProjectRecord,
        call: &LeadToolCall,
        exec_seq: Option<(&str, i64)>,
    ) -> Result<Value, M1Error> {
        // #7: Idempotency pre-check for crash recovery mid-tool-batch (also re-checked inside each
        // single-transaction store executor so side effect + tool log ALWAYS commit atomically!).
        if let Some((eid, seq)) = exec_seq
            && let Some(prev) = self.team_store.find_tool_call_by_exec_seq(team_id, eid, seq)?
        {
            if prev.status == "completed" {
                return Ok(prev.result_json.unwrap_or_else(|| json!({ "idempotent": true })));
            }
            let msg = prev
                .result_json
                .as_ref()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()))
                .unwrap_or("previous tool call failed");
            return Err(M1Error::new(ErrorCode::InvalidArgument, msg));
        }

        let exec_id_opt = exec_seq.map(|(eid, _)| eid);
        let call_seq_opt = exec_seq.map(|(_, seq)| seq);
        let team = self.team_store.get_team(team_id)?;
        match call {
            LeadToolCall::CreateTeamPlan { features, role_bindings, loop_policy } => {
                let fail_plan = |err: M1Error| -> Result<Value, M1Error> {
                    self.team_store.record_tool_call_idempotent(
                        team_id,
                        exec_id_opt,
                        call_seq_opt,
                        "create_team_plan",
                        &serde_json::to_value(call)?,
                        Some(&json!({ "error": err.to_string() })),
                        "failed",
                    )?;
                    Err(err)
                };
                if features.is_empty() {
                    return fail_plan(M1Error::new(
                        ErrorCode::InvalidArgument,
                        "create_team_plan requires at least one feature",
                    ));
                }
                let effective_policy = match loop_policy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    None => team.loop_policy.clone(),
                    Some(p) => {
                        validate_loop_policy(p)?;
                        if p != team.loop_policy {
                            return fail_plan(M1Error::new(
                                ErrorCode::PolicyDenied,
                                format!(
                                    "ERR_LOOP_POLICY_CHANGE_REQUIRES_USER: Lead cannot change confirmed loop_policy from {:?} to {p:?}",
                                    team.loop_policy
                                ),
                            ));
                        }
                        p.to_owned()
                    }
                };
                for (role, proposed) in role_bindings {
                    let Some(bound) = team.role_bindings.get(role) else {
                        return fail_plan(M1Error::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "ERR_UNBOUND_ROLE: Lead attempted to introduce unvalidated role {role:?}"
                            ),
                        ));
                    };
                    if proposed.harness != bound.harness
                        || proposed.model != bound.model
                        || (proposed.effort.is_some()
                            && bound.effort.is_some()
                            && proposed.effort != bound.effort)
                    {
                        return fail_plan(M1Error::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "ERR_SILENT_FALLBACK_FORBIDDEN: Lead cannot swap role {role:?} from {}/{} ({:?}) to {}/{} ({:?})",
                                bound.harness,
                                bound.model,
                                bound.effort,
                                proposed.harness,
                                proposed.model,
                                proposed.effort
                            ),
                        ));
                    }
                }
                let mut seen = HashSet::new();
                let mut valid = Vec::with_capacity(features.len());
                for f in features {
                    let fid = f.feature_id.trim();
                    if fid.is_empty() || !seen.insert(fid.to_owned()) {
                        return fail_plan(M1Error::new(
                            ErrorCode::InvalidArgument,
                            format!("invalid or duplicate feature_id {fid:?} in create_team_plan"),
                        ));
                    }
                    let role = normalize_role_name(&f.role)?;
                    if let Err(err) = validate_writer_role(&role, &team.role_bindings) {
                        return fail_plan(err);
                    }
                    valid.push(NewTeamFeatureInput {
                        feature_id: fid.to_owned(),
                        title: f.title.trim().to_owned(),
                        description: if f.description.trim().is_empty() {
                            f.title.trim().to_owned()
                        } else {
                            f.description.trim().to_owned()
                        },
                        role,
                    });
                }
                // #7: Single SQLite transaction for feature replacement + tool call log!
                let (res, _) = self.team_store.exec_tool_create_team_plan_tx(
                    team_id,
                    exec_seq,
                    team.version,
                    &valid,
                    &effective_policy,
                    team.max_review_rounds,
                )?;
                Ok(res)
            }
            LeadToolCall::SpawnWorker {
                name,
                role,
                feature_id,
                harness,
                model,
                effort,
                workspace_mode,
                brief,
            } => {
                let role_key = normalize_role_name(role)?;
                validate_worker_workspace_mode(&role_key, *workspace_mode)?;
                let bound = team.role_bindings.get(&role_key).ok_or_else(|| {
                    M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!("ERR_UNBOUND_ROLE: role {role_key:?} is not bound in team {team_id:?}"),
                    )
                })?;
                let effective_effort = effort.clone().or_else(|| bound.effort.clone());
                if bound.harness != *harness
                    || bound.model != *model
                    || (effort.is_some() && bound.effort.is_some() && effort != &bound.effort)
                {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_SILENT_FALLBACK_FORBIDDEN: spawn_worker requested {harness}/{model} ({effort:?}), bound is {}/{} ({:?})",
                            bound.harness, bound.model, bound.effort
                        ),
                    ));
                }
                if role_key == "lead" {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_ROLE_READONLY: lead cannot be spawned or bound to a feature worker slot",
                    ));
                }
                let feature_slot =
                    feature_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|fid| {
                        let slot = if role_key == "reviewer" {
                            FeatureWorkerSlot::Reviewer
                        } else {
                            FeatureWorkerSlot::Implementer
                        };
                        (fid, slot)
                    });
                let args_val = serde_json::to_value(call)?;
                // #7: Single SQLite transaction for worker creation + feature binding + brief + tool log!
                let (res, created_worker, brief_msg, _) = self.team_store.exec_tool_spawn_worker_tx(
                    team_id,
                    exec_seq,
                    feature_slot,
                    NewTeamWorkerInput {
                        team_id: team_id.to_owned(),
                        feature_id: feature_slot.map(|(fid, _)| fid.to_owned()),
                        name: name.clone(),
                        role: role_key,
                        harness: bound.harness.clone(),
                        model: bound.model.clone(),
                        effort: effective_effort,
                        workspace_mode: *workspace_mode,
                        worktree_path: None,
                        branch_name: None,
                        status: TeamWorkerStatus::Pending,
                    },
                    brief,
                    &args_val,
                )?;
                if let Some(w) = created_worker {
                    self.emit_worker_updated(&w, "spawned");
                }
                if let Some(m) = brief_msg {
                    self.emit_worker_message(&m);
                }
                Ok(res)
            }
            LeadToolCall::SendToWorker { worker_id, message } => {
                let args_val = serde_json::to_value(call)?;
                // #7: Single SQLite transaction for worker message + tool log!
                let (res, msg_opt, _) = self
                    .team_store
                    .exec_tool_send_to_worker_tx(team_id, exec_seq, worker_id, message, &args_val)?;
                if let Some(m) = msg_opt {
                    self.emit_worker_message(&m);
                }
                Ok(res)
            }
            LeadToolCall::ReadWorkerReport { worker_id } => {
                // #7: Single SQLite transaction for report read + tool log!
                let (res, _) =
                    self.team_store.exec_tool_read_worker_report_tx(team_id, exec_seq, worker_id)?;
                Ok(res)
            }
            LeadToolCall::ProposeIntegration { target_branch } => {
                if target_branch.trim() != team.target_branch {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_TARGET_BRANCH_MISMATCH: Lead proposed {:?}, team target_branch is {:?}",
                            target_branch, team.target_branch
                        ),
                    ));
                }
                if team.status == TeamRunStatus::Planning {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_INTEGRATION_PRECONDITION: cannot propose integration during planning phase",
                    ));
                }
                let active_features: Vec<&TeamFeature> =
                    team.features.iter().filter(|f| f.status != TeamFeatureStatus::Cancelled).collect();
                if active_features.is_empty()
                    || active_features.iter().any(|f| f.status != TeamFeatureStatus::Passed)
                {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_INTEGRATION_PRECONDITION: all active features must pass review before proposing integration",
                    ));
                }
                // #9: Unified with driver: `compete_and_select` ALWAYS requires an explicit `Passed` winner!
                let selected_valid = team
                    .selected_feature_id
                    .as_deref()
                    .is_some_and(|sid| active_features.iter().any(|f| f.feature_id == sid));
                if team.loop_policy == "compete_and_select" && !selected_valid {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_COMPETE_SELECTION_REQUIRED: must select a winning candidate before proposing integration",
                    ));
                }
                let prop = self.run_propose_integration(&team, project, exec_seq)?;
                Ok(serde_json::to_value(&prop)?)
            }
        }
    }

    /// Runs the Implementer Worker in an isolated unique `worker_id` Git worktree (`WriteSubset`),
    /// lands its changes via raw byte-lossless Git bundle (`M1Engine::export_node_bundle`), verifies
    /// landed tree integrity, and atomically settles execution + advances feature to `reviewing`.
    fn run_implement_or_fix(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
    ) -> Result<bool, M1Error> {
        validate_writer_role(&feature.role, &team.role_bindings)?;
        let rb = team.role_bindings.get(&feature.role).ok_or_else(|| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("role {:?} not bound in team {}", feature.role, team.team_id),
            )
        })?;
        if !self.check_runtime_or_suspend(team, project, &feature.role, rb)? {
            return Ok(false);
        }

        // #1, #3 & #6: Atomically get or create+bind the Implementer worker with policy_version + active gate!
        let (worker, spawned_now) = self.team_store.spawn_or_get_feature_worker(
            &team.team_id,
            project.policy_version,
            &feature.feature_id,
            FeatureWorkerSlot::Implementer,
            NewTeamWorkerInput {
                team_id: team.team_id.clone(),
                feature_id: Some(feature.feature_id.clone()),
                name: format!("{} · {}", rb.alias.as_deref().unwrap_or(&rb.model), feature.feature_id),
                role: feature.role.clone(),
                harness: rb.harness.clone(),
                model: rb.model.clone(),
                effort: rb.effort.clone(),
                workspace_mode: WorkspaceMode::WriteSubset,
                worktree_path: None,
                branch_name: None,
                status: TeamWorkerStatus::Pending,
            },
        )?;
        // Not one that is being stopped either: the team is still running then.
        if !worker.is_dispatchable() {
            self.fire_stage_hook("implementer_not_dispatched");
            return Ok(false);
        }
        let res = self.run_implementer(team, project, feature, worker.clone(), spawned_now);
        self.unless_superseded(team, &worker, res)
    }

    /// What the implementer that [`Self::run_implement_or_fix`] has chosen does.
    fn run_implementer(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
        worker: TeamWorker,
        spawned_now: bool,
    ) -> Result<bool, M1Error> {
        let repo_dir = PathBuf::from(&project.repo_path);
        let is_fix = feature.status == TeamFeatureStatus::Fixing;
        let next_round = feature.current_round + 1;
        if spawned_now {
            let _ = self.team_store.record_tool_call(
                &team.team_id,
                "spawn_worker",
                &json!({
                    "worker_id": worker.worker_id,
                    "name": worker.name,
                    "role": worker.role,
                    "feature_id": feature.feature_id,
                    "harness": worker.harness,
                    "model": worker.model,
                    "effort": worker.effort,
                    "workspace_mode": WorkspaceMode::WriteSubset,
                }),
                Some(&json!({ "worker_id": worker.worker_id })),
                "completed",
            );
            self.emit_worker_updated(&worker, "spawned");
        }

        // #15: Ensure isolated Git worktree keyed by unique `worker_id` with ownership & clean check.
        let (worktree_path, _branch_name, base_sha, expected_head) =
            self.ensure_worker_worktree(&repo_dir, project, team, feature, &worker)?;
        self.fire_stage_hook("after_worktree_ready");
        let given = (worker.worker_id.as_str(), worker.stop_gen);
        let worker_now = self.team_store.get_worker(&worker.worker_id)?;

        let next_feat_status =
            if is_fix { TeamFeatureStatus::Fixing } else { TeamFeatureStatus::Implementing };
        // Git took a while. If the team or the worker has been stopped, this is over, and whoever
        // resumes it has it driven again.
        let team = match self.team_store.update_feature_cas(
            &team.team_id,
            ExpectedTeam::Running {
                policy_version: project.policy_version,
                feature: feature.status,
                worker: Some(given),
            },
            &feature.feature_id,
            next_feat_status,
            None,
            None,
            Some(&worker.worker_id),
            None,
            Some(&base_sha),
            None,
            None,
            None,
            None,
            None,
            None,
        ) {
            Ok(team) => team,
            Err(e) if is_team_superseded_error(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        // Not stopped since it was read, so it is as it was then.
        let worker = worker_now;
        self.emit_team_updated(&team, next_feat_status.as_str());

        // #6: Persistent spawn role briefs (`lead_brief`) have no 100-row cap; per-turn
        // `lead_to_worker` directives & `user_steer` are unified in `list_pending_worker_inputs`
        // so they are bound, consumed once on finalize, and restored on revoke!
        let role_briefs = self.team_store.list_worker_role_briefs(&worker.worker_id)?;
        let lead_brief_section = format_role_briefs_section(&role_briefs);

        let review_fix_section = if is_fix {
            if let Some(rev) = &feature.latest_review {
                let blocking: Vec<String> = rev
                    .findings
                    .iter()
                    .filter(|f| f.severity.is_blocking())
                    .map(|f| {
                        format!(
                            "- [{:?}] {}{}: {} (Suggestion: {})",
                            f.severity,
                            f.file,
                            f.line.map(|l| format!(":{l}")).unwrap_or_default(),
                            f.issue,
                            f.suggestion
                        )
                    })
                    .collect();
                format!(
                    "\n\n[Review Feedback — Fix Required (Round {})]\nReviewer verdict: CHANGES_REQUESTED\nSummary: {}\nBlocking findings (P0/P1):\n{}\nFix all blocking issues and re-run tests.\n",
                    feature.current_round,
                    rev.summary,
                    blocking.join("\n")
                )
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        // #4 & #6: Pending input CAS retry loop so any steer or `lead_to_worker` arriving before bind rebuilds prompt!
        let (exec, out) = {
            let mut attempt = 0usize;
            loop {
                let (steers, max_steer_id) = self.team_store.list_pending_worker_inputs(&worker.worker_id)?;
                let steer_ids: Vec<i64> = steers.iter().map(|m| m.id).collect();
                let steer_section = format_worker_inputs_section(&steers);

                let brief = format!(
                    "[WOVRA_TEAM_ROLE=implementer]\n[WOVRA_TEAM_FEATURE={}]\n[WOVRA_TEAM_ROUND={}]\n\
                     [WOVRA_TEAM_ACTION={}]\n\
                     Feature: {}\nDescription: {}\nOverall Team Goal: {}{}{}{}",
                    feature.feature_id,
                    next_round,
                    if is_fix { "fix" } else { "implement" },
                    scrub(&feature.title),
                    scrub(&feature.description),
                    scrub(&team.goal),
                    lead_brief_section,
                    review_fix_section,
                    steer_section,
                );

                // Only log lead_to_worker brief once per execution (not on restart resume or retry).
                if attempt == 0 && self.team_store.active_execution_for_worker(&worker.worker_id)?.is_none() {
                    let brief_msg = self.team_store.append_worker_message(
                        &worker.worker_id,
                        &team.team_id,
                        "lead_to_worker",
                        "lead",
                        &brief,
                        true,
                    )?;
                    self.emit_worker_message(&brief_msg);
                }

                match self.execute_worker_turn(
                    &team,
                    project,
                    &worker,
                    Some(&feature.feature_id),
                    if is_fix { "fix" } else { "implement" },
                    next_round,
                    &worktree_path,
                    &brief,
                    &steer_ids,
                    max_steer_id,
                    WorkspaceMode::WriteSubset,
                    Takes::Any,
                ) {
                    Ok(WorkerTurnOutcome::Completed(e, o)) => break (*e, o),
                    Ok(WorkerTurnOutcome::WaitingForApproval)
                    | Ok(WorkerTurnOutcome::Paused)
                    | Ok(WorkerTurnOutcome::Stopped) => return Ok(false),
                    Ok(WorkerTurnOutcome::Failed(e, why)) => {
                        return self.handle_execution_failure(
                            &team,
                            &worker,
                            &e,
                            Some((&feature.feature_id, None)),
                            &why,
                            "feature_failed",
                        );
                    }
                    Err(e) if is_steer_cas_conflict(&e) && attempt < MAX_STEER_CAS_RETRIES => {
                        attempt += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
        };

        self.fire_stage_hook("after_model_completed");

        // #14 & #15: Byte-lossless Git bundle transfer from M1Engine GraphRepo into the worker's
        // isolated worktree (supports non-UTF-8 & binary files, zero `git add -A`, idempotent on crash recovery!).
        let branch_name = worker
            .branch_name
            .as_deref()
            .ok_or_else(|| M1Error::new(ErrorCode::Internal, "implementer worker missing branch_name"))?;
        let (commit_sha, tree_sha) = self.land_node_bundle_into_worktree(
            &project.project_id,
            &worker,
            &repo_dir,
            &exec.graph_id,
            &worktree_path,
            &expected_head,
            branch_name,
        )?;

        self.fire_stage_hook("after_bundle_landed");

        let diff_ref = format!("{base_sha}..{commit_sha}");
        let raw_diff_stat =
            run_git(&worktree_path, &["diff", "--stat", &diff_ref], None)?.stdout.trim().to_owned();
        let diff_stat = scrub(&raw_diff_stat);
        let test_log = scrub(if out.log.trim().is_empty() { &out.summary } else { &out.log });
        let changed_files: Vec<String> = out.changed_files.iter().map(|p| scrub(p)).collect();

        let report_val = json!({
            "feature_id": feature.feature_id,
            "round": next_round,
            "commit_sha": commit_sha,
            "tree_sha": tree_sha,
            "base_sha": base_sha,
            "diff_ref": diff_ref,
            "diff_stat": diff_stat,
            "changed_files": changed_files,
            "summary": scrub(&out.summary),
            "test_log": test_log,
        });

        let reviewer_required = team.required_roles.iter().any(|r| r == "reviewer");
        let next_status = if team.role_bindings.contains_key("reviewer") || reviewer_required {
            TeamFeatureStatus::Reviewing
        } else {
            TeamFeatureStatus::Passed
        };

        // #8: Trigger real Lead orchestration turn on Implementer report arrival (outside parallel batch).
        let impl_trigger = (team.loop_policy != "parallel_and_verify")
            .then(|| format!("implementer_report:{}:{}", feature.feature_id, worker.worker_id));

        // #2 & #3: Atomically settle execution, clear active_graph_id, update worktree_expected_head,
        // and advance feature status in ONE transaction (ignoring late settlement if discarded)!
        let (w, updated_team, _) = match self.team_store.settle_execution_and_advance(
            &exec.execution_id,
            TeamWorkerStatus::Waiting,
            Some(&commit_sha),
            Some(&commit_sha),
            Some(&tree_sha),
            Some(&report_val),
            Some(FeatureAdvance {
                feature_id: &feature.feature_id,
                status: next_status,
                current_round: None,
                base_sha: Some(&base_sha),
                commit_sha: Some(&commit_sha),
                diff_ref: Some(&diff_ref),
                diff_stat: Some(&diff_stat),
                test_log: Some(&test_log),
                latest_review: None,
                error: None,
            }),
            None,
            impl_trigger.as_deref(),
            None,
        ) {
            Ok(pair) => pair,
            Err(e) if is_execution_stale_error(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        self.emit_worker_updated(&w, "report_ready");

        let reply_msg = self.team_store.append_worker_message(
            &worker.worker_id,
            &team.team_id,
            "worker_to_lead",
            "worker",
            &format!("Committed {} ({}): {}", &commit_sha[..commit_sha.len().min(12)], diff_ref, out.summary),
            true,
        )?;
        self.emit_worker_message(&reply_msg);

        let _ = self.team_store.record_tool_call(
            &team.team_id,
            "read_worker_report",
            &json!({ "worker_id": worker.worker_id }),
            Some(&report_val),
            "completed",
        );

        self.emit_team_updated(&updated_team, next_status.as_str());
        Ok(true)
    }

    /// Runs the Reviewer Worker strictly in `ReadOnlySnapshot` with atomic worker/approval binding
    /// (#1), strict JSON parsing (#10), P0/P1 forced override, and scrubbed prompts (#17).
    fn run_review_gate(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
    ) -> Result<bool, M1Error> {
        let Some(rev_rb) = team.role_bindings.get("reviewer") else {
            // #7: NEVER skip review if reviewer was a required role!
            if team.required_roles.iter().any(|r| r == "reviewer") {
                let missing = vec![MissingProviderDetail {
                    role: "reviewer".into(),
                    alias: None,
                    harness: "unknown".into(),
                    model: String::new(),
                    effort: None,
                    reason:
                        "ERR_UNRESOLVED_REVIEWER: reviewer role is required and cannot be silently skipped"
                            .into(),
                    required_action: Some("specify_reviewer".into()),
                }];
                let suspended = self.team_store.suspend_for_auth_cas(
                    &team.team_id,
                    Some(team.version),
                    &missing,
                    "ERR_UNRESOLVED_REVIEWER: reviewer role is required; supply reviewer binding via v2.team.resume",
                )?;
                self.emit_team_updated(&suspended, "awaiting_auth");
                return Ok(false);
            }
            let updated = match self.team_store.update_feature_cas(
                &team.team_id,
                ExpectedTeam::Running {
                    policy_version: project.policy_version,
                    feature: feature.status,
                    worker: None,
                },
                &feature.feature_id,
                TeamFeatureStatus::Passed,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ) {
                Ok(updated) => updated,
                Err(e) if is_team_superseded_error(&e) => return Ok(false),
                Err(e) => return Err(e),
            };
            self.emit_team_updated(&updated, "passed");
            return Ok(true);
        };
        if !self.check_runtime_or_suspend(team, project, "reviewer", rev_rb)? {
            return Ok(false);
        }

        let impl_wid = feature.implementer_worker_id.as_deref().ok_or_else(|| {
            M1Error::new(ErrorCode::Internal, "feature in reviewing state has no implementer worker")
        })?;
        let impl_worker = self.team_store.get_worker(impl_wid)?;
        let Some(worktree_path) = impl_worker.worktree_path.as_deref().map(PathBuf::from) else {
            // Because it was discarded, or else something is wrong.
            let (id, policy) = (&team.team_id, project.policy_version);
            return match self.team_store.check_reviewable(id, policy, &feature.feature_id, &impl_worker) {
                Err(e) if is_team_superseded_error(&e) => Ok(false),
                Err(e) => Err(e),
                Ok(()) => Err(M1Error::new(ErrorCode::Internal, "implementer worker has no worktree_path")),
            };
        };
        self.fire_stage_hook("before_reviewer_admitted");

        // What has been claimed is only watched and settled, also if the implementer has been paused.
        // And what does not belong to this review is neither that nor replaced by a new one.
        let (current, admitted) = match self.team_store.claim_review(&team.team_id, &feature.feature_id)? {
            ReviewClaim::Claimed(reviewer, exec) => (Some(*exec), Ok((*reviewer, false))),
            ReviewClaim::Open(exec) => {
                (Some(*exec), self.admit_reviewer(team, project, feature, rev_rb, &impl_worker))
            }
            ReviewClaim::New => (None, self.admit_reviewer(team, project, feature, rev_rb, &impl_worker)),
            ReviewClaim::Conflict(frozen) => {
                self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                return Ok(false);
            }
        };
        let (reviewer_worker, spawned_now) = match admitted {
            Ok(admitted) => admitted,
            Err(e) if is_team_superseded_error(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        if !reviewer_worker.is_dispatchable() {
            self.fire_stage_hook("reviewer_not_dispatched");
            return Ok(false);
        }
        let res = self.run_reviewer(
            team,
            project,
            feature,
            impl_wid,
            worktree_path,
            reviewer_worker.clone(),
            spawned_now,
            current,
        );
        self.unless_superseded(team, &reviewer_worker, res)
    }

    /// The reviewer who is to be given a new review, and whether there was none before.
    fn admit_reviewer(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
        rev_rb: &RoleRuntimeBinding,
        implementer: &TeamWorker,
    ) -> Result<(TeamWorker, bool), M1Error> {
        // #1 & #6: Atomically bind Reviewer worker to `(team_id, feature_id)` in ONE transaction!
        // But only if the implementer has not been stopped: then whoever did that goes on with the team.
        self.team_store.spawn_or_get_reviewer(
            &team.team_id,
            project.policy_version,
            &feature.feature_id,
            implementer,
            NewTeamWorkerInput {
                team_id: team.team_id.clone(),
                feature_id: Some(feature.feature_id.clone()),
                name: format!(
                    "{} · Review {}",
                    rev_rb.alias.as_deref().unwrap_or(&rev_rb.model),
                    feature.feature_id
                ),
                role: "reviewer".into(),
                harness: rev_rb.harness.clone(),
                model: rev_rb.model.clone(),
                effort: rev_rb.effort.clone(),
                workspace_mode: WorkspaceMode::ReadOnlySnapshot,
                worktree_path: None,
                branch_name: None,
                status: TeamWorkerStatus::Pending,
            },
        )
    }

    /// What the reviewer that [`Self::run_review_gate`] has chosen does: goes on with the `current`
    /// review, and only with that, or else starts a new one.
    #[allow(clippy::too_many_arguments)]
    fn run_reviewer(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
        impl_wid: &str,
        worktree_path: PathBuf,
        reviewer_worker: TeamWorker,
        spawned_now: bool,
        current: Option<TeamExecutionRecord>,
    ) -> Result<bool, M1Error> {
        let repo_dir = PathBuf::from(&project.repo_path);
        if spawned_now {
            let _ = self.team_store.record_tool_call(
                &team.team_id,
                "spawn_worker",
                &json!({
                    "worker_id": reviewer_worker.worker_id,
                    "name": reviewer_worker.name,
                    "role": "reviewer",
                    "feature_id": feature.feature_id,
                    "harness": reviewer_worker.harness,
                    "model": reviewer_worker.model,
                    "effort": reviewer_worker.effort,
                    "workspace_mode": WorkspaceMode::ReadOnlySnapshot,
                }),
                Some(&json!({ "worker_id": reviewer_worker.worker_id })),
                "completed",
            );
            self.emit_worker_updated(&reviewer_worker, "spawned");
        }

        // Preserve round number if resuming an already-bound review execution (#1).
        let review_round = current.as_ref().map_or(feature.current_round + 1, |e| e.round);

        let diff_ref = feature.diff_ref.as_deref().unwrap_or("HEAD~1..HEAD");
        // #16 & #17: Streaming bounded Reviewer diff preview with concurrent stderr drain + exit-code check!
        let (raw_diff_preview, diff_truncated) =
            run_git_diff_preview_bounded(&worktree_path, diff_ref, MAX_DIFF_IN_PROMPT)?;
        let diff_excerpt = scrub(&raw_diff_preview);
        let trunc_note = if diff_truncated {
            "\n[NOTE: unified diff excerpt truncated for prompt budget; inspect files in ReadOnlySnapshot directly]\n"
        } else {
            ""
        };

        if current.is_none() {
            let req_msg = self.team_store.append_worker_message(
                &reviewer_worker.worker_id,
                &team.team_id,
                "lead_to_worker",
                "lead",
                &format!(
                    "Review round {review_round}/{} for {} ({diff_ref})",
                    feature.max_rounds, feature.feature_id
                ),
                true,
            )?;
            self.emit_worker_message(&req_msg);
        }

        // Snapshot main repo + implementer worktree before review to verify ReadOnlySnapshot integrity.
        let main_head_before = git_rev_parse_head(&repo_dir)?;
        let main_status_before = run_git(&repo_dir, &["status", "--porcelain"], None)?.stdout;
        let wt_head_before = git_rev_parse_head(&worktree_path)?;
        let wt_status_before = run_git(&worktree_path, &["status", "--porcelain"], None)?.stdout;

        // #4 & #6: Reviewer receives persistent `lead_brief` AND unified per-turn inputs (`lead_to_worker` + `user_steer`)!
        let reviewer_briefs = self.team_store.list_worker_role_briefs(&reviewer_worker.worker_id)?;
        let reviewer_brief_section = format_role_briefs_section(&reviewer_briefs);
        let outcome = {
            let mut attempt = 0usize;
            loop {
                let (steers, max_steer_id) =
                    self.team_store.list_pending_worker_inputs(&reviewer_worker.worker_id)?;
                let steer_ids: Vec<i64> = steers.iter().map(|m| m.id).collect();
                let steer_section = format_worker_inputs_section(&steers);

                let prompt = format!(
                    "[WOVRA_TEAM_ROLE=reviewer]\n[WOVRA_TEAM_MODE=ReadOnlySnapshot]\n\
                     [WOVRA_TEAM_FEATURE={}]\n[WOVRA_TEAM_ROUND={}/{}]\n\
                     Review this feature in READ-ONLY mode. Do NOT modify any files.\n\
                     Overall Team Goal: {}\n\
                     Feature: {}\nDescription: {}\nDiff Ref: {}\nDiff Stat:\n{}\n\n\
                     Unified Diff Preview:{}\n{}\n\nTest Log:\n{}{}{}\n\
                     Return ONLY a single valid JSON object matching this exact schema (`findings` array is REQUIRED):\n\
                     {{\"verdict\":\"PASS\"|\"CHANGES_REQUESTED\",\"summary\":\"...\",\"findings\":[{{\"severity\":\"P0\"|\"P1\"|\"P2\",\"file\":\"...\",\"line\":1,\"issue\":\"...\",\"suggestion\":\"...\"}}]}}",
                    feature.feature_id,
                    review_round,
                    feature.max_rounds,
                    scrub(&team.goal),
                    scrub(&feature.title),
                    scrub(&feature.description),
                    diff_ref,
                    scrub(feature.diff_stat.as_deref().unwrap_or("")),
                    trunc_note,
                    diff_excerpt,
                    scrub(feature.test_log.as_deref().unwrap_or("")),
                    reviewer_brief_section,
                    steer_section,
                );

                match self.execute_worker_turn(
                    team,
                    project,
                    &reviewer_worker,
                    Some(&feature.feature_id),
                    "review",
                    review_round,
                    &worktree_path,
                    &prompt,
                    &steer_ids,
                    max_steer_id,
                    WorkspaceMode::ReadOnlySnapshot,
                    current.as_ref().map_or(Takes::New, |e| Takes::Only(&e.execution_id)),
                ) {
                    Ok(o) => break o,
                    Err(e) if is_steer_cas_conflict(&e) && attempt < MAX_STEER_CAS_RETRIES => {
                        attempt += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
        };

        self.fire_stage_hook("after_review_turn");

        let main_head_after = git_rev_parse_head(&repo_dir)?;
        let main_status_after = run_git(&repo_dir, &["status", "--porcelain"], None)?.stdout;
        let wt_head_after = git_rev_parse_head(&worktree_path)?;
        let wt_status_after = run_git(&worktree_path, &["status", "--porcelain"], None)?.stdout;
        if main_head_before != main_head_after
            || main_status_before != main_status_after
            || wt_head_before != wt_head_after
            || wt_status_before != wt_status_after
        {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_READONLY_VIOLATION: reviewer mutated repository or worktree state",
            ));
        }

        let (exec, out) = match outcome {
            WorkerTurnOutcome::Completed(e, o) => (*e, o),
            WorkerTurnOutcome::WaitingForApproval
            | WorkerTurnOutcome::Paused
            | WorkerTurnOutcome::Stopped => return Ok(false),
            WorkerTurnOutcome::Failed(e, why) => {
                return self.handle_execution_failure(
                    team,
                    &reviewer_worker,
                    &e,
                    Some((&feature.feature_id, Some(review_round))),
                    &why,
                    "review_failed",
                );
            }
        };

        // #10: Strict Review JSON parsing (requires `findings` array, single clean JSON object).
        let report = match parse_review_report(&out.summary) {
            Ok(r) => r,
            Err(e) => {
                let err_str = e.to_string();
                let (w, failed, _) = self.team_store.settle_execution_and_advance(
                    &exec.execution_id,
                    TeamWorkerStatus::Failed,
                    None,
                    None,
                    None,
                    Some(&json!({ "error": scrub(&err_str), "raw": scrub(&out.summary) })),
                    Some(FeatureAdvance {
                        feature_id: &feature.feature_id,
                        status: TeamFeatureStatus::Failed,
                        current_round: Some(review_round),
                        base_sha: None,
                        commit_sha: None,
                        diff_ref: None,
                        diff_stat: None,
                        test_log: None,
                        latest_review: None,
                        error: Some(&err_str),
                    }),
                    Some((TeamRunStatus::Failed, Some(&err_str))),
                    None,
                    None,
                )?;
                self.emit_worker_updated(&w, "invalid_review_report");
                let msg = self.team_store.append_worker_message(
                    &reviewer_worker.worker_id,
                    &team.team_id,
                    "system",
                    "system",
                    &err_str,
                    true,
                )?;
                self.emit_worker_message(&msg);
                self.emit_team_updated(&failed, "invalid_review_report");
                return Ok(false);
            }
        };

        let report_val = serde_json::to_value(&report)?;
        let rev_msg = self.team_store.append_worker_message(
            &reviewer_worker.worker_id,
            &team.team_id,
            "worker_to_lead",
            "worker",
            &format!(
                "Round {review_round} verdict={:?}{} ({} finding(s)): {}",
                report.verdict,
                if report.verdict_overridden { " [OVERRIDDEN BY P0/P1 GATE]" } else { "" },
                report.findings.len(),
                report.summary
            ),
            true,
        )?;
        self.emit_worker_message(&rev_msg);

        let _ = self.team_store.record_tool_call(
            &team.team_id,
            "read_worker_report",
            &json!({ "worker_id": reviewer_worker.worker_id, "round": review_round }),
            Some(&report_val),
            "completed",
        );

        match report.verdict {
            ReviewVerdict::Pass => {
                let rev_trigger =
                    format!("reviewer_passed:{}:{}", feature.feature_id, reviewer_worker.worker_id);
                let (w, updated, _) = self.team_store.settle_execution_and_advance(
                    &exec.execution_id,
                    TeamWorkerStatus::Waiting,
                    None,
                    None,
                    None,
                    Some(&report_val),
                    Some(FeatureAdvance {
                        feature_id: &feature.feature_id,
                        status: TeamFeatureStatus::Passed,
                        current_round: Some(review_round),
                        base_sha: None,
                        commit_sha: None,
                        diff_ref: None,
                        diff_stat: None,
                        test_log: None,
                        latest_review: Some(&report),
                        error: None,
                    }),
                    None,
                    Some(&rev_trigger),
                    None,
                )?;
                self.emit_worker_updated(&w, "review_completed");
                self.emit_team_updated(&updated, "feature_passed");
                Ok(true)
            }
            ReviewVerdict::ChangesRequested => {
                if review_round >= feature.max_rounds {
                    let pause_reason = format!(
                        "ERR_MAX_REVIEW_ROUNDS_REACHED: feature {:?} reached {review_round}/{} review rounds without PASS; awaiting user decision",
                        feature.feature_id, feature.max_rounds
                    );
                    let (w, awaiting, _) = self.team_store.settle_execution_and_advance(
                        &exec.execution_id,
                        TeamWorkerStatus::Waiting,
                        None,
                        None,
                        None,
                        Some(&report_val),
                        Some(FeatureAdvance {
                            feature_id: &feature.feature_id,
                            status: TeamFeatureStatus::AwaitingUser,
                            current_round: Some(review_round),
                            base_sha: None,
                            commit_sha: None,
                            diff_ref: None,
                            diff_stat: None,
                            test_log: None,
                            latest_review: Some(&report),
                            error: Some(&pause_reason),
                        }),
                        Some((TeamRunStatus::AwaitingUser, Some(&pause_reason))),
                        None,
                        None,
                    )?;
                    self.emit_worker_updated(&w, "review_completed");
                    self.emit_team_updated(&awaiting, "awaiting_user");
                    return Ok(false);
                }

                // #5: Atomically deliver P0/P1 bounce message (`lead_to_worker` + idempotent
                // `team_tool_calls` keyed by `(team_id, execution_id, 0)`) in the SAME SQLite
                // transaction as settling the Reviewer execution (zero duplicate messages on crash replay!).
                let blocking_lines: Vec<String> = report
                    .findings
                    .iter()
                    .filter(|f| f.severity.is_blocking())
                    .map(|f| {
                        format!(
                            "[{:?}] {}{}: {} -> {}",
                            f.severity,
                            f.file,
                            f.line.map(|l| format!(":{l}")).unwrap_or_default(),
                            f.issue,
                            f.suggestion
                        )
                    })
                    .collect();
                let bounce_text = format!(
                    "Review round {review_round} requested changes ({}). Please fix:\n{}",
                    report.summary,
                    if blocking_lines.is_empty() {
                        report.summary.clone()
                    } else {
                        blocking_lines.join("\n")
                    }
                );

                let rev_trigger = format!(
                    "reviewer_changes_requested:{}:{}",
                    feature.feature_id, reviewer_worker.worker_id
                );
                let (w, updated, bounce_msg) = self.team_store.settle_execution_and_advance(
                    &exec.execution_id,
                    TeamWorkerStatus::Waiting,
                    None,
                    None,
                    None,
                    Some(&report_val),
                    Some(FeatureAdvance {
                        feature_id: &feature.feature_id,
                        status: TeamFeatureStatus::Fixing,
                        current_round: Some(review_round),
                        base_sha: None,
                        commit_sha: None,
                        diff_ref: None,
                        diff_stat: None,
                        test_log: None,
                        latest_review: Some(&report),
                        error: None,
                    }),
                    None,
                    Some(&rev_trigger),
                    Some((impl_wid, bounce_text.as_str())),
                )?;
                if let Some(bm) = bounce_msg {
                    self.emit_worker_message(&bm);
                }
                self.emit_worker_updated(&w, "review_completed");
                self.emit_team_updated(&updated, "feature_fixing");
                self.fire_stage_hook("after_reviewer_bounced_to_fixing");
                Ok(true)
            }
        }
    }

    fn finalize_and_propose_integration(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
    ) -> Result<bool, M1Error> {
        let passed_count = team.features.iter().filter(|f| f.status == TeamFeatureStatus::Passed).count();
        if passed_count == 0 {
            let failed = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::Running],
                TeamRunStatus::Failed,
                Some("no passed features available for integration"),
            )?;
            self.emit_team_updated(&failed, "failed");
            return Ok(false);
        }
        let _ = self.execute_lead_tool_call(
            &team.team_id,
            project,
            &LeadToolCall::ProposeIntegration { target_branch: team.target_branch.clone() },
        )?;
        Ok(false)
    }

    /// Composes selected/passed feature commits onto an isolated candidate branch, runs the
    /// project's isolated `combo_test_cmd` (using raw execution command while storing scrubbed
    /// display copy), streams bounded diff digest (no unbounded RAM buffer), and persists
    /// `IntegrationProposal` bound to `(candidate_sha, expected_target_sha, diff_object_sha256, test_digest, policy_version)` (#11, #15).
    fn run_propose_integration(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        exec_seq: Option<(&str, i64)>,
    ) -> Result<IntegrationProposal, M1Error> {
        let repo_dir = PathBuf::from(&project.repo_path);
        let canon_repo = self.proven_repo(&repo_dir)?;
        let repo_str = canon_repo.display().to_string();
        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        // #11: Capture exact pre-combo-test snapshot AND re-validate ALL preconditions under `repo_lock`
        // BEFORE creating any candidate branch or running `combo_test_cmd`!
        let snap_team = self.team_store.get_team(&team.team_id)?;
        if snap_team.status != TeamRunStatus::Running {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_INTEGRATION_PRECONDITION: team {:?} is in status {:?}, expected Running",
                    snap_team.team_id, snap_team.status
                ),
            ));
        }
        let fresh_proj = self.open_project(&snap_team.project_id)?;
        if fresh_proj.policy_version != snap_team.policy_version {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_POLICY_CHANGED: project policy_version is {}, team is {}",
                    fresh_proj.policy_version, snap_team.policy_version
                ),
            ));
        }
        let active_features: Vec<&TeamFeature> =
            snap_team.features.iter().filter(|f| f.status != TeamFeatureStatus::Cancelled).collect();
        if active_features.is_empty()
            || !active_features.iter().all(|f| f.status == TeamFeatureStatus::Passed)
        {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_INTEGRATION_PRECONDITION: cannot propose integration without non-empty all-passed active features",
            ));
        }
        if snap_team.loop_policy == "compete_and_select" {
            let Some(winner_id) = snap_team.selected_feature_id.as_deref() else {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_INTEGRATION_PRECONDITION: compete_and_select requires selected_feature_id before proposing integration",
                ));
            };
            if !active_features
                .iter()
                .any(|f| f.feature_id == winner_id && f.status == TeamFeatureStatus::Passed)
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_INTEGRATION_PRECONDITION: selected winner {winner_id:?} is no longer Passed"
                    ),
                ));
            }
        }
        // #11: For `compete_and_select`, integrate ONLY the selected winner!
        let features_to_compose: Vec<&TeamFeature> = snap_team
            .features
            .iter()
            .filter(|f| {
                f.status == TeamFeatureStatus::Passed
                    && snap_team.selected_feature_id.as_deref().is_none_or(|winner| f.feature_id == winner)
            })
            .collect();
        if features_to_compose.is_empty() {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_INTEGRATION_PRECONDITION: zero passed features available to compose",
            ));
        }
        for feat in &features_to_compose {
            if feat.base_sha.is_none() || feat.commit_sha.is_none() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_INTEGRATION_PRECONDITION: passed feature {:?} is missing base_sha or commit_sha",
                        feat.feature_id
                    ),
                ));
            }
        }

        let snapshot = ProposalSnapshot {
            team_version: snap_team.version,
            policy_version: snap_team.policy_version,
            loop_policy: snap_team.loop_policy.clone(),
            selected_feature_id: snap_team.selected_feature_id.clone(),
            feature_states: snap_team
                .features
                .iter()
                .map(|f| (f.feature_id.clone(), f.status, f.commit_sha.clone()))
                .collect(),
        };

        // #12: Resolve and validate raw `combo_test_cmd` (including `.wovra/verify.json`) BEFORE
        // creating any candidate branch or worktree so a corrupt verify.json NEVER leaks a branch!
        let raw_combo_cmd = match self.team_store.raw_combo_test_cmd(&team.team_id)? {
            Some(c) if !c.trim().is_empty() => Some(c),
            _ => self.m1.project_combo_test_cmd(&repo_dir)?,
        };

        let expected_target_sha = git_rev_parse_branch(&repo_dir, &snap_team.target_branch)?;
        let candidate_branch = format!("wovra-team/{}/candidate", snap_team.team_id);
        let candidate_ref = format!("refs/heads/{candidate_branch}");
        let temp_wt =
            self.worktree_root.join(&snap_team.team_id).join(format!("candidate-{}", now_wall_ms()));
        if let Some(parent) = temp_wt.parent() {
            ensure_private_dir(parent)?;
        }

        // #15: NEVER blindly `git branch -D` a pre-existing candidate branch!
        // Only conditionally delete if registered as owned by THIS team with matching expected_sha.
        let owned = self.owned_branch_if_any(
            &canon_repo,
            &snap_team.project_id,
            &snap_team.team_id,
            None,
            &candidate_ref,
        )?;
        match git_lookup_ref_strict(&repo_dir, &candidate_ref)? {
            RefLookup::Missing => {}
            RefLookup::Exists(actual_sha) => match owned {
                Some(rec) if rec.expected_sha == actual_sha => {
                    self.delete_owned_branch_cas(
                        &repo_dir,
                        &snap_team.project_id,
                        &snap_team.team_id,
                        None,
                        &candidate_branch,
                    )?;
                }
                _ => {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_BRANCH_OWNERSHIP_CONFLICT: candidate branch {candidate_branch:?} already exists (sha={actual_sha}) without matching team ownership; preserving branch"
                        ),
                    ));
                }
            },
        }

        let add = run_git(
            &repo_dir,
            &[
                "worktree",
                "add",
                "-b",
                &candidate_branch,
                &temp_wt.display().to_string(),
                &expected_target_sha,
            ],
            None,
        )?;
        if !add.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("failed to create candidate worktree: {}", add.stderr.trim()),
            ));
        }

        self.fire_stage_hook("before_candidate_registration");
        // #16: Register candidate branch ownership IMMEDIATELY after creation so ANY subsequent
        // cherry-pick conflict or combo-test failure cleans it up cleanly instead of leaking!
        if let Err(e) = self.team_store.register_owned_branch(
            &repo_str,
            &candidate_ref,
            &snap_team.project_id,
            &snap_team.team_id,
            None,
            &expected_target_sha,
        ) {
            let owner = (&snap_team.project_id, &snap_team.team_id);
            // Unless it has become somebody else's.
            if self.owned_branch_if_any(&canon_repo, owner.0, owner.1, None, &candidate_ref).is_ok()
                && check_checkout(&canon_repo, &temp_wt, &candidate_branch, &expected_target_sha).is_ok()
                && is_git_worktree_clean(&temp_wt).unwrap_or(false)
                && remove_candidate_worktree(&repo_dir, &temp_wt).is_ok()
            {
                let _ = run_git(&repo_dir, &["update-ref", "-d", &candidate_ref, &expected_target_sha], None);
            }
            return Err(e);
        }

        // The commit the candidate is at. Before anything is done to it, its worktree has to be on
        // just this branch, there, and the branch registered there for this team alone.
        let at = RefCell::new(expected_target_sha.clone());
        let check_candidate = || {
            let at = at.borrow();
            let (project, team) = (&snap_team.project_id, &snap_team.team_id);
            let owned = self.owned_branch(&canon_repo, project, team, None, &candidate_ref)?;
            if owned.expected_sha != *at {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {candidate_branch:?} is registered at {}, expected {at}",
                        owned.expected_sha
                    ),
                ));
            }
            check_checkout(&canon_repo, &temp_wt, &candidate_branch, &at)
        };
        // Somebody else has done something in it, which is not to be thrown away.
        let was_touched = Cell::new(false);
        let mut feature_commits = Vec::new();
        let compose_res: Result<(), M1Error> = (|| {
            for feat in &features_to_compose {
                let (Some(base), Some(commit)) = (feat.base_sha.as_deref(), feat.commit_sha.as_deref())
                else {
                    return Err(M1Error::new(
                        ErrorCode::VersionConflict,
                        format!("ERR_INTEGRATION_PRECONDITION: feature {:?} missing commit", feat.feature_id),
                    ));
                };
                if base != commit {
                    let range = format!("{base}..{commit}");
                    self.fire_stage_hook("before_candidate_pick");
                    let is_clean = check_candidate().and_then(|()| is_git_worktree_clean(&temp_wt));
                    if !matches!(is_clean, Ok(true)) {
                        was_touched.set(true);
                        is_clean?;
                        return Err(M1Error::new(
                            ErrorCode::Git,
                            "ERR_WORKTREE_DIRTY: refusing to compose features in a dirty worktree",
                        ));
                    }
                    let cp = run_git(&temp_wt, &["cherry-pick", &range], None)?;
                    if !cp.success() {
                        let _ = run_git(&temp_wt, &["cherry-pick", "--abort"], None);
                        return Err(M1Error::new(
                            ErrorCode::Git,
                            format!(
                                "ERR_INTEGRATION_CONFLICT: cherry-pick failed for feature {:?}: {}",
                                feat.feature_id,
                                cp.stderr.trim()
                            ),
                        ));
                    }
                    let head = git_rev_parse_head(&temp_wt)?;
                    check_checkout(&canon_repo, &temp_wt, &candidate_branch, &head)?;
                    self.team_store.update_owned_branch_sha(
                        &repo_str,
                        &candidate_ref,
                        &snap_team.team_id,
                        &head,
                    )?;
                    at.replace(head);
                }
                feature_commits.push(FeatureCommitRef {
                    feature_id: feat.feature_id.clone(),
                    title: feat.title.clone(),
                    base_sha: base.to_owned(),
                    commit_sha: commit.to_owned(),
                    diff_ref: feat.diff_ref.clone().unwrap_or_else(|| format!("{base}..{commit}")),
                });
            }
            Ok(())
        })();

        let verification_res = compose_res.and_then(|()| {
            check_candidate()?;
            let sha = at.borrow().clone();
            let range = format!("{expected_target_sha}..{sha}");
            let stat = scrub(run_git(&temp_wt, &["diff", "--stat", &range], None)?.stdout.trim());
            // #11: Streaming bounded diff read & SHA-256 digest (NEVER buffers unbounded diff into RAM!).
            let (diff_total_bytes, diff_complete, diff_object_sha256) =
                run_git_diff_bounded_digest(&temp_wt, &["diff", "--binary", &range], MAX_DIFF_BYTES)?;

            let (tests_run, tests_passed, test_digest, test_output) =
                if let Some(cmd) = raw_combo_cmd.as_deref() {
                    let out = self.m1.run_isolated_combo_test(&temp_wt, cmd)?;
                    let passed = out.exit_code == 0;
                    // #11: Bind `policy_version`, `diff_object_sha256`, and `diff_complete` into `test_digest`!
                    let digest_body = json!({
                        "candidate_sha": sha,
                        "expected_target_sha": expected_target_sha,
                        "policy_version": project.policy_version,
                        "diff_object_sha256": diff_object_sha256,
                        "diff_complete": diff_complete,
                        "command": scrub(cmd),
                        "isolation": ISOLATION_LABEL,
                        "exit_code": out.exit_code,
                        "output_sha256": sha256_hex(format!("{}\0{}", out.stdout, out.stderr).as_bytes()),
                    });
                    let digest = sha256_hex(digest_body.to_string().as_bytes());
                    let combined_out = scrub(&format!("{}{}", out.stdout, out.stderr));
                    (true, passed, Some(digest), combined_out)
                } else {
                    (false, false, None, String::new())
                };

            Ok((
                sha,
                stat,
                diff_total_bytes,
                diff_complete,
                diff_object_sha256,
                tests_run,
                tests_passed,
                test_digest,
                test_output,
            ))
        });

        self.fire_stage_hook("before_candidate_removal");
        let removed = check_candidate().and_then(|()| {
            // The test may leave files of its own. But what is proposed has to be what was tested.
            if was_touched.get() || !is_tracked_clean(&temp_wt)? {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!(
                        "ERR_WORKTREE_DIRTY: files under version control were changed in the candidate worktree {}, by the combo test or by somebody else",
                        temp_wt.display()
                    ),
                ));
            }
            remove_candidate_worktree(&repo_dir, &temp_wt)
        });
        if let Err(e) = removed {
            eprintln!("wovrad: kept candidate worktree {}: {e}", temp_wt.display());
            return Err(verification_res.err().unwrap_or(e));
        }

        let (
            candidate_sha,
            diff_stat,
            diff_total_bytes,
            diff_complete,
            diff_object_sha256,
            tests_run,
            tests_passed,
            test_digest,
            test_output,
        ) = match verification_res {
            Ok(v) => v,
            Err(e) => {
                // #12 & #16: Clean up registered candidate branch on compose/verification failure so
                // subsequent retries NEVER hit `ERR_BRANCH_OWNERSHIP_CONFLICT`; if `git_lookup_ref_strict`
                // itself errors, preserve ownership record so we never drop tracking blindly!
                match git_lookup_ref_strict(&repo_dir, &candidate_ref) {
                    Ok(RefLookup::Exists(_)) => {
                        let _ = self.delete_owned_branch_cas(
                            &repo_dir,
                            &snap_team.project_id,
                            &snap_team.team_id,
                            None,
                            &candidate_branch,
                        );
                    }
                    Ok(RefLookup::Missing) => {
                        let _ = self.team_store.delete_owned_branch(
                            &repo_str,
                            &candidate_ref,
                            &snap_team.team_id,
                        );
                    }
                    Err(_) => {}
                }
                return Err(e);
            }
        };

        // Sync candidate branch expected_sha with final composed SHA (#15).
        self.team_store.register_owned_branch(
            &repo_str,
            &candidate_ref,
            &snap_team.project_id,
            &snap_team.team_id,
            None,
            &candidate_sha,
        )?;

        // #11: Deterministic hook to simulate worker discard or policy flip during combo test!
        self.fire_stage_hook("during_combo_test");

        // Re-verify project policy_version did not flip during combo test (#11).
        let fresh_policy = self.open_project(&snap_team.project_id)?.policy_version;
        if fresh_policy != snapshot.policy_version {
            let _ = self.delete_owned_branch_cas(
                &repo_dir,
                &snap_team.project_id,
                &snap_team.team_id,
                None,
                &candidate_branch,
            );
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_POLICY_CHANGED: project policy_version changed from {} to {fresh_policy} during combo test",
                    snapshot.policy_version
                ),
            ));
        }

        // Assert target_branch was NOT moved by propose_integration!
        let still_target = git_rev_parse_branch(&repo_dir, &snap_team.target_branch)?;
        if still_target != expected_target_sha {
            let _ = self.delete_owned_branch_cas(
                &repo_dir,
                &snap_team.project_id,
                &snap_team.team_id,
                None,
                &candidate_branch,
            );
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_TARGET_BRANCH_DRIFT: target branch moved during integration proposal",
            ));
        }

        let proposal = IntegrationProposal {
            target_branch: snap_team.target_branch.clone(),
            candidate_branch: candidate_branch.clone(),
            candidate_sha: candidate_sha.clone(),
            expected_target_sha: expected_target_sha.clone(),
            policy_version: snapshot.policy_version,
            diff_stat: diff_stat.clone(),
            diff_total_bytes,
            diff_complete,
            diff_object_sha256: diff_object_sha256.clone(),
            combo_test_cmd: raw_combo_cmd.as_deref().map(scrub),
            tests_run,
            tests_passed,
            test_digest: test_digest.clone(),
            test_output,
            feature_commits,
            publish_ref: None,
            publish_auth_id: None,
            publisher_id: None,
            send_gen: None,
            approved_at_ms: None,
            merged_sha: None,
        };

        let next_team_status = if tests_run && !tests_passed {
            TeamRunStatus::AwaitingUser
        } else {
            TeamRunStatus::AwaitingIntegration
        };
        let tool_res_val = json!({
            "candidate_sha": candidate_sha,
            "expected_target_sha": expected_target_sha,
            "policy_version": snapshot.policy_version,
            "diff_stat": diff_stat,
            "diff_total_bytes": diff_total_bytes,
            "diff_complete": diff_complete,
            "diff_object_sha256": diff_object_sha256,
            "tests_run": tests_run,
            "tests_passed": tests_passed,
            "test_digest": test_digest,
        });
        let tool_status = if tests_run && !tests_passed { "failed" } else { "completed" };
        // #7 & #11: Snapshot-CAS writeback + `propose_integration` tool call log in ONE atomic SQLite tx!
        let updated = match self.team_store.set_integration_proposal_cas(
            &snap_team.team_id,
            &snapshot,
            &proposal,
            next_team_status,
            exec_seq,
            &tool_res_val,
            tool_status,
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = self.delete_owned_branch_cas(
                    &repo_dir,
                    &snap_team.project_id,
                    &snap_team.team_id,
                    None,
                    &candidate_branch,
                );
                return Err(e);
            }
        };

        self.emit_team_updated(
            &updated,
            if tests_run && !tests_passed { "combo_test_failed" } else { "awaiting_integration" },
        );
        Ok(proposal)
    }

    // ------------------------------------------------------------------ M1Engine Execution Bridge

    /// Atomically settles a failed execution: if the error is a recoverable mid-run auth/quota
    /// error (#8), suspends the team into `awaiting_auth` preserving the current round & progress
    /// so `v2.team.resume` can recover seamlessly; otherwise atomically marks worker/feature/team failed (#1).
    fn handle_execution_failure(
        &self,
        team: &TeamRun,
        worker: &TeamWorker,
        exec: &TeamExecutionRecord,
        feature_ctx: Option<(&str, Option<u32>)>,
        reason: &str,
        fail_action: &str,
    ) -> Result<bool, M1Error> {
        if is_auth_or_quota_error(reason) {
            let missing = vec![MissingProviderDetail {
                role: worker.role.clone(),
                alias: team.role_bindings.get(&worker.role).and_then(|rb| rb.alias.clone()),
                harness: worker.harness.clone(),
                model: worker.model.clone(),
                effort: worker.effort.clone(),
                reason: scrub(reason),
                required_action: action_for_error(reason, &worker.harness),
            }];
            match self.team_store.fail_execution_and_advance(
                &exec.execution_id,
                TeamWorkerStatus::Waiting,
                Some(&json!({ "error": scrub(reason), "suspended_for_auth": true })),
                None,
                None,
                Some((&missing, reason)),
            ) {
                Ok((w, suspended)) => {
                    self.emit_worker_updated(&w, "awaiting_auth");
                    self.emit_team_updated(&suspended, "awaiting_auth");
                }
                Err(e) if is_execution_stale_error(&e) => {}
                Err(e) => return Err(e),
            }
            return Ok(false);
        }

        let feat_adv = feature_ctx.map(|(fid, round)| FeatureAdvance {
            feature_id: fid,
            status: TeamFeatureStatus::Failed,
            current_round: round,
            base_sha: None,
            commit_sha: None,
            diff_ref: None,
            diff_stat: None,
            test_log: None,
            latest_review: None,
            error: Some(reason),
        });
        match self.team_store.fail_execution_and_advance(
            &exec.execution_id,
            TeamWorkerStatus::Failed,
            Some(&json!({ "error": scrub(reason) })),
            feat_adv,
            Some((TeamRunStatus::Failed, Some(reason))),
            None,
        ) {
            Ok((w, failed_team)) => {
                self.emit_worker_updated(&w, fail_action);
                self.emit_team_updated(&failed_team, fail_action);
            }
            Err(e) if is_execution_stale_error(&e) => {}
            Err(e) => return Err(e),
        }
        Ok(false)
    }

    /// Has `worker` do something, or goes on with what it does. What it may be doing already is
    /// up to `takes`.
    #[allow(clippy::too_many_arguments)]
    fn execute_worker_turn(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        worker: &TeamWorker,
        feature_id: Option<&str>,
        phase: &str,
        round: u32,
        work_dir: &Path,
        prompt: &str,
        steer_ids: &[i64],
        expected_max_steer_id: i64,
        workspace_mode: WorkspaceMode,
        takes: Takes<'_>,
    ) -> Result<WorkerTurnOutcome, M1Error> {
        // #6: Pre-execution full 5-field binding & permission consistency verification!
        validate_worker_workspace_mode(&worker.role, workspace_mode)?;
        if worker.workspace_mode != workspace_mode {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_WORKER_BINDING_MISMATCH: worker {:?} mode is {:?}, execution requested {:?}",
                    worker.worker_id, worker.workspace_mode, workspace_mode
                ),
            ));
        }
        if let Some(bound) = team.role_bindings.get(&worker.role)
            && (bound.harness != worker.harness
                || bound.model != worker.model
                || bound.effort != worker.effort)
        {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_WORKER_BINDING_MISMATCH: worker {:?} ({}/{} {:?}) diverges from team binding ({}/{} {:?})",
                    worker.worker_id,
                    worker.harness,
                    worker.model,
                    worker.effort,
                    bound.harness,
                    bound.model,
                    bound.effort
                ),
            ));
        }

        let engine_kind = harness_to_engine_kind(&worker.harness)?;
        let prompt_digest = sha256_hex(prompt.as_bytes());

        // #1 & #2: Check for an existing open execution for this worker FIRST!
        // NEVER blindly create a new graph on get_graph error — transition to `awaiting_user` reconciling!
        let existing = self.team_store.active_execution_for_worker(&worker.worker_id)?;
        match (takes, &existing) {
            // Stopped meanwhile. Whoever did that goes on with the team.
            (Takes::Only(_), None) => return Ok(WorkerTurnOutcome::Stopped),
            (Takes::Only(id), Some(e)) if e.execution_id == id => {}
            (Takes::Any, _) | (Takes::New, None) => {}
            (_, Some(e)) => {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_OWNERSHIP_MISMATCH: worker {:?} is doing {:?}, not {takes:?}",
                        worker.worker_id, e.execution_id
                    ),
                ));
            }
        }
        let exec = if let Some(existing) = existing {
            let g = match self.m1.get_graph(&existing.graph_id) {
                Ok(g) => g,
                Err(e) => {
                    let why = format!(
                        "ERR_EXECUTION_RECONCILING: cannot inspect existing graph {} ({e}); refusing to recreate and double-bill",
                        existing.graph_id
                    );
                    let awaiting =
                        self.team_store.mark_execution_reconciling(&existing.execution_id, &why)?;
                    self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
                    return Ok(WorkerTurnOutcome::Paused);
                }
            };
            let ended = g.node(NODE).is_ok_and(|n| {
                !matches!(n.status, NodeStatus::Pending | NodeStatus::Queued | NodeStatus::Running)
            });
            if !ended {
                // #5: Strict execution state gate on `existing`:
                // - `starting` / `running`: ALREADY owned/launched by the winning claimer (or standard creator) —
                //   ONLY observe in the poll loop below, NEVER call `set_graph_owner` or `start_graph`!
                // - `intent`: owned by creator thread or startup reconciler — NEVER bypass and launch here!
                // - `pending_approval`: MUST route `approved` strictly through `claim_approval_for_start_cas`!
                match existing.status.as_str() {
                    "starting" | "running" => {}
                    "intent" => {
                        return Ok(WorkerTurnOutcome::Paused);
                    }
                    "pending_approval" => {
                        let fresh_proj = self.open_project(&team.project_id)?;
                        if fresh_proj.policy_version != team.policy_version || !fresh_proj.is_strict() {
                            self.freeze_team_for_policy_change(
                                &team.team_id,
                                fresh_proj.policy_version,
                                fresh_proj.is_strict(),
                            );
                            return Ok(WorkerTurnOutcome::Paused);
                        }
                        match self.v2_store.approval_of_graph(&existing.graph_id)? {
                            Some(a) if a.state == "pending" => {
                                let awaiting = self.team_store.set_team_approval_cas(
                                    &team.team_id,
                                    None,
                                    &DRIVEN,
                                    TeamRunStatus::AwaitingApproval,
                                    Some(&a.approval_id),
                                )?;
                                self.emit_team_updated(&awaiting, "awaiting_approval");
                                return Ok(WorkerTurnOutcome::WaitingForApproval);
                            }
                            Some(a) if a.state == "approved" => {
                                if let Ok((claimed_exec, claimed_team)) =
                                    self.team_store.claim_approval_for_start_cas(
                                        &existing.execution_id,
                                        &a.approval_id,
                                        &existing.graph_id,
                                        fresh_proj.policy_version,
                                    )
                                {
                                    let owner = GraphOwner {
                                        project_id: fresh_proj.project_id.clone(),
                                        policy_version: fresh_proj.policy_version,
                                        team_id: Some(team.team_id.clone()),
                                    };
                                    if let Err(e) = self
                                        .m1
                                        .set_graph_owner(&claimed_exec.graph_id, &owner)
                                        .and_then(|()| self.m1_start_graph_counted(&claimed_exec.graph_id))
                                    {
                                        self.fail_claimed_approval_start(&claimed_exec, &a, &e.to_string());
                                        return Ok(WorkerTurnOutcome::Paused);
                                    }
                                    let _ =
                                        self.team_store.mark_execution_running(&claimed_exec.execution_id);
                                    self.emit_team_updated(&claimed_team, "approval_granted");
                                }
                            }
                            Some(a) if a.state == "used" => {
                                let _ = self.team_store.promote_used_approval_execution_running_cas(
                                    &existing.execution_id,
                                    &a.approval_id,
                                );
                            }
                            Some(a) if a.state == "rejected" => {
                                let _ = self.cancel_team(&team.team_id, Some("ERR_APPROVAL_REJECTED"));
                                return Ok(WorkerTurnOutcome::Stopped);
                            }
                            Some(a) if a.state == "invalidated" => {
                                self.revoke_execution_and_approval(&existing);
                                let paused = self.team_store.transition_team_status_cas(
                                    &team.team_id,
                                    None,
                                    &DRIVEN,
                                    TeamRunStatus::Paused,
                                    Some("ERR_APPROVAL_OUTDATED: pending approval invalidated"),
                                )?;
                                self.emit_team_updated(&paused, "approval_invalidated");
                                return Ok(WorkerTurnOutcome::Paused);
                            }
                            _ => {
                                return Ok(WorkerTurnOutcome::Paused);
                            }
                        }
                    }
                    _ => {
                        return Ok(WorkerTurnOutcome::Paused);
                    }
                }
            }
            existing
        } else {
            self.create_and_start_worker_graph(
                team,
                project,
                worker,
                feature_id,
                phase,
                round,
                engine_kind,
                work_dir,
                prompt,
                &prompt_digest,
                steer_ids,
                expected_max_steer_id,
                workspace_mode,
            )?
        };

        let latest_team = self.team_store.get_team(&team.team_id)?;
        if latest_team.status == TeamRunStatus::AwaitingApproval {
            return Ok(WorkerTurnOutcome::WaitingForApproval);
        }

        // Poll M1Engine graph until settled; NEVER clear `active_graph_id` or cancel execution here (#1, #2)!
        loop {
            if self.closing.load(Ordering::SeqCst) {
                return Ok(WorkerTurnOutcome::Stopped);
            }
            let cur_team = self.team_store.get_team(&team.team_id)?;
            if !cur_team.status.is_active() {
                return Ok(WorkerTurnOutcome::Stopped);
            }
            let cur_worker = self.team_store.get_worker(&worker.worker_id)?;
            if cur_worker.status == TeamWorkerStatus::Paused {
                return Ok(WorkerTurnOutcome::Paused);
            }
            // Perhaps stopped and resumed since the last look: this graph is not what it does now.
            if !cur_worker.is_dispatchable() || cur_worker.stop_gen != worker.stop_gen {
                return Ok(WorkerTurnOutcome::Stopped);
            }
            let cur_proj = self.v2_store.get_project(&team.project_id)?;
            if cur_proj.policy_version != team.policy_version {
                // #2: Route polling-detected policy drift through the EXACT same two-phase stop
                // path (`freeze_team_for_policy_change`) so `StopTimeout` freezes into `awaiting_user`
                // and NEVER clears `active_graph_id` without confirmed stop!
                self.freeze_team_for_policy_change(
                    &team.team_id,
                    cur_proj.policy_version,
                    cur_proj.is_strict(),
                );
                return Ok(WorkerTurnOutcome::Paused);
            }

            let g = match self.m1.get_graph(&exec.graph_id) {
                Ok(g) => g,
                Err(e) => {
                    let why = format!(
                        "ERR_EXECUTION_RECONCILING: graph {} disappeared while polling ({e})",
                        exec.graph_id
                    );
                    let awaiting = self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                    self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
                    return Ok(WorkerTurnOutcome::Paused);
                }
            };
            let node = g.node(NODE)?;
            let ended =
                !matches!(node.status, NodeStatus::Pending | NodeStatus::Queued | NodeStatus::Running);
            if ended {
                return match node.status {
                    NodeStatus::Completed => {
                        let log = self.m1.node_log(&exec.graph_id, NODE).unwrap_or_default();
                        Ok(WorkerTurnOutcome::Completed(
                            Box::new(exec),
                            WorkerTurnOutput {
                                summary: node.summary.clone(),
                                log,
                                changed_files: node.changed_files.clone(),
                            },
                        ))
                    }
                    NodeStatus::Discarded => {
                        // #2: If the worker/team is still active (external discard, not our pause/cancel),
                        // freeze into `awaiting_user` reconciling instead of cancelling and re-looping!
                        if !self.is_superseded(team, worker)? {
                            let why = format!(
                                "ERR_GRAPH_DISCARDED_RECONCILING: worker graph {} was discarded while active; manual reconciliation required",
                                exec.graph_id
                            );
                            let awaiting =
                                self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                            self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
                        }
                        Ok(WorkerTurnOutcome::Stopped)
                    }
                    NodeStatus::Reconciling => {
                        let why = format!(
                            "ERR_INTERRUPTED_RECONCILING: {}",
                            if node.summary.trim().is_empty() {
                                "worker interrupted by daemon restart; cost and progress unknown"
                            } else {
                                node.summary.trim()
                            }
                        );
                        let _ = self.m1.discard_node(&exec.graph_id, NODE);
                        let awaiting =
                            self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                        self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
                        Ok(WorkerTurnOutcome::Paused)
                    }
                    _ => {
                        // #1, #8 & #10: Classify FULL raw log/summary/last_error via structured
                        // `RecoverableAuthError` BEFORE any 256-byte clipping!
                        let log = self.m1.node_log(&exec.graph_id, NODE).unwrap_or_default();
                        let auth_kind = classify_auth_error(&node.summary)
                            .or_else(|| g.last_error.as_deref().and_then(classify_auth_error))
                            .or_else(|| classify_auth_error(&log));
                        let summary_or_err = if !node.summary.trim().is_empty() {
                            node.summary.clone()
                        } else if let Some(err) = g.last_error {
                            err
                        } else if !log.trim().is_empty() {
                            clip_str(log.trim(), 512)
                        } else {
                            "worker task failed".into()
                        };
                        let combined = if let Some(kind) = auth_kind {
                            if classify_auth_error(&summary_or_err).is_some() {
                                summary_or_err
                            } else {
                                format!("{}: {summary_or_err}", kind.code())
                            }
                        } else {
                            summary_or_err
                        };
                        Ok(WorkerTurnOutcome::Failed(Box::new(exec), combined))
                    }
                };
            }
            if let Some(err) = g.last_error.as_deref()
                && node.status != NodeStatus::Running
            {
                return Ok(WorkerTurnOutcome::Failed(Box::new(exec), err.to_owned()));
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create_and_start_worker_graph(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        worker: &TeamWorker,
        feature_id: Option<&str>,
        phase: &str,
        round: u32,
        engine_kind: AgentEngineKind,
        work_dir: &Path,
        prompt: &str,
        prompt_digest: &str,
        steer_ids: &[i64],
        expected_max_steer_id: i64,
        workspace_mode: WorkspaceMode,
    ) -> Result<TeamExecutionRecord, M1Error> {
        let paths = match workspace_mode {
            WorkspaceMode::WriteSubset => allowed_paths(work_dir)?,
            WorkspaceMode::ReadOnlySnapshot => vec![READONLY_SENTINEL.to_owned()],
        };
        // Round-8 #2: Stamp `owner.team_id = Some(team.team_id)` ATOMICALLY inside M1's graph insert
        // transaction so no direct `m1.graph.*` write RPC or generic startup resume can EVER observe
        // or mutate a team graph even before `team_store.register_team_graph` executes!
        let title = format!("[{}] {}", worker.role, clip_str(&worker.name, 60));
        let graph = self.m1.create_project_task(
            engine_kind,
            work_dir,
            NewTask {
                title: title.clone(),
                prompt: prompt.to_owned(),
                allowed_paths: paths.clone(),
                model: Some(worker.model.clone()),
                effort: worker.effort.clone(),
                buddy_id: None,
                target_branch: None,
                verify_cmd: None,
                combo_test_cmd: None,
                owner: Some(GraphOwner {
                    project_id: project.project_id.clone(),
                    policy_version: project.policy_version,
                    team_id: Some(team.team_id.clone()),
                }),
                attachments: Vec::new(),
            },
        )?;
        // Deterministic hook for tests to pause/crash RIGHT AFTER M1 insert, BEFORE `team_graphs` registration!
        self.fire_stage_hook("before_register_team_graph");
        if let Err(e) = self.team_store.register_team_graph(&graph.id, &team.team_id) {
            let _ = self.m1.discard_node(&graph.id, NODE);
            return Err(e);
        }

        // #2, #3 & #4: Phase 1 — persist replayable `intent` in TeamStore BEFORE touching V2Store or
        // starting the graph, enforcing active state + `expected_policy_version` + steer CAS!
        self.fire_stage_hook("before_steer_bind");
        let intent_exec = match self.team_store.begin_execution_intent(&NewExecutionIntentInput {
            team_id: team.team_id.clone(),
            expected_policy_version: project.policy_version,
            worker_id: worker.worker_id.clone(),
            feature_id: feature_id.map(str::to_owned),
            phase: phase.to_owned(),
            round,
            graph_id: graph.id.clone(),
            expected_stop_gen: worker.stop_gen,
            prompt_digest: prompt_digest.to_owned(),
            steer_ids: steer_ids.to_vec(),
            expected_max_steer_id,
        }) {
            Ok(e) => e,
            Err(e) => {
                let _ = self.m1.discard_node(&graph.id, NODE);
                return Err(e);
            }
        };

        if project.is_strict() {
            // #3: Stamp `(team_id, execution_id)` directly on `v2_approvals` BEFORE it can ever be
            // decided, so team orphans are isolated from ordinary project graphs!
            let approval = match self.v2_store.request_team_approval(
                &ApprovalRequest {
                    project_id: &project.project_id,
                    graph_id: &graph.id,
                    title: &title,
                    body: prompt,
                    work_dir: &work_dir.display().to_string(),
                    allowed_paths: &paths,
                    harness: engine_kind.as_str(),
                    model: &worker.model,
                    effort: worker.effort.as_deref(),
                    budget_usd: team.budget_cap_usd,
                },
                &team.team_id,
                &intent_exec.execution_id,
            ) {
                Ok(a) => a,
                Err(e) => {
                    let _ = self.m1.discard_node(&graph.id, NODE);
                    let _ = self.team_store.cancel_execution(&intent_exec.execution_id);
                    return Err(e);
                }
            };

            // Test hook for simulating cross-DB crash or concurrent approve/reject right after
            // V2Store approval creation, BEFORE TeamStore bind (#3)!
            self.fire_stage_hook("after_approval_created_before_bind");

            // Phase 2: atomically finalize intent -> `pending_approval` + re-check policy/steer CAS + consume steers!
            let (exec, awaiting) = match self.team_store.finalize_execution_intent(
                &intent_exec.execution_id,
                project.policy_version,
                Some(&approval.approval_id),
                expected_max_steer_id,
                true,
            ) {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = self.m1.discard_node(&graph.id, NODE);
                    self.drop_approval_id(&approval.approval_id);
                    let _ = self.team_store.cancel_execution(&intent_exec.execution_id);
                    return Err(e);
                }
            };

            // Test hook for simulating post-bind callback + policy drift BEFORE re-reading `v2_approvals` (#4)!
            self.fire_stage_hook("after_finalize_before_reread");

            // #3 & #4: Immediately re-read `v2_approvals` AFTER `finalize_execution_intent` commits so
            // any `approved`/`used`/`rejected`/`invalidated` decision that landed during the window is
            // handled idempotently — AND policy drift ALWAYS goes through `freeze_team_for_policy_change`
            // (NEVER blind `revoke_execution_and_approval` / `cancel_execution` on a potentially running graph!).
            let fresh_app = self.v2_store.approval_of_graph(&graph.id)?;
            match fresh_app.as_ref().map(|a| a.state.as_str()) {
                Some("approved") => {
                    let app_ref = fresh_app.as_ref().unwrap();
                    let fresh_project = self.open_project(&team.project_id)?;
                    if !fresh_project.is_strict() || fresh_project.policy_version != awaiting.policy_version {
                        self.freeze_team_for_policy_change(
                            &team.team_id,
                            fresh_project.policy_version,
                            fresh_project.is_strict(),
                        );
                        return Ok(exec);
                    }
                    let ownership_ok = app_ref.team_id.as_deref() == Some(team.team_id.as_str())
                        && app_ref.team_execution_id.as_deref() == Some(exec.execution_id.as_str())
                        && app_ref.graph_id.as_deref() == Some(exec.graph_id.as_str());
                    if !ownership_ok {
                        let gids = vec![exec.graph_id.clone()];
                        if let Err(stop_err) = self.stop_graphs_confirmed(&gids) {
                            let why = format!(
                                "ERR_STOP_TIMEOUT_RECONCILING: approval ownership mismatch stop failed: {stop_err}"
                            );
                            let frozen =
                                self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                        } else {
                            self.drop_approval_id(&app_ref.approval_id);
                            let _ = self.team_store.cancel_execution(&exec.execution_id);
                            if let Ok(paused) = self.team_store.transition_team_status_cas(
                                &team.team_id,
                                Some(awaiting.version),
                                &[TeamRunStatus::AwaitingApproval],
                                TeamRunStatus::Paused,
                                Some("ERR_APPROVAL_BINDING_MISMATCH: approval ownership mismatched during bind"),
                            ) {
                                self.emit_team_updated(&paused, "approval_binding_mismatch");
                            }
                        }
                        return Ok(exec);
                    }
                    // #3 & #5: Single-tx atomic claim `pending_approval -> starting`! Only the winner starts!
                    if let Ok((claimed_exec, resumed)) = self.team_store.claim_approval_for_start_cas(
                        &exec.execution_id,
                        &app_ref.approval_id,
                        &exec.graph_id,
                        fresh_project.policy_version,
                    ) {
                        let owner = GraphOwner {
                            project_id: fresh_project.project_id.clone(),
                            policy_version: fresh_project.policy_version,
                            team_id: Some(team.team_id.clone()),
                        };
                        if let Err(e) = self
                            .m1
                            .set_graph_owner(&claimed_exec.graph_id, &owner)
                            .and_then(|()| self.m1_start_graph_counted(&claimed_exec.graph_id))
                        {
                            self.fail_claimed_approval_start(&claimed_exec, app_ref, &e.to_string());
                            return Err(e);
                        }
                        let _ = self.team_store.mark_execution_running(&claimed_exec.execution_id);
                        self.emit_team_updated(&resumed, "approval_granted");
                    }
                    return Ok(exec);
                }
                Some("used") => {
                    let app_ref = fresh_app.as_ref().unwrap();
                    let fresh_project = self.open_project(&team.project_id)?;
                    // #4: Policy drift on `used` approval MUST run two-phase `freeze_team_for_policy_change`
                    // so a running graph is confirmed stopped or frozen reconciling (NEVER wiped by cancel_execution!).
                    if !fresh_project.is_strict() || fresh_project.policy_version != awaiting.policy_version {
                        self.freeze_team_for_policy_change(
                            &team.team_id,
                            fresh_project.policy_version,
                            fresh_project.is_strict(),
                        );
                        return Ok(exec);
                    }
                    let ownership_ok = app_ref.team_id.as_deref() == Some(team.team_id.as_str())
                        && app_ref.team_execution_id.as_deref() == Some(exec.execution_id.as_str())
                        && app_ref.graph_id.as_deref() == Some(exec.graph_id.as_str());
                    if !ownership_ok {
                        let gids = vec![exec.graph_id.clone()];
                        if let Err(stop_err) = self.stop_graphs_confirmed(&gids) {
                            let why = format!(
                                "ERR_STOP_TIMEOUT_RECONCILING: used-approval ownership mismatch stop failed: {stop_err}"
                            );
                            let frozen =
                                self.team_store.mark_execution_reconciling(&exec.execution_id, &why)?;
                            self.emit_team_updated(&frozen, "awaiting_user_reconcile");
                        } else {
                            let _ = self.team_store.cancel_execution(&exec.execution_id);
                            if let Ok(paused) = self.team_store.transition_team_status_cas(
                                &team.team_id,
                                Some(awaiting.version),
                                &[TeamRunStatus::AwaitingApproval],
                                TeamRunStatus::Paused,
                                Some("ERR_APPROVAL_BINDING_MISMATCH: used approval ownership mismatched during bind"),
                            ) {
                                self.emit_team_updated(&paused, "approval_binding_mismatch");
                            }
                        }
                        return Ok(exec);
                    }
                    let resume_status = if exec.phase == "planning" && !awaiting.planning_completed {
                        TeamRunStatus::Planning
                    } else {
                        TeamRunStatus::Running
                    };
                    if let Ok(resumed) = self.team_store.set_team_approval_cas(
                        &team.team_id,
                        Some(awaiting.version),
                        &[TeamRunStatus::AwaitingApproval],
                        resume_status,
                        None,
                    ) {
                        let _ = self.team_store.promote_used_approval_execution_running_cas(
                            &exec.execution_id,
                            &app_ref.approval_id,
                        );
                        self.emit_team_updated(&resumed, "approval_granted");
                    }
                    return Ok(exec);
                }
                Some("rejected") => {
                    let _ = self.cancel_team(
                        &team.team_id,
                        Some("ERR_APPROVAL_REJECTED: approval rejected during bind"),
                    );
                    return Ok(exec);
                }
                Some("invalidated") => {
                    self.revoke_execution_and_approval(&exec);
                    if let Ok(paused) = self.team_store.transition_team_status_cas(
                        &team.team_id,
                        Some(awaiting.version),
                        &[TeamRunStatus::AwaitingApproval],
                        TeamRunStatus::Paused,
                        Some("ERR_APPROVAL_OUTDATED: approval invalidated during bind"),
                    ) {
                        self.emit_team_updated(&paused, "approval_invalidated");
                    }
                    return Ok(exec);
                }
                _ => {
                    let fresh_project = self.open_project(&team.project_id)?;
                    if !fresh_project.is_strict() || fresh_project.policy_version != awaiting.policy_version {
                        self.freeze_team_for_policy_change(
                            &team.team_id,
                            fresh_project.policy_version,
                            fresh_project.is_strict(),
                        );
                        return Ok(exec);
                    }
                }
            }

            // Emit events ONLY AFTER durable SQLite commit!
            self.events.emit(
                "approval.changed",
                json!({
                    "approval_id": approval.approval_id,
                    "project_id": approval.project_id,
                    "session_id": team.session_id,
                    "team_id": team.team_id,
                    "state": approval.state,
                }),
            );
            self.emit_team_updated(&awaiting, "awaiting_approval");
            return Ok(exec);
        }

        // Standard project: finalize intent -> `starting` enforcing active state + `policy_version` + steer CAS,
        // then re-check fresh project policy before invoking `m1.start_graph` (#3)!
        let (exec, _) = match self.team_store.finalize_execution_intent(
            &intent_exec.execution_id,
            project.policy_version,
            None,
            expected_max_steer_id,
            false,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = self.m1.discard_node(&graph.id, NODE);
                let _ = self.team_store.cancel_execution(&intent_exec.execution_id);
                return Err(e);
            }
        };

        self.fire_stage_hook("before_standard_graph_start");
        // It is started only if it is known that it is still wanted.
        let read = || {
            let project = self.once_storage_works(|| self.open_project(&team.project_id))?;
            let is_superseded = self.is_superseded(team, worker)?;
            let team = self.once_storage_works(|| self.team_store.get_team(&team.team_id))?;
            Ok((project, team, is_superseded))
        };
        let (fresh_proj, fresh_team, is_superseded) = match read() {
            Ok(now) => now,
            Err(e) => {
                let _ = self.m1.discard_node(&graph.id, NODE);
                let _ = self.team_store.cancel_execution(&exec.execution_id);
                return Err(e);
            }
        };
        if is_superseded
            || !fresh_team.status.is_active()
            || fresh_proj.policy_version != project.policy_version
            || fresh_proj.is_strict()
        {
            if fresh_proj.policy_version != fresh_team.policy_version {
                self.freeze_team_for_policy_change(
                    &team.team_id,
                    fresh_proj.policy_version,
                    fresh_proj.is_strict(),
                );
            } else {
                let _ = self.m1.discard_node(&graph.id, NODE);
                let _ = self.team_store.cancel_execution(&exec.execution_id);
            }
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_POLICY_CHANGED: team or project policy changed before standard graph start",
            ));
        }

        if let Err(e) = self.m1_start_graph_counted(&graph.id) {
            let _ = self.m1.discard_node(&graph.id, NODE);
            let _ = self.team_store.cancel_execution(&exec.execution_id);
            return Err(e);
        }
        let _ = self.team_store.mark_execution_running(&exec.execution_id);
        Ok(exec)
    }

    // ------------------------------------------------------------------ Byte-Lossless Bundle Landing (#14, #15)

    /// Exports a raw byte-lossless Git bundle from `M1Engine`'s `GraphRepo` and lands it cleanly
    /// onto `branch_name` inside `worktree_path` without `git apply` or `git add -A`.
    /// Idempotent across crash-restart: if `HEAD` is already at `candidate_sha` with matching
    /// `tree_sha`, returns immediately without failing!
    #[allow(clippy::too_many_arguments)]
    fn land_node_bundle_into_worktree(
        &self,
        project_id: &str,
        worker: &TeamWorker,
        repo_dir: &Path,
        graph_id: &str,
        worktree_path: &Path,
        expected_head: &str,
        branch_name: &str,
    ) -> Result<(String, String), M1Error> {
        let canon_repo = self.proven_repo(repo_dir)?;
        let branch_ref = format!("refs/heads/{branch_name}");
        // Whose the branch is, and that it is registered at the commit it is at.
        let check_owner = |at: &str| {
            let (team, worker) = (&worker.team_id, Some(worker.worker_id.as_str()));
            let owned = self.owned_branch(&canon_repo, project_id, team, worker, &branch_ref)?;
            if owned.expected_sha != at {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_WORKTREE_OWNERSHIP_MISMATCH: branch {branch_ref:?} is registered at {}, expected {at}",
                        owned.expected_sha
                    ),
                ));
            }
            Ok(())
        };
        let register = |sha: &str| {
            let repo = canon_repo.display().to_string();
            self.team_store.update_owned_branch_sha(&repo, &branch_ref, &worker.team_id, sha)
        };
        // That it is still the worktree of this worker, clean and on just this branch. Another one may
        // be at the same commit. Returns the commit.
        let verify = || {
            let (team, on) = (&worker.team_id, branch_name);
            self.verify_worktree_ownership(&canon_repo, project_id, team, worker, worktree_path, on, true)
        };
        let bundle_dir = tempfile::Builder::new().prefix("wovra-team-bundle").tempdir()?;
        let bundle_path = bundle_dir.path().join("node.bundle");
        let Some((baseline, candidate, expected_tree)) =
            self.m1.export_node_bundle(graph_id, NODE, &bundle_path)?
        else {
            // Node produced no file changes; verify worktree is still clean at expected_head.
            let head = verify()?;
            check_owner(&head)?;
            let tree = git_rev_parse_tree(worktree_path, &head)?;
            return Ok((head, tree));
        };

        // Crash-recovery idempotency: did a previous run already land `candidate` before crashing?
        let current_head = verify()?;
        if current_head == candidate {
            let actual_tree = git_rev_parse_tree(worktree_path, &current_head)?;
            if actual_tree != expected_tree {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!(
                        "ERR_TREE_INTEGRITY_MISMATCH: landed commit {candidate} has tree {actual_tree}, expected {expected_tree}"
                    ),
                ));
            }
            // It may have crashed before that was registered.
            check_owner(expected_head).or_else(|_| check_owner(&candidate))?;
            register(&candidate)?;
            return Ok((candidate, actual_tree));
        }
        check_owner(&current_head)?;

        // Verify exact expected_head == baseline before landing (#15).
        if current_head != expected_head || current_head != baseline {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree HEAD is {current_head}, expected {expected_head} (baseline {baseline})"
                ),
            ));
        }

        let fetch = run_git(
            worktree_path,
            &["fetch", "--no-tags", &bundle_path.display().to_string(), "refs/wovra/export"],
            None,
        )?;
        if !fetch.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("git fetch bundle failed: {}", fetch.stderr.trim()),
            ));
        }

        let fetched_head =
            run_git(worktree_path, &["rev-parse", "FETCH_HEAD"], None)?.stdout.trim().to_owned();
        if fetched_head != candidate {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("bundle FETCH_HEAD mismatch: expected {candidate}, got {fetched_head}"),
            ));
        }
        let fetched_tree = git_rev_parse_tree(worktree_path, &candidate)?;
        if fetched_tree != expected_tree {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!(
                    "ERR_TREE_INTEGRITY_MISMATCH: fetched bundle tree {fetched_tree} != expected {expected_tree}"
                ),
            ));
        }

        // Atomically advance the feature worktree branch ref and sync the clean tree!
        if verify()? != current_head {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!("ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree HEAD is no longer {current_head}"),
            ));
        }
        check_owner(&current_head)?;
        let upd = run_git(worktree_path, &["update-ref", &branch_ref, &candidate, &current_head], None)?;
        if !upd.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("atomic worktree update-ref failed: {}", upd.stderr.trim()),
            ));
        }
        let undo = || {
            let _ = run_git(worktree_path, &["update-ref", &branch_ref, &current_head, &candidate], None);
        };
        // Its files follow only if it is this branch that is checked out.
        check_checkout(&canon_repo, worktree_path, branch_name, &candidate).inspect_err(|_| undo())?;
        let sync = run_git(worktree_path, &["read-tree", "-u", "-m", &current_head, &candidate], None)?;
        if !sync.success() {
            undo();
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("worktree read-tree sync failed: {}", sync.stderr.trim()),
            ));
        }
        // #15: Keep `team_owned_branches.expected_sha` synced with the landed worker commit!
        // Without that nothing is settled; the next attempt finds the commit and registers it.
        register(&candidate)?;
        Ok((candidate, fetched_tree))
    }

    // ------------------------------------------------------------------ Worktree Management (#13, #15)

    /// Full worktree ownership & cleanliness verification shared by BOTH reuse and cleanup (#13):
    /// checks path confinement under `worktree_root/<team_id>/<worker_id>`, `v2_team_worktrees`
    /// `(project_id, team_id, worker_id)` ownership, `worktree_repo_path`, real
    /// `git rev-parse --git-common-dir`, checked-out branch, clean working tree & index, and HEAD!
    #[allow(clippy::too_many_arguments)]
    fn verify_worktree_ownership(
        &self,
        expected_repo: &Path,
        project_id: &str,
        team_id: &str,
        worker: &TeamWorker,
        wt_path: &Path,
        expected_branch: &str,
        allow_active_candidate_head: bool,
    ) -> Result<String, M1Error> {
        let canon_wt = self.worker_dir(wt_path, team_id, &worker.worker_id)?;

        if !self.v2_store.verify_team_worktree_owner(project_id, team_id, &worker.worker_id, &canon_wt)? {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree {} is not owned by ({project_id}, {team_id}, {}) in v2_team_worktrees",
                    canon_wt.display(),
                    worker.worker_id
                ),
            ));
        }

        let canon_repo = self.proven_repo(expected_repo)?;
        self.v2_store.check_one_project(&canon_repo)?;
        let repo_str = canon_repo.display().to_string();
        if let Some(owner_repo) = worker.worktree_repo_path.as_deref()
            && !is_respelled(Path::new(owner_repo), &canon_repo)
        {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree belongs to {owner_repo}, not {repo_str}"),
            ));
        }

        let repo_common = git_common_dir(&canon_repo)?;
        let wt_common = git_common_dir(&canon_wt)?;
        if repo_common != wt_common {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree git-common-dir ({}) != repository git-common-dir ({})",
                    wt_common.display(),
                    repo_common.display()
                ),
            ));
        }

        let cur_branch = git_current_branch(&canon_wt)?;
        if cur_branch.as_deref() != Some(expected_branch) {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree checked out branch {cur_branch:?}, expected {expected_branch:?}"
                ),
            ));
        }

        if !is_git_worktree_clean(&canon_wt)? {
            return Err(M1Error::new(
                ErrorCode::Git,
                "ERR_WORKTREE_DIRTY: worker worktree has uncommitted or staged changes; preserving directory",
            ));
        }

        let head = git_rev_parse_head(&canon_wt)?;
        let expected = worker.worktree_expected_head.as_deref().or(worker.worktree_base_sha.as_deref());
        let branch_ref = format!("refs/heads/{expected_branch}");
        let owned =
            self.owned_branch(&canon_repo, project_id, team_id, Some(&worker.worker_id), &branch_ref)?;
        // It is registered after it was moved, and there may have been a crash between. What was
        // expected before is left then, and what it was moved to is checked below.
        if owned.expected_sha != head && Some(owned.expected_sha.as_str()) != expected {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree HEAD is {head}, but {branch_ref:?} is registered at {}",
                    owned.expected_sha
                ),
            ));
        }
        if let Some(expected) = expected {
            let active_matches = allow_active_candidate_head
                && self
                    .team_store
                    .active_execution_for_worker(&worker.worker_id)?
                    .and_then(|e| self.m1.get_graph(&e.graph_id).ok())
                    .and_then(|g| g.node(NODE).ok().and_then(|n| n.candidate_commit.clone()))
                    .is_some_and(|c| c == head);
            if head != expected && !active_matches {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree HEAD is {head}, expected {expected}"),
                ));
            }
        }
        Ok(head)
    }

    /// Creates or validates an isolated worktree strictly keyed by unique `worker_id`
    /// (`wovra-team/<team_id>/<worker_id>`), persisting `(repo_path, base_sha, expected_head)`.
    fn ensure_worker_worktree(
        &self,
        repo_dir: &Path,
        project: &ProjectRecord,
        team: &TeamRun,
        feature: &TeamFeature,
        worker: &TeamWorker,
    ) -> Result<(PathBuf, String, String, String), M1Error> {
        let canon_repo = self.proven_repo(repo_dir)?;
        let repo_str = canon_repo.display().to_string();

        if let (Some(wt), Some(br)) = (worker.worktree_path.as_deref(), worker.branch_name.as_deref()) {
            let wt_path = PathBuf::from(wt);
            if wt_path.is_dir() {
                let head = self.verify_worktree_ownership(
                    &canon_repo,
                    &project.project_id,
                    &team.team_id,
                    worker,
                    &wt_path,
                    br,
                    true,
                )?;
                let expected = worker
                    .worktree_expected_head
                    .as_deref()
                    .or(feature.commit_sha.as_deref())
                    .or(worker.worktree_base_sha.as_deref())
                    .unwrap_or(&head);
                let base = worker
                    .worktree_base_sha
                    .clone()
                    .or_else(|| feature.base_sha.clone())
                    .unwrap_or_else(|| head.clone());
                return Ok((wt_path, br.to_owned(), base, expected.to_owned()));
            }
        }

        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        let base_sha = match feature.base_sha.clone() {
            Some(s) => s,
            None => git_rev_parse_branch(repo_dir, &team.target_branch)?,
        };
        // #10: When a replacement worker takes over a `Fixing` feature (after role rebind),
        // branch its worktree from the feature's last `commit_sha` while preserving original `base_sha`
        // so prior round commits are NEVER lost!
        let start_head = if feature.status == TeamFeatureStatus::Fixing {
            feature.commit_sha.clone().unwrap_or_else(|| base_sha.clone())
        } else {
            base_sha.clone()
        };
        if start_head != base_sha {
            let check = run_git(repo_dir, &["cat-file", "-e", &format!("{start_head}^{{commit}}")], None)?;
            if !check.success() {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!(
                        "ERR_REBIND_MIGRATION_UNSAFE: feature {:?} commit {start_head} is unreachable",
                        feature.feature_id
                    ),
                ));
            }
        }
        // #15: Unique `worker_id` branch & directory — zero collision on non-ASCII/long `feature_id` or `"candidate"`!
        let branch_name = format!("wovra-team/{}/{}", team.team_id, worker.worker_id);
        let wt_parent = self.worktree_root.join(&team.team_id);
        ensure_private_dir(&wt_parent)?;
        let wt_path = wt_parent.join(&worker.worker_id);

        // #13: NEVER blindly `worktree remove --force` or `rm -rf` a pre-existing directory!
        if wt_path.exists() {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_WORKTREE_OWNERSHIP_CONFLICT: directory {} already exists unexpectedly; preserving scene",
                    wt_path.display()
                ),
            ));
        }
        let branch_ref = format!("refs/heads/{branch_name}");
        self.owned_branch_if_any(
            &canon_repo,
            &project.project_id,
            &team.team_id,
            Some(&worker.worker_id),
            &branch_ref,
        )?;
        if git_lookup_ref_strict(repo_dir, &branch_ref)? != RefLookup::Missing {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {branch_name:?} already exists unexpectedly; preserving branch"
                ),
            ));
        }

        let add = run_git(
            repo_dir,
            &["worktree", "add", "-b", &branch_name, &wt_path.display().to_string(), &start_head],
            None,
        )?;
        if !add.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("git worktree add failed: {}", add.stderr.trim()),
            ));
        }
        let canon = canonical_path(&wt_path).unwrap_or(wt_path);
        if let Err(e) = self.v2_store.register_team_worktree(
            &project.project_id,
            &team.team_id,
            &worker.worker_id,
            &canon,
        ) {
            self.rollback_worker_worktree_creation(
                repo_dir,
                &repo_str,
                &project.project_id,
                &team.team_id,
                &worker.worker_id,
                &canon,
                &branch_ref,
                &start_head,
                false,
                false,
            );
            return Err(e);
        }
        // #15: Register worker branch ownership + expected_sha!
        if let Err(e) = self.team_store.register_owned_branch(
            &repo_str,
            &branch_ref,
            &project.project_id,
            &team.team_id,
            Some(&worker.worker_id),
            &start_head,
        ) {
            self.rollback_worker_worktree_creation(
                repo_dir,
                &repo_str,
                &project.project_id,
                &team.team_id,
                &worker.worker_id,
                &canon,
                &branch_ref,
                &start_head,
                true,
                false,
            );
            return Err(e);
        }
        // Deterministic hook for tests to simulate dirty worktree + bind failure during rollback (#8)!
        self.fire_stage_hook("before_bind_worker_worktree");
        // #3, #8 & #12: Refuse late binding if team is stopping/paused/terminal or policy drifted,
        // and roll back worktree + branch + registrations ONLY after verifying removal succeeded!
        if let Err(e) = self.team_store.bind_worker_worktree(
            &worker.worker_id,
            project.policy_version,
            &WorktreeOwnershipUpdate {
                worktree_path: &canon.display().to_string(),
                branch_name: &branch_name,
                repo_path: &repo_str,
                base_sha: &base_sha,
                expected_head: &start_head,
            },
        ) {
            self.rollback_worker_worktree_creation(
                repo_dir,
                &repo_str,
                &project.project_id,
                &team.team_id,
                &worker.worker_id,
                &canon,
                &branch_ref,
                &start_head,
                true,
                true,
            );
            return Err(e);
        }
        Ok((canon, branch_name, base_sha, start_head))
    }

    /// Checked rollback for `ensure_worker_worktree` (#8, Round-8 #7):
    /// Attempts non-destructive `git worktree remove` + CAS `git update-ref -d` and ONLY unregisters
    /// `v2_team_worktrees` / `team_owned_branches` AFTER verifying `canon_wt.try_exists() == Ok(false)`
    /// (NEVER treating existence-check errors as deleted!) and `git_lookup_ref_strict == RefLookup::Missing`!
    #[allow(clippy::too_many_arguments)]
    fn rollback_worker_worktree_creation(
        &self,
        repo_dir: &Path,
        repo_str: &str,
        project_id: &str,
        team_id: &str,
        worker_id: &str,
        canon_wt: &Path,
        branch_ref: &str,
        start_head: &str,
        registered_wt: bool,
        registered_branch: bool,
    ) {
        // Round-9 #3: NEVER remove a worktree whose HEAD has drifted away from `start_head`
        // (e.g. an external user commit landed before bind rollback ran)!
        // Nor one that is on another branch now.
        let on = branch_ref.strip_prefix("refs/heads/").unwrap_or(branch_ref);
        let there = self.proven_repo(repo_dir).and_then(|r| check_checkout(&r, canon_wt, on, start_head));
        if let Err(e) = there {
            eprintln!("wovrad: kept worktree {}: {e}", canon_wt.display());
            return;
        }
        // Nor one that is, or whose branch is, also registered for somebody else.
        let is_ours = |repo: PathBuf| {
            let owned = self.owned_branch_if_any(&repo, project_id, team_id, Some(worker_id), branch_ref)?;
            let is_registered =
                self.v2_store.verify_team_worktree_owner(project_id, team_id, worker_id, canon_wt)?;
            Ok::<_, M1Error>(
                (is_registered || !registered_wt)
                    && owned.map_or(!registered_branch, |o| o.expected_sha == start_head),
            )
        };
        if !self.proven_repo(repo_dir).and_then(is_ours).unwrap_or(false) {
            eprintln!("wovrad: kept worktree {}: it is not certain whose it is", canon_wt.display());
            return;
        }
        let _ = run_git(repo_dir, &["worktree", "remove", &canon_wt.display().to_string()], None);
        if matches!(canon_wt.try_exists(), Ok(false)) {
            if registered_wt {
                let _ = self.v2_store.unregister_team_worktree(project_id, team_id, worker_id, canon_wt);
            }
            let _ = run_git(repo_dir, &["update-ref", "-d", branch_ref, start_head], None);
            if registered_branch
                && matches!(git_lookup_ref_strict(repo_dir, branch_ref), Ok(RefLookup::Missing))
            {
                let _ = self.team_store.delete_owned_branch(repo_str, branch_ref, team_id);
            }
        }
    }

    /// Removes a worktree ONLY after verifying full `(project_id, team_id, worker_id, git-common-dir,
    /// branch, clean tree/index, HEAD)` ownership — and deletes its branch STRICTLY via conditional
    /// `git update-ref -d <ref> <expected_sha>` (#13, #15, Round-8 #7)!
    fn cleanup_worktree_checked(
        &self,
        repo_dir: Option<&Path>,
        project_id: &str,
        team_id: &str,
        worker: &TeamWorker,
        wt: &Path,
        branch: Option<&str>,
    ) -> Result<bool, M1Error> {
        let canon_wt = self.worker_dir(wt, team_id, &worker.worker_id)?;

        let wt_exists = canon_wt.try_exists().map_err(|e| {
            M1Error::new(
                ErrorCode::Git,
                format!("ERR_WORKTREE_STAT_FAILED: cannot inspect {}: {e}", canon_wt.display()),
            )
        })?;
        if wt_exists {
            let repo = repo_dir.ok_or_else(|| {
                M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: repository path required to verify worktree before removal",
                )
            })?;
            let br = branch.ok_or_else(|| {
                M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_WORKTREE_OWNERSHIP_MISMATCH: branch_name required to verify worktree before removal",
                )
            })?;
            let verified_head =
                self.verify_worktree_ownership(repo, project_id, team_id, worker, &canon_wt, br, true)?;
            // Its branch goes with it, from where it is now.
            let canon_repo = self.proven_repo(repo)?.display().to_string();
            let branch_ref = format!("refs/heads/{br}");
            self.team_store.update_owned_branch_sha(&canon_repo, &branch_ref, team_id, &verified_head)?;
            let out = run_git(repo, &["worktree", "remove", &canon_wt.display().to_string()], None)?;
            if !out.success() {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!(
                        "ERR_WORKTREE_CLEANUP_FAILED: refusing force delete of {}: {}",
                        canon_wt.display(),
                        out.stderr.trim()
                    ),
                ));
            }
            let _ = run_git(repo, &["worktree", "prune"], None);
            if br.starts_with("wovra-team/") {
                self.delete_owned_branch_cas(repo, project_id, team_id, Some(&worker.worker_id), br)?;
            }
        }
        let still_exists = canon_wt.try_exists().map_err(|e| {
            M1Error::new(
                ErrorCode::Git,
                format!("ERR_WORKTREE_STAT_FAILED: post-remove check failed for {}: {e}", canon_wt.display()),
            )
        })?;
        if still_exists {
            return Ok(false);
        }
        self.v2_store.unregister_team_worktree(project_id, team_id, &worker.worker_id, &canon_wt)?;
        let _ = self.m1.forget_project(&canon_wt);
        Ok(true)
    }

    /// The directory of the worktree of a worker as it is spelled now, if `wt` is that. If it is
    /// there, it has to be certain that it is just this directory.
    fn worker_dir(&self, wt: &Path, team_id: &str, worker_id: &str) -> Result<PathBuf, M1Error> {
        let (root, wt) = (proven_or_missing(&self.worktree_root)?, proven_or_missing(wt)?);
        if is_worker_dir(&wt, &root, team_id, worker_id) {
            return Ok(wt);
        }
        Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!(
                "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree {} is not that of worker {worker_id} of team {team_id} in {}",
                wt.display(),
                root.display()
            ),
        ))
    }

    /// The directory of a repository as it is spelled now. Refused if it cannot be found out that
    /// this is still the same directory: then nothing that is stored about it may be relied on.
    fn proven_repo(&self, repo_dir: &Path) -> Result<PathBuf, M1Error> {
        let now = canonical_path(repo_dir).ok().filter(|now| is_respelled(now, now));
        now.filter(|_| !self.fail_repo_identity.load(Ordering::SeqCst)).ok_or_else(|| {
            M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_REPOSITORY_IDENTITY_UNPROVEN: cannot verify which directory {} is",
                    repo_dir.display()
                ),
            )
        })
    }

    /// The entry of a branch, if there is one. Refused if it is not that of just this project,
    /// team and worker, or if there is more than one. To be asked before Git changes anything.
    ///
    /// An entry does not prove itself: the project has to be that of the team, the repository that
    /// of the project, and the branch the one that this worker, or the candidate, always has.
    fn owned_branch_if_any(
        &self,
        canon_repo: &Path,
        project_id: &str,
        team_id: &str,
        worker_id: Option<&str>,
        branch_ref: &str,
    ) -> Result<Option<OwnedBranchRecord>, M1Error> {
        let refuse = |why: String| {
            let why = format!("ERR_BRANCH_OWNERSHIP_CONFLICT: branch {branch_ref:?}: {why}");
            Err(M1Error::new(ErrorCode::PolicyDenied, why))
        };
        let team = self.team_store.get_team(team_id)?;
        if team.project_id != project_id {
            return refuse(format!(
                "team {team_id:?} is of project {:?}, not {project_id:?}",
                team.project_id
            ));
        }
        let project = self.v2_store.get_project(project_id)?;
        if !is_respelled(Path::new(&project.repo_path), canon_repo) {
            let (is, not) = (&project.repo_path, canon_repo.display());
            return refuse(format!("the repository of project {project_id:?} is {is}, not {not}"));
        }
        if let Some(id) = worker_id
            && self.team_store.get_worker(id)?.team_id != team_id
        {
            return refuse(format!("worker {id:?} is not of team {team_id:?}"));
        }
        let expected = format!("refs/heads/wovra-team/{team_id}/{}", worker_id.unwrap_or("candidate"));
        if branch_ref != expected {
            return refuse(format!("expected {expected:?}"));
        }
        self.v2_store.check_one_project(canon_repo)?;
        let owned = self.team_store.get_owned_branch(&canon_repo.display().to_string(), branch_ref)?;
        if let Some(o) = &owned
            && (o.project_id != project_id || o.team_id != team_id || o.worker_id.as_deref() != worker_id)
        {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {branch_ref:?} belongs to ({}, {}, {:?}), not to ({project_id}, {team_id}, {worker_id:?})",
                    o.project_id, o.team_id, o.worker_id
                ),
            ));
        }
        Ok(owned)
    }

    /// [`Self::owned_branch_if_any`], but there has to be one.
    fn owned_branch(
        &self,
        canon_repo: &Path,
        project_id: &str,
        team_id: &str,
        worker_id: Option<&str>,
        branch_ref: &str,
    ) -> Result<OwnedBranchRecord, M1Error> {
        self.owned_branch_if_any(canon_repo, project_id, team_id, worker_id, branch_ref)?.ok_or_else(|| {
            M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {branch_ref:?} is not registered as owned by team {team_id:?}"
                ),
            )
        })
    }

    /// Conditionally deletes a team-owned branch using `git update-ref -d <ref> <expected_sha>` (#15):
    /// if the branch was moved externally before cleanup, REFUSES deletion and preserves the branch!
    fn delete_owned_branch_cas(
        &self,
        repo_dir: &Path,
        project_id: &str,
        team_id: &str,
        worker_id: Option<&str>,
        branch_name: &str,
    ) -> Result<bool, M1Error> {
        let canon_repo = self.proven_repo(repo_dir)?;
        let branch_ref = format!("refs/heads/{branch_name}");
        let OwnedBranchRecord { expected_sha, repo_path: repo_str, .. } =
            self.owned_branch(&canon_repo, project_id, team_id, worker_id, &branch_ref)?;

        match git_lookup_ref_strict(&canon_repo, &branch_ref)? {
            RefLookup::Missing => {
                self.team_store.delete_owned_branch(&repo_str, &branch_ref, team_id)?;
                return Ok(false);
            }
            RefLookup::Exists(actual_sha) if actual_sha != expected_sha => {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_BRANCH_MOVED_BEFORE_CLEANUP: branch {branch_name:?} moved to {actual_sha} (expected {expected_sha}); preserving branch"
                    ),
                ));
            }
            RefLookup::Exists(_) => {}
        }

        // Round-9 #3: NEVER delete a branch currently checked out by ANY Git worktree (dirty,
        // HEAD-drifted, bound, or otherwise) — deleting a checked-out ref via `update-ref -d`
        // would leave that worktree with an unborn/broken HEAD!
        if let Some(checked_out_wt) = find_worktree_for_branch(&canon_repo, &branch_ref)? {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_BRANCH_CHECKED_OUT_IN_WORKTREE: refusing to delete branch {branch_name:?} while still checked out at {}; preserving branch and registration",
                    checked_out_wt.display()
                ),
            ));
        }

        let del = run_git(&canon_repo, &["update-ref", "-d", &branch_ref, &expected_sha], None)?;
        if !del.success() {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_BRANCH_MOVED_BEFORE_CLEANUP: conditional update-ref -d failed for {branch_name:?}: {}",
                    del.stderr.trim()
                ),
            ));
        }
        self.team_store.delete_owned_branch(&repo_str, &branch_ref, team_id)?;
        Ok(true)
    }

    /// Tells why a worktree is still there. Returns that it was not removed.
    fn report_kept_worktree(&self, worker: &TeamWorker, e: &M1Error) -> bool {
        eprintln!("wovrad: kept the worktree of {}: {e}", worker.worker_id);
        let (id, team) = (&worker.worker_id, &worker.team_id);
        let note = format!("The worktree was kept: {e}");
        if let Ok(msg) = self.team_store.append_worker_message(id, team, "system", "user", &note, true) {
            self.emit_worker_message(&msg);
        }
        false
    }

    /// [`Self::cleanup_unbound_team_resources`] where nobody waits for the result.
    fn reclaim_unbound(&self, team_id: &str) {
        if let Err(e) = self.cleanup_unbound_team_resources(team_id) {
            eprintln!("wovrad: kept worktrees or branches of {team_id}: {e}");
        }
    }

    fn cleanup_team_worktrees(
        &self,
        repo_dir: &Path,
        project_id: &str,
        team_id: &str,
        candidate_branch: Option<&str>,
    ) {
        if let Ok(workers) = self.team_store.list_workers(team_id) {
            for w in workers {
                if let Some(wt) = w.worktree_path.as_deref()
                    && self
                        .cleanup_worktree_checked(
                            Some(repo_dir),
                            project_id,
                            team_id,
                            &w,
                            Path::new(wt),
                            w.branch_name.as_deref(),
                        )
                        .unwrap_or_else(|e| self.report_kept_worktree(&w, &e))
                {
                    let _ = self.team_store.clear_worker_worktree_metadata(&w.worker_id);
                    let _ = self.team_store.update_worker(
                        &w.worker_id,
                        if w.status == TeamWorkerStatus::Waiting {
                            TeamWorkerStatus::Completed
                        } else {
                            w.status
                        },
                        None,
                        Some(None),
                        Some(None),
                        Some(None),
                        Some(None),
                        None,
                    );
                }
            }
        }
        if let Some(br) = candidate_branch
            && br.starts_with("wovra-team/")
        {
            let _ = self.delete_owned_branch_cas(repo_dir, project_id, team_id, None, br);
        }
        // Round-8 #7: Reclaim any unbound persistent worktrees & owned branches (e.g. left after
        // a failed `bind_worker_worktree` dirty rollback once the user cleans the dirty file)!
        self.reclaim_unbound(team_id);
        let team_dir = self.worktree_root.join(team_id);
        if team_dir.starts_with(&self.worktree_root) {
            // Only remove empty team directory so any preserved dirty worktree stays intact!
            let _ = fs::remove_dir(&team_dir);
        }
    }

    /// Scans persistent `v2_team_worktrees` and `team_owned_branches` records for `team_id` so
    /// STRICTLY UNBOUND worktrees/branches whose `bind_worker_worktree` failed (leaving
    /// `worker.worktree_path = None`) are safely verified and reclaimed during cancel/completion/startup
    /// cleanup (Round-8 #7, Round-9 #3):
    /// - NEVER touches any bound worker's worktree (`worker.worktree_path.is_some()` — handled strictly
    ///   by `cleanup_worktree_checked` with full `verify_worktree_ownership`).
    /// - Verifies strict path confinement, common-dir, checked-out branch, clean tree/index, AND exact
    ///   registered `expected_sha` HEAD match before calling non-destructive `git worktree remove`.
    /// - NEVER deletes a branch that still has a bound/registered worktree OR is checked out by ANY worktree!
    /// - Keeps what is not certainly this team's, goes on with the rest, and returns the first such error.
    /// - What is this team's follows from the team and its project, never from the entries themselves.
    fn cleanup_unbound_team_resources(&self, team_id: &str) -> Result<(), M1Error> {
        let project = self.v2_store.get_project(&self.team_store.get_team(team_id)?.project_id)?;
        let project_id = project.project_id.as_str();
        let canon_repo = self.proven_repo(Path::new(&project.repo_path))?;
        self.v2_store.check_one_project(&canon_repo)?;
        let repo_common = git_common_dir(&canon_repo)?;

        let bound_worker_ids: HashSet<String> = self
            .team_store
            .list_workers(team_id)?
            .into_iter()
            .filter(|w| w.worktree_path.is_some())
            .map(|w| w.worker_id)
            .collect();
        let mut kept: Option<M1Error> = None;
        let owners = self.v2_store.list_all_team_worktree_owners()?;
        if let Some((other, _)) = owners.iter().find(|(p, t)| t == team_id && p != project_id) {
            kept = Some(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_WORKTREE_OWNERSHIP_CONFLICT: a worktree of team {team_id:?} is registered for project {other:?}, not {project_id:?}"
                ),
            ));
        }

        // 1. Reclaim ONLY unbound `v2_team_worktrees` entries (confinement + clean + common-dir + branch + expected HEAD).
        for (worker_id, wt_str) in self.v2_store.list_team_worktrees(project_id, team_id)? {
            if bound_worker_ids.contains(&worker_id) {
                continue;
            }
            let canon_wt = match self.worker_dir(Path::new(&wt_str), team_id, &worker_id) {
                Ok(wt) => wt,
                Err(e) => {
                    kept.get_or_insert(e);
                    continue;
                }
            };
            if !self.v2_store.verify_team_worktree_owner(project_id, team_id, &worker_id, &canon_wt)? {
                continue;
            }
            let expected_branch = format!("wovra-team/{team_id}/{worker_id}");
            let expected_branch_ref = format!("refs/heads/{expected_branch}");
            match canon_wt.try_exists() {
                Ok(true) => {
                    let owned = self.owned_branch(
                        &canon_repo,
                        project_id,
                        team_id,
                        Some(&worker_id),
                        &expected_branch_ref,
                    );
                    let owned = match owned {
                        Ok(owned) => owned,
                        Err(e) => {
                            kept.get_or_insert(e);
                            continue;
                        }
                    };
                    let common_ok = git_common_dir(&canon_wt).ok().is_some_and(|c| c == repo_common);
                    let branch_ok = git_current_branch(&canon_wt).ok().flatten().as_deref()
                        == Some(expected_branch.as_str());
                    let clean_ok = is_git_worktree_clean(&canon_wt).unwrap_or(false);
                    let head_ok = git_rev_parse_head(&canon_wt).is_ok_and(|head| head == owned.expected_sha);
                    if common_ok && branch_ok && clean_ok && head_ok {
                        let out = run_git(
                            &canon_repo,
                            &["worktree", "remove", &canon_wt.display().to_string()],
                            None,
                        )?;
                        if out.success() {
                            let _ = run_git(&canon_repo, &["worktree", "prune"], None);
                        }
                        if matches!(canon_wt.try_exists(), Ok(false)) {
                            let _ = self
                                .v2_store
                                .unregister_team_worktree(project_id, team_id, &worker_id, &canon_wt);
                            let _ = self.m1.forget_project(&canon_wt);
                        }
                    }
                }
                Ok(false) => {
                    let _ =
                        self.v2_store.unregister_team_worktree(project_id, team_id, &worker_id, &canon_wt);
                    let _ = self.m1.forget_project(&canon_wt);
                }
                Err(_) => {
                    // Existence-check error MUST NEVER be treated as deleted; preserve registration!
                }
            }
        }

        // 2. Reclaim ONLY unbound `team_owned_branches` whose worktree is NO LONGER registered AND
        //    NO LONGER checked out (verified again inside `delete_owned_branch_cas`)!
        let remaining_wt_workers: HashSet<String> =
            self.v2_store.list_team_worktrees(project_id, team_id)?.into_iter().map(|(wid, _)| wid).collect();
        for rec in self.team_store.list_owned_branches_for_team(team_id)? {
            if let Some(wid) = rec.worker_id.as_deref()
                && (bound_worker_ids.contains(wid) || remaining_wt_workers.contains(wid))
            {
                continue;
            }
            if rec.project_id != project_id || !is_respelled(Path::new(&rec.repo_path), &canon_repo) {
                kept.get_or_insert(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {:?} of team {team_id:?} is registered for project {:?} in {}, not {project_id:?} in {}",
                        rec.branch_ref,
                        rec.project_id,
                        rec.repo_path,
                        canon_repo.display()
                    ),
                ));
                continue;
            }
            let branch_name = rec.branch_ref.strip_prefix("refs/heads/").unwrap_or(&rec.branch_ref);
            let worker_id = rec.worker_id.as_deref();
            if let Err(e) =
                self.delete_owned_branch_cas(&canon_repo, project_id, team_id, worker_id, branch_name)
            {
                kept.get_or_insert(e);
            }
        }

        let team_dir = self.worktree_root.join(team_id);
        if team_dir.starts_with(&self.worktree_root) {
            let _ = fs::remove_dir(&team_dir);
        }
        kept.map_or(Ok(()), Err)
    }

    /// Startup sweep reclaiming cleaned unbound worktrees/branches belonging to terminal teams (Round-8 #7).
    fn reclaim_terminal_team_unbound_resources(&self) {
        let mut teams: HashSet<String> = HashSet::new();
        for owners in
            [self.v2_store.list_all_team_worktree_owners(), self.team_store.list_owned_branch_teams()]
        {
            teams.extend(owners.into_iter().flatten().map(|(_, team_id)| team_id));
        }
        for team_id in teams {
            let Ok(team) = self.team_store.get_team(&team_id) else {
                continue;
            };
            if team.status.is_terminal() && team.pending_merge.is_none() {
                self.reclaim_unbound(&team_id);
            }
        }
    }

    // ------------------------------------------------------------------ Helpers & Validation

    fn stop_graphs_confirmed(&self, graphs: &[String]) -> Result<(), M1Error> {
        if !graphs.is_empty() && self.fail_stop_once.swap(false, Ordering::SeqCst) {
            return Err(M1Error::new(
                ErrorCode::StopTimeout,
                "ERR_STOP_TIMEOUT: injected stop timeout while stopping worker graph",
            ));
        }
        for gid in graphs {
            match self.m1.discard_node(gid, NODE) {
                Ok(_) => {}
                Err(e) if e.code() == ErrorCode::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn revoke_execution_and_approval(&self, exec: &TeamExecutionRecord) {
        let _ = self.m1.discard_node(&exec.graph_id, NODE);
        if let Some(aid) = exec.approval_id.as_deref() {
            self.drop_approval_id(aid);
        }
        self.drop_graph_approval(&exec.graph_id);
        let _ = self.team_store.cancel_execution(&exec.execution_id);
    }

    fn drop_approval_id(&self, approval_id: &str) {
        if let Ok(true) = self.v2_store.drop_approval_by_id(approval_id) {
            self.events.emit("approval.changed", json!({ "approval_id": approval_id }));
        }
    }

    /// Conditionally drops an approval ONLY if still `pending`, propagating DB errors (Round-10 #1, Round-11 #1).
    fn drop_pending_approval_id(&self, approval_id: &str) -> Result<bool, M1Error> {
        let dropped = self.v2_store.drop_pending_approval_by_id(approval_id)?;
        if dropped {
            self.events.emit("approval.changed", json!({ "approval_id": approval_id }));
        }
        Ok(dropped)
    }

    fn drop_graph_approval(&self, graph_id: &str) {
        if let Ok(true) = self.v2_store.drop_graph_approval(graph_id) {
            self.events.emit("approval.changed", json!({ "graph_id": graph_id }));
        }
    }

    fn open_project(&self, project_id: &str) -> Result<ProjectRecord, M1Error> {
        let project = self.v2_store.get_project(project_id)?;
        if project.archived {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_PROJECT_ARCHIVED: project {project_id:?} is archived"),
            ));
        }
        self.v2_store.check_one_project(Path::new(&project.repo_path))?;
        Ok(project)
    }

    /// Per-project serialization mutex shared by `v2.project.update`, `v2.project.remove`,
    /// `approve_integration`, and `reconcile_pending_merge` (#13).
    /// Lock order: ALWAYS `project_lock -> team_lock -> repo_lock`.
    pub fn project_lock(&self, project_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.project_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(locks.entry(project_id.to_owned()).or_default())
    }

    fn team_lock(&self, team_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.team_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(locks.entry(team_id.to_owned()).or_default())
    }

    fn repo_lock(&self, repo_path: &str) -> Arc<Mutex<()>> {
        let mut locks = self.repo_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(locks.entry(repo_path.to_owned()).or_default())
    }

    fn resolve_binding_syntax(&self, spec: &RoleBindingInput) -> Result<RoleRuntimeBinding, M1Error> {
        if let Some(alias_raw) = spec.alias.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let rec = self.v2_store.get_alias(alias_raw)?.ok_or_else(|| {
                M1Error::new(ErrorCode::NotFound, format!("unknown model alias {alias_raw:?}"))
            })?;
            return Ok(RoleRuntimeBinding {
                alias: Some(rec.alias),
                harness: rec.harness,
                model: rec.model_id,
                effort: spec.effort.clone().or(rec.effort),
            });
        }
        let harness = spec
            .harness
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                M1Error::new(ErrorCode::InvalidArgument, "role binding requires alias or harness")
            })?
            .to_ascii_lowercase();
        crate::v2_store::validate_harness(&harness)?;
        let model = spec
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| crate::v2_store::default_model_for_harness(&harness))
            .ok_or_else(|| {
                M1Error::new(ErrorCode::InvalidArgument, format!("model required for {harness}"))
            })?;
        if let Some(eff) = spec.effort.as_deref() {
            crate::v2_store::validate_effort(eff)?;
        }
        Ok(RoleRuntimeBinding { alias: None, harness, model, effort: spec.effort.clone() })
    }

    /// Resolves a role binding AND runs strict preflight (catalog + egress + known 0% quota!).
    fn resolve_and_preflight_role(
        &self,
        project: &ProjectRecord,
        role: &str,
        spec: &RoleBindingInput,
        refresh_quota: bool,
    ) -> Result<RoleRuntimeBinding, Box<(RoleRuntimeBinding, MissingProviderDetail)>> {
        let mut alias_opt = spec.alias.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
        let (harness, model, effort) = if let Some(alias) = alias_opt.as_deref() {
            match self.catalog.resolve_alias(&self.v2_store, &self.providers, alias) {
                Ok(res) => {
                    alias_opt = res.matched_alias.or_else(|| Some(alias.to_owned()));
                    let eff = spec.effort.clone().or(res.effort);
                    (res.harness, res.model_id, eff)
                }
                Err(e) => {
                    let partial = RoleRuntimeBinding {
                        alias: Some(alias.to_owned()),
                        harness: spec.harness.clone().unwrap_or_else(|| "unknown".into()),
                        model: spec.model.clone().unwrap_or_else(|| alias.to_owned()),
                        effort: spec.effort.clone(),
                    };
                    return Err(Box::new((
                        partial.clone(),
                        MissingProviderDetail {
                            role: role.to_owned(),
                            alias: partial.alias,
                            harness: partial.harness,
                            model: partial.model,
                            effort: partial.effort,
                            reason: e.to_string(),
                            required_action: Some("configure_alias".into()),
                        },
                    )));
                }
            }
        } else {
            let harness = spec.harness.as_deref().map(str::trim).unwrap_or("").to_ascii_lowercase();
            let model = spec
                .model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| crate::v2_store::default_model_for_harness(&harness))
                .unwrap_or_default();
            (harness, model, spec.effort.clone())
        };

        let binding = RoleRuntimeBinding {
            alias: alias_opt.clone(),
            harness: harness.clone(),
            model: model.clone(),
            effort: effort.clone(),
        };

        if let Err(e) = self.ensure_runtime_allowed(project, &binding, refresh_quota) {
            let action = action_for_error(&e.to_string(), &harness);
            return Err(Box::new((
                binding,
                MissingProviderDetail {
                    role: role.to_owned(),
                    alias: alias_opt,
                    harness,
                    model,
                    effort,
                    reason: e.to_string(),
                    required_action: action,
                },
            )));
        }

        Ok(binding)
    }

    /// Checks runtime availability + quota mid-run; if auth/quota broke mid-run, suspends team to
    /// `awaiting_auth` (recoverable via `v2.team.resume`) instead of permanently failing (#9)!
    fn check_runtime_or_suspend(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        role: &str,
        rb: &RoleRuntimeBinding,
    ) -> Result<bool, M1Error> {
        match self.ensure_runtime_allowed(project, rb, false) {
            Ok(()) => Ok(true),
            Err(e) => {
                let err_str = e.to_string();
                if is_auth_or_quota_error(&err_str) {
                    let missing = vec![MissingProviderDetail {
                        role: role.to_owned(),
                        alias: rb.alias.clone(),
                        harness: rb.harness.clone(),
                        model: rb.model.clone(),
                        effort: rb.effort.clone(),
                        reason: err_str.clone(),
                        required_action: action_for_error(&err_str, &rb.harness),
                    }];
                    let suspended = self.team_store.suspend_for_auth_cas(
                        &team.team_id,
                        Some(team.version),
                        &missing,
                        &err_str,
                    )?;
                    self.emit_team_updated(&suspended, "awaiting_auth");
                    return Ok(false);
                }
                Err(e)
            }
        }
    }

    fn ensure_runtime_allowed(
        &self,
        project: &ProjectRecord,
        rb: &RoleRuntimeBinding,
        refresh_quota: bool,
    ) -> Result<(), M1Error> {
        if project.is_strict() && rb.harness == "antigravity" {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_STRICT_UNSUPPORTED: antigravity has no brokered API route; use another engine for this project",
            ));
        }
        let _ = self.catalog.check_for_project(
            &self.v2_store,
            &self.providers,
            self.egress.as_deref(),
            project,
            &rb.harness,
            Some(&rb.model),
            rb.effort.as_deref(),
        )?;

        // #9: Known 0% subscription quota MUST block execution (never silently degrade)!
        if !project.is_strict() {
            if refresh_quota
                || self.providers.status(&rb.harness).is_none_or(|s| s.quota_status == QuotaStatus::Unknown)
            {
                let _ = self.providers.refresh_quota(Some(&rb.harness));
            }
            if let Some(st) = self.providers.status(&rb.harness)
                && st.quota_status == QuotaStatus::Known
                && let Some(quota) = &st.quota
            {
                let exhausted_bucket =
                    quota.buckets.iter().find(|b| b.remaining_fraction.is_some_and(|f| f <= 0.0));
                if let Some(b) = exhausted_bucket {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_QUOTA_EXHAUSTED: {} subscription quota bucket {:?} is exhausted (0% remaining)",
                            rb.harness, b.name
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Emits a scrubbed `team.updated` event (#17).
    fn emit_team_updated(&self, team: &TeamRun, action: &str) {
        let mut payload = json!({
            "action": action,
            "team_id": team.team_id,
            "project_id": team.project_id,
            "session_id": team.session_id,
            "status": team.status,
            "version": team.version,
            "team": team,
        });
        scrub_value(&mut payload, SCRUB_KEEP_KEYS);
        self.events.emit(TEAM_UPDATED, payload);
    }

    /// Emits a scrubbed `team.worker.updated` event (#17).
    fn emit_worker_updated(&self, worker: &TeamWorker, action: &str) {
        let mut payload = json!({
            "action": action,
            "team_id": worker.team_id,
            "worker_id": worker.worker_id,
            "feature_id": worker.feature_id,
            "role": worker.role,
            "status": worker.status,
            "worker": worker,
        });
        scrub_value(&mut payload, SCRUB_KEEP_KEYS);
        self.events.emit(TEAM_WORKER_UPDATED, payload);
    }

    /// Emits a scrubbed `team.worker.message` event (#17).
    fn emit_worker_message(&self, msg: &TeamWorkerMessage) {
        let mut payload = json!({
            "team_id": msg.team_id,
            "worker_id": msg.worker_id,
            "message": msg,
        });
        scrub_value(&mut payload, SCRUB_KEEP_KEYS);
        self.events.emit(TEAM_WORKER_MESSAGE, payload);
    }
}

struct WorkerTurnOutput {
    summary: String,
    log: String,
    changed_files: Vec<String>,
}

/// What a worker may be doing already when it is to do something.
#[derive(Debug, Clone, Copy)]
enum Takes<'a> {
    /// Whatever it is, which it goes on with, or nothing.
    Any,
    /// Nothing.
    New,
    /// This execution, which it goes on with.
    Only(&'a str),
}

enum WorkerTurnOutcome {
    Completed(Box<TeamExecutionRecord>, WorkerTurnOutput),
    WaitingForApproval,
    Paused,
    Stopped,
    Failed(Box<TeamExecutionRecord>, String),
}

// ------------------------------------------------------------------ Strict Review JSON Parsing (#10)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReviewReport {
    verdict: ReviewVerdict,
    summary: String,
    /// Explicitly REQUIRED array (no `#[serde(default)]`!).
    findings: Vec<ReviewFinding>,
}

/// Strictly parses a Reviewer Worker's structured Review JSON (#10):
/// - `findings` MUST be explicitly present as a JSON array.
/// - Accepts ONLY a single complete JSON object (or a single complete fenced JSON block with no
///   contradictory/malformed JSON or verdict tokens outside the fence).
/// - Rejects multiple JSON objects, trailing garbage, or missing required fields.
/// - Forces `verdict = ChangesRequested` (`verdict_overridden = true`) if any `P0`/`P1` exists.
pub fn parse_review_report(raw: &str) -> Result<ReviewReport, M1Error> {
    let json_slice = extract_strict_single_json_object(raw).map_err(|why| {
        M1Error::new(ErrorCode::InvalidArgument, format!("ERR_INVALID_REVIEW_REPORT: {why}"))
    })?;
    let parsed: RawReviewReport = serde_json::from_str(json_slice).map_err(|e| {
        M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_REVIEW_REPORT: malformed review JSON: {e}"),
        )
    })?;
    let summary = scrub(parsed.summary.trim());
    if summary.is_empty() {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_INVALID_REVIEW_REPORT: review summary must not be empty",
        ));
    }
    let mut findings = Vec::with_capacity(parsed.findings.len());
    for f in parsed.findings {
        let file = scrub(f.file.trim());
        let issue = scrub(f.issue.trim());
        if file.is_empty() || issue.is_empty() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_INVALID_REVIEW_REPORT: every finding requires non-empty `file` and `issue`",
            ));
        }
        findings.push(ReviewFinding {
            severity: f.severity,
            file,
            line: f.line,
            issue,
            suggestion: scrub(f.suggestion.trim()),
        });
    }
    let has_blocking = findings.iter().any(|f| f.severity.is_blocking());
    let (verdict, verdict_overridden) = if has_blocking && parsed.verdict == ReviewVerdict::Pass {
        (ReviewVerdict::ChangesRequested, true)
    } else {
        (parsed.verdict, false)
    };
    Ok(ReviewReport { verdict, summary, findings, verdict_overridden })
}

/// Extracts strictly ONE complete JSON object from `raw` with zero trailing JSON objects or
/// contradictory outer prose (#10).
fn extract_strict_single_json_object(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty reviewer output");
    }
    if trimmed.starts_with('{') {
        let mut de = serde_json::Deserializer::from_str(trimmed).into_iter::<Value>();
        let Some(first) = de.next() else {
            return Err("no JSON object found");
        };
        let Ok(Value::Object(_)) = first else {
            return Err("top-level JSON must be an object");
        };
        if !trimmed[de.byte_offset()..].trim().is_empty() {
            return Err("unexpected trailing content or multiple JSON objects after review JSON");
        }
        return Ok(trimmed);
    }

    // #9: Strictly require ONLY pure whitespace outside the single fenced JSON block!
    // No leading or trailing prose/Chinese contradictions/noise allowed anywhere outside the fence.
    if !trimmed.starts_with("```") {
        return Err(
            "reviewer output must be ONLY a single JSON object or a single JSON code block with no outer text",
        );
    }
    let after_open = &trimmed[3..];
    let body_start = after_open.find('\n').map(|i| i + 1).ok_or("malformed JSON code fence")?;
    let lang = after_open[..body_start].trim().to_ascii_lowercase();
    if !lang.is_empty() && lang != "json" {
        return Err("fenced code block must be json");
    }
    let rest = &after_open[body_start..];
    let close_rel = rest.find("```").ok_or("unclosed JSON code fence")?;
    let body = rest[..close_rel].trim();
    let after = rest[close_rel + 3..].trim();

    if !after.is_empty() {
        return Err("non-whitespace content after closing review JSON code fence is forbidden");
    }
    if !body.starts_with('{') {
        return Err("fenced block does not contain a JSON object");
    }
    let mut de = serde_json::Deserializer::from_str(body).into_iter::<Value>();
    let Some(first) = de.next() else {
        return Err("empty fenced JSON block");
    };
    let Ok(Value::Object(_)) = first else {
        return Err("fenced JSON must be an object");
    };
    if !body[de.byte_offset()..].trim().is_empty() {
        return Err("multiple JSON objects inside fenced block");
    }
    Ok(body)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeadToolEnvelope {
    tool_calls: Vec<LeadToolCall>,
    #[serde(default)]
    await_tool_results: bool,
}

/// Strictly parses one or more `LeadToolCall` JSON values from a real LLM Lead response (#5, #6).
/// Accepts a single tool object, a JSON array of tool objects, or an explicit multi-turn envelope
/// `{"tool_calls":[...],"await_tool_results":true}` with NO outer non-whitespace outside fences.
pub fn parse_lead_tool_calls_strict(raw: &str) -> Result<ParsedLeadToolBatch, M1Error> {
    let trimmed = raw.trim();
    let json_text = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        trimmed
    } else if let Some(after_open) = trimmed.strip_prefix("```") {
        let body_start = after_open.find('\n').map(|i| i + 1).ok_or_else(|| {
            M1Error::new(ErrorCode::InvalidArgument, "ERR_INVALID_LEAD_TOOL_CALL: malformed code fence")
        })?;
        let rest = &after_open[body_start..];
        let close_rel = rest.find("```").ok_or_else(|| {
            M1Error::new(ErrorCode::InvalidArgument, "ERR_INVALID_LEAD_TOOL_CALL: unclosed code fence")
        })?;
        if !rest[close_rel + 3..].trim().is_empty() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_INVALID_LEAD_TOOL_CALL: unexpected content outside Lead JSON code fence",
            ));
        }
        rest[..close_rel].trim()
    } else {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_INVALID_LEAD_TOOL_CALL: Lead response is not structured JSON tool call(s)",
        ));
    };

    if json_text.starts_with('[') {
        let calls: Vec<LeadToolCall> = serde_json::from_str(json_text).map_err(|e| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_INVALID_LEAD_TOOL_CALL: invalid Lead tool call array: {e}"),
            )
        })?;
        if calls.is_empty() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_INVALID_LEAD_TOOL_CALL: Lead tool call array is empty",
            ));
        }
        return Ok(ParsedLeadToolBatch { calls, await_tool_results: false });
    }

    let val: Value = serde_json::from_str(json_text).map_err(|e| {
        M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_INVALID_LEAD_TOOL_CALL: invalid Lead tool call JSON: {e}"),
        )
    })?;
    if val.get("tool_calls").is_some() {
        let env: LeadToolEnvelope = serde_json::from_value(val).map_err(|e| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_INVALID_LEAD_TOOL_CALL: invalid Lead tool envelope: {e}"),
            )
        })?;
        if env.tool_calls.is_empty() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_INVALID_LEAD_TOOL_CALL: Lead tool_calls array is empty",
            ));
        }
        Ok(ParsedLeadToolBatch { calls: env.tool_calls, await_tool_results: env.await_tool_results })
    } else {
        let single: LeadToolCall = serde_json::from_value(val).map_err(|e| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_INVALID_LEAD_TOOL_CALL: invalid Lead tool call JSON: {e}"),
            )
        })?;
        Ok(ParsedLeadToolBatch { calls: vec![single], await_tool_results: false })
    }
}

// ------------------------------------------------------------------ Natural Language Parsing (#7, #8)

pub struct NlParseResult {
    pub bindings: BTreeMap<String, String>,
    /// `(role, token, reason)` for unresolved OR ambiguous role bindings.
    pub unresolved: Vec<(String, String, String)>,
    pub review_requested: bool,
}

/// Extracts role -> alias OR explicit `harness/model` bindings from Chinese or English instructions
/// AND captures unresolved OR ambiguous role-model slots so review or models are NEVER silently
/// dropped or guessed (#7, #8, Round-10 #2).
#[cfg(test)]
pub fn parse_nl_roles_strict(goal: &str, aliases: &[crate::v2_store::ModelAliasRecord]) -> NlParseResult {
    parse_nl_roles_strict_with_catalog(goal, aliases, &HashSet::new())
}

/// Single canonical role lexicon driving ALL natural-language role parsing:
/// clause splitting, `review_requested`, known alias role inference, unknown preposition/`@`
/// role-label recognition (space, `:`, `：`, `=`, `＝`), and role binding adjudication (Round-12 P1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoleCueKind {
    /// Action verb (`实现`, `implement`, `review`, `verify`, `lead`, ...).
    Verb,
    /// Explicit role noun or model-slot label (`实现者`, `编码模型`, `implementer`, `impl`,
    /// `reviewer`, `verifier`, `lead model`, ...).
    Label,
}

#[derive(Debug, Clone, Copy)]
struct RoleCue {
    text: &'static str,
    role: &'static str,
    kind: RoleCueKind,
}

const ROLE_CUES: &[RoleCue] = &[
    // --- Implementer labels (longer / more specific first) ---
    RoleCue { text: "implementation model", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "implementer model", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "coding model", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "dev model", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "implementer", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "developer", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "coder", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "impl", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "实现模型", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "开发模型", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "编码模型", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "编写模型", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "实现者", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "开发者", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "编码者", role: "implementer", kind: RoleCueKind::Label },
    RoleCue { text: "编写者", role: "implementer", kind: RoleCueKind::Label },
    // --- Implementer verbs ---
    RoleCue { text: "implementation", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "implementing", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "implemented", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "implements", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "implement", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "developing", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "developed", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "develops", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "develop", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "building", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "builds", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "built", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "build", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "writing", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "writes", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "write", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "code", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "实现", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "编写", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "开发", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "编码", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "写", role: "implementer", kind: RoleCueKind::Verb },
    RoleCue { text: "做", role: "implementer", kind: RoleCueKind::Verb },
    // --- Reviewer labels ---
    RoleCue { text: "reviewer model", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "review model", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "audit model", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "reviewer", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "verifier", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "auditor", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "审查模型", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "评审模型", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "复审模型", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "审核模型", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "验收模型", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "审查者", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "评审者", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "复审者", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "审核者", role: "reviewer", kind: RoleCueKind::Label },
    RoleCue { text: "验收者", role: "reviewer", kind: RoleCueKind::Label },
    // --- Reviewer verbs ---
    RoleCue { text: "reviewing", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "reviewed", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "reviews", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "review", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "verification", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "verifying", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "verified", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "verifies", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "verify", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "auditing", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "audited", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "audits", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "audit", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "checking", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "checked", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "checks", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "check", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "审查", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "评审", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "复审", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "验收", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "检查", role: "reviewer", kind: RoleCueKind::Verb },
    RoleCue { text: "审核", role: "reviewer", kind: RoleCueKind::Verb },
    // --- Lead labels ---
    RoleCue { text: "orchestrator model", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "lead model", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "orchestrator", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "coordinator", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "lead", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "编排模型", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "统筹模型", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "主控模型", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "编排者", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "统筹者", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "协调者", role: "lead", kind: RoleCueKind::Label },
    RoleCue { text: "主控者", role: "lead", kind: RoleCueKind::Label },
    // --- Lead verbs ---
    RoleCue { text: "orchestration", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "orchestrating", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "orchestrated", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "orchestrates", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "orchestrate", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "coordination", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "coordinating", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "coordinated", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "coordinates", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "coordinate", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "leading", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "leads", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "lead", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "编排", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "统筹", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "协调", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "带队", role: "lead", kind: RoleCueKind::Verb },
    RoleCue { text: "主控", role: "lead", kind: RoleCueKind::Verb },
];

/// Returns `true` when `rest` (immediately following an ASCII role cue like `review` or
/// `implementer`) is a valid right boundary (Round-13 P1):
/// - EOS, whitespace, or non-model punctuation (`,`, `;`, `:`, `=`, `)`, `，`, `。`, ...) -> `true`
/// - A single sentence/clause-final `.` (NOT `..`, followed by `is_sentence_boundary_after`, e.g.
///   `"use @astra to review."` or `"use @astra to implement."`) -> `true`
/// - Dot-continued identifiers/paths (`review.v2`, `implement.ts`, `astra..next`) -> `false`
/// - Any alphanumeric / `_` / `-` / `/` (`codex`, `review_v2`, `review/foo`) -> `false`
fn is_ascii_role_cue_right_boundary(rest: &str) -> bool {
    match rest.chars().next() {
        None => true,
        Some('.') => {
            let after_dot = rest[1..].chars().next();
            after_dot != Some('.') && is_sentence_boundary_after(after_dot)
        }
        Some(c) => !is_model_token_char(c),
    }
}

/// Finds the earliest occurrence of `cue` in `haystack`, enforcing context-aware ASCII boundaries
/// so sentence-final `review.` / `implement.` match cleanly while `review.v2` and `codex` NEVER do.
fn find_earliest_cue_in(haystack: &str, cue: &str) -> Option<usize> {
    if cue.is_ascii() {
        let mut off = 0usize;
        while let Some(rel) = haystack[off..].find(cue) {
            let pos = off + rel;
            let end = pos + cue.len();
            let before_ok = haystack[..pos].chars().next_back().is_none_or(|c| !is_model_token_char(c));
            let after_ok = is_ascii_role_cue_right_boundary(&haystack[end..]);
            if before_ok && after_ok {
                return Some(pos);
            }
            off = pos + 1;
        }
        None
    } else {
        haystack.find(cue)
    }
}

/// Finds the latest occurrence of `cue` in `haystack`, enforcing context-aware ASCII boundaries.
fn find_latest_cue_in(haystack: &str, cue: &str) -> Option<usize> {
    if cue.is_ascii() {
        let mut best = None;
        let mut off = 0usize;
        while let Some(rel) = haystack[off..].find(cue) {
            let pos = off + rel;
            let end = pos + cue.len();
            let before_ok = haystack[..pos].chars().next_back().is_none_or(|c| !is_model_token_char(c));
            let after_ok = is_ascii_role_cue_right_boundary(&haystack[end..]);
            if before_ok && after_ok {
                best = Some(pos);
            }
            off = pos + 1;
        }
        best
    } else {
        haystack.rfind(cue)
    }
}

fn find_earliest_role_cue(haystack: &str, kind_filter: Option<RoleCueKind>) -> Option<(&'static str, usize)> {
    ROLE_CUES
        .iter()
        .filter(|c| kind_filter.is_none_or(|k| c.kind == k))
        .filter_map(|c| find_earliest_cue_in(haystack, c.text).map(|pos| (c.role, pos)))
        .min_by_key(|&(_, pos)| pos)
}

fn find_latest_role_cue(haystack: &str, kind_filter: Option<RoleCueKind>) -> Option<(&'static str, usize)> {
    ROLE_CUES
        .iter()
        .filter(|c| kind_filter.is_none_or(|k| c.kind == k))
        .filter_map(|c| find_latest_cue_in(haystack, c.text).map(|pos| (c.role, pos, c.text.len())))
        .max_by_key(|&(_, pos, len)| (pos + len, len))
        .map(|(role, pos, _)| (role, pos))
}

/// Unified prefix-label -> role resolver (Round-12 P1):
/// Inspects the text immediately preceding a model token (handling whitespace, `:`, `：`, `=`, `＝`,
/// and an optional trailing `@` on known mentions) and returns the explicit role if matched:
/// - With explicit assignment punctuation (`:` / `：` / `=` / `＝`), matches ANY cue in `ROLE_CUES`
///   (`Label` OR `Verb`, e.g. `"编码模型="`, `"实现:"`, `"review="`, `"impl:"`, `"verifier="`).
/// - Without punctuation (whitespace or direct adjacency), matches ANY `RoleCueKind::Label` cue in
///   `ROLE_CUES` (e.g. `"实现者"`, `"编码模型"`, `"指定实现模型"`, `"implementer"`, `"impl"`, `"verifier"`),
///   leaving plain verb objects like `"用neon实现 @src/lib.rs"` unaffected!
fn resolve_role_prefix_cue(before: &str) -> Option<&'static str> {
    let trimmed = before.trim_end().trim_end_matches('@').trim_end();
    let (head, allow_verb) = if let Some(h) = trimmed
        .strip_suffix(':')
        .or_else(|| trimmed.strip_suffix('：'))
        .or_else(|| trimmed.strip_suffix('='))
        .or_else(|| trimmed.strip_suffix('＝'))
    {
        (h.trim_end(), true)
    } else {
        (trimmed, false)
    };
    ROLE_CUES
        .iter()
        .filter(|c| allow_verb || c.kind == RoleCueKind::Label)
        .filter_map(|c| {
            let prefix = head.strip_suffix(c.text)?;
            if c.text.is_ascii() && prefix.chars().next_back().is_some_and(is_model_token_char) {
                return None;
            }
            Some((c.role, c.text.len()))
        })
        .max_by_key(|&(_, len)| len)
        .map(|(role, _)| role)
}

/// Unified model-slot candidate extracted from natural-language syntax BEFORE checking whether
/// the token is a registered alias, explicit `harness/model`, or unknown (Round-15 unification).
struct ExtractedSlot {
    abs_start: usize,
    abs_end: usize,
    /// Normalized lowercase token (with `@` stripped and context-aware sentence period resolved).
    tok: String,
    /// Whether the token carried an explicit `@` prefix in the prompt.
    has_at: bool,
    /// Explicit role bound directly by the slot syntax, or `None` to infer from the clause window.
    explicit_role: Option<&'static str>,
}

/// Catalog-aware variant of [`parse_nl_roles_strict`] (Round-10–15 unified slot-first parser):
/// Extracts ALL role-model slots FIRST using ONE shared 5-slot syntax grammar (`ROLE_CUES`),
/// independent of whether a token is registered or unregistered, and ONLY THEN classifies each
/// extracted slot as known (registered alias / explicit `harness/model`) vs unknown!
/// - Eliminates ALL known-vs-unknown asymmetry (`use @astra for implementation`, `build as implementer`,
///   `use build as implementer`, `编码模型=code`, `missing.go as implementer`).
/// - Prevents registered aliases that collide with technical prose (`sqlite`, `main.go`) from
///   hijacking unrelated `use SQLite` / `use @main.go as input` phrases!
pub fn parse_nl_roles_strict_with_catalog(
    goal: &str,
    aliases: &[crate::v2_store::ModelAliasRecord],
    catalog_models: &HashSet<String>,
) -> NlParseResult {
    let mut bindings = BTreeMap::new();
    let mut unresolved = Vec::new();
    let lower = goal.to_ascii_lowercase();

    let review_requested =
        ROLE_CUES.iter().any(|c| c.role == "reviewer" && find_earliest_cue_in(&lower, c.text).is_some());

    // - `alias_set` contains ONLY registered alias names (for matching alias mentions themselves).
    // - `known_models` contains ONLY real `catalog.models` entries (NEVER unrelated aliases' target
    //   `model_id`s!), so an unused alias targeting `codex/gpt-6.3-astra.` never tricks explicit
    //   `harness/model` sentence-period stripping!
    let alias_set: HashSet<String> = aliases.iter().map(|a| a.alias.to_ascii_lowercase()).collect();
    let known_models: HashSet<String> = catalog_models.iter().map(|m| m.to_ascii_lowercase()).collect();

    let mut role_all_cands: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    let clauses = split_clauses(&lower);

    // Unified single-pass slot extraction per clause (Slots 1–5 in specificity order):
    // 1. Explicit role assignments (`编码模型=code`, `编码模型=astra`, `implementer: neon`, `verifier @astra`)
    // 2. Role-scoped `use <cands> to/as/for <Role>` (`use @astra for implementation`, `use build as implementer`;
    //    NEVER prose `use SQLite` or `use @main.go as input`, even when registered as aliases!)
    // 3. Post-positioned `<cands> as <Role>` / `<cands> 作为<Role>` (`build as implementer`, `missing.go as implementer`)
    // 4. Explicit model prepositions (`用`, `使用`, `with`, `using`, `by`)
    // 5. Locally role-bound `@` mentions (`@missing实现`, `@astra和@missing审查`) and bare known
    //    aliases directly in agent-before-verb / coordinated position (`neon实现`, `astra审查`)
    for clause in &clauses {
        let mut slots: Vec<ExtractedSlot> = Vec::new();
        for item in
            extract_role_assignment_model_tokens(&lower, clause.start, clause.end, &alias_set, &known_models)
        {
            push_unique_slot(&mut slots, item);
        }
        for item in extract_use_role_slots(&lower, clause.start, clause.end, &alias_set, &known_models) {
            push_unique_slot(&mut slots, item);
        }
        for item in
            extract_post_as_role_model_tokens(&lower, clause.start, clause.end, &alias_set, &known_models)
        {
            push_unique_slot(&mut slots, item);
        }
        for item in
            extract_preposition_model_tokens(&lower, clause.start, clause.end, &alias_set, &known_models)
        {
            push_unique_slot(&mut slots, item);
        }
        let local_slots =
            extract_local_subject_slots(&lower, clause.start, clause.end, &alias_set, &known_models, &slots);
        for item in local_slots {
            push_unique_slot(&mut slots, item);
        }

        slots.sort_by_key(|s| s.abs_start);
        for (idx, slot) in slots.iter().enumerate() {
            let role = slot
                .explicit_role
                .or_else(|| {
                    let win_start =
                        if idx == 0 { clause.start } else { slots[idx - 1].abs_end.max(clause.start) };
                    let win_end = if idx + 1 < slots.len() {
                        slots[idx + 1].abs_start.min(clause.end)
                    } else {
                        clause.end
                    };
                    let before = &lower[win_start..slot.abs_start];
                    let after = &lower[slot.abs_end..win_end];
                    infer_role_from_window(before, after).or_else(|| {
                        infer_role_from_window(
                            &lower[clause.start..slot.abs_start],
                            &lower[slot.abs_end..clause.end],
                        )
                    })
                })
                .or_else(|| find_earliest_role_cue(clause.text, None).map(|(r, _)| r));

            if let Some(role) = role {
                let (spec, is_known) =
                    if slot.abs_start < slot.abs_end && is_explicit_harness_model_spec(&slot.tok) {
                        (goal[slot.abs_start..slot.abs_end].to_owned(), true)
                    } else if slot.abs_start < slot.abs_end && alias_set.contains(&slot.tok) {
                        (slot.tok.clone(), true)
                    } else {
                        let rendered = if slot.has_at { format!("@{}", slot.tok) } else { slot.tok.clone() };
                        (rendered, false)
                    };
                let entry = role_all_cands.entry(role.to_owned()).or_default();
                if !entry.iter().any(|(s, k)| *k == is_known && s.eq_ignore_ascii_case(&spec)) {
                    entry.push((spec, is_known));
                }
            }
        }
    }

    // Adjudicate per role: ANY unknown token blocks that role; >1 known candidate is AMBIGUOUS (#7, #9)!
    for (role, cands) in role_all_cands {
        let unknown_toks: Vec<String> =
            cands.iter().filter(|(_, known)| !known).map(|(s, _)| s.clone()).collect();
        if !unknown_toks.is_empty() {
            let joined = unknown_toks.join(", ");
            unresolved.push((
                role.clone(),
                joined.clone(),
                format!(
                    "ERR_UNRESOLVED_ROLE_BINDING: could not resolve explicit model/alias ({joined}) for role {role:?}"
                ),
            ));
        } else if cands.len() == 1 {
            bindings.insert(role, cands.into_iter().next().unwrap().0);
        } else if cands.len() > 1 {
            let joined = cands.into_iter().map(|(s, _)| s).collect::<Vec<_>>().join(", ");
            unresolved.push((
                role.clone(),
                joined.clone(),
                format!(
                    "ERR_AMBIGUOUS_ROLE_BINDING: multiple distinct candidates ({joined}) matched role {role:?}; specify role_bindings explicitly"
                ),
            ));
        }
    }

    NlParseResult { bindings, unresolved, review_requested }
}

fn push_unique_slot(slots: &mut Vec<ExtractedSlot>, item: ExtractedSlot) {
    let overlaps = if item.abs_start == item.abs_end {
        slots.iter().any(|s| item.abs_start >= s.abs_start && item.abs_start <= s.abs_end)
    } else {
        slots.iter().any(|s| {
            if s.abs_start == s.abs_end {
                s.abs_start >= item.abs_start && s.abs_start <= item.abs_end
            } else {
                item.abs_start < s.abs_end && item.abs_end > s.abs_start
            }
        })
    };
    if !overlaps {
        slots.push(item);
    }
}

fn infer_role_from_window(before: &str, after: &str) -> Option<&'static str> {
    if let Some(role) = resolve_role_prefix_cue(before) {
        return Some(role);
    }
    if let Some((role, _)) = find_earliest_role_cue(after, None) {
        return Some(role);
    }
    find_latest_role_cue(before, None).map(|(role, _)| role)
}

struct ClauseSpan<'a> {
    start: usize,
    end: usize,
    text: &'a str,
}

fn is_model_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')
}

fn is_explicit_harness_model_spec(tok: &str) -> bool {
    tok.split_once('/').is_some_and(|(harness, model)| {
        crate::v2_store::VALID_HARNESSES.contains(&harness) && !model.is_empty() && !model.contains('/')
    })
}

/// Returns `true` ONLY when the character immediately following a token is an actual sentence or
/// clause boundary (EOS, ASCII whitespace, or closing/separating punctuation — NEVER a Chinese
/// character such as `和` or `审查`, Round-9 #2).
fn is_sentence_boundary_after(after_char: Option<char>) -> bool {
    match after_char {
        None => true,
        Some(c) => {
            c.is_whitespace()
                || matches!(c, ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '，' | '。' | '；')
        }
    }
}

/// Shared full-alias-first + real-catalog-hit token resolver (Round-9 #2, Round-10 P2 #2):
/// 1. If `raw` itself matches a registered alias (e.g. `astra.`) OR a real catalog `harness/model`
///    entry (e.g. `codex/custom-dot.`), preserve it verbatim!
/// 2. ONLY if `raw` is NOT a full alias/catalog match, ends with a single `.` (not `..`), AND is
///    followed by a real sentence boundary (`after_char`), strip that single trailing sentence period!
fn resolve_token_with_context<'a>(
    raw: &'a str,
    after_char: Option<char>,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
) -> &'a str {
    if alias_set.contains(raw) || known_models.contains(raw) {
        return raw;
    }
    if raw.ends_with('.') && !raw.ends_with("..") && is_sentence_boundary_after(after_char) {
        &raw[..raw.len() - 1]
    } else {
        raw
    }
}

/// Returns `true` when an `@token` looks like an ordinary file path or filename reference
/// (e.g. `@src/lib.rs`, `@Cargo.toml`, `@README.md`, `@Makefile`) rather than a model alias
/// (Round-10 #2).
fn is_likely_file_ref(tok: &str) -> bool {
    if tok.starts_with('/') || tok.starts_with("./") || tok.starts_with("../") || tok.starts_with('~') {
        return true;
    }
    if tok.contains('/') && !is_explicit_harness_model_spec(tok) {
        return true;
    }
    const FILE_NAMES: &[&str] = &[
        "makefile",
        "dockerfile",
        "jenkinsfile",
        "procfile",
        "gemfile",
        "rakefile",
        "brewfile",
        "license",
        "readme",
        "changelog",
    ];
    if FILE_NAMES.contains(&tok) {
        return true;
    }
    const FILE_EXTS: &[&str] = &[
        ".rs",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".py",
        ".go",
        ".java",
        ".kt",
        ".kts",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".md",
        ".markdown",
        ".txt",
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".scss",
        ".less",
        ".sql",
        ".sh",
        ".bash",
        ".zsh",
        ".lock",
        ".env",
        ".csv",
        ".tsv",
        ".ini",
        ".cfg",
        ".conf",
        ".log",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".pdf",
        ".wasm",
        ".diff",
        ".patch",
    ];
    FILE_EXTS.iter().any(|ext| tok.ends_with(ext))
}

/// Reads an explicit model token starting at `s`, optionally prefixed by `@` (e.g. `@missing`, `@astra`)
/// (Round-9 #2). Returns `(body_start_offset, raw_consumed_end, has_at_prefix)`.
fn read_explicit_prefixed_token(s: &str) -> Option<(usize, usize, bool)> {
    let (body_start, has_at) = if s.starts_with('@') { (1usize, true) } else { (0usize, false) };
    let rest = &s[body_start..];
    let body_len: usize = rest.chars().take_while(|&c| is_model_token_char(c)).map(char::len_utf8).sum();
    if body_len == 0 {
        return None;
    }
    Some((body_start, body_start + body_len, has_at))
}

/// Lexes maximal contiguous alias/spec spans `[a-z0-9\-_./]+` from `lower` using full-alias-first +
/// real-catalog-hit resolution (skipping email domain parts like `user@astra.com`)!
fn lex_model_tokens<'a>(
    lower: &'a str,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
) -> Vec<(usize, usize, &'a str)> {
    let mut out = Vec::new();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = lower[i..].chars().next().unwrap();
        if !is_model_token_char(ch) {
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < bytes.len() {
            let c = lower[i..].chars().next().unwrap();
            if is_model_token_char(c) {
                i += c.len_utf8();
            } else {
                break;
            }
        }
        // Skip email domains (`user@astra.com` where `@` is preceded by a token char).
        if start >= 2
            && lower.as_bytes()[start - 1] == b'@'
            && lower[..start - 1].chars().next_back().is_some_and(is_model_token_char)
        {
            continue;
        }
        let raw = &lower[start..i];
        let after_char = lower[i..].chars().next();
        let tok = resolve_token_with_context(raw, after_char, alias_set, known_models);
        if !tok.is_empty() {
            out.push((start, start + tok.len(), tok));
        }
    }
    out
}

fn starts_with_role_verb(s: &str) -> bool {
    let trimmed = s.trim_start();
    if trimmed.starts_with("then") && is_ascii_role_cue_right_boundary(&trimmed["then".len()..]) {
        return true;
    }
    if trimmed.starts_with("use ") && find_earliest_role_cue(trimmed, None).is_some() {
        return true;
    }
    ROLE_CUES.iter().any(|c| {
        c.text.is_ascii()
            && trimmed.starts_with(c.text)
            && is_ascii_role_cue_right_boundary(&trimmed[c.text.len()..])
    })
}

fn is_english_article_before_noun(tok: &str, after_tok: &str) -> bool {
    if !matches!(tok, "a" | "an" | "the") {
        return false;
    }
    let next_word: &str = after_tok.split(|c: char| !is_model_token_char(c)).next().unwrap_or("");
    // If followed by another ASCII word that is NOT a coordinator or role verb (e.g. `a feature`,
    // `the code`), treat it as an English article; at EOS, punctuation, or coordinator (e.g.
    // `review with astra, and a`), treat `a` as an explicit alias token!
    !next_word.is_empty()
        && next_word.chars().any(|c| c.is_ascii_alphabetic())
        && !matches!(next_word, "and" | "or" | "then")
        && !ROLE_CUES.iter().any(|c| c.text == next_word)
}

fn is_count_before_classifier(tok: &str, after_tok: &str) -> bool {
    if !tok.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let classifiers = ["个", "项", "feature", "features", "worker", "workers", "round", "rounds"];
    classifiers.iter().any(|cl| {
        after_tok.starts_with(cl)
            && after_tok[cl.len()..].chars().next().is_none_or(|c| !is_model_token_char(c))
    })
}

fn contains_any_role_verb(s: &str) -> bool {
    find_earliest_role_cue(s, None).is_some()
}

fn is_comma_model_continuation(before: &str, after: &str) -> bool {
    // Round-10 #2: A comma continues a model list (`M1, M2`) ONLY if `before` actually ends with a
    // model-like token (NEVER after a closing Chinese role verb like `用neon实现，@astra和@missing审查`
    // or `@missing实现，@astra审查`, or a non-model noun like `feature`), AND not when BOTH sides of
    // the comma introduce distinct role verbs (`implement with neon, @astra review`)!
    let before_trim = before.trim_end();
    if !before_trim.chars().next_back().is_some_and(is_model_token_char) {
        return false;
    }
    let last_tok_len: usize =
        before_trim.chars().rev().take_while(|&c| is_model_token_char(c)).map(char::len_utf8).sum();
    let last_tok = &before_trim[before_trim.len() - last_tok_len..];
    if ROLE_CUES.iter().any(|c| c.text == last_tok)
        || matches!(
            last_tok,
            "this" | "that" | "it" | "each" | "all" | "code" | "tests" | "feature" | "features"
        )
    {
        return false;
    }
    let after_seg_end = HARD_CLAUSE_SEPS
        .iter()
        .chain([",", "，"].iter())
        .filter_map(|sep| after.find(sep))
        .min()
        .unwrap_or(after.len());
    if contains_any_role_verb(before_trim) && contains_any_role_verb(&after[..after_seg_end]) {
        return false;
    }

    let mut trimmed = after.trim_start();
    if trimmed.is_empty() || starts_with_role_verb(trimmed) {
        return false;
    }
    // #8, Round-8 #4 & Round-9 #2: Strip optional conjunction after comma (e.g. `, and unknown_model`,
    // `, and astra..next`, `, and review.v2`, `, and a`, `, and 77`, `, and _1`, `, and @missing`)!
    for conj in ["and", "or", "以及", "和", "与", "跟", "及"] {
        if let Some(rest) = trimmed.strip_prefix(conj) {
            let boundary_ok = if conj.bytes().all(|b| b.is_ascii_alphabetic()) {
                rest.chars().next().is_some_and(|c| c.is_whitespace())
            } else {
                true
            };
            if boundary_ok {
                trimmed = rest.trim_start();
                break;
            }
        }
    }
    if trimmed.is_empty() || starts_with_role_verb(trimmed) {
        return false;
    }
    let non_model_starts = [
        "with", "using", "by", "use", "then", "each", "every", "when", "after", "before", "while", "if",
        "for", "and", "or",
    ];
    let Some((body_start, raw_end, has_at)) = read_explicit_prefixed_token(trimmed) else {
        return false;
    };
    let raw_body = &trimmed[body_start..raw_end];
    let after_char = trimmed[raw_end..].chars().next();
    let tok =
        if raw_body.ends_with('.') && !raw_body.ends_with("..") && is_sentence_boundary_after(after_char) {
            &raw_body[..raw_body.len() - 1]
        } else {
            raw_body
        };
    let after_tok = trimmed[raw_end..].trim_start();
    if tok.is_empty()
        || (!has_at
            && (non_model_starts.contains(&tok)
                || is_english_article_before_noun(tok, after_tok)
                || is_count_before_classifier(tok, after_tok)))
    {
        return false;
    }
    // Check the rest of this token's line/segment before hard punctuation does NOT introduce a new role clause
    // (like `feature-2 with astra` where a marker immediately follows the token).
    !(after_tok.starts_with("with ")
        || after_tok.starts_with("using ")
        || after_tok.starts_with("by ")
        || after_tok.starts_with("use ")
        || after_tok.starts_with("用")
        || after_tok.starts_with("使用"))
}

fn find_next_clause_sep(rest: &str) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = HARD_CLAUSE_SEPS
        .iter()
        .filter_map(|sep| rest.find(sep).map(|p| (p, sep.len())))
        .min_by_key(|&(p, _)| p);
    // #8: Treat `,` / `，` as a clause boundary ONLY when NOT continuing a comma-separated model list
    // (`review with astra, unknown_model and other_model` / `用 astra，unknown_model 和 other_model 审查`)!
    for comma in [",", "，"] {
        let mut scan = 0usize;
        while let Some(rel) = rest[scan..].find(comma) {
            let pos = scan + rel;
            let before = &rest[..pos];
            let after = &rest[pos + comma.len()..];
            if !is_comma_model_continuation(before, after) {
                if best.is_none_or(|(bp, _)| pos < bp) {
                    best = Some((pos, comma.len()));
                }
                break;
            }
            scan = pos + comma.len();
        }
    }
    // #9: Only treat `" and "` as a clause boundary when followed by a role verb (e.g. "and review"),
    // NEVER when coordinating models inside a single role clause ("review with astra and unknown_model")!
    let mut scan = 0usize;
    while let Some(rel) = rest[scan..].find(" and ") {
        let pos = scan + rel;
        let after = &rest[pos + 5..];
        if starts_with_role_verb(after) {
            if best.is_none_or(|(bp, _)| pos < bp) {
                best = Some((pos, 5));
            }
            break;
        }
        scan = pos + 5;
    }
    best
}

fn split_clauses(s: &str) -> Vec<ClauseSpan<'_>> {
    let mut out = Vec::new();
    let mut cur = 0;
    while cur < s.len() {
        let rest = &s[cur..];
        if let Some((rel, sep_len)) = find_next_clause_sep(rest) {
            out.push(ClauseSpan { start: cur, end: cur + rel, text: &s[cur..cur + rel] });
            cur += rel + sep_len;
        } else {
            out.push(ClauseSpan { start: cur, end: s.len(), text: &s[cur..] });
            break;
        }
    }
    out
}

/// Shared coordinated model-list reader starting at byte offset `start_pos` inside `clause`
/// (Round-13–15):
/// - Reads one or more `@`-prefixed or bare model tokens joined by `,`/`，`/`、`/`和`/`与`/`跟`/`及`/
///   `以及`/`+`/`and`/`or` (including Oxford `, and`) WITHOUT running file-ref stripping.
/// - When `is_explicit_assignment == true` (`=`/`＝`, `<Label>:`/`<Label>：`, or role-scoped `use`),
///   prose stop-words and role-verb collisions (`编码模型=code`, `编码模型=build`, `use build as implementer`)
///   are NEVER dropped!
/// - Registered aliases (`alias_set.contains(tok)`) are likewise preserved when inside explicit slots.
/// - Returns `(Vec<(abs_start, abs_end, tok, has_at)>, end_pos_in_clause)`.
#[allow(clippy::too_many_arguments)]
fn read_coordinated_model_list(
    cstart: usize,
    clause: &str,
    start_pos: usize,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
    allow_bare: bool,
    is_explicit_assignment: bool,
    extra_bare_stops: &[&str],
) -> (Vec<(usize, usize, String, bool)>, usize) {
    const BASE_STOP_WORDS: &[&str] = &[
        "this", "that", "it", "each", "all", "code", "tests", "feature", "features", "and", "or", "then",
        "as", "to", "for",
    ];
    const COORDINATORS: &[&str] = &["以及", "和", "与", "跟", "及", "、", ",", "，", "+", "and", "or"];

    let mut out: Vec<(usize, usize, String, bool)> = Vec::new();
    let mut pos = start_pos;
    let mut last_end_pos = start_pos;
    loop {
        let rest = &clause[pos..];
        let ws_len = rest.len() - rest.trim_start().len();
        let tok_start_rel = pos + ws_len;
        let after = &clause[tok_start_rel..];
        let Some((body_off, raw_end, has_at)) = read_explicit_prefixed_token(after) else {
            break;
        };
        if !has_at && !allow_bare {
            break;
        }
        let raw_body = &after[body_off..raw_end];
        let after_char = after[raw_end..].chars().next();
        let tok = resolve_token_with_context(raw_body, after_char, alias_set, known_models);
        let tail_after_tok = &clause[tok_start_rel + raw_end..];
        let trimmed_after_tok = tail_after_tok.trim_start();
        let skip_bare = if has_at {
            false
        } else if is_explicit_assignment {
            extra_bare_stops.contains(&tok) && !alias_set.contains(tok)
        } else {
            !alias_set.contains(tok)
                && (BASE_STOP_WORDS.contains(&tok)
                    || extra_bare_stops.contains(&tok)
                    || ROLE_CUES.iter().any(|c| c.text == tok)
                    || is_english_article_before_noun(tok, trimmed_after_tok)
                    || is_count_before_classifier(tok, trimmed_after_tok))
        };
        if tok.is_empty() || skip_bare {
            break;
        }
        let abs_start = cstart + tok_start_rel + body_off;
        let abs_end = abs_start + tok.len();
        if !out.iter().any(|&(s, e, _, _)| abs_start < e && abs_end > s) {
            out.push((abs_start, abs_end, tok.to_owned(), has_at));
        }
        pos = tok_start_rel + raw_end;
        last_end_pos = pos;
        let tail = &clause[pos..];
        let tail_ws = tail.len() - tail.trim_start().len();
        let trimmed_tail = &tail[tail_ws..];
        // #8: Treat `,` / `，` / `、` optionally followed by a conjunction (`and`/`or`/`和`/...)
        // as a SINGLE compound coordinator so Oxford-comma lists (`astra, and unknown_model`,
        // `astra, unknown_model, and other_model`) collect EVERY model token!
        let matched_coord =
            if let Some(comma) = [",", "，", "、"].iter().find(|&&c| trimmed_tail.starts_with(c)) {
                let mut adv = tail_ws + comma.len();
                let after_c = &tail[adv..];
                let c_ws = after_c.len() - after_c.trim_start().len();
                let trimmed_after_c = &after_c[c_ws..];
                for conj in ["and", "or", "以及", "和", "与", "跟", "及"] {
                    if let Some(rest) = trimmed_after_c.strip_prefix(conj) {
                        let after_ok = if conj.bytes().all(|b| b.is_ascii_alphabetic()) {
                            rest.chars().next().is_some_and(|c| c.is_whitespace())
                        } else {
                            true
                        };
                        if after_ok {
                            adv += c_ws + conj.len();
                            break;
                        }
                    }
                }
                Some(adv)
            } else {
                COORDINATORS.iter().find_map(|&coord| {
                    if !trimmed_tail.starts_with(coord) {
                        return None;
                    }
                    // For ASCII coordinators ("and", "or"), require word boundaries on both sides!
                    if coord.bytes().all(|b| b.is_ascii_alphabetic()) {
                        let before_ok = tail_ws > 0;
                        let after_ok =
                            trimmed_tail[coord.len()..].chars().next().is_some_and(|c| c.is_whitespace());
                        if !before_ok || !after_ok {
                            return None;
                        }
                    }
                    Some(tail_ws + coord.len())
                })
            };
        match matched_coord {
            Some(advance) => {
                pos += advance;
            }
            None => break,
        }
    }
    (out, last_end_pos)
}

/// Resolves an adjacent role phrase immediately following `use <candidates>` (Round-14–17):
/// - `as <RoleCue>` / `for <RoleCue>` (with optional local modifier: `use @astra for implementation`,
///   `use @missing for independent implementation`, `use build as implementer`, `use @missing for 逐项审查`)
/// - `to [<aux/adverb>...] <RoleVerb>` (`use @missing to independently implement`,
///   `use astra to independently implement`, `use @astra to review.`)
/// - Direct local role verb / CJK modifier (`use @missing 实现`, `use astra 实现`,
///   `use @missing 独立实现`, `use astra 逐项审查`)
///
/// Ordinary technical prose (`that can use SQLite`, `that can use @main.go as input`,
/// `use SQLite to store data`) STILL returns `None` even when `sqlite`/`main.go` are registered aliases!
fn resolve_use_following_role(after_cands: &str) -> Option<&'static str> {
    if let Some(role) = resolve_post_as_role(after_cands) {
        return Some(role);
    }
    let trimmed = after_cands.trim_start();
    if let Some(rest) = trimmed.strip_prefix("to ") {
        return resolve_immediate_following_verb(rest);
    }
    resolve_immediate_following_verb(trimmed)
}

/// Slot 2: Role-scoped `use <cands> ...` extractor (Round-14–17):
/// - Handles BOTH known & unknown models, bare & `@`-prefixed symmetrically
///   (`use @astra for implementation`, `use astra to independently implement`,
///   `use @missing to independently implement`, `use @missing 实现`, `use astra 实现`,
///   `use build as implementer`, `use @missing.go as implementer`).
/// - Allows colliding bare tokens like `build`/`code` (`is_explicit_assignment = true`) while
///   excluding bare English pronouns (`use it to implement`).
/// - Preserves clause-initial explicit `@` agents whose verb isn't in `ROLE_CUES`
///   (`use @missing to handle the feature; verifier @neon`), while STILL producing ZERO slots for
///   technical prose (`that can use SQLite`, `that can use @main.go as input`, `use SQLite to store data`)!
fn extract_use_role_slots(
    full: &str,
    cstart: usize,
    cend: usize,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
) -> Vec<ExtractedSlot> {
    const USE_PRONOUN_STOPS: &[&str] =
        &["it", "this", "that", "them", "him", "her", "one", "which", "who", "what"];
    let clause = &full[cstart..cend];
    let mut found: Vec<ExtractedSlot> = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = clause[offset..].find("use ") {
        let match_pos = offset + rel;
        let next_pos = match_pos + 4;
        offset = next_pos;
        if clause[..match_pos].chars().next_back().is_some_and(is_model_token_char) {
            continue;
        }
        let (items, end_pos) = read_coordinated_model_list(
            cstart,
            clause,
            next_pos,
            alias_set,
            known_models,
            true,
            true,
            USE_PRONOUN_STOPS,
        );
        if items.is_empty() {
            continue;
        }
        let after_cands = &clause[end_pos..];
        let mut role = resolve_use_following_role(after_cands);
        if role.is_none() {
            let before_use = clause[..match_pos].trim();
            let is_clause_start_use = before_use.is_empty()
                || before_use.ends_with('+')
                || matches!(before_use, "please" | "请" | "先" | "再" | "然后");
            let all_explicit_at_non_file =
                items.iter().all(|(_, _, tok, has_at)| *has_at && !is_likely_file_ref(tok));
            if is_clause_start_use && all_explicit_at_non_file {
                let mut own_tail_end = after_cands.len();
                if let Some(next_at) = after_cands.find('@') {
                    own_tail_end = own_tail_end.min(next_at);
                }
                for (rel_s, _, known_tok) in lex_model_tokens(after_cands, alias_set, known_models) {
                    if alias_set.contains(known_tok) || is_explicit_harness_model_spec(known_tok) {
                        own_tail_end = own_tail_end.min(rel_s);
                        break;
                    }
                }
                role = Some(
                    find_earliest_role_cue(&after_cands[..own_tail_end], None)
                        .map_or("implementer", |(r, _)| r),
                );
            }
        }
        if let Some(role) = role {
            for (abs_start, abs_end, tok, has_at) in items {
                if !found.iter().any(|s| abs_start < s.abs_end && abs_end > s.abs_start) {
                    found.push(ExtractedSlot { abs_start, abs_end, tok, has_at, explicit_role: Some(role) });
                }
            }
        }
    }
    found.sort_by_key(|s| s.abs_start);
    found
}

/// Slot 4: Unconditional explicit model preposition extractor (`用`, `使用`, `with`, `using`, `by`).
fn extract_preposition_model_tokens(
    full: &str,
    cstart: usize,
    cend: usize,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
) -> Vec<ExtractedSlot> {
    let clause = &full[cstart..cend];
    let mut found: Vec<ExtractedSlot> = Vec::new();
    for marker in ["用 ", "用", "使用 ", "使用", "with ", "using ", "by "] {
        let is_ascii_marker = marker.is_ascii();
        let mut offset = 0usize;
        while let Some(rel) = clause[offset..].find(marker) {
            let match_pos = offset + rel;
            let next_pos = match_pos + marker.len();
            offset = next_pos;
            if is_ascii_marker && clause[..match_pos].chars().next_back().is_some_and(is_model_token_char) {
                continue;
            }
            let (items, _) = read_coordinated_model_list(
                cstart,
                clause,
                next_pos,
                alias_set,
                known_models,
                true,
                false,
                &[],
            );
            for (abs_start, abs_end, tok, has_at) in items {
                if !found.iter().any(|s| abs_start < s.abs_end && abs_end > s.abs_start) {
                    found.push(ExtractedSlot { abs_start, abs_end, tok, has_at, explicit_role: None });
                }
            }
        }
    }
    found.sort_by_key(|s| s.abs_start);
    found
}

/// Slot 1: Explicit role-assignment model slots symmetrically for BOTH known & unknown, bare & `@`
/// tokens (including dotted custom aliases like `@missing.go` AND stop-word/role-verb collisions
/// like `编码模型=code`, `编码模型=build`, Round-13–15):
/// - Punctuated `=` / `＝` after ANY cue in `ROLE_CUES`: explicit assignment (`is_explicit_assignment=true`).
/// - Punctuated `:` / `：` after `RoleCueKind::Label`: explicit assignment (`is_explicit_assignment=true`).
/// - Punctuated `:` / `：` after `RoleCueKind::Verb`: accepts `@` tokens (`审查：@missing`, `review: @missing`).
/// - Space-separated `RoleCueKind::Label` (`实现者 @missing`, `verifier astra`, `impl @astra`):
///   accepts `@` and non-prose bare model tokens!
fn extract_role_assignment_model_tokens(
    full: &str,
    cstart: usize,
    cend: usize,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
) -> Vec<ExtractedSlot> {
    const LABEL_SPACE_BARE_STOPS: &[&str] = &[
        "with", "using", "by", "use", "of", "in", "on", "at", "from", "is", "are", "be", "will", "should",
        "must", "can", "may", "model", "agent", "worker", "role",
    ];
    let clause = &full[cstart..cend];
    let mut found: Vec<ExtractedSlot> = Vec::new();
    let mut scan = 0usize;
    while scan < clause.len() {
        let rest = &clause[scan..];
        let matched = ROLE_CUES
            .iter()
            .filter_map(|c| {
                if !rest.starts_with(c.text) {
                    return None;
                }
                if c.text.is_ascii() {
                    if clause[..scan].chars().next_back().is_some_and(is_model_token_char) {
                        return None;
                    }
                    if !is_ascii_role_cue_right_boundary(&rest[c.text.len()..]) {
                        return None;
                    }
                }
                Some((c, c.text.len()))
            })
            .max_by_key(|&(_, len)| len);
        let Some((cue, len)) = matched else {
            let ch = rest.chars().next().unwrap();
            scan += ch.len_utf8();
            continue;
        };
        let cue_end = scan + len;
        let after_cue = &clause[cue_end..];
        let ws1 = after_cue.len() - after_cue.trim_start().len();
        let after_ws1 = &after_cue[ws1..];

        let is_label = ROLE_CUES.iter().any(|c| c.text == cue.text && c.kind == RoleCueKind::Label);
        let also_verb = ROLE_CUES.iter().any(|c| c.text == cue.text && c.kind == RoleCueKind::Verb);
        // `(val_start, allow_bare, is_explicit_assignment, extra_stops)`
        let assignment = if let Some(after_eq) =
            after_ws1.strip_prefix('=').or_else(|| after_ws1.strip_prefix('＝'))
        {
            let sep_len = after_ws1.len() - after_eq.len();
            Some((cue_end + ws1 + sep_len, true, true, &[][..]))
        } else if let Some(after_col) = after_ws1.strip_prefix(':').or_else(|| after_ws1.strip_prefix('：'))
        {
            let sep_len = after_ws1.len() - after_col.len();
            Some((cue_end + ws1 + sep_len, is_label, is_label, &[][..]))
        } else if is_label && (ws1 > 0 || after_ws1.starts_with('@')) {
            Some((cue_end + ws1, !also_verb, false, LABEL_SPACE_BARE_STOPS))
        } else {
            None
        };

        if let Some((val_start, allow_bare, is_explicit_assignment, extra_stops)) = assignment {
            let (items, _) = read_coordinated_model_list(
                cstart,
                clause,
                val_start,
                alias_set,
                known_models,
                allow_bare,
                is_explicit_assignment,
                extra_stops,
            );
            if items.is_empty() && is_explicit_assignment {
                // Explicit assignment (`编码模型=`, `implementer:`) with missing or non-resolvable
                // RHS MUST stay unresolved rather than silently falling back to default model!
                let abs_pos = cstart + val_start;
                if !found.iter().any(|s| abs_pos >= s.abs_start && abs_pos <= s.abs_end) {
                    found.push(ExtractedSlot {
                        abs_start: abs_pos,
                        abs_end: abs_pos,
                        tok: "<missing>".to_owned(),
                        has_at: false,
                        explicit_role: Some(cue.role),
                    });
                }
            }
            for (abs_start, abs_end, tok, has_at) in items {
                if !found.iter().any(|s| abs_start < s.abs_end && abs_end > s.abs_start) {
                    found.push(ExtractedSlot {
                        abs_start,
                        abs_end,
                        tok,
                        has_at,
                        explicit_role: Some(cue.role),
                    });
                }
            }
        }
        scan = cue_end;
    }
    found.sort_by_key(|s| s.abs_start);
    found
}

/// Slot 3: Scans a clause backward from explicit post-positioned role markers (`as <Role>`,
/// `作为<Role>`, `担任<Role>`, `充当<Role>`) to extract BOTH bare (`build as implementer`,
/// `missing as implementer`, `missing.go as implementer`, `astra as implementer`) AND `@`-prefixed
/// model tokens symmetrically — sharing the same explicit-slot rules as `=` RHS (NEVER dropping
/// role-verb collisions like `build`/`code`!) (Round-14 P1 #1, Round-15 P1 #2).
fn extract_post_as_role_model_tokens(
    full: &str,
    cstart: usize,
    cend: usize,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
) -> Vec<ExtractedSlot> {
    const BARE_PRONOUN_STOPS: &[&str] = &[
        "it", "this", "that", "them", "him", "her", "one", "which", "who", "what", "model", "agent", "worker",
    ];
    let clause = &full[cstart..cend];
    let mut found: Vec<ExtractedSlot> = Vec::new();
    for marker in ["as ", "作为", "担任", "充当"] {
        let is_ascii_marker = marker.is_ascii();
        let mut offset = 0usize;
        while let Some(rel) = clause[offset..].find(marker) {
            let match_pos = offset + rel;
            offset = match_pos + marker.len();
            if is_ascii_marker && clause[..match_pos].chars().next_back().is_some_and(is_model_token_char) {
                continue;
            }
            let Some(role) = resolve_post_as_role(&clause[match_pos..]) else {
                continue;
            };
            // Walk backward from `match_pos` through one or more coordinated tokens (`build`,
            // `missing`, `missing.go`, `@missing.go`, `astra and missing`).
            let mut end_pos = match_pos;
            loop {
                let prefix = clause[..end_pos].trim_end();
                let tok_len: usize =
                    prefix.chars().rev().take_while(|&c| is_model_token_char(c)).map(char::len_utf8).sum();
                if tok_len == 0 {
                    break;
                }
                let tok_start_rel = prefix.len() - tok_len;
                let has_at = tok_start_rel > 0
                    && prefix.as_bytes()[tok_start_rel - 1] == b'@'
                    && prefix[..tok_start_rel - 1]
                        .chars()
                        .next_back()
                        .is_none_or(|c| !is_model_token_char(c));
                let raw_body = &prefix[tok_start_rel..];
                let after_char = clause[prefix.len()..].chars().next();
                let tok = resolve_token_with_context(raw_body, after_char, alias_set, known_models);
                if tok.is_empty()
                    || (!has_at && !alias_set.contains(tok) && BARE_PRONOUN_STOPS.contains(&tok))
                {
                    break;
                }
                let abs_start = cstart + tok_start_rel;
                let abs_end = abs_start + tok.len();
                if !found.iter().any(|s| abs_start < s.abs_end && abs_end > s.abs_start) {
                    found.push(ExtractedSlot {
                        abs_start,
                        abs_end,
                        tok: tok.to_owned(),
                        has_at,
                        explicit_role: Some(role),
                    });
                }
                let before_tok = &prefix[..if has_at { tok_start_rel - 1 } else { tok_start_rel }];
                match strip_trailing_model_coordinator(before_tok) {
                    Some(head) => end_pos = head.len(),
                    None => break,
                }
            }
        }
    }
    found.sort_by_key(|s| s.abs_start);
    found
}

/// Resolves an explicit post-positioned role phrase after a token such as `as implementer`,
/// `as primary implementer`, `for review.`, `for independent implementation`, `for 逐项审查`,
/// `作为实现者`, `作为独立实现者`, `担任审查者` (Round-13 P1 #2, Round-17 P1) — while rejecting
/// prose like `as input` or `as input to build AST`!
fn resolve_post_as_role(after: &str) -> Option<&'static str> {
    const POST_MOD_STOPS: &[&str] =
        &["to", "in", "on", "of", "at", "by", "with", "from", "as", "for", "and", "or"];
    let match_cue_at = |s: &str, kind_filter: Option<RoleCueKind>| -> Option<&'static str> {
        ROLE_CUES
            .iter()
            .filter(|c| kind_filter.is_none_or(|k| c.kind == k))
            .filter_map(|c| {
                if !s.starts_with(c.text) {
                    return None;
                }
                if c.text.is_ascii() && !is_ascii_role_cue_right_boundary(&s[c.text.len()..]) {
                    return None;
                }
                Some((c.role, c.text.len()))
            })
            .max_by_key(|&(_, len)| len)
            .map(|(role, _)| role)
    };
    let trimmed = after.trim_start();
    for marker in ["as ", "for ", "作为", "担任", "充当"] {
        if let Some(rest) = trimmed.strip_prefix(marker) {
            let r = rest.trim_start();
            if let Some(role) = match_cue_at(r, None) {
                return Some(role);
            }
            // Allow one English adjective/article modifier immediately before a role cue
            // (e.g. `for independent implementation`, `as primary implementer`, `for thorough review`),
            // NEVER crossing multi-word prose like `as input to build AST`!
            if r.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                let word_len: usize =
                    r.chars().take_while(|c| c.is_ascii_alphabetic()).map(char::len_utf8).sum();
                let word = &r[..word_len];
                let after_word = &r[word_len..];
                if word_len > 0
                    && !POST_MOD_STOPS.contains(&word)
                    && after_word.chars().next().is_some_and(char::is_whitespace)
                    && let Some(role) = match_cue_at(after_word.trim_start(), None)
                {
                    return Some(role);
                }
            }
            // Allow up to 4 CJK modifier characters before any role cue (e.g. `for 逐项审查`,
            // `作为独立实现者`).
            let mut cjk_cur = r;
            for _ in 0..4 {
                let Some(ch) = cjk_cur.chars().next() else {
                    break;
                };
                if !('\u{4E00}'..='\u{9FFF}').contains(&ch) {
                    break;
                }
                cjk_cur = &cjk_cur[ch.len_utf8()..];
                if let Some(role) = match_cue_at(cjk_cur.trim_start(), None) {
                    return Some(role);
                }
            }
        }
    }
    None
}

/// Slot 5: Extracts remaining locally role-bound `@` mentions (`@missing实现`, `@astra和@missing审查`,
/// `@astra to review.`) AND bare known aliases/explicit `harness/model` in direct agent-before-verb
/// or coordinated-model position (`neon实现，astra审查`) — NEVER grabbing registered aliases such as
/// `sqlite` or `main.go` when they appear in ordinary prose (`implement a parser that can use SQLite`
/// or `that can use @main.go as input`) without a local role relationship (Round-15 P2)!
fn extract_local_subject_slots(
    full: &str,
    cstart: usize,
    cend: usize,
    alias_set: &HashSet<String>,
    known_models: &HashSet<String>,
    existing: &[ExtractedSlot],
) -> Vec<ExtractedSlot> {
    let clause = &full[cstart..cend];
    let mut found: Vec<ExtractedSlot> = Vec::new();
    let overlaps_any = |abs_start: usize, abs_end: usize, local: &[ExtractedSlot]| {
        existing.iter().any(|s| abs_start < s.abs_end && abs_end > s.abs_start)
            || local.iter().any(|s| abs_start < s.abs_end && abs_end > s.abs_start)
    };

    // 5a. `@`-prefixed local role-position tokens (`@astra和@missing审查`, `@missing实现`, `@astra to review.`).
    let mut scan = 0usize;
    while let Some(rel) = clause[scan..].find('@') {
        let at_rel = scan + rel;
        scan = at_rel + 1;

        let abs_at = cstart + at_rel;
        if full[..abs_at].chars().next_back().is_some_and(is_model_token_char) {
            continue;
        }
        let Some((body_off, raw_end, true)) = read_explicit_prefixed_token(&clause[at_rel..]) else {
            continue;
        };
        let raw_body = &clause[at_rel + body_off..at_rel + raw_end];
        let after_char = clause[at_rel + raw_end..].chars().next();
        let tok = resolve_token_with_context(raw_body, after_char, alias_set, known_models);
        if tok.is_empty() {
            continue;
        }
        let abs_start = abs_at + body_off;
        let abs_end = abs_start + tok.len();
        if overlaps_any(abs_start, abs_end, &found) {
            continue;
        }

        let before_at = &clause[..at_rel];
        let after_at = &clause[at_rel + raw_end..];
        // Any genuine `use <model> to/as/for <Role>` was ALREADY captured by Slot 2; any remaining
        // `use @X` (e.g. `can use @main.go as input to build AST`) is ordinary prose, NOT a subject!
        if ends_with_prose_use(before_at) {
            continue;
        }
        let prefix_role = resolve_role_prefix_cue(before_at);
        let post_role = resolve_use_following_role(after_at);
        if prefix_role.is_none() && post_role.is_none() && !alias_set.contains(tok) && is_likely_file_ref(tok)
        {
            continue;
        }
        // Treat an `@` token as agent-before-verb when a role verb follows locally (allowing English
        // auxiliaries/adverbs like `will implement`, Chinese modifiers like `独立实现` / `逐项审查`,
        // and coordinated sibling models like `@astra和@missing审查`), NEVER jumping across prose!
        let after_verb_role = resolve_agent_following_verb(after_at);
        let before_trim = before_at.trim_end();
        let coordinated_after_slot = strip_trailing_model_coordinator(before_trim).is_some_and(|head| {
            let head_end_abs = cstart + head.len();
            existing.iter().any(|s| s.abs_end == head_end_abs)
                || found.iter().any(|s| s.abs_end == head_end_abs)
        });

        let mut explicit_role = prefix_role.or(post_role).or(after_verb_role);
        // Round-16 P1: If a clause starts directly with an explicit `@` subject (already excluding
        // ordinary file refs & emails) whose verb could not be mapped cleanly, preserve it as a
        // subject slot symmetrically for BOTH known and unknown `@` tokens (limiting role-cue search
        // strictly to this subject's own tail before any subsequent agent) so it NEVER silently
        // falls back to default Neon!
        if explicit_role.is_none()
            && !coordinated_after_slot
            && (before_trim.is_empty() || before_trim.ends_with('+'))
            && !is_likely_file_ref(tok)
        {
            let tail_base = at_rel + raw_end;
            let mut own_tail_end = after_at.len();
            if let Some(next_at) = after_at.find('@') {
                own_tail_end = own_tail_end.min(next_at);
            }
            for s in existing {
                if s.abs_start >= cstart + tail_base && s.abs_start < cend {
                    own_tail_end = own_tail_end.min(s.abs_start - (cstart + tail_base));
                }
            }
            for (rel_s, _, known_tok) in lex_model_tokens(after_at, alias_set, known_models) {
                if alias_set.contains(known_tok) || is_explicit_harness_model_spec(known_tok) {
                    own_tail_end = own_tail_end.min(rel_s);
                    break;
                }
            }
            explicit_role = Some(
                find_earliest_role_cue(&after_at[..own_tail_end], None).map_or("implementer", |(r, _)| r),
            );
        }
        if explicit_role.is_some() || coordinated_after_slot {
            found.push(ExtractedSlot {
                abs_start,
                abs_end,
                tok: tok.to_owned(),
                has_at: true,
                explicit_role,
            });
        }
    }

    // 5b. Bare known aliases / explicit `harness/model` directly in local agent-before-verb or
    //     coordinated-model position (`Neon 实现 + Astra 逐项审查`, `neon实现，astra审查`).
    //     Strictly excludes `@`-prefixed tokens (handled exclusively by Slot 5a using the full
    //     `@token` span so `"use @astra"` and `"use astra"` NEVER diverge!) and skips prose `use <X>`!
    for (rel_start, rel_end, tok) in lex_model_tokens(clause, alias_set, known_models) {
        if !alias_set.contains(tok) && !is_explicit_harness_model_spec(tok) {
            continue;
        }
        let has_leading_at = rel_start > 0
            && clause.as_bytes()[rel_start - 1] == b'@'
            && clause[..rel_start - 1].chars().next_back().is_none_or(|c| !is_model_token_char(c));
        if has_leading_at {
            continue;
        }
        let abs_start = cstart + rel_start;
        let abs_end = cstart + rel_end;
        if overlaps_any(abs_start, abs_end, &found) {
            continue;
        }
        let before = &clause[..rel_start];
        let after = &clause[rel_end..];
        if ends_with_prose_use(before) {
            continue;
        }
        let prefix_role = resolve_role_prefix_cue(before);
        let post_role = resolve_use_following_role(after);
        let immediate_verb_after = resolve_agent_following_verb(after);
        let coordinated_after_slot =
            strip_trailing_model_coordinator(before.trim_end()).is_some_and(|head| {
                let head_end_abs = cstart + head.len();
                existing.iter().any(|s| s.abs_end == head_end_abs)
                    || found.iter().any(|s| s.abs_end == head_end_abs)
            });
        let explicit_role = prefix_role.or(post_role).or(immediate_verb_after);
        if explicit_role.is_some() || coordinated_after_slot {
            found.push(ExtractedSlot {
                abs_start,
                abs_end,
                tok: tok.to_owned(),
                has_at: false,
                explicit_role,
            });
        }
    }

    found.sort_by_key(|s| s.abs_start);
    found
}

/// Returns `true` when `before` ends with the English verb `use` (e.g. `that can use @main.go` or
/// `that can use SQLite`): any genuine `use <model> to/as/for <Role>` was ALREADY captured by
/// Slot 2 (`extract_use_role_slots`), so any remaining `use <X>` is technical prose!
fn ends_with_prose_use(before: &str) -> bool {
    let t = before.trim_end();
    t.strip_suffix("use").is_some_and(|head| head.chars().next_back().is_none_or(|c| !is_model_token_char(c)))
}

/// Returns the role of a verb appearing locally after an agent token — optionally stepping over
/// coordinated sibling model tokens (`@astra和@missing审查`, `@astra and @missing review`), English
/// auxiliaries/adverbs (`@astra will implement`), and short Chinese modifiers (`@astra独立实现`,
/// `Astra 逐项审查`), NEVER jumping across unrelated prose, file refs, or other roles (Round-16 P1/P2)!
fn resolve_agent_following_verb(after: &str) -> Option<&'static str> {
    const COORDS: &[&str] = &["以及", "和", "与", "跟", "及", "、", ",", "，", "+", "and", "or"];
    let mut cur = after;
    loop {
        if let Some(role) = resolve_immediate_following_verb(cur) {
            return Some(role);
        }
        let ws = cur.len() - cur.trim_start().len();
        let trimmed = &cur[ws..];
        let coord_len = COORDS.iter().find_map(|&c| {
            if !trimmed.starts_with(c) {
                return None;
            }
            if c.bytes().all(|b| b.is_ascii_alphabetic()) {
                let after_ok = trimmed[c.len()..].chars().next().is_some_and(|ch| ch.is_whitespace());
                if ws == 0 || !after_ok {
                    return None;
                }
            }
            Some(ws + c.len())
        });
        let adv = coord_len?;
        let rest = cur[adv..].trim_start();
        let (_, raw_end, _) = read_explicit_prefixed_token(rest)?;
        cur = &rest[raw_end..];
    }
}

/// Matches a `RoleCueKind::Verb` cue at the start of `after`, optionally preceded by:
/// - up to 3 plain English auxiliary/adverb words (`will`, `should`, `can`, `independently`,
///   `is going to`, etc. — NEVER crossing prose prepositions like `as`, `for`, `that`, `which`,
///   `with`, `using`, `by`, `use`, `of`, `in`, `on`, `from`, `into`, or another role/punctuation!), OR
/// - up to 6 short CJK modifier characters (`独立`, `逐项`, `严格`, `全面`, `负责`, `共同`, `单独`,
///   etc. — NEVER crossing punctuation, another role cue, or object prepositions `用`/`使`/`把`/
///   `将`/`对`/`给`/`从`/`向`/`在`)!
fn resolve_immediate_following_verb(after: &str) -> Option<&'static str> {
    const EN_AUX_MODIFIERS: &[&str] = &[
        "will", "would", "shall", "should", "can", "could", "may", "might", "must", "to", "be", "being",
        "been", "is", "am", "are", "was", "were", "has", "have", "had", "do", "does", "did", "going", "also",
        "only", "just", "now", "always", "still", "then", "first", "next", "alone", "solo", "joint",
    ];
    let is_en_verb_modifier = |w: &str| EN_AUX_MODIFIERS.contains(&w) || (w.len() >= 4 && w.ends_with("ly"));
    let match_verb_at = |s: &str| -> Option<&'static str> {
        ROLE_CUES
            .iter()
            .filter(|c| c.kind == RoleCueKind::Verb)
            .filter_map(|c| {
                if !s.starts_with(c.text) {
                    return None;
                }
                if c.text.is_ascii() && !is_ascii_role_cue_right_boundary(&s[c.text.len()..]) {
                    return None;
                }
                Some((c.role, c.text.len()))
            })
            .max_by_key(|&(_, len)| len)
            .map(|(role, _)| role)
    };

    let mut cur = after.trim_start();
    if let Some(role) = match_verb_at(cur) {
        return Some(role);
    }

    // Path A: Up to 3 English auxiliary / `-ly` adverb words before a role verb
    // (e.g. `"@astra will implement"`, `"@missing should independently review"`,
    // `"@astra is going to implement"`), NEVER crossing nouns or prepositions!
    if cur.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        let mut en_cur = cur;
        for _ in 0..3 {
            let word_len: usize =
                en_cur.chars().take_while(|c| c.is_ascii_alphabetic()).map(char::len_utf8).sum();
            if word_len == 0 {
                break;
            }
            let rest_after_word = &en_cur[word_len..];
            if !rest_after_word.chars().next().is_some_and(char::is_whitespace) {
                break;
            }
            let word = &en_cur[..word_len];
            if !is_en_verb_modifier(word) || ROLE_CUES.iter().any(|c| c.text == word) {
                break;
            }
            en_cur = rest_after_word.trim_start();
            if let Some(role) = match_verb_at(en_cur) {
                return Some(role);
            }
        }
    }

    // Path B: Up to 6 short CJK modifier characters before a role verb
    // (e.g. `"@astra独立实现"`, `"@missing独立实现"`, `"Astra 逐项审查"`, `"@astra 共同审查"`).
    let mut cjk_skipped = 0usize;
    while cjk_skipped < 6 {
        let Some(ch) = cur.chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            cur = cur.trim_start();
            if let Some(role) = match_verb_at(cur) {
                return Some(role);
            }
            continue;
        }
        let is_cjk = ('\u{4E00}'..='\u{9FFF}').contains(&ch);
        if !is_cjk
            || matches!(
                ch,
                '用' | '使'
                    | '把'
                    | '将'
                    | '对'
                    | '给'
                    | '从'
                    | '向'
                    | '在'
                    | '和'
                    | '与'
                    | '跟'
                    | '及'
                    | '并'
            )
        {
            break;
        }
        if ROLE_CUES.iter().any(|c| !c.text.is_ascii() && cur.starts_with(c.text)) {
            break;
        }
        cur = &cur[ch.len_utf8()..];
        cjk_skipped += 1;
        if let Some(role) = match_verb_at(cur.trim_start()) {
            return Some(role);
        }
    }
    None
}

/// If `s` ends with a model-list coordinator (`和`, `与`, `跟`, `及`, `以及`, `、`, `,`, `，`, `+`,
/// `and`, `or`, or Oxford `, and` / `，和`), returns the trimmed prefix immediately preceding it.
fn strip_trailing_model_coordinator(s: &str) -> Option<&str> {
    let mut t = s.trim_end();
    let mut stripped = false;
    for conj in ["以及", "和", "与", "跟", "及", "+", "and", "or"] {
        if let Some(head) = t.strip_suffix(conj) {
            let boundary_ok = if conj.bytes().all(|b| b.is_ascii_alphabetic()) {
                head.chars().next_back().is_some_and(|c| c.is_whitespace() || matches!(c, ',' | '，'))
            } else {
                true
            };
            if boundary_ok {
                t = head.trim_end();
                stripped = true;
                break;
            }
        }
    }
    for sep in [",", "，", "、"] {
        if let Some(head) = t.strip_suffix(sep) {
            t = head.trim_end();
            stripped = true;
            break;
        }
    }
    stripped.then_some(t)
}

const HARD_CLAUSE_SEPS: &[&str] = &["。", ";", "；", "\n", " then ", "并", "然后"];

pub fn parse_nl_features(goal: &str, default_role: &str) -> Vec<ParsedFeatureSpec> {
    let mut items = Vec::new();
    for line in goal.lines() {
        let trimmed = line.trim();
        let stripped = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")).or_else(|| {
            let digits_end = trimmed.bytes().take_while(u8::is_ascii_digit).count();
            if digits_end > 0 && trimmed.as_bytes().get(digits_end).is_some_and(|b| *b == b'.' || *b == b')')
            {
                Some(trimmed[digits_end + 1..].trim())
            } else {
                None
            }
        });
        if let Some(text) = stripped.map(str::trim).filter(|s| !s.is_empty()) {
            let idx = items.len() + 1;
            items.push(ParsedFeatureSpec {
                feature_id: format!("feature-{idx}"),
                title: clip_str(text, 80),
                description: text.to_owned(),
                role: default_role.to_owned(),
            });
        }
    }
    if !items.is_empty() {
        return items;
    }

    if let Some(count) = extract_feature_count(goal) {
        return (1..=count)
            .map(|i| ParsedFeatureSpec {
                feature_id: format!("feature-{i}"),
                title: format!("Feature {i}"),
                description: format!("Feature {i} of: {}", goal.trim()),
                role: default_role.to_owned(),
            })
            .collect();
    }

    vec![ParsedFeatureSpec {
        feature_id: "feature-1".into(),
        title: clip_str(goal.trim(), 80),
        description: goal.trim().to_owned(),
        role: default_role.to_owned(),
    }]
}

fn extract_feature_count(goal: &str) -> Option<usize> {
    let lower = goal.to_ascii_lowercase();
    let tokens: Vec<&str> =
        lower.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '个' | '项')).collect();
    for (i, tok) in tokens.iter().enumerate() {
        let num_str = tok.trim_end_matches(['个', '项']);
        if let Ok(n) = num_str.parse::<usize>()
            && (2..=12).contains(&n)
        {
            let rest = &lower[lower.find(tok).unwrap_or(0)..];
            let next_few = tokens.get(i + 1..).unwrap_or(&[]);
            if next_few.iter().take(3).any(|w| {
                w.contains("feature") || w.contains("功能") || w.contains("特性") || w.contains("模块")
            }) || rest.contains("个feature")
                || rest.contains("个 feature")
                || rest.contains("个功能")
            {
                return Some(n);
            }
        }
    }
    None
}

// ------------------------------------------------------------------ Hardened Git Plumbing

struct GitOut {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl GitOut {
    fn success(&self) -> bool {
        self.code == Some(0)
    }
}

#[cfg(not(windows))]
fn developer_dir() -> PathBuf {
    fs::read_link("/var/db/xcode_select_link")
        .ok()
        .into_iter()
        .chain(
            ["/Applications/Xcode.app/Contents/Developer", "/Library/Developer/CommandLineTools"]
                .map(PathBuf::from),
        )
        .find(|p| p.join("usr/bin").is_dir())
        .unwrap_or_else(|| PathBuf::from("/usr"))
}

fn minimal_path() -> String {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let prog_files = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        format!(r"{sys_root}\System32;{sys_root};{prog_files}\Git\cmd;{prog_files}\Git\usr\bin")
    }
    #[cfg(not(windows))]
    {
        format!(
            "{}/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin",
            developer_dir().display()
        )
    }
}

/// Resolves `git` by absolute path so macOS uses `posix_spawn` and never relies on ambient `PATH`.
pub fn git_program() -> Result<PathBuf, M1Error> {
    if cfg!(windows) {
        return Ok(PathBuf::from("git"));
    }
    let path = minimal_path();
    std::env::split_paths(&path)
        .map(|dir| dir.join("git"))
        .find(|p| is_executable(p))
        .ok_or_else(|| M1Error::new(ErrorCode::Git, format!("no executable git in {path}")))
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.metadata().is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

fn build_git_cmd(dir: &Path, args: &[&str]) -> Result<Command, M1Error> {
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let git = git_program()?;
    let mut cmd = Command::new(git);
    cmd.args([
        "--no-pager",
        "--no-replace-objects",
        "-c",
        &format!("core.hooksPath={null_dev}"),
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.file.allow=always",
        "-c",
        "submodule.recurse=false",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "user.name=Wovra Team",
        "-c",
        "user.email=team@wovra.local",
    ])
    .args(args)
    .current_dir(dir)
    .env_clear()
    .env("PATH", minimal_path())
    .env("GIT_TERMINAL_PROMPT", "0")
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    Ok(cmd)
}

fn run_git(dir: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<GitOut, M1Error> {
    let mut cmd = build_git_cmd(dir, args)?;
    if let Some(input) = stdin_bytes {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| M1Error::new(ErrorCode::Git, format!("spawn git: {e}")))?;
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(input).map_err(|e| M1Error::new(ErrorCode::Git, format!("git stdin: {e}")))?;
        }
        let out =
            child.wait_with_output().map_err(|e| M1Error::new(ErrorCode::Git, format!("wait git: {e}")))?;
        Ok(GitOut {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    } else {
        cmd.stdin(Stdio::null());
        let out = cmd.output().map_err(|e| M1Error::new(ErrorCode::Git, format!("run git: {e}")))?;
        Ok(GitOut {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Bounded reader for draining Git `stderr` concurrently in a scoped thread to prevent pipe deadlocks (#16).
fn drain_bounded_stderr(stderr: Option<std::process::ChildStderr>, max_bytes: usize) -> String {
    let Some(mut se) = stderr else {
        return String::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 8 * 1024];
    loop {
        match se.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < max_bytes {
                    let take = n.min(max_bytes - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Streaming bounded `git diff --binary` byte counter + SHA-256 digest with concurrent stderr drain (#11, #16):
/// NEVER buffers an unbounded diff into RAM and NEVER deadlocks on stderr pipe!
fn run_git_diff_bounded_digest(
    dir: &Path,
    args: &[&str],
    max_bytes: u64,
) -> Result<(u64, bool, String), M1Error> {
    let mut cmd = build_git_cmd(dir, args)?;
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| M1Error::new(ErrorCode::Git, format!("spawn git: {e}")))?;
    let mut stdout = child.stdout.take().ok_or_else(|| M1Error::new(ErrorCode::Git, "missing git stdout"))?;
    let stderr = child.stderr.take();

    let (read_res, stderr_str) = thread::scope(|s| {
        let err_handle = s.spawn(|| drain_bounded_stderr(stderr, MAX_STDERR_BYTES));
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        let mut truncated = false;
        let mut io_err: Option<M1Error> = None;
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n as u64);
                    if total > max_bytes {
                        truncated = true;
                        let _ = child.kill();
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                Err(e) => {
                    io_err = Some(M1Error::new(ErrorCode::Git, format!("read git diff: {e}")));
                    let _ = child.kill();
                    break;
                }
            }
        }
        drop(stdout);
        let status = child.wait().map_err(|e| M1Error::new(ErrorCode::Git, format!("wait git diff: {e}")));
        let err_text = err_handle.join().unwrap_or_default();
        let res = match (io_err, truncated, status) {
            (Some(e), _, _) => Err(e),
            (None, true, _) => Ok((total, false, String::new())),
            (None, false, Err(e)) => Err(e),
            (None, false, Ok(st)) if !st.success() => {
                Err(M1Error::new(ErrorCode::Git, format!("git {:?} failed: {}", args, err_text.trim())))
            }
            (None, false, Ok(_)) => Ok((total, true, wovra_protocol::hex(&hasher.finalize()))),
        };
        (res, err_text)
    });
    let _ = stderr_str;
    read_res
}

/// Streaming bounded Reviewer diff preview (`git diff --no-color <diff_ref>`) with concurrent stderr
/// drain and strict exit-code verification (#16)!
fn run_git_diff_preview_bounded(
    dir: &Path,
    diff_ref: &str,
    max_bytes: usize,
) -> Result<(String, bool), M1Error> {
    let mut cmd = build_git_cmd(dir, &["diff", "--no-color", diff_ref])?;
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| M1Error::new(ErrorCode::Git, format!("spawn git: {e}")))?;
    let mut stdout = child.stdout.take().ok_or_else(|| M1Error::new(ErrorCode::Git, "missing git stdout"))?;
    let stderr = child.stderr.take();

    thread::scope(|s| {
        let err_handle = s.spawn(|| drain_bounded_stderr(stderr, MAX_STDERR_BYTES));
        let mut preview = Vec::with_capacity(max_bytes.min(32 * 1024));
        let mut buf = [0u8; 16 * 1024];
        let mut truncated = false;
        let mut io_err: Option<M1Error> = None;
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = max_bytes.saturating_sub(preview.len());
                    if remaining > 0 {
                        let take = n.min(remaining);
                        preview.extend_from_slice(&buf[..take]);
                    }
                    if n > remaining {
                        truncated = true;
                        let _ = child.kill();
                        break;
                    }
                }
                Err(e) => {
                    io_err = Some(M1Error::new(ErrorCode::Git, format!("read reviewer diff: {e}")));
                    let _ = child.kill();
                    break;
                }
            }
        }
        drop(stdout);
        let status = child.wait().map_err(|e| M1Error::new(ErrorCode::Git, format!("wait git diff: {e}")));
        let err_text = err_handle.join().unwrap_or_default();
        if let Some(e) = io_err {
            return Err(e);
        }
        if !truncated {
            let st = status?;
            if !st.success() {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!("git diff --no-color {diff_ref} failed: {}", err_text.trim()),
                ));
            }
        }
        let text = String::from_utf8_lossy(&preview).into_owned();
        Ok((text, truncated))
    })
}

/// Streams a bounded `[offset, offset + limit)` byte slice of `git diff --binary <range>` while
/// draining `stderr` concurrently and computing the complete diff SHA-256 (#11, #16).
fn read_git_diff_page(
    dir: &Path,
    range: &str,
    offset: u64,
    limit: u64,
    max_bytes: u64,
) -> Result<(Vec<u8>, u64, String), M1Error> {
    let mut cmd = build_git_cmd(dir, &["diff", "--binary", range])?;
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| M1Error::new(ErrorCode::Git, format!("spawn git: {e}")))?;
    let mut stdout = child.stdout.take().ok_or_else(|| M1Error::new(ErrorCode::Git, "missing git stdout"))?;
    let stderr = child.stderr.take();

    thread::scope(|s| {
        let err_handle = s.spawn(|| drain_bounded_stderr(stderr, MAX_STDERR_BYTES));
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        let end = offset.saturating_add(limit);
        let mut page = Vec::with_capacity(limit.min(64 * 1024) as usize);
        let mut early_err: Option<M1Error> = None;
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let chunk_start = total;
                    let chunk_end = total.saturating_add(n as u64);
                    total = chunk_end;
                    if total > max_bytes {
                        let _ = child.kill();
                        early_err = Some(M1Error::new(
                            ErrorCode::DiffIncomplete,
                            format!("ERR_DIFF_INCOMPLETE: diff exceeds {max_bytes} bytes"),
                        ));
                        break;
                    }
                    hasher.update(&buf[..n]);
                    if chunk_end > offset && chunk_start < end {
                        let slice_start = offset.saturating_sub(chunk_start) as usize;
                        let slice_end = (end.min(chunk_end) - chunk_start) as usize;
                        page.extend_from_slice(&buf[slice_start..slice_end]);
                    }
                }
                Err(e) => {
                    let _ = child.kill();
                    early_err = Some(M1Error::new(ErrorCode::Git, format!("read git diff: {e}")));
                    break;
                }
            }
        }
        drop(stdout);
        let status = child.wait().map_err(|e| M1Error::new(ErrorCode::Git, format!("wait git diff: {e}")));
        let err_text = err_handle.join().unwrap_or_default();
        if let Some(e) = early_err {
            return Err(e);
        }
        let st = status?;
        if !st.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("git diff --binary failed: {}", err_text.trim()),
            ));
        }
        Ok((page, total, wovra_protocol::hex(&hasher.finalize())))
    })
}

/// Checks BOTH working tree cleanliness (`status --porcelain`) AND staged index cleanliness (`diff --cached --quiet`) (#12, #13).
fn is_git_worktree_clean(dir: &Path) -> Result<bool, M1Error> {
    is_clean(dir, &["status", "--porcelain"])
}

/// The same, whatever files there are that Git does not know.
fn is_tracked_clean(dir: &Path) -> Result<bool, M1Error> {
    is_clean(dir, &["status", "--porcelain", "--untracked-files=no"])
}

fn is_clean(dir: &Path, status: &[&str]) -> Result<bool, M1Error> {
    let failed = |what: &str, out: &GitOut| {
        Err(M1Error::new(ErrorCode::Git, format!("ERR_GIT_READ_FAILED: git {what}: {}", out.stderr.trim())))
    };
    let status = run_git(dir, status, None)?;
    if !status.success() {
        return failed("status", &status);
    }
    if !status.stdout.trim().is_empty() {
        return Ok(false);
    }
    let cached = run_git(dir, &["diff", "--cached", "--quiet"], None)?;
    match cached.code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => failed("diff", &cached),
    }
}

/// Removes a worktree made for a candidate, with what a test has left in it. What Git does not
/// remove stays.
fn remove_candidate_worktree(repo: &Path, wt: &Path) -> Result<(), M1Error> {
    let out = run_git(repo, &["worktree", "remove", "--force", &wt.display().to_string()], None)?;
    if out.success() && matches!(wt.try_exists(), Ok(false)) {
        return Ok(());
    }
    let why = format!("ERR_WORKTREE_CLEANUP_FAILED: {} was not removed: {}", wt.display(), out.stderr.trim());
    Err(M1Error::new(ErrorCode::Git, why))
}

/// `path` as it is spelled now if it is certain which directory that is, or as it is if there is
/// certainly nothing.
fn proven_or_missing(path: &Path) -> Result<PathBuf, M1Error> {
    let why = match canonical_path(path) {
        Ok(now) if is_respelled(&now, &now) => return Ok(now),
        Ok(_) => "it may be another directory now".to_owned(),
        // A link that leads nowhere is not nothing.
        Err(e) => match fs::symlink_metadata(path) {
            Err(there) if [e.kind(), there.kind()] == [ErrorKind::NotFound; 2] => {
                return Ok(path.to_path_buf());
            }
            _ => e.to_string(),
        },
    };
    Err(M1Error::new(
        ErrorCode::PolicyDenied,
        format!("ERR_WORKTREE_STAT_FAILED: cannot verify {}: {why}", path.display()),
    ))
}

/// That `wt` is a worktree of `repo` with `branch` checked out, at the commit `at`.
fn check_checkout(repo: &Path, wt: &Path, branch: &str, at: &str) -> Result<(), M1Error> {
    let (common, on, head) = (git_common_dir(wt)?, git_current_branch(wt)?, git_rev_parse_head(wt)?);
    if common == git_common_dir(repo)? && on.as_deref() == Some(branch) && head == at {
        return Ok(());
    }
    Err(M1Error::new(
        ErrorCode::VersionConflict,
        format!(
            "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree {} of {} is on branch {on:?} at {head}, expected {branch:?} at {at}",
            wt.display(),
            common.display()
        ),
    ))
}

/// Whether `wt` is where the worktree of this worker always is. A long name makes no difference
/// although it is spelled in another way than the short one of `root`.
fn is_worker_dir(wt: &Path, root: &Path, team_id: &str, worker_id: &str) -> bool {
    names_below(wt, root).is_some_and(|names| names == [team_id, worker_id])
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RefLookup {
    Exists(String),
    Missing,
}

/// Strictly distinguishes `RefLookup::Exists(sha)`, `RefLookup::Missing`, and Git execution error (#14, #15)!
/// Uses `%(refname)%09%(objectname)` with EXACT `found_ref == ref_name` matching so a prefix child
/// like `refs/heads/foo/bar` is NEVER mistaken for `refs/heads/foo`, and NEVER treats a non-zero
/// Git failure as "missing ref"!
fn git_lookup_ref_strict(dir: &Path, ref_name: &str) -> Result<RefLookup, M1Error> {
    let out = run_git(dir, &["for-each-ref", "--format=%(refname)%09%(objectname)", ref_name], None)?;
    if !out.success() {
        return Err(M1Error::new(
            ErrorCode::Git,
            format!("git for-each-ref {ref_name:?} failed: {}", out.stderr.trim()),
        ));
    }
    for line in out.stdout.lines() {
        if let Some((found_ref, sha)) = line.split_once('\t')
            && found_ref == ref_name
            && !sha.trim().is_empty()
        {
            return Ok(RefLookup::Exists(sha.trim().to_owned()));
        }
    }
    Ok(RefLookup::Missing)
}

/// Deterministic reflog proof tag written atomically inside `git update-ref --create-reflog -m` (#6).
pub fn publish_reflog_tag(publish_auth_id: &str, binding_digest: &str) -> String {
    format!("wovra-publish-auth:{publish_auth_id}:{binding_digest}")
}

/// Verifies that `<publish_ref>` carries an atomic reflog entry matching `(expected_sha, expected_tag)` (#6).
/// Returns `Ok(true)` ONLY when `git log -g -n 1` exits 0 and both commit SHA and reflog message
/// match our daemon's persisted `(publish_auth_id, binding_digest)` tag.
fn verify_publish_reflog_evidence(
    dir: &Path,
    publish_ref: &str,
    expected_sha: &str,
    expected_tag: &str,
) -> Result<bool, M1Error> {
    let out = run_git(dir, &["log", "-g", "-n", "1", "--format=%H%x00%gs", publish_ref], None)?;
    if !out.success() {
        return Err(M1Error::new(
            ErrorCode::Git,
            format!("git log -g {publish_ref:?} failed: {}", out.stderr.trim()),
        ));
    }
    let Some(line) = out.stdout.lines().next() else {
        return Ok(false);
    };
    let Some((sha, msg)) = line.split_once('\0') else {
        return Ok(false);
    };
    Ok(sha.trim() == expected_sha && msg.trim() == expected_tag)
}

fn git_is_ancestor(dir: &Path, ancestor: &str, descendant: &str) -> Result<bool, M1Error> {
    let out = run_git(dir, &["merge-base", "--is-ancestor", ancestor, descendant], None)?;
    Ok(out.success())
}

fn git_common_dir(dir: &Path) -> Result<PathBuf, M1Error> {
    let out = run_git(dir, &["rev-parse", "--git-common-dir"], None)?;
    if !out.success() {
        return Err(M1Error::new(
            ErrorCode::Git,
            format!("git rev-parse --git-common-dir failed: {}", out.stderr.trim()),
        ));
    }
    let raw = PathBuf::from(out.stdout.trim());
    let abs = if raw.is_absolute() { raw } else { dir.join(raw) };
    Ok(canonical_path(&abs).unwrap_or(abs))
}

fn git_rev_parse_head(dir: &Path) -> Result<String, M1Error> {
    let out = run_git(dir, &["rev-parse", "HEAD"], None)?;
    if !out.success() {
        return Err(M1Error::new(
            ErrorCode::Git,
            format!("git rev-parse HEAD failed: {}", out.stderr.trim()),
        ));
    }
    Ok(out.stdout.trim().to_owned())
}

fn git_rev_parse_tree(dir: &Path, commit: &str) -> Result<String, M1Error> {
    let spec = format!("{commit}^{{tree}}");
    let out = run_git(dir, &["rev-parse", "--verify", &spec], None)?;
    if !out.success() {
        return Err(M1Error::new(
            ErrorCode::Git,
            format!("git rev-parse {spec} failed: {}", out.stderr.trim()),
        ));
    }
    Ok(out.stdout.trim().to_owned())
}

fn git_rev_parse_branch(dir: &Path, branch: &str) -> Result<String, M1Error> {
    let ref_name = format!("refs/heads/{branch}");
    let out = run_git(dir, &["rev-parse", "--verify", &ref_name], None)?;
    if !out.success() {
        return Err(M1Error::new(
            ErrorCode::TargetBranchInvalid,
            format!("target branch {branch:?} does not exist: {}", out.stderr.trim()),
        ));
    }
    Ok(out.stdout.trim().to_owned())
}

fn git_current_branch(dir: &Path) -> Result<Option<String>, M1Error> {
    let out = run_git(dir, &["symbolic-ref", "--short", "-q", "HEAD"], None)?;
    if !out.success() {
        return Ok(None);
    }
    let name = out.stdout.trim();
    Ok((!name.is_empty()).then(|| name.to_owned()))
}

/// Finds the canonical path of any worktree currently holding `target_ref` (`refs/heads/<branch>`).
fn find_worktree_for_branch(repo_dir: &Path, target_ref: &str) -> Result<Option<PathBuf>, M1Error> {
    let out = run_git(repo_dir, &["worktree", "list", "--porcelain"], None)?;
    if !out.success() {
        return Err(M1Error::new(ErrorCode::Git, format!("git worktree list failed: {}", out.stderr.trim())));
    }
    let mut current_wt: Option<PathBuf> = None;
    for line in out.stdout.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            let path = PathBuf::from(p.trim());
            current_wt = Some(canonical_path(&path).unwrap_or(path));
        } else if let Some(b) = line.strip_prefix("branch ") {
            if b.trim() == target_ref {
                return Ok(current_wt);
            }
        } else if line.trim().is_empty() {
            current_wt = None;
        }
    }
    Ok(None)
}

// ------------------------------------------------------------------ Role & Misc Helpers

fn is_readonly_role(role: &str) -> bool {
    READONLY_ROLES.contains(&role)
}

/// Shared writer role whitelist enforced by both explicit plans and Lead `create_team_plan` (#7).
pub fn validate_writer_role(
    role: &str,
    role_bindings: &BTreeMap<String, RoleRuntimeBinding>,
) -> Result<(), M1Error> {
    if is_readonly_role(role) {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!(
                "ERR_ROLE_READONLY: reserved role {role:?} is strictly read-only and cannot implement features"
            ),
        ));
    }
    if !role_bindings.contains_key(role) {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_UNBOUND_ROLE: role {role:?} is not bound in role_bindings"),
        ));
    }
    Ok(())
}

pub fn validate_worker_workspace_mode(role: &str, mode: WorkspaceMode) -> Result<(), M1Error> {
    if is_readonly_role(role) && mode != WorkspaceMode::ReadOnlySnapshot {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!("ERR_ROLE_READONLY: role {role:?} MUST use ReadOnlySnapshot, never WriteSubset"),
        ));
    }
    if !is_readonly_role(role) && mode != WorkspaceMode::WriteSubset {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!("ERR_INVALID_WORKSPACE_MODE: writer role {role:?} MUST use WriteSubset"),
        ));
    }
    Ok(())
}

fn format_role_briefs_section(briefs: &[TeamWorkerMessage]) -> String {
    if briefs.is_empty() {
        return String::new();
    }
    let joined = briefs.iter().map(|m| scrub(&m.content)).collect::<Vec<_>>().join("\n");
    format!("\n\n[Lead Directives]\n{joined}\n")
}

fn format_worker_inputs_section(inputs: &[TeamWorkerMessage]) -> String {
    if inputs.is_empty() {
        return String::new();
    }
    let mut lead_lines = Vec::new();
    let mut steer_lines = Vec::new();
    for m in inputs {
        let line = format!("- {}", scrub(&m.content));
        if m.direction == "lead_to_worker" {
            lead_lines.push(line);
        } else {
            steer_lines.push(line);
        }
    }
    let mut out = String::new();
    if !lead_lines.is_empty() {
        out.push_str("\n\n[Lead Directives]\n");
        out.push_str(&lead_lines.join("\n"));
        out.push('\n');
    }
    if !steer_lines.is_empty() {
        out.push_str("\n\n[User Steer Guidance]\n");
        out.push_str(&steer_lines.join("\n"));
        out.push('\n');
    }
    out
}

fn lead_tool_name(call: &LeadToolCall) -> &'static str {
    match call {
        LeadToolCall::CreateTeamPlan { .. } => "create_team_plan",
        LeadToolCall::SpawnWorker { .. } => "spawn_worker",
        LeadToolCall::SendToWorker { .. } => "send_to_worker",
        LeadToolCall::ReadWorkerReport { .. } => "read_worker_report",
        LeadToolCall::ProposeIntegration { .. } => "propose_integration",
    }
}

/// Formats persisted Lead tool results (from `team_tool_calls` AND `team.pending_lead_tool_results`)
/// to feed into the next Lead model turn (#5, #8).
fn format_previous_tool_results(
    calls: &[crate::team_store::TeamToolCallRecord],
    pending_results: &[Value],
) -> String {
    if calls.is_empty() && pending_results.is_empty() {
        return String::new();
    }
    let mut items: Vec<Value> = calls
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "tool": c.tool_name,
                "status": c.status,
                "args": c.args_json,
                "result": c.result_json,
            })
        })
        .collect();
    if !pending_results.is_empty() {
        items.push(json!({ "latest_turn_results": pending_results }));
    }
    let rendered = serde_json::to_string_pretty(&items).unwrap_or_default();
    format!("\n\n[Previous Tool Call Results]\n{rendered}\n")
}

fn is_steer_cas_conflict(e: &M1Error) -> bool {
    e.code() == ErrorCode::VersionConflict && e.message().contains("ERR_STEER_ARRIVED_DURING_BIND")
}

/// The team was paused, stopped or put under another policy meanwhile.
fn is_team_superseded_error(e: &M1Error) -> bool {
    let codes = [
        "ERR_DISPATCH_SUPERSEDED",
        "ERR_TEAM_STATE_CONFLICT",
        "ERR_TEAM_STOPPING",
        "ERR_TEAM_TERMINAL",
        "ERR_POLICY_CHANGED",
    ];
    e.code() == ErrorCode::VersionConflict && codes.iter().any(|c| e.message().contains(c))
}

fn is_execution_stale_error(e: &M1Error) -> bool {
    e.code() == ErrorCode::VersionConflict && e.message().contains("ERR_EXECUTION_STALE")
}

/// Structured classification for recoverable mid-run authentication / quota failures (#10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverableAuthError {
    ProviderNotAuthenticated,
    SubscriptionTokenUnavailable,
    LoginExpiresSoon,
    QuotaExhausted,
    StrictCredentialMissing,
    AuthExpired,
    ApiKeyMissing,
}

impl RecoverableAuthError {
    pub fn code(self) -> &'static str {
        match self {
            Self::ProviderNotAuthenticated => "ERR_PROVIDER_NOT_AUTHENTICATED",
            Self::SubscriptionTokenUnavailable => "ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE",
            Self::LoginExpiresSoon => "ERR_LOGIN_EXPIRES_SOON",
            Self::QuotaExhausted => "ERR_QUOTA_EXHAUSTED",
            Self::StrictCredentialMissing => "ERR_STRICT_CREDENTIAL_MISSING",
            Self::AuthExpired => "ERR_AUTH_EXPIRED",
            Self::ApiKeyMissing => "ERR_API_KEY_MISSING",
        }
    }
}

pub fn classify_auth_error(msg: &str) -> Option<RecoverableAuthError> {
    if msg.contains("ERR_PROVIDER_NOT_AUTHENTICATED") {
        return Some(RecoverableAuthError::ProviderNotAuthenticated);
    }
    if msg.contains("ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE") {
        return Some(RecoverableAuthError::SubscriptionTokenUnavailable);
    }
    if msg.contains("ERR_LOGIN_EXPIRES_SOON") {
        return Some(RecoverableAuthError::LoginExpiresSoon);
    }
    if msg.contains("ERR_QUOTA_EXHAUSTED") {
        return Some(RecoverableAuthError::QuotaExhausted);
    }
    if msg.contains("ERR_STRICT_CREDENTIAL_MISSING") {
        return Some(RecoverableAuthError::StrictCredentialMissing);
    }
    if msg.contains("ERR_AUTH_EXPIRED") {
        return Some(RecoverableAuthError::AuthExpired);
    }
    if msg.contains("ERR_API_KEY_MISSING") {
        return Some(RecoverableAuthError::ApiKeyMissing);
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("insufficient_quota") || lower.contains("quota exhausted") {
        Some(RecoverableAuthError::QuotaExhausted)
    } else if lower.contains("invalid api key") {
        Some(RecoverableAuthError::ApiKeyMissing)
    } else if lower.contains("token expired") {
        Some(RecoverableAuthError::AuthExpired)
    } else if lower.contains("unauthorized")
        || lower.contains("authentication failed")
        || lower.contains("not logged in")
    {
        Some(RecoverableAuthError::ProviderNotAuthenticated)
    } else {
        None
    }
}

fn is_auth_or_quota_error(msg: &str) -> bool {
    classify_auth_error(msg).is_some()
}

fn harness_to_engine_kind(harness: &str) -> Result<AgentEngineKind, M1Error> {
    match harness {
        "codex" => Ok(AgentEngineKind::Codex),
        "claude" => Ok(AgentEngineKind::ClaudeCode),
        "antigravity" => Ok(AgentEngineKind::Antigravity),
        other => Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!("ERR_HARNESS_UNAVAILABLE: {other} cannot be used for team workers"),
        )),
    }
}

fn normalize_role_name(raw: &str) -> Result<String, M1Error> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 32
        || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(M1Error::new(ErrorCode::InvalidArgument, format!("invalid role name {raw:?}")));
    }
    Ok(name)
}

fn action_for_error(msg: &str, harness: &str) -> Option<String> {
    if msg.contains("ERR_PROVIDER_NOT_AUTHENTICATED") || msg.contains("ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE") {
        Some(format!("login_{harness}"))
    } else if msg.contains("ERR_QUOTA_EXHAUSTED") {
        Some(format!("topup_or_switch_{harness}"))
    } else if msg.contains("ERR_PROVIDER_NOT_INSTALLED") {
        Some(format!("install_{harness}"))
    } else if msg.contains("ERR_STRICT_UNSUPPORTED") {
        Some("choose_strict_harness".into())
    } else if msg.contains("ERR_STRICT_CREDENTIAL_MISSING") {
        Some("configure_api_key".into())
    } else {
        Some("refresh_catalog".into())
    }
}

fn clip_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let cut = s.floor_char_boundary(max_bytes);
    s[..cut].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_store::ModelAliasRecord;

    fn sample_aliases() -> Vec<ModelAliasRecord> {
        vec![
            ModelAliasRecord {
                alias: "neon".into(),
                harness: "antigravity".into(),
                model_id: "gemini-4-neon-high".into(),
                effort: Some("high".into()),
                description: String::new(),
                builtin: true,
                updated_at_ms: 0,
            },
            ModelAliasRecord {
                alias: "astra".into(),
                harness: "codex".into(),
                model_id: "gpt-6.3-astra".into(),
                effort: Some("high".into()),
                description: String::new(),
                builtin: true,
                updated_at_ms: 0,
            },
            ModelAliasRecord {
                alias: "opus".into(),
                harness: "claude".into(),
                model_id: "claude-opus-4-1".into(),
                effort: Some("high".into()),
                description: String::new(),
                builtin: true,
                updated_at_ms: 0,
            },
        ]
    }

    #[test]
    fn parses_aliases_explicit_harness_model_and_unresolved_slots() {
        let aliases = sample_aliases();
        let zh = "用 neon 实现 3 个 feature，每完成一个用 astra 审查";
        let r = parse_nl_roles_strict(zh, &aliases);
        assert_eq!(r.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert_eq!(r.bindings.get("reviewer").map(String::as_str), Some("astra"));
        assert!(r.unresolved.is_empty());

        // Explicit harness/model syntax (#8)
        let explicit =
            "Implement feature using antigravity/gemini-4-neon-high and review with codex/gpt-6.3-astra";
        let r_exp = parse_nl_roles_strict(explicit, &aliases);
        assert_eq!(
            r_exp.bindings.get("implementer").map(String::as_str),
            Some("antigravity/gemini-4-neon-high")
        );
        assert_eq!(r_exp.bindings.get("reviewer").map(String::as_str), Some("codex/gpt-6.3-astra"));

        // Unresolved reviewer model MUST be caught instead of silently skipped (#8)
        let bad = "用 neon 实现 feature，每完成一个用 mystery_model 审查";
        let r_bad = parse_nl_roles_strict(bad, &aliases);
        assert_eq!(r_bad.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_bad.bindings.contains_key("reviewer"));
        assert!(r_bad.review_requested);
        assert_eq!(r_bad.unresolved.len(), 1);
        assert_eq!(r_bad.unresolved[0].0, "reviewer");
        assert_eq!(r_bad.unresolved[0].1, "mystery_model");

        // Ambiguous role binding (two distinct models for reviewer) MUST be flagged instead of taking first (#7)
        let amb = "用 neon 实现 feature，用 astra 和 opus 审查";
        let r_amb = parse_nl_roles_strict(amb, &aliases);
        assert!(!r_amb.bindings.contains_key("reviewer"));
        assert!(
            r_amb
                .unresolved
                .iter()
                .any(|(r, _, reason)| r == "reviewer" && reason.contains("ERR_AMBIGUOUS_ROLE_BINDING"))
        );

        // #9: Coordinated model lists without repeated markers (Chinese & English) MUST catch unknown_model!
        let zh_coord = "用 neon 实现 feature，用 astra 和 unknown_model 共同审查";
        let r_zh_coord = parse_nl_roles_strict(zh_coord, &aliases);
        assert_eq!(r_zh_coord.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_zh_coord.bindings.contains_key("reviewer"));
        assert!(
            r_zh_coord.unresolved.iter().any(|(r, tok, reason)| {
                r == "reviewer"
                    && tok.contains("unknown_model")
                    && reason.contains("ERR_UNRESOLVED_ROLE_BINDING")
            }),
            "expected unknown_model unresolved on reviewer: {:?}",
            r_zh_coord.unresolved
        );

        let en_coord = "implement feature with neon, review with astra and unknown_model";
        let r_en_coord = parse_nl_roles_strict(en_coord, &aliases);
        assert_eq!(r_en_coord.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_en_coord.bindings.contains_key("reviewer"));
        assert!(
            r_en_coord.unresolved.iter().any(|(r, tok, reason)| {
                r == "reviewer"
                    && tok.contains("unknown_model")
                    && reason.contains("ERR_UNRESOLVED_ROLE_BINDING")
            }),
            "expected unknown_model unresolved on reviewer: {:?}",
            r_en_coord.unresolved
        );

        // Round-5 #8: Comma-separated 3-item model lists (English & Chinese) MUST capture ALL unknown models!
        let en_comma3 = "implement with neon, review with astra, unknown_model and other_model";
        let r_en3 = parse_nl_roles_strict(en_comma3, &aliases);
        assert_eq!(r_en3.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_en3.bindings.contains_key("reviewer"));
        assert!(
            r_en3.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("unknown_model")),
            "expected unknown_model under reviewer: {:?}",
            r_en3.unresolved
        );
        assert!(
            r_en3.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("other_model")),
            "expected other_model under reviewer: {:?}",
            r_en3.unresolved
        );

        let zh_comma3 = "用 neon 实现，用 astra，unknown_model 和 other_model 审查";
        let r_zh3 = parse_nl_roles_strict(zh_comma3, &aliases);
        assert_eq!(r_zh3.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_zh3.bindings.contains_key("reviewer"));
        assert!(
            r_zh3.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("unknown_model")),
            "expected unknown_model under reviewer (zh): {:?}",
            r_zh3.unresolved
        );
        assert!(
            r_zh3.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("other_model")),
            "expected other_model under reviewer (zh): {:?}",
            r_zh3.unresolved
        );

        // Round-6 #8: Oxford comma + conjunction (`astra, and unknown_model` and `astra, unknown_model, and other_model`)
        // MUST keep all trailing models inside the same role clause, while `, and review with astra` MUST split!
        let ox2 = "implement with neon, review with astra, and unknown_model";
        let r_ox2 = parse_nl_roles_strict(ox2, &aliases);
        assert_eq!(r_ox2.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_ox2.bindings.contains_key("reviewer"));
        assert!(
            r_ox2.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("unknown_model")),
            "expected unknown_model after Oxford comma: {:?}",
            r_ox2.unresolved
        );

        let ox3 = "implement with neon, review with astra, unknown_model, and other_model";
        let r_ox3 = parse_nl_roles_strict(ox3, &aliases);
        assert_eq!(r_ox3.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_ox3.bindings.contains_key("reviewer"));
        assert!(
            r_ox3.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("unknown_model")),
            "expected unknown_model in Oxford 3-item list: {:?}",
            r_ox3.unresolved
        );
        assert!(
            r_ox3.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("other_model")),
            "expected other_model in Oxford 3-item list: {:?}",
            r_ox3.unresolved
        );

        let role_split = "implement with neon, and review with astra";
        let r_split = parse_nl_roles_strict(role_split, &aliases);
        assert_eq!(r_split.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert_eq!(r_split.bindings.get("reviewer").map(String::as_str), Some("astra"));
        assert!(r_split.unresolved.is_empty(), "{:?}", r_split.unresolved);

        // Round-7 #5: Dotted unknown alias (`astra.next`) MUST NOT match prefix `astra`;
        // 1-char alphabetic unknown alias (`q`) MUST be caught; sentence-end `astra.` MUST still match!
        let dotted = "implement with neon, review with astra.next";
        let r_dot = parse_nl_roles_strict(dotted, &aliases);
        assert_eq!(r_dot.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(
            !r_dot.bindings.contains_key("reviewer"),
            "astra.next must NOT resolve as astra: {:?}",
            r_dot.bindings
        );
        assert!(
            r_dot.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("astra.next")),
            "expected astra.next in unresolved: {:?}",
            r_dot.unresolved
        );

        let dotted_mixed = "implement with neon, review with astra, and astra.next";
        let r_dot_mix = parse_nl_roles_strict(dotted_mixed, &aliases);
        assert!(!r_dot_mix.bindings.contains_key("reviewer"));
        assert!(
            r_dot_mix.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains("astra.next")),
            "expected astra.next after Oxford comma: {:?}",
            r_dot_mix.unresolved
        );

        let single_char = "implement with neon, review with astra and q";
        let r_q = parse_nl_roles_strict(single_char, &aliases);
        assert_eq!(r_q.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(
            !r_q.bindings.contains_key("reviewer"),
            "single-char unknown alias q must block reviewer: {:?}",
            r_q.bindings
        );
        assert!(
            r_q.unresolved.iter().any(|(r, tok, _)| r == "reviewer" && tok.contains('q')),
            "expected single-char unknown alias q in unresolved: {:?}",
            r_q.unresolved
        );

        let sentence_period = "implement with neon, review with astra.";
        let r_period = parse_nl_roles_strict(sentence_period, &aliases);
        assert_eq!(r_period.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert_eq!(r_period.bindings.get("reviewer").map(String::as_str), Some("astra"));
        assert!(
            r_period.unresolved.is_empty(),
            "sentence-ending period must still match astra: {:?}",
            r_period.unresolved
        );

        // Round-8 #4: Full alias-syntax tail tokens (`astra..next`, `review.v2`, `a`, `77`, `_1`)
        // MUST NEVER be swallowed or prefix-matched as `astra`/`review`!
        for bad_tail in ["astra..next", "review.v2", "a", "77", "_1"] {
            let input = format!("implement with neon, review with astra, and {bad_tail}");
            let r = parse_nl_roles_strict(&input, &aliases);
            assert_eq!(r.bindings.get("implementer").map(String::as_str), Some("neon"), "tail={bad_tail}");
            assert!(
                !r.bindings.contains_key("reviewer"),
                "tail={bad_tail}: reviewer MUST NOT silently resolve to astra: {:?}",
                r.bindings
            );
            assert!(
                r.unresolved.iter().any(|(role, tok, _)| role == "reviewer" && tok.contains(bad_tail)),
                "tail={bad_tail}: expected unresolved token under reviewer, got {:?}",
                r.unresolved
            );
        }

        // Round-9 #2:
        // 1. Registered trailing-dot alias `astra.` MUST stay distinct from `astra` before Chinese
        //    conjunctions (`用neon实现，用astra.和astra审查` -> ambiguous, NOT silently merged into `astra`)!
        let mut aliases_with_dot = aliases.clone();
        let mut astra_dot = aliases[1].clone();
        astra_dot.alias = "astra.".into();
        aliases_with_dot.push(astra_dot);
        let zh_dot_ambig = "用neon实现，用astra.和astra审查";
        let r_dot_ambig = parse_nl_roles_strict(zh_dot_ambig, &aliases_with_dot);
        assert_eq!(r_dot_ambig.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(
            !r_dot_ambig.bindings.contains_key("reviewer"),
            "registered `astra.` and `astra` MUST NOT merge into a single reviewer: {:?}",
            r_dot_ambig.bindings
        );
        assert!(
            r_dot_ambig.unresolved.iter().any(|(role, tok, reason)| {
                role == "reviewer" && tok.contains("astra.") && reason.contains("ERR_AMBIGUOUS_ROLE_BINDING")
            }),
            "expected ERR_AMBIGUOUS_ROLE_BINDING for astra. vs astra: {:?}",
            r_dot_ambig.unresolved
        );

        // 2. When `astra.` is NOT registered, a dot immediately before Chinese `和` is NOT a sentence
        //    boundary and MUST block as unresolved `astra.`!
        let r_dot_unreg = parse_nl_roles_strict(zh_dot_ambig, &aliases);
        assert!(!r_dot_unreg.bindings.contains_key("reviewer"));
        assert!(
            r_dot_unreg.unresolved.iter().any(|(role, tok, reason)| {
                role == "reviewer" && tok.contains("astra.") && reason.contains("ERR_UNRESOLVED_ROLE_BINDING")
            }),
            "unregistered `astra.` before Chinese `和` MUST block as unresolved: {:?}",
            r_dot_unreg.unresolved
        );

        // 3. `@`-prefixed unknown model in coordinated tail (`implement with neon, review with astra, and @missing`)
        //    MUST block as unresolved instead of silently choosing `astra`!
        let at_missing = "implement with neon, review with astra, and @missing";
        let r_at = parse_nl_roles_strict(at_missing, &aliases);
        assert_eq!(r_at.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(!r_at.bindings.contains_key("reviewer"), "@missing MUST block reviewer: {:?}", r_at.bindings);
        assert!(
            r_at.unresolved.iter().any(|(role, tok, _)| role == "reviewer" && tok.contains("@missing")),
            "expected @missing in unresolved: {:?}",
            r_at.unresolved
        );

        // Round-10 P1 #2: Preposition-less `@` mentions in role positions MUST NOT silently fall back!
        let zh_at_rev = "用neon实现，@astra和@missing审查";
        let r_at_rev = parse_nl_roles_strict(zh_at_rev, &aliases);
        assert_eq!(r_at_rev.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert!(
            !r_at_rev.bindings.contains_key("reviewer"),
            "@missing in `@astra和@missing审查` MUST block reviewer: {:?}",
            r_at_rev.bindings
        );
        assert!(
            r_at_rev.unresolved.iter().any(|(role, tok, _)| role == "reviewer" && tok.contains("@missing")),
            "expected reviewer @missing unresolved: {:?}",
            r_at_rev.unresolved
        );

        let zh_at_impl = "@missing实现，@astra审查";
        let r_at_impl = parse_nl_roles_strict(zh_at_impl, &aliases);
        assert_eq!(r_at_impl.bindings.get("reviewer").map(String::as_str), Some("astra"));
        assert!(
            !r_at_impl.bindings.contains_key("implementer"),
            "@missing in `@missing实现，@astra审查` MUST block implementer: {:?}",
            r_at_impl.bindings
        );
        assert!(
            r_at_impl
                .unresolved
                .iter()
                .any(|(role, tok, _)| role == "implementer" && tok.contains("@missing")),
            "expected implementer @missing unresolved: {:?}",
            r_at_impl.unresolved
        );

        // Ordinary file references & email addresses MUST NOT be misclassified as unresolved models!
        let with_files =
            "用neon实现 @src/lib.rs 和 @Cargo.toml 与 @README.md，联系 dev@example.com，用astra审查";
        let r_files = parse_nl_roles_strict(with_files, &aliases);
        assert_eq!(r_files.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert_eq!(r_files.bindings.get("reviewer").map(String::as_str), Some("astra"));
        assert!(
            r_files.unresolved.is_empty(),
            "file/email refs must not trigger unresolved: {:?}",
            r_files.unresolved
        );

        // Round-10 P2 #2: Explicit `harness/model` with sentence-final `.` vs real catalog dotted model!
        let exp_period =
            "Implement feature using antigravity/gemini-4-neon-high and review with codex/gpt-6.3-astra.";
        let r_exp_period = parse_nl_roles_strict(exp_period, &aliases);
        assert_eq!(
            r_exp_period.bindings.get("implementer").map(String::as_str),
            Some("antigravity/gemini-4-neon-high")
        );
        assert_eq!(
            r_exp_period.bindings.get("reviewer").map(String::as_str),
            Some("codex/gpt-6.3-astra"),
            "sentence-final period MUST be stripped from non-dotted explicit model"
        );
        assert!(r_exp_period.unresolved.is_empty());

        let mut dot_catalog = HashSet::new();
        dot_catalog.insert("codex/gpt-6.3-dot.".to_owned());
        let exp_real_dot =
            "Implement feature using antigravity/gemini-4-neon-high and review with codex/gpt-6.3-dot.";
        let r_exp_real_dot = parse_nl_roles_strict_with_catalog(exp_real_dot, &aliases, &dot_catalog);
        assert_eq!(
            r_exp_real_dot.bindings.get("reviewer").map(String::as_str),
            Some("codex/gpt-6.3-dot."),
            "real catalog dotted explicit model MUST be preserved verbatim"
        );

        // Round-11 P1 #2: Role-label-before `@missing` (space, `=`, `:`) MUST block implementer!
        for prompt in [
            "实现者 @missing，审查者 @astra",
            "指定实现模型 @missing，审查模型 @astra",
            "实现模型=@missing，审查模型=@astra",
            "implementer @missing, reviewer @astra",
            "implementer=@missing, reviewer=@astra",
        ] {
            let r = parse_nl_roles_strict(prompt, &aliases);
            assert_eq!(
                r.bindings.get("reviewer").map(String::as_str),
                Some("astra"),
                "prompt={prompt}: reviewer must resolve to astra: {:?}",
                r.bindings
            );
            assert!(
                !r.bindings.contains_key("implementer"),
                "prompt={prompt}: @missing MUST block implementer: {:?}",
                r.bindings
            );
            assert!(
                r.unresolved.iter().any(|(role, tok, _)| role == "implementer" && tok.contains("@missing")),
                "prompt={prompt}: expected unresolved implementer @missing: {:?}",
                r.unresolved
            );
        }

        // Round-11 P2 #3: An UNRELATED alias targeting `codex/gpt-6.3-astra.` MUST NOT fool explicit
        // `harness/model` sentence-period stripping (ONLY real `catalog.models` entries count)!
        let mut aliases_with_unused_dot_target = aliases.clone();
        let mut unused_dot = aliases[1].clone();
        unused_dot.alias = "unused".into();
        unused_dot.model_id = "gpt-6.3-astra.".into();
        aliases_with_unused_dot_target.push(unused_dot);
        let r_unused =
            parse_nl_roles_strict_with_catalog(exp_period, &aliases_with_unused_dot_target, &dot_catalog);
        assert_eq!(
            r_unused.bindings.get("reviewer").map(String::as_str),
            Some("codex/gpt-6.3-astra"),
            "unrelated alias target MUST NOT block stripping sentence period: {:?}",
            r_unused.bindings
        );
        assert!(r_unused.unresolved.is_empty());
    }

    #[test]
    fn role_lexicon_parameterized_labels_separators_known_and_unknown() {
        let aliases = sample_aliases();
        let impl_labels: Vec<&str> = ROLE_CUES
            .iter()
            .filter(|c| c.kind == RoleCueKind::Label && c.role == "implementer")
            .map(|c| c.text)
            .collect();
        let rev_labels: Vec<&str> = ROLE_CUES
            .iter()
            .filter(|c| c.kind == RoleCueKind::Label && c.role == "reviewer")
            .map(|c| c.text)
            .collect();
        assert!(!impl_labels.is_empty() && !rev_labels.is_empty());

        for sep in [" ", ":", "：", "=", "＝"] {
            for &il in &impl_labels {
                // Known implementer (`@astra`, NOT default neon) + known reviewer (`@neon`)
                let known_goal = format!("{il}{sep}@astra, reviewer{sep}@neon");
                let r_known = parse_nl_roles_strict(&known_goal, &aliases);
                assert_eq!(
                    r_known.bindings.get("implementer").map(String::as_str),
                    Some("astra"),
                    "goal={known_goal:?}: implementer must bind to astra, got {:?}",
                    r_known.bindings
                );
                assert_eq!(
                    r_known.bindings.get("reviewer").map(String::as_str),
                    Some("neon"),
                    "goal={known_goal:?}: reviewer must bind to neon, got {:?}",
                    r_known.bindings
                );
                assert!(r_known.review_requested, "goal={known_goal:?}");
                assert!(r_known.unresolved.is_empty(), "goal={known_goal:?}: {:?}", r_known.unresolved);

                // Unknown implementer (`@missing`) + known reviewer (`@astra`)
                let unk_goal = format!("{il}{sep}@missing，审查模型{sep}@astra");
                let r_unk = parse_nl_roles_strict(&unk_goal, &aliases);
                assert!(
                    !r_unk.bindings.contains_key("implementer"),
                    "goal={unk_goal:?}: unknown @missing MUST block implementer: {:?}",
                    r_unk.bindings
                );
                assert_eq!(
                    r_unk.bindings.get("reviewer").map(String::as_str),
                    Some("astra"),
                    "goal={unk_goal:?}"
                );
                assert!(
                    r_unk
                        .unresolved
                        .iter()
                        .any(|(role, tok, _)| role == "implementer" && tok.contains("@missing")),
                    "goal={unk_goal:?}: expected implementer @missing in {:?}",
                    r_unk.unresolved
                );
            }

            for &rl in &rev_labels {
                // Known implementer (`@neon`) + known reviewer (`@astra`)
                let known_goal = format!("implementer{sep}@neon, {rl}{sep}@astra");
                let r_known = parse_nl_roles_strict(&known_goal, &aliases);
                assert_eq!(
                    r_known.bindings.get("implementer").map(String::as_str),
                    Some("neon"),
                    "goal={known_goal:?}"
                );
                assert_eq!(
                    r_known.bindings.get("reviewer").map(String::as_str),
                    Some("astra"),
                    "goal={known_goal:?}: reviewer label {rl:?} must bind to astra, got {:?}",
                    r_known.bindings
                );
                assert!(
                    r_known.review_requested,
                    "goal={known_goal:?}: reviewer label {rl:?} MUST set review_requested=true!"
                );
                assert!(r_known.unresolved.is_empty(), "goal={known_goal:?}: {:?}", r_known.unresolved);

                // Known implementer (`@neon`) + unknown reviewer (`@missing`)
                let unk_goal = format!("impl{sep}@neon; {rl}{sep}@missing");
                let r_unk = parse_nl_roles_strict(&unk_goal, &aliases);
                assert_eq!(
                    r_unk.bindings.get("implementer").map(String::as_str),
                    Some("neon"),
                    "goal={unk_goal:?}"
                );
                assert!(
                    !r_unk.bindings.contains_key("reviewer"),
                    "goal={unk_goal:?}: unknown @missing MUST block reviewer: {:?}",
                    r_unk.bindings
                );
                assert!(r_unk.review_requested, "goal={unk_goal:?}");
                assert!(
                    r_unk
                        .unresolved
                        .iter()
                        .any(|(role, tok, _)| role == "reviewer" && tok.contains("@missing")),
                    "goal={unk_goal:?}: expected reviewer @missing in {:?}",
                    r_unk.unresolved
                );
            }
        }

        // Round-13 P1 #1 & #2: Sentence-final period on English role verbs + full symmetry across
        // bare, `@`-prefixed, dotted (`@missing.go`), and `as <Label>` role phrases!
        for (goal, exp_impl, exp_rev, exp_rev_req) in [
            ("implementer @neon; use @astra to review", Some("neon"), Some("astra"), true),
            ("implementer @neon; use @astra to review.", Some("neon"), Some("astra"), true),
            ("use @astra to implement", Some("astra"), None, false),
            ("use @astra to implement.", Some("astra"), None, false),
            ("use @astra as implementer, verifier @neon", Some("astra"), Some("neon"), true),
            ("use @astra as implementer, verifier @neon.", Some("astra"), Some("neon"), true),
            ("编码模型=astra，审查模型=neon", Some("astra"), Some("neon"), true),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert_eq!(r.bindings.get("implementer").map(String::as_str), exp_impl, "goal={goal:?}");
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), exp_rev, "goal={goal:?}");
            assert_eq!(r.review_requested, exp_rev_req, "goal={goal:?}");
            assert!(r.unresolved.is_empty(), "goal={goal:?}: {:?}", r.unresolved);
        }

        for (goal, blocked_role, expected_tok, exp_rev_req) in [
            ("implementer @neon; use @missing to review", "reviewer", "@missing", true),
            ("implementer @neon; use @missing to review.", "reviewer", "@missing", true),
            ("use @missing to implement", "implementer", "@missing", false),
            ("use @missing to implement.", "implementer", "@missing", false),
            ("编码模型=missing，审查模型=astra", "implementer", "missing", true),
            ("编码模型=@missing.go，审查模型=@astra", "implementer", "@missing.go", true),
            ("编码模型=missing.go，审查模型=astra", "implementer", "missing.go", true),
            ("use @missing as implementer, verifier @astra", "implementer", "@missing", true),
            ("use @missing as implementer, verifier @astra.", "implementer", "@missing", true),
            ("@missing as implementer, verifier @astra", "implementer", "@missing", true),
            ("use @missing.go as implementer, verifier @astra", "implementer", "@missing.go", true),
            ("use missing as implementer, verifier astra", "implementer", "missing", true),
            ("implementer @neon; use @missing to verify.", "reviewer", "@missing", true),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert!(
                !r.bindings.contains_key(blocked_role),
                "goal={goal:?}: {blocked_role} MUST be blocked, got {:?}",
                r.bindings
            );
            assert_eq!(r.review_requested, exp_rev_req, "goal={goal:?}");
            assert!(
                r.unresolved.iter().any(|(role, tok, _)| role == blocked_role && tok.contains(expected_tok)),
                "goal={goal:?}: expected ({blocked_role}, {expected_tok}) in {:?}",
                r.unresolved
            );
        }

        // Protection invariants still intact: `review.v2` is NOT matched as verb `review`, and
        // ordinary prose file references (`@src/lib.rs`, `@Cargo.toml`, `@main.go`) are NOT models!
        let r_prose_files =
            parse_nl_roles_strict("用neon实现 @src/lib.rs 和 @Cargo.toml 与 @main.go，用astra审查", &aliases);
        assert_eq!(r_prose_files.bindings.get("implementer").map(String::as_str), Some("neon"));
        assert_eq!(r_prose_files.bindings.get("reviewer").map(String::as_str), Some("astra"));
        assert!(r_prose_files.unresolved.is_empty(), "{:?}", r_prose_files.unresolved);

        // Round-14 P1 #1: Bare post-positioned `as <Role>` (`missing as implementer`, `missing.go as implementer`)
        // MUST be parsed symmetrically with known `astra as implementer`!
        let r_bare_as_known = parse_nl_roles_strict("astra as implementer, verifier neon", &aliases);
        assert_eq!(r_bare_as_known.bindings.get("implementer").map(String::as_str), Some("astra"));
        assert_eq!(r_bare_as_known.bindings.get("reviewer").map(String::as_str), Some("neon"));
        assert!(r_bare_as_known.unresolved.is_empty());

        for (goal, exp_tok) in [
            ("missing as implementer, verifier astra", "missing"),
            ("missing.go as implementer, verifier astra", "missing.go"),
            ("missing.go 作为实现者，审查者 astra", "missing.go"),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert!(
                !r.bindings.contains_key("implementer"),
                "Round-14 P1 #1 goal={goal:?}: implementer MUST be blocked: {:?}",
                r.bindings
            );
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), Some("astra"), "goal={goal:?}");
            assert!(
                r.unresolved.iter().any(|(role, tok, _)| role == "implementer" && tok.contains(exp_tok)),
                "Round-14 P1 #1 goal={goal:?}: expected (implementer, {exp_tok}) in {:?}",
                r.unresolved
            );
        }

        // Round-14 P1 #2: Explicit assignment RHS (`=`, `＝`, `<Label>:`) MUST NOT drop stop-words
        // or role-verb collisions (`code`, `build`) or empty RHS!
        for (goal, exp_tok) in [
            ("编码模型=code，审查模型=astra", "code"),
            ("编码模型=build，审查模型=astra", "build"),
            ("implementer: code, reviewer: astra", "code"),
            ("implementer=build, reviewer=astra", "build"),
            ("编码模型=，审查模型=astra", "<missing>"),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert!(
                !r.bindings.contains_key("implementer"),
                "Round-14 P1 #2 goal={goal:?}: implementer MUST be blocked: {:?}",
                r.bindings
            );
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), Some("astra"), "goal={goal:?}");
            assert!(
                r.unresolved.iter().any(|(role, tok, _)| role == "implementer" && tok.contains(exp_tok)),
                "Round-14 P1 #2 goal={goal:?}: expected (implementer, {exp_tok}) in {:?}",
                r.unresolved
            );
        }

        // Round-14 P2: Ordinary English `use <file/library>` without adjacent role phrase MUST NOT
        // be flagged as an unresolved model, while `use @missing.go as implementer` STILL blocks!
        for prose_goal in [
            "use @astra to implement a parser that can use @main.go as input",
            "use @astra to implement a parser that can use SQLite",
            "use @astra to implement a CLI that can use config.toml and use SQLite",
        ] {
            let r = parse_nl_roles_strict(prose_goal, &aliases);
            assert_eq!(
                r.bindings.get("implementer").map(String::as_str),
                Some("astra"),
                "Round-14 P2 prose={prose_goal:?}: {:?}",
                r.bindings
            );
            assert!(
                r.unresolved.is_empty(),
                "Round-14 P2 prose={prose_goal:?} MUST NOT report false unresolved: {:?}",
                r.unresolved
            );
        }
        let r_use_bad = parse_nl_roles_strict("use @missing.go as implementer, verifier @astra", &aliases);
        assert!(!r_use_bad.bindings.contains_key("implementer"));
        assert!(
            r_use_bad
                .unresolved
                .iter()
                .any(|(role, tok, _)| role == "implementer" && tok.contains("@missing.go")),
            "{:?}",
            r_use_bad.unresolved
        );

        // Round-15 P1 #1: `use <model> for implementation` works symmetrically for registered & unregistered,
        // single-role & dual-role!
        for (goal, exp_impl, exp_rev, exp_rev_req) in [
            ("use @astra for implementation, use @neon for review", Some("astra"), Some("neon"), true),
            ("use @astra for implementation", Some("astra"), None, false),
            ("use astra for implementation, use neon for review.", Some("astra"), Some("neon"), true),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert_eq!(r.bindings.get("implementer").map(String::as_str), exp_impl, "goal={goal:?}");
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), exp_rev, "goal={goal:?}");
            assert_eq!(r.review_requested, exp_rev_req, "goal={goal:?}");
            assert!(r.unresolved.is_empty(), "goal={goal:?}: {:?}", r.unresolved);
        }
        let r_for_unk =
            parse_nl_roles_strict("use @missing for implementation, use @astra for review", &aliases);
        assert!(!r_for_unk.bindings.contains_key("implementer"));
        assert_eq!(r_for_unk.bindings.get("reviewer").map(String::as_str), Some("astra"));
        assert!(r_for_unk.unresolved.iter().any(|(r, t, _)| r == "implementer" && t.contains("@missing")));

        // Round-15 P1 #2: `build as implementer` & `use build as implementer` work identically BEFORE
        // and AFTER registering `build`!
        for goal in [
            "build as implementer, verifier astra",
            "use build as implementer, verifier astra",
            "@build as implementer, verifier astra",
            "use @build as implementer, verifier astra",
        ] {
            let r_unreg = parse_nl_roles_strict(goal, &aliases);
            assert!(
                !r_unreg.bindings.contains_key("implementer"),
                "unreg goal={goal:?}: {:?}",
                r_unreg.bindings
            );
            assert_eq!(r_unreg.bindings.get("reviewer").map(String::as_str), Some("astra"), "goal={goal:?}");
            assert!(
                r_unreg.unresolved.iter().any(|(r, t, _)| r == "implementer" && t.contains("build")),
                "unreg goal={goal:?}: {:?}",
                r_unreg.unresolved
            );
        }
        let mut aliases_with_build = aliases.clone();
        let mut build_alias = aliases[1].clone();
        build_alias.alias = "build".into();
        aliases_with_build.push(build_alias);
        for goal in [
            "build as implementer, verifier neon",
            "use build as implementer, verifier neon",
            "@build as implementer, verifier neon",
            "use @build as implementer, verifier neon",
        ] {
            let r_reg = parse_nl_roles_strict(goal, &aliases_with_build);
            assert_eq!(
                r_reg.bindings.get("implementer").map(String::as_str),
                Some("build"),
                "reg goal={goal:?}"
            );
            assert_eq!(r_reg.bindings.get("reviewer").map(String::as_str), Some("neon"), "reg goal={goal:?}");
            assert!(r_reg.unresolved.is_empty(), "reg goal={goal:?}: {:?}", r_reg.unresolved);
        }

        // Round-15 P2: Even when `sqlite` and `main.go` ARE registered aliases pointing to Astra,
        // ordinary prose `use SQLite` / `use @main.go as input` MUST NEVER hijack or trigger ambiguity!
        let mut aliases_with_prose = aliases.clone();
        let mut sqlite_alias = aliases[1].clone();
        sqlite_alias.alias = "sqlite".into();
        let mut maingo_alias = aliases[1].clone();
        maingo_alias.alias = "main.go".into();
        aliases_with_prose.push(sqlite_alias);
        aliases_with_prose.push(maingo_alias);

        for (goal, exp_impl) in [
            ("use @neon to implement a parser that can use SQLite", Some("neon")),
            ("use @neon to implement a parser that can use @main.go as input", Some("neon")),
            ("use @neon to implement a parser that can use @main.go as input to build AST", Some("neon")),
            ("implement a parser that can use SQLite", None),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases_with_prose);
            assert_eq!(
                r.bindings.get("implementer").map(String::as_str),
                exp_impl,
                "R15 P2 prose goal={goal:?}: {:?}",
                r.bindings
            );
            assert!(
                r.unresolved.is_empty(),
                "R15 P2 prose goal={goal:?} MUST NOT trigger ambiguity/unresolved: {:?}",
                r.unresolved
            );
        }

        // Round-16 P1 & P2: Subject-position agents with English auxiliaries/adverbs or Chinese
        // modifiers (`@astra will implement`, `@astra独立实现`, `Neon 实现 + Astra 逐项审查`)!
        for (goal, exp_impl, exp_rev, exp_rev_req) in [
            ("@astra will implement the feature; verifier @neon", Some("astra"), Some("neon"), true),
            ("@astra独立实现，@neon审查", Some("astra"), Some("neon"), true),
            ("Neon 实现 + Astra 逐项审查", Some("neon"), Some("astra"), true),
            ("@astra should independently review; impl @neon", Some("neon"), Some("astra"), true),
            ("@astra handles the feature; verifier @neon", Some("astra"), Some("neon"), true),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert_eq!(r.bindings.get("implementer").map(String::as_str), exp_impl, "R16 goal={goal:?}");
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), exp_rev, "R16 goal={goal:?}");
            assert_eq!(r.review_requested, exp_rev_req, "R16 goal={goal:?}");
            assert!(r.unresolved.is_empty(), "R16 goal={goal:?}: {:?}", r.unresolved);
        }
        for goal in [
            "@missing will implement the feature; verifier @neon",
            "@missing独立实现，@neon审查",
            "@missing handles the feature; verifier @neon",
            "@missing handles the feature and @neon reviews",
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert!(
                !r.bindings.contains_key("implementer"),
                "R16 unknown goal={goal:?} MUST block implementer: {:?}",
                r.bindings
            );
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), Some("neon"), "goal={goal:?}");
            assert!(
                r.unresolved.iter().any(|(role, tok, _)| role == "implementer" && tok.contains("@missing")),
                "R16 unknown goal={goal:?}: {:?}",
                r.unresolved
            );
        }

        // Round-17 P1: `use <X> to <adverb> <verb>`, mixed-language `use <X> 实现/独立实现`,
        // `use <X> for <adj> <Role>`, and symmetric bare vs `@` + registered vs unregistered!
        for (goal, exp_impl, exp_rev) in [
            (
                "use @astra to independently implement the feature; verifier @neon",
                Some("astra"),
                Some("neon"),
            ),
            ("use astra to independently implement the feature; verifier @neon", Some("astra"), Some("neon")),
            ("use @astra 实现，@neon审查", Some("astra"), Some("neon")),
            ("use astra 实现，@neon审查", Some("astra"), Some("neon")),
            ("use @astra 独立实现，@neon 逐项审查", Some("astra"), Some("neon")),
            ("use astra for independent implementation; verifier @neon", Some("astra"), Some("neon")),
            ("use @astra to handle the feature; verifier @neon", Some("astra"), Some("neon")),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert_eq!(
                r.bindings.get("implementer").map(String::as_str),
                exp_impl,
                "R17 known goal={goal:?}"
            );
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), exp_rev, "R17 known goal={goal:?}");
            assert!(r.unresolved.is_empty(), "R17 known goal={goal:?}: {:?}", r.unresolved);
        }
        for (goal, expected_tok) in [
            ("use @missing to independently implement the feature; verifier @neon", "@missing"),
            ("use missing to independently implement the feature; verifier @neon", "missing"),
            ("use @missing 实现，@neon审查", "@missing"),
            ("use missing 实现，@neon审查", "missing"),
            ("use @missing 独立实现，@neon 逐项审查", "@missing"),
            ("use @missing for independent implementation; verifier @neon", "@missing"),
            ("use @missing to handle the feature; verifier @neon", "@missing"),
            ("use build to independently implement the feature; verifier @neon", "build"),
            ("use @build 实现，@neon审查", "@build"),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases);
            assert!(
                !r.bindings.contains_key("implementer"),
                "R17 unknown goal={goal:?} MUST block implementer: {:?}",
                r.bindings
            );
            assert_eq!(r.bindings.get("reviewer").map(String::as_str), Some("neon"), "R17 goal={goal:?}");
            assert!(
                r.unresolved.iter().any(|(role, tok, _)| role == "implementer" && tok == expected_tok),
                "R17 unknown goal={goal:?} expected ({expected_tok}): {:?}",
                r.unresolved
            );
        }
        for goal in [
            "use build to independently implement the feature; verifier @neon",
            "use @build to independently implement the feature; verifier @neon",
            "use build 实现，@neon审查",
            "use @build 实现，@neon审查",
        ] {
            let r_reg = parse_nl_roles_strict(goal, &aliases_with_build);
            assert_eq!(
                r_reg.bindings.get("implementer").map(String::as_str),
                Some("build"),
                "R17 reg goal={goal:?}"
            );
            assert_eq!(
                r_reg.bindings.get("reviewer").map(String::as_str),
                Some("neon"),
                "R17 reg goal={goal:?}"
            );
            assert!(r_reg.unresolved.is_empty(), "R17 reg goal={goal:?}: {:?}", r_reg.unresolved);
        }
        for (goal, exp_impl) in [
            ("use @neon to implement a parser that can use SQLite", Some("neon")),
            ("use @neon to implement a parser that can use @main.go as input", Some("neon")),
            ("use @neon to implement a parser that can use @main.go as input to build AST", Some("neon")),
            ("implement a parser that can use SQLite", None),
            ("implement a parser that can use SQLite to store data", None),
            ("use @neon to implement a parser that can use @main.go to store data", Some("neon")),
        ] {
            let r = parse_nl_roles_strict(goal, &aliases_with_prose);
            assert_eq!(
                r.bindings.get("implementer").map(String::as_str),
                exp_impl,
                "R17 prose goal={goal:?}: {:?}",
                r.bindings
            );
            assert!(r.unresolved.is_empty(), "R17 prose goal={goal:?} MUST stay clean: {:?}", r.unresolved);
        }
    }

    #[test]
    fn git_lookup_ref_strict_matches_exact_refname_ignoring_prefix_children() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(run_git(dir, &["init", "-b", "main"], None).unwrap().success());
        fs::write(dir.join("a.txt"), "hello\n").unwrap();
        assert!(run_git(dir, &["add", "a.txt"], None).unwrap().success());
        assert!(run_git(dir, &["commit", "-m", "init"], None).unwrap().success());
        let head = git_rev_parse_head(dir).unwrap();
        // Create `refs/heads/foo/bar` WITHOUT creating `refs/heads/foo`!
        assert!(run_git(dir, &["branch", "foo/bar", &head], None).unwrap().success());
        assert_eq!(git_lookup_ref_strict(dir, "refs/heads/foo").unwrap(), RefLookup::Missing);
        assert_eq!(git_lookup_ref_strict(dir, "refs/heads/foo/bar").unwrap(), RefLookup::Exists(head));
    }

    #[test]
    fn only_what_is_certainly_not_there_is_taken_for_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = canonical_path(tmp.path()).unwrap();
        assert_eq!(proven_or_missing(&dir.join("..").join(dir.file_name().unwrap())).unwrap(), dir);
        assert_eq!(proven_or_missing(&dir.join("team/worker")).unwrap(), dir.join("team/worker"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::write(dir.join("file"), "").unwrap();
            symlink("nowhere", dir.join("dangling")).unwrap();
            symlink("loop", dir.join("loop")).unwrap();
            for unclear in ["file/worker", "dangling", "loop", "loop/worker"] {
                let e = proven_or_missing(&dir.join(unclear)).unwrap_err();
                assert!(e.message().contains("ERR_WORKTREE_STAT_FAILED"), "{unclear}: {e}");
            }
        }
    }

    #[test]
    fn the_worktree_of_a_worker_is_found_whatever_prefix_it_has_to_keep() {
        let root = format!(r"C:\{}", "r".repeat(230));
        for root in [root.clone(), format!(r"\\?\{root}")] {
            let is = |wt: String| is_worker_dir(Path::new(&wt), Path::new(&root), "team-1", "wrk-1");
            let plain = root.trim_start_matches(r"\\?\");
            assert!(is(format!(r"\\?\{plain}\team-1\wrk-1")) && is(format!(r"{plain}\team-1\wrk-1")));
            for other in [r"team-1\wrk-1\sub", r"team-1", r"team-2\wrk-1", r"team-1\wrk-2", r"team-1\wrk-1."]
            {
                assert!(!is(format!(r"\\?\{plain}\{other}")), "{other}");
            }
            assert!(!is(format!(r"\\?\{plain}x\team-1\wrk-1")));
        }
    }

    #[test]
    fn strict_review_json_rejects_missing_findings_multi_json_and_outer_contradiction() {
        // P1 override works
        let sneaky = r#"{"verdict":"PASS","summary":"looks good","findings":[{"severity":"P1","file":"a.rs","line":10,"issue":"null deref","suggestion":"check None"}]}"#;
        let r = parse_review_report(sneaky).unwrap();
        assert_eq!(r.verdict, ReviewVerdict::ChangesRequested);
        assert!(r.verdict_overridden);

        // P2-only PASS allowed
        let p2_only = "```json\n{\"verdict\":\"PASS\",\"summary\":\"solid work\",\"findings\":[{\"severity\":\"P2\",\"file\":\"a.rs\",\"line\":4,\"issue\":\"minor style\",\"suggestion\":\"rename var\"}]}\n```";
        let r2 = parse_review_report(p2_only).unwrap();
        assert_eq!(r2.verdict, ReviewVerdict::Pass);
        assert!(!r2.verdict_overridden);

        // #10: Missing `findings` MUST be rejected (no silent default empty array!)
        assert!(parse_review_report(r#"{"verdict":"PASS","summary":"forgot findings"}"#).is_err());

        // #10: Multiple JSON objects MUST be rejected
        let multi = r#"{"verdict":"CHANGES_REQUESTED","summary":"a","findings":[]} {"verdict":"PASS","summary":"b","findings":[]}"#;
        assert!(parse_review_report(multi).is_err());

        // #9: ANY non-whitespace text outside code fence (English, Chinese contradiction, or prose) MUST be rejected!
        let outer_contradiction = "CHANGES_REQUESTED! Found issues.\n```json\n{\"verdict\":\"PASS\",\"summary\":\"ok\",\"findings\":[]}\n```";
        assert!(parse_review_report(outer_contradiction).is_err());
        let zh_contradiction = "不能通过，存在严重安全缺陷！\n```json\n{\"verdict\":\"PASS\",\"summary\":\"ok\",\"findings\":[]}\n```";
        assert!(parse_review_report(zh_contradiction).is_err());
        let trailing_prose =
            "```json\n{\"verdict\":\"PASS\",\"summary\":\"ok\",\"findings\":[]}\n```\n但是实际上不要合入";
        assert!(parse_review_report(trailing_prose).is_err());

        // #10: Trailing malformed garbage after raw JSON MUST be rejected
        let trailing = r#"{"verdict":"PASS","summary":"ok","findings":[]} trailing garbage"#;
        assert!(parse_review_report(trailing).is_err());
    }

    #[test]
    fn writer_role_whitelist_blocks_reserved_readonly_roles() {
        let neon = RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let bindings = BTreeMap::from([
            ("lead".into(), neon.clone()),
            ("reviewer".into(), neon.clone()),
            ("implementer".into(), neon),
        ]);
        assert!(validate_writer_role("implementer", &bindings).is_ok());
        assert!(validate_writer_role("lead", &bindings).unwrap_err().message().contains("ERR_ROLE_READONLY"));
        assert!(
            validate_writer_role("reviewer", &bindings).unwrap_err().message().contains("ERR_ROLE_READONLY")
        );
        assert!(
            validate_writer_role("unknown", &bindings).unwrap_err().message().contains("ERR_UNBOUND_ROLE")
        );
        assert!(validate_worker_workspace_mode("reviewer", WorkspaceMode::WriteSubset).is_err());
        assert!(validate_worker_workspace_mode("lead", WorkspaceMode::WriteSubset).is_err());
        assert!(validate_worker_workspace_mode("implementer", WorkspaceMode::ReadOnlySnapshot).is_err());
    }
}
