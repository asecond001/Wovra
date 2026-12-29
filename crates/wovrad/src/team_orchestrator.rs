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
        CollaborationTemplate, DEFAULT_MAX_REVIEW_ROUNDS, FeatureAdvance, FeatureCommitRef,
        HARD_MAX_REVIEW_ROUNDS, IntegrationProposal, MissingProviderDetail, NewExecutionInput,
        NewTeamFeatureInput, NewTeamRunInput, NewTeamWorkerInput, PendingTeamMerge, ReviewFinding,
        ReviewReport, ReviewVerdict, RoleRuntimeBinding, SCRUB_KEEP_KEYS, SaveTemplateInput,
        TeamExecutionRecord, TeamFeature, TeamFeatureStatus, TeamRun, TeamRunStatus, TeamStore, TeamWorker,
        TeamWorkerMessage, TeamWorkerStatus, WorkspaceMode, WorktreeOwnershipUpdate, validate_loop_policy,
    },
    v2_store::{
        ApprovalRecord, ApprovalRequest, DEFAULT_TASK_BUDGET_USD, MAX_TASK_BUDGET_USD, NewSessionInput,
        ProjectRecord, V2Store, allowed_paths, inspect_git_snapshot,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Write,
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
    util::{ensure_private_dir, sha256_hex},
};

const NODE: &str = "worker-1";
const POLL_INTERVAL: Duration = Duration::from_millis(60);
const READONLY_SENTINEL: &str = ".wovra-readonly-sentinel";
const MAX_DIFF_IN_PROMPT: usize = 32 * 1024;
const READONLY_ROLES: &[&str] = &["lead", "reviewer"];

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
    pub features: Vec<ParsedFeatureSpec>,
    pub preflight_ok: bool,
    pub requires_approval: bool,
    pub missing_providers: Vec<MissingProviderDetail>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UserDecisionKind {
    ContinueOneRound,
    AcceptCandidate,
    SelectCandidate,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum LeadToolCall {
    CreateTeamPlan {
        features: Vec<ParsedFeatureSpec>,
        #[serde(default)]
        role_bindings: BTreeMap<String, RoleRuntimeBinding>,
        #[serde(default = "default_loop_policy")]
        loop_policy: String,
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
    closing: AtomicBool,
    running_teams: Mutex<HashSet<String>>,
    ended: Condvar,
    repo_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Optional deterministic stage hook for tests (`before_git_cas`, `after_git_cas`,
    /// `after_bundle_landed`, `after_model_completed`).
    stage_hook: Mutex<Option<StageHook>>,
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
            worktree_root: p.worktree_root,
            closing: AtomicBool::new(false),
            running_teams: Mutex::default(),
            ended: Condvar::new(),
            repo_locks: Mutex::default(),
            stage_hook: Mutex::default(),
        }
    }

    /// Test-only hook invoked at key persistence/Git boundaries so tests can deterministically
    /// inject faults, crashes, or concurrent drift.
    pub fn set_stage_hook_for_test(&self, hook: Option<StageHook>) {
        *self.stage_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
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
        let mut set = self.running_teams.lock().unwrap_or_else(|e| e.into_inner());
        while !set.is_empty() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            set = self.ended.wait_timeout(set, left).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Startup recovery: reconciles pending merges (ADR-002 §1.6), reconciles `awaiting_approval`
    /// teams whose approval was already decided before crash, and resumes active teams.
    pub fn resume(self: &Arc<Self>) -> Result<(), M1Error> {
        for team in self.team_store.resumable_teams()? {
            // 1. Reconcile any interrupted atomic CAS merge intent first (#13).
            if team.pending_merge.is_some() {
                if let Err(e) = self.reconcile_pending_merge(&team) {
                    eprintln!("wovrad: pending team merge reconciliation failed for {}: {e}", team.team_id);
                }
                continue;
            }

            // 2. Reconcile `awaiting_approval` against live V2Store approvals (#3).
            if team.status == TeamRunStatus::AwaitingApproval {
                if let Err(e) = self.reconcile_awaiting_approval(&team) {
                    eprintln!("wovrad: approval reconciliation failed for {}: {e}", team.team_id);
                }
                continue;
            }

            // 3. Resume active planning/running teams.
            if team.status.is_active() {
                self.spawn_driver(&team.team_id);
            }
        }
        Ok(())
    }

    fn reconcile_pending_merge(&self, team: &TeamRun) -> Result<(), M1Error> {
        let Some(intent) = team.pending_merge.as_ref() else {
            return Ok(());
        };
        let project = self.open_project(&team.project_id)?;
        let repo_dir = PathBuf::from(&project.repo_path);
        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        let actual = git_rev_parse_branch(&repo_dir, &intent.target_branch)?;
        if actual == intent.candidate_sha {
            // Git atomic CAS already succeeded before the crash; sync clean main tree & finalize SQLite!
            if git_current_branch(&repo_dir)?.as_deref() == Some(intent.target_branch.as_str()) {
                let status = run_git(&repo_dir, &["status", "--porcelain"], None)?;
                if status.stdout.trim().is_empty() {
                    let _ = run_git(
                        &repo_dir,
                        &["read-tree", "-u", "-m", &intent.expected_target_sha, &intent.candidate_sha],
                        None,
                    );
                }
            }
            if let Some(mut prop) = team.integration_proposal.clone() {
                prop.approved_at_ms = Some(prop.approved_at_ms.unwrap_or_else(now_wall_ms));
                prop.merged_sha = Some(actual);
                let completed = self.team_store.finalize_pending_merge(&team.team_id, &prop)?;
                self.cleanup_team_worktrees(&repo_dir, &team.team_id, Some(&prop.candidate_branch));
                self.emit_team_updated(&completed, "completed_reconciled");
            }
        } else if actual == intent.expected_target_sha {
            let cleared = self.team_store.clear_pending_merge(&team.team_id, None)?;
            self.emit_team_updated(&cleared, "pending_merge_cleared");
        } else {
            let cleared = self.team_store.clear_pending_merge(
                &team.team_id,
                Some(&format!(
                    "ERR_TARGET_BRANCH_DRIFT: branch {:?} moved from {} to {} during crash recovery",
                    intent.target_branch, intent.expected_target_sha, actual
                )),
            )?;
            self.emit_team_updated(&cleared, "pending_merge_drift");
        }
        Ok(())
    }

    fn reconcile_awaiting_approval(self: &Arc<Self>, team: &TeamRun) -> Result<(), M1Error> {
        let project = self.open_project(&team.project_id)?;
        if project.policy_version != team.policy_version {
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
            return Ok(());
        }

        let open = self.team_store.list_open_executions(&team.team_id)?;
        let Some(exec) = open.into_iter().find(|e| e.approval_id.is_some()) else {
            return Ok(());
        };
        let Some(approval) = self.v2_store.approval_of_graph(&exec.graph_id)? else {
            return Ok(());
        };
        match approval.state.as_str() {
            "approved" | "used" => {
                if approval.state == "approved" {
                    let owner = GraphOwner {
                        project_id: project.project_id.clone(),
                        policy_version: project.policy_version,
                    };
                    let _ = self.m1.set_graph_owner(&exec.graph_id, &owner);
                    let _ = self.m1.start_graph(&exec.graph_id);
                }
                let _ = self.team_store.mark_execution_running(&exec.execution_id);
                let resume_status =
                    if exec.phase == "planning" { TeamRunStatus::Planning } else { TeamRunStatus::Running };
                if let Ok(updated) = self.team_store.set_team_approval_cas(
                    &team.team_id,
                    Some(team.version),
                    &[TeamRunStatus::AwaitingApproval],
                    resume_status,
                    None,
                ) {
                    self.emit_team_updated(&updated, "approval_reconciled");
                    self.spawn_driver(&team.team_id);
                }
            }
            "rejected" => {
                let _ = self.cancel_team(&team.team_id, Some("ERR_APPROVAL_REJECTED: approval rejected"));
            }
            "invalidated" => {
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
            }
            _ => {}
        }
        Ok(())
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
        //    plus detect unresolved model slots so review/roles are NEVER silently dropped (#8).
        let aliases = self.v2_store.list_aliases()?;
        let nl_parsed = parse_nl_roles_strict(goal, &aliases);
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

        // 4. Collect unresolved NL slots ONLY if not explicitly satisfied by template/explicit bindings.
        let mut missing_providers = Vec::new();
        for (role, token) in nl_parsed.unresolved {
            if input.role_bindings.as_ref().is_some_and(|m| m.contains_key(&role)) {
                continue;
            }
            missing_providers.push(MissingProviderDetail {
                role: role.clone(),
                alias: Some(token.clone()),
                harness: "unknown".into(),
                model: token.clone(),
                effort: None,
                reason: format!(
                    "ERR_UNRESOLVED_ROLE_BINDING: could not resolve model/alias {token:?} for role {role:?}"
                ),
                required_action: Some("configure_alias".into()),
            });
        }
        if nl_parsed.review_requested
            && !raw_bindings.contains_key("reviewer")
            && !missing_providers.iter().any(|m| m.role == "reviewer")
        {
            missing_providers.push(MissingProviderDetail {
                role: "reviewer".into(),
                alias: None,
                harness: "unknown".into(),
                model: String::new(),
                effort: None,
                reason:
                    "ERR_UNRESOLVED_REVIEWER: goal requested review but no reviewer model could be resolved"
                        .into(),
                required_action: Some("specify_reviewer".into()),
            });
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
                    validate_writer_role(&role, &role_bindings)?;
                    out.push(ParsedFeatureSpec {
                        feature_id: fid,
                        title: title.to_owned(),
                        description: f
                            .description
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(title)
                            .to_owned(),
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
                            title: format!("Frontend: {}", clip_str(goal, 60)),
                            description: goal.to_owned(),
                            role: "frontend".into(),
                        },
                        ParsedFeatureSpec {
                            feature_id: "feature-backend".into(),
                            title: format!("Backend: {}", clip_str(goal, 60)),
                            description: goal.to_owned(),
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
                            title: format!("Candidate A: {}", clip_str(goal, 60)),
                            description: goal.to_owned(),
                            role: "candidate_a".into(),
                        },
                        ParsedFeatureSpec {
                            feature_id: "candidate-b".into(),
                            title: format!("Candidate B: {}", clip_str(goal, 60)),
                            description: goal.to_owned(),
                            role: "candidate_b".into(),
                        },
                    ]
                } else {
                    parse_nl_features(goal, &default_impl_role)
                }
            }
        };

        let repo_path = Path::new(&project.repo_path);
        let snap = inspect_git_snapshot(repo_path);
        if !snap.is_git_repo {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("project {:?} is not a Git repository", project.repo_path),
            ));
        }
        let project_combo = self.m1.project_combo_test_cmd(repo_path)?;
        let combo_test_cmd = input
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
            goal: goal.to_owned(),
            template_id: template.map(|t| t.template_id),
            target_branch,
            loop_policy,
            combo_test_cmd,
            max_review_rounds: effective_rounds,
            budget_cap_usd,
            role_bindings,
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
        // specifically for this project instead of hardcoding `"main"` (#16).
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
                    let created_sess = self.v2_store.create_session(NewSessionInput {
                        session_id: None,
                        project_id: project.project_id.clone(),
                        title: Some(format!("Team: {}", clip_str(input.goal.trim(), 48))),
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
                combo_test_cmd: parsed.combo_test_cmd,
                role_bindings: parsed.role_bindings,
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
            combo_test_cmd: parsed.combo_test_cmd,
            role_bindings: parsed.role_bindings.clone(),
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

    /// Re-runs strict preflight (including live provider + quota refresh) for a team suspended in
    /// `awaiting_auth` or `paused`, preserving all original bindings and completed progress (#9).
    pub fn resume_team(self: &Arc<Self>, team_id: &str) -> Result<Value, M1Error> {
        let team = self.team_store.get_team(team_id)?;
        if !matches!(team.status, TeamRunStatus::AwaitingAuth | TeamRunStatus::Paused) {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("team {team_id:?} is in status {:?}, not awaiting_auth or paused", team.status),
            ));
        }
        let project = self.open_project(&team.project_id)?;

        // Refresh provider auth + quota live so restored login/quota is seen immediately.
        let _ = self.providers.probe_all(true);

        let mut missing = Vec::new();
        for (role, rb) in &team.role_bindings {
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
                "ERR_PREFLIGHT_FAILED: required providers/quotas are still unavailable",
            )?;
            self.emit_team_updated(&suspended, "awaiting_auth");
            return Ok(json!({
                "team": suspended,
                "preflight_ok": false,
                "missing_providers": missing,
            }));
        }

        // Unpause any paused workers (keeping discarded/completed intact).
        let workers = self.team_store.list_workers(team_id)?;
        let has_lead = workers.iter().any(|w| w.role == "lead");
        let planning_done = self
            .team_store
            .list_tool_calls(team_id)?
            .iter()
            .any(|tc| tc.tool_name == "create_team_plan" && tc.status == "completed");
        for w in workers {
            if w.status == TeamWorkerStatus::Paused {
                let resumed_w = self.team_store.update_worker(
                    &w.worker_id,
                    TeamWorkerStatus::Waiting,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )?;
                self.emit_worker_updated(&resumed_w, "resumed");
            }
        }
        if !has_lead
            && let Some(lead_rb) =
                team.role_bindings.get("lead").or_else(|| team.role_bindings.values().next())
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

        let next_status = if planning_done { TeamRunStatus::Running } else { TeamRunStatus::Planning };
        let resumed = self.team_store.resume_after_preflight_cas(
            team_id,
            team.version,
            project.policy_version,
            next_status,
        )?;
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

    pub fn list_teams(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TeamRun>, M1Error> {
        self.team_store.list_teams(project_id, session_id, limit)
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

    /// Appends a redacted `user_steer` message to a non-terminal worker (#5).
    /// If the worker currently has an unstarted `pending_approval` execution, invalidates the
    /// stale approval and wakes the driver so the new steer is included in a fresh approval!
    pub fn steer_worker(self: &Arc<Self>, worker_id: &str, message: &str) -> Result<Value, M1Error> {
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "steer message must not be empty"));
        }
        let worker = self.team_store.get_worker(worker_id)?;
        if worker.status.is_terminal() {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_WORKER_TERMINAL: cannot steer worker in terminal status {:?}", worker.status),
            ));
        }
        let team = self.team_store.get_team(&worker.team_id)?;
        if team.status.is_terminal() {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_TEAM_TERMINAL: cannot steer worker of terminal team {:?}", team.status),
            ));
        }

        let msg = self.team_store.append_worker_message(
            &worker.worker_id,
            &worker.team_id,
            "user_steer",
            "user",
            trimmed,
            false,
        )?;
        self.emit_worker_message(&msg);
        let _ = self.team_store.record_tool_call(
            &worker.team_id,
            "send_to_worker",
            &json!({ "worker_id": worker.worker_id, "sender": "user_steer", "message": msg.content }),
            Some(&json!({ "message_id": msg.id, "queued": true })),
            "completed",
        );

        // #5: If this worker has a pending-approval execution, the prompt changed due to user steer —
        // revoke the stale approval and rebuild with the steer included so the user approves the exact prompt!
        let mut reapproval_triggered = false;
        if let Some(exec) = self.team_store.active_execution_for_worker(&worker.worker_id)?
            && exec.status == "pending_approval"
        {
            self.revoke_execution_and_approval(&exec);
            let resume_status =
                if exec.phase == "planning" { TeamRunStatus::Planning } else { TeamRunStatus::Running };
            if let Ok(rebuilt) = self.team_store.set_team_approval_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::AwaitingApproval],
                resume_status,
                None,
            ) {
                reapproval_triggered = true;
                self.emit_team_updated(&rebuilt, "steer_invalidated_approval");
                self.spawn_driver(&team.team_id);
            }
        }

        Ok(json!({
            "message": msg,
            "worker": worker,
            "reapproval_triggered": reapproval_triggered,
        }))
    }

    pub fn pause_worker(self: &Arc<Self>, worker_id: &str, resume: bool) -> Result<TeamWorker, M1Error> {
        let worker = self.team_store.get_worker(worker_id)?;
        if worker.status.is_terminal() {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_WORKER_TERMINAL: cannot pause/resume worker in status {:?}", worker.status),
            ));
        }
        let team = self.team_store.get_team(&worker.team_id)?;
        if team.status.is_terminal() {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ERR_TEAM_TERMINAL: team is in terminal status {:?}", team.status),
            ));
        }

        if !resume {
            if let Some(exec) = self.team_store.active_execution_for_worker(worker_id)? {
                self.revoke_execution_and_approval(&exec);
            } else if let Some(gid) = worker.active_graph_id.as_deref() {
                let _ = self.m1.discard_node(gid, NODE);
                self.drop_graph_approval(gid);
            }
            let updated = self.team_store.update_worker(
                worker_id,
                TeamWorkerStatus::Paused,
                None,
                None,
                None,
                Some(None),
                Some(None),
                None,
            )?;
            let msg = self.team_store.append_worker_message(
                worker_id,
                &worker.team_id,
                "system",
                "user",
                "Worker paused by user.",
                true,
            )?;
            self.emit_worker_message(&msg);
            self.emit_worker_updated(&updated, "paused");

            // #4: Pausing the Lead worker synchronizes team status to `paused` so it is visibly paused and resumable!
            if worker.role == "lead"
                && matches!(
                    team.status,
                    TeamRunStatus::Planning | TeamRunStatus::Running | TeamRunStatus::AwaitingApproval
                )
                && let Ok(paused_team) = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    None,
                    &[TeamRunStatus::Planning, TeamRunStatus::Running, TeamRunStatus::AwaitingApproval],
                    TeamRunStatus::Paused,
                    Some("Lead worker paused by user"),
                )
            {
                self.emit_team_updated(&paused_team, "paused");
            }
            Ok(updated)
        } else {
            let updated = self.team_store.update_worker(
                worker_id,
                TeamWorkerStatus::Waiting,
                None,
                None,
                None,
                None,
                None,
                None,
            )?;
            let msg = self.team_store.append_worker_message(
                worker_id,
                &worker.team_id,
                "system",
                "user",
                "Worker resumed by user.",
                true,
            )?;
            self.emit_worker_message(&msg);
            self.emit_worker_updated(&updated, "resumed");
            let cur_team = self.team_store.get_team(&worker.team_id)?;
            if cur_team.status == TeamRunStatus::Paused {
                let planning_done = self
                    .team_store
                    .list_tool_calls(&cur_team.team_id)?
                    .iter()
                    .any(|tc| tc.tool_name == "create_team_plan" && tc.status == "completed");
                let target_st = if planning_done { TeamRunStatus::Running } else { TeamRunStatus::Planning };
                if let Ok(resumed_team) = self.team_store.transition_team_status_cas(
                    &cur_team.team_id,
                    Some(cur_team.version),
                    &[TeamRunStatus::Paused],
                    target_st,
                    None,
                ) {
                    self.emit_team_updated(&resumed_team, "resumed");
                    self.spawn_driver(&cur_team.team_id);
                }
            } else if cur_team.status.is_active() {
                self.spawn_driver(&cur_team.team_id);
            }
            Ok(updated)
        }
    }

    pub fn discard_worker(&self, worker_id: &str, reason: Option<&str>) -> Result<Value, M1Error> {
        let worker = self.team_store.get_worker(worker_id)?;
        let team = self.team_store.get_team(&worker.team_id)?;
        let project = self.v2_store.get_project(&team.project_id).ok();

        // 1. Stop any active graph and revoke any pending approval FIRST (#3, #4).
        if let Some(exec) = self.team_store.active_execution_for_worker(worker_id)? {
            self.revoke_execution_and_approval(&exec);
        } else if let Some(gid) = worker.active_graph_id.as_deref() {
            let _ = self.m1.discard_node(gid, NODE);
            self.drop_graph_approval(gid);
        }

        // 2. Atomically mark discarded + cancel feature + invalidate stale integration proposal (#4).
        let note = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|r| format!("Worker discarded by user: {r}"))
            .unwrap_or_else(|| "Worker discarded by user; isolated worktree cleaned up.".to_owned());
        let (updated, next_team, proposal_invalidated) =
            self.team_store.discard_worker_and_invalidate_proposal(worker_id, &note)?;

        // 3. Remove isolated worktree & candidate branch after verifying ownership (#15).
        let mut worktree_removed = false;
        if let Some(wt) = worker.worktree_path.as_deref() {
            let repo_dir = worker
                .worktree_repo_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| project.as_ref().map(|p| PathBuf::from(&p.repo_path)));
            worktree_removed = self.cleanup_worktree_checked(
                repo_dir.as_deref(),
                Path::new(wt),
                worker.branch_name.as_deref(),
            );
        }
        if proposal_invalidated
            && let Some(prop) = &team.integration_proposal
            && let Some(proj) = &project
        {
            let _ = run_git(Path::new(&proj.repo_path), &["branch", "-D", &prop.candidate_branch], None);
        }

        let msg = self.team_store.append_worker_message(
            worker_id,
            &worker.team_id,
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

        if decision == UserDecisionKind::SelectCandidate {
            let winner_id = feature_id.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                M1Error::new(
                    ErrorCode::InvalidArgument,
                    "feature_id is required for select_candidate decision",
                )
            })?;
            let feat = team.features.iter().find(|f| f.feature_id == winner_id).ok_or_else(|| {
                M1Error::new(ErrorCode::NotFound, format!("feature {winner_id:?} not found"))
            })?;
            if feat.commit_sha.is_none() {
                return Err(M1Error::new(
                    ErrorCode::InvalidArgument,
                    format!("candidate feature {winner_id:?} has no committed output"),
                ));
            }
            let updated = self.team_store.set_selected_feature_cas(team_id, team.version, winner_id)?;
            self.emit_team_updated(&updated, "candidate_selected");
            self.spawn_driver(team_id);
            return Ok(updated);
        }

        // If planning itself was paused (e.g. invalid Lead tool call or reconciling Lead),
        // `continue_one_round` lets the user retry Lead planning with optional steer note!
        let planning_done = self
            .team_store
            .list_tool_calls(team_id)?
            .iter()
            .any(|tc| tc.tool_name == "create_team_plan" && tc.status == "completed");
        if !planning_done && decision == UserDecisionKind::ContinueOneRound {
            if let Some(lead) = self.team_store.list_workers(team_id)?.into_iter().find(|w| w.role == "lead")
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
                    Some(team.version),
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
                    Some(team.version),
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
            UserDecisionKind::SelectCandidate | UserDecisionKind::Cancel => unreachable!(),
        }
    }

    /// Single-publisher atomic CAS integration into `target_branch` (ADR-002 §1.6, #12, #13):
    /// - Enforces combo-test passed, complete diff, exact `(candidate_sha, expected_target_sha,
    ///   test_digest, policy_version)` binding.
    /// - Persists `PendingTeamMerge` BEFORE invoking Git.
    /// - Refuses if `target_branch` is checked out in any other worktree or if main tree is dirty.
    /// - Executes atomic `git update-ref <ref> <candidate_sha> <expected_target_sha>` ONLY!
    pub fn approve_integration(
        &self,
        team_id: &str,
        candidate_sha: &str,
        expected_target_sha: &str,
        test_digest: &str,
        expected_policy_version: Option<u64>,
    ) -> Result<Value, M1Error> {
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

        // #12: Gate on combo test passed + complete diff + full approval binding!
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
            || expected_policy_version.is_some_and(|pv| pv != proposal.policy_version)
        {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_POLICY_CHANGED: project policy_version is {}, proposal was verified under {}",
                    project.policy_version, proposal.policy_version
                ),
            ));
        }

        let repo_dir = PathBuf::from(&project.repo_path);
        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        // Check whether target_branch is checked out in any OTHER worktree (#13).
        let target_ref = format!("refs/heads/{}", proposal.target_branch);
        let canon_repo = fs::canonicalize(&repo_dir).unwrap_or_else(|_| repo_dir.clone());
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

        if checked_out_in_main {
            let status = run_git(&repo_dir, &["status", "--porcelain"], None)?;
            if !status.stdout.trim().is_empty() {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    "ERR_WORKING_TREE_DIRTY: main working tree has uncommitted changes; clean it before approving integration",
                ));
            }
        }

        // Persist merge intent BEFORE mutating Git (ADR-002 §1.6 crash reconciliation).
        let intent = PendingTeamMerge {
            target_branch: proposal.target_branch.clone(),
            target_ref: target_ref.clone(),
            expected_target_sha: expected_target_sha.to_owned(),
            candidate_sha: candidate_sha.to_owned(),
            test_digest: test_digest.to_owned(),
            policy_version: proposal.policy_version,
            recorded_at_ms: now_wall_ms(),
        };
        let _ = self.team_store.begin_pending_merge(team_id, team.version, &intent)?;

        // Deterministic hook for tests to simulate concurrent drift right before atomic CAS!
        self.fire_stage_hook("before_git_cas");

        // Atomic Git compare-and-swap ref update — NEVER non-CAS `git merge --ff-only`!
        let upd = run_git(&repo_dir, &["update-ref", &target_ref, candidate_sha, expected_target_sha], None)?;
        if !upd.success() {
            let actual =
                git_rev_parse_branch(&repo_dir, &proposal.target_branch).unwrap_or_else(|_| "unknown".into());
            let msg = format!(
                "ERR_TARGET_BRANCH_DRIFT: atomic update-ref failed for {:?} (expected {expected_target_sha}, actual {actual}): {}",
                proposal.target_branch,
                upd.stderr.trim()
            );
            let _ = self.team_store.clear_pending_merge(team_id, Some(&msg));
            return Err(M1Error::new(ErrorCode::VersionConflict, msg));
        }

        // Sync clean main worktree index + working files non-destructively when target is checked out here.
        if checked_out_in_main {
            let sync =
                run_git(&repo_dir, &["read-tree", "-u", "-m", expected_target_sha, candidate_sha], None)?;
            if !sync.success() {
                // Roll back ref if read-tree failed unexpectedly.
                let _ = run_git(
                    &repo_dir,
                    &["update-ref", &target_ref, expected_target_sha, candidate_sha],
                    None,
                );
                let msg = format!("ERR_WORKING_TREE_SYNC_FAILED: {}", sync.stderr.trim());
                let _ = self.team_store.clear_pending_merge(team_id, Some(&msg));
                return Err(M1Error::new(ErrorCode::Git, msg));
            }
        }

        // Deterministic hook for tests to simulate crash AFTER Git CAS succeeded, BEFORE SQLite writeback!
        self.fire_stage_hook("after_git_cas");

        let merged_sha = git_rev_parse_branch(&repo_dir, &proposal.target_branch)?;
        if merged_sha != proposal.candidate_sha {
            return Err(M1Error::new(
                ErrorCode::Internal,
                format!(
                    "post-merge verification failed: expected {}, got {merged_sha}",
                    proposal.candidate_sha
                ),
            ));
        }

        proposal.approved_at_ms = Some(now_wall_ms());
        proposal.merged_sha = Some(merged_sha.clone());
        let updated = self.team_store.finalize_pending_merge(team_id, &proposal)?;

        self.cleanup_team_worktrees(&repo_dir, team_id, Some(&proposal.candidate_branch));
        self.emit_team_updated(&updated, "completed");

        Ok(json!({
            "team": updated,
            "merged_sha": merged_sha,
            "target_branch": proposal.target_branch,
        }))
    }

    pub fn cancel_team(&self, team_id: &str, reason: Option<&str>) -> Result<TeamRun, M1Error> {
        let team = self.team_store.get_team(team_id)?;
        if team.status == TeamRunStatus::Completed {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_TEAM_TERMINAL: cannot cancel an already completed team",
            ));
        }
        if team.pending_merge.is_some() {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_MERGE_IN_PROGRESS: cannot cancel while atomic merge is in flight",
            ));
        }
        let project = self.v2_store.get_project(&team.project_id).ok();
        let repo_dir = project.as_ref().map(|p| PathBuf::from(&p.repo_path));

        // 1. Revoke all open executions & pending approvals FIRST (#3).
        for exec in self.team_store.list_open_executions(team_id)? {
            self.revoke_execution_and_approval(&exec);
        }

        // 2. Stop workers and clean up worktrees.
        for worker in self.team_store.list_workers(team_id)? {
            if let Some(gid) = worker.active_graph_id.as_deref() {
                let _ = self.m1.discard_node(gid, NODE);
                self.drop_graph_approval(gid);
            }
            if let Some(wt) = worker.worktree_path.as_deref() {
                let owner_repo =
                    worker.worktree_repo_path.as_deref().map(PathBuf::from).or_else(|| repo_dir.clone());
                self.cleanup_worktree_checked(
                    owner_repo.as_deref(),
                    Path::new(wt),
                    worker.branch_name.as_deref(),
                );
            }
            if !worker.status.is_terminal()
                && let Ok(w) = self.team_store.update_worker(
                    &worker.worker_id,
                    TeamWorkerStatus::Cancelled,
                    None,
                    Some(None),
                    Some(None),
                    Some(None),
                    Some(None),
                    None,
                )
            {
                self.emit_worker_updated(&w, "cancelled");
            }
        }
        if let Some(dir) = repo_dir.as_deref()
            && let Some(prop) = &team.integration_proposal
        {
            let _ = run_git(dir, &["branch", "-D", &prop.candidate_branch], None);
        }

        for feat in &team.features {
            if !matches!(feat.status, TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled) {
                let _ = self.team_store.update_feature_cas(
                    team_id,
                    None,
                    &feat.feature_id,
                    TeamFeatureStatus::Cancelled,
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
                    reason,
                );
            }
        }

        let err_msg = reason.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("cancelled by user");
        let updated = match self.team_store.transition_team_status_cas(
            team_id,
            None,
            &[],
            TeamRunStatus::Cancelled,
            Some(err_msg),
        ) {
            Ok(t) => t,
            Err(_) => self.team_store.get_team(team_id)?,
        };
        self.emit_team_updated(&updated, "cancelled");
        Ok(updated)
    }

    /// Called by `V2Manager` on ANY policy change (`Standard -> HighSensitivity` OR
    /// `HighSensitivity -> Standard`). Revokes pending approvals, stops active workers, and pauses
    /// the team so the user must explicitly re-confirm via `v2.team.resume` (#3).
    pub fn on_project_policy_changed(&self, project_id: &str, new_policy_version: u64, is_strict: bool) {
        let Ok(teams) = self.team_store.active_teams_for_project(project_id) else {
            return;
        };
        let reason = if is_strict {
            "ERR_POLICY_CHANGED: project switched to high sensitivity; subscription workers frozen, call v2.team.resume to re-confirm"
        } else {
            "ERR_POLICY_CHANGED: project policy changed while team was active/awaiting approval; call v2.team.resume to re-confirm"
        };
        for team in teams {
            if team.policy_version == new_policy_version {
                continue;
            }
            for exec in self.team_store.list_open_executions(&team.team_id).unwrap_or_default() {
                self.revoke_execution_and_approval(&exec);
            }
            for worker in self.team_store.list_workers(&team.team_id).unwrap_or_default() {
                if let Some(gid) = worker.active_graph_id.as_deref() {
                    let _ = self.m1.discard_node(gid, NODE);
                    self.drop_graph_approval(gid);
                }
                if matches!(worker.status, TeamWorkerStatus::Running | TeamWorkerStatus::Pending)
                    && let Ok(w) = self.team_store.update_worker(
                        &worker.worker_id,
                        TeamWorkerStatus::Paused,
                        None,
                        None,
                        None,
                        Some(None),
                        Some(None),
                        None,
                    )
                {
                    self.emit_worker_updated(&w, "frozen_policy_change");
                }
            }
            if let Ok(updated) = self.team_store.transition_team_status_cas(
                &team.team_id,
                None,
                &[],
                TeamRunStatus::Paused,
                Some(reason),
            ) {
                self.emit_team_updated(&updated, "policy_frozen");
            }
        }
    }

    pub fn on_project_removed(&self, project_id: &str) {
        if let Ok(teams) = self.team_store.active_teams_for_project(project_id) {
            for team in teams {
                let _ = self.cancel_team(&team.team_id, Some("project removed"));
            }
        }
    }

    /// Called by `V2Manager` after `v2.approval.decide` settles a HighSensitivity approval (#1, #3).
    pub fn on_approval_decided(self: &Arc<Self>, approval: &ApprovalRecord, approved: bool) {
        let Ok(Some(team)) = self.team_store.find_team_by_approval(&approval.approval_id) else {
            return;
        };
        if team.status != TeamRunStatus::AwaitingApproval {
            return;
        }
        if approved {
            let open_exec = self
                .team_store
                .list_open_executions(&team.team_id)
                .unwrap_or_default()
                .into_iter()
                .find(|e| e.approval_id.as_deref() == Some(approval.approval_id.as_str()));
            let resume_status = match open_exec {
                Some(exec) => {
                    let _ = self.team_store.mark_execution_running(&exec.execution_id);
                    if exec.phase == "planning" { TeamRunStatus::Planning } else { TeamRunStatus::Running }
                }
                None => TeamRunStatus::Running,
            };
            if let Ok(updated) = self.team_store.set_team_approval_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::AwaitingApproval],
                resume_status,
                None,
            ) {
                self.emit_team_updated(&updated, "approval_granted");
                self.spawn_driver(&team.team_id);
            }
        } else {
            let _ = self.cancel_team(&team.team_id, Some("ERR_APPROVAL_REJECTED: approval rejected by user"));
        }
    }

    // ------------------------------------------------------------------ Background Driver

    fn spawn_driver(self: &Arc<Self>, team_id: &str) {
        {
            let mut set = self.running_teams.lock().unwrap_or_else(|e| e.into_inner());
            if !set.insert(team_id.to_owned()) {
                return;
            }
        }
        let this = Arc::clone(self);
        let tid = team_id.to_owned();
        thread::spawn(move || {
            let res = this.drive_team(&tid);
            if let Err(e) = res {
                let current = this.team_store.get_team(&tid).ok();
                if current.as_ref().is_some_and(|t| t.status.is_active()) {
                    let err_str = e.to_string();
                    if is_auth_or_quota_error(&err_str) {
                        if let Some(t) = current {
                            let missing = vec![MissingProviderDetail {
                                role: "runtime".into(),
                                alias: None,
                                harness: "provider".into(),
                                model: String::new(),
                                effort: None,
                                reason: err_str.clone(),
                                required_action: action_for_error(&err_str, "provider"),
                            }];
                            if let Ok(auth_wait) = this.team_store.suspend_for_auth_cas(
                                &tid,
                                Some(t.version),
                                &missing,
                                &err_str,
                            ) {
                                this.emit_team_updated(&auth_wait, "awaiting_auth");
                            }
                        }
                    } else if let Ok(failed) = this.team_store.transition_team_status_cas(
                        &tid,
                        None,
                        &[TeamRunStatus::Planning, TeamRunStatus::Running],
                        TeamRunStatus::Failed,
                        Some(&err_str),
                    ) {
                        this.emit_team_updated(&failed, "failed");
                    }
                }
            }
            let mut set = this.running_teams.lock().unwrap_or_else(|e| e.into_inner());
            set.remove(&tid);
            this.ended.notify_all();
        });
    }

    fn drive_team(self: &Arc<Self>, team_id: &str) -> Result<(), M1Error> {
        loop {
            if self.closing.load(Ordering::SeqCst) {
                return Ok(());
            }
            let team = self.team_store.get_team(team_id)?;
            if !team.status.is_active() {
                return Ok(());
            }
            let project = self.open_project(&team.project_id)?;
            if project.policy_version != team.policy_version {
                let paused = self.team_store.transition_team_status_cas(
                    team_id,
                    Some(team.version),
                    &[TeamRunStatus::Planning, TeamRunStatus::Running],
                    TeamRunStatus::Paused,
                    Some("ERR_POLICY_CHANGED: project security policy changed while team was running"),
                )?;
                self.emit_team_updated(&paused, "policy_frozen");
                return Ok(());
            }

            if team.status == TeamRunStatus::Planning {
                if !self.run_planning_phase(&team, &project)? {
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
        if passed.len() > 1 && team.selected_feature_id.is_none() {
            let names: Vec<&str> = passed.iter().map(|f| f.feature_id.as_str()).collect();
            let awaiting = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(team.version),
                &[TeamRunStatus::Running],
                TeamRunStatus::AwaitingUser,
                Some(&format!(
                    "ERR_COMPETE_SELECTION_REQUIRED: multiple competing candidates passed ({}); call v2.team.user_decision with decision=\"select_candidate\" and feature_id",
                    names.join(", ")
                )),
            )?;
            self.emit_team_updated(&awaiting, "awaiting_candidate_selection");
            return Ok(false);
        }

        self.finalize_and_propose_integration(team, project)
    }

    /// `parallel_and_verify`: launches independent pending/implementing features concurrently on
    /// separate isolated worktree threads, then runs unified review + combo-test verification! (#11)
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
            let mut handles = Vec::with_capacity(to_implement.len());
            for feat in to_implement {
                let this = Arc::clone(self);
                let tid = team.team_id.clone();
                let proj = project.clone();
                handles.push(thread::spawn(move || {
                    let cur_team = this.team_store.get_team(&tid)?;
                    this.run_implement_or_fix(&cur_team, &proj, &feat)
                }));
            }
            let mut any_progressed = false;
            for h in handles {
                let res = h
                    .join()
                    .map_err(|_| M1Error::new(ErrorCode::Internal, "parallel worker thread panicked"))??;
                any_progressed |= res;
            }
            return Ok(any_progressed);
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
        let lead_worker = match workers.into_iter().find(|w| w.role == "lead") {
            Some(w) => {
                if w.status == TeamWorkerStatus::Paused {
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

        // Peek pending user steers for Lead (#5) — marked consumed ONLY when graph binds!
        let steers = self.team_store.list_pending_steers(&lead_worker.worker_id)?;
        let steer_ids: Vec<i64> = steers.iter().map(|m| m.id).collect();
        let steer_section = format_steer_section(&steers);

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
        let prompt = format!(
            "[WOVRA_TEAM_ROLE=lead]\n[WOVRA_TEAM_PHASE=planning]\n[WOVRA_TEAM_ID={}]\n\
             You are the Lead orchestrator (ReadOnlySnapshot). Goal:\n{}\n\n\
             Loop Policy: {}\n\
             Validated role bindings (immutable, no silent fallback):\n{}\n\n\
             Initial features:\n{}{}\n\n\
             Emit ONLY a valid JSON tool call (or JSON array of tool calls) starting with `create_team_plan`:\n\
             {{\"tool\":\"create_team_plan\",\"features\":[{{\"feature_id\":\"...\",\"title\":\"...\",\"description\":\"...\",\"role\":\"implementer\"}}],\"role_bindings\":{{}},\"loop_policy\":\"{}\"}}\n",
            team.team_id,
            scrub(&team.goal),
            team.loop_policy,
            serde_json::to_string_pretty(&team.role_bindings)?,
            serde_json::to_string_pretty(&feature_json)?,
            steer_section,
            team.loop_policy,
        );

        let (exec, result) = match self.execute_worker_turn(
            team,
            project,
            &lead_worker,
            None,
            "planning",
            0,
            Path::new(&project.repo_path),
            &prompt,
            &steer_ids,
            WorkspaceMode::ReadOnlySnapshot,
        )? {
            WorkerTurnOutcome::Completed(e, out) => (*e, out),
            WorkerTurnOutcome::WaitingForApproval
            | WorkerTurnOutcome::Paused
            | WorkerTurnOutcome::Stopped => return Ok(false),
            WorkerTurnOutcome::Failed(why) => {
                let failed = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    None,
                    &[TeamRunStatus::Planning],
                    TeamRunStatus::Failed,
                    Some(&why),
                )?;
                self.emit_team_updated(&failed, "planning_failed");
                return Ok(false);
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

        // #6: Strict Lead tool call parsing & validation — non-JSON or malformed tool calls MUST
        // pause with ERR_INVALID_LEAD_TOOL_CALL rather than silently succeeding!
        let tool_calls = match parse_lead_tool_calls_strict(&result.summary) {
            Ok(calls) if calls.iter().any(|c| matches!(c, LeadToolCall::CreateTeamPlan { .. })) => calls,
            Ok(_) => {
                let why = "ERR_INVALID_LEAD_TOOL_CALL: Lead planning output must include a `create_team_plan` tool call";
                let _ = self.team_store.record_tool_call(
                    &team.team_id,
                    "create_team_plan",
                    &json!({ "raw": scrub(&result.summary) }),
                    Some(&json!({ "error": why })),
                    "failed",
                );
                let (w, awaiting) = self.team_store.settle_execution_and_advance(
                    &exec.execution_id,
                    TeamWorkerStatus::Waiting,
                    None,
                    None,
                    None,
                    Some(&json!({ "phase": "planning", "error": why })),
                    None,
                    Some((TeamRunStatus::AwaitingUser, Some(why))),
                )?;
                self.emit_worker_updated(&w, "invalid_lead_tool");
                self.emit_team_updated(&awaiting, "awaiting_user");
                return Ok(false);
            }
            Err(e) => {
                let why = e.to_string();
                let _ = self.team_store.record_tool_call(
                    &team.team_id,
                    "lead_tool_parse",
                    &json!({ "raw": scrub(&result.summary) }),
                    Some(&json!({ "error": &why })),
                    "failed",
                );
                let (w, awaiting) = self.team_store.settle_execution_and_advance(
                    &exec.execution_id,
                    TeamWorkerStatus::Waiting,
                    None,
                    None,
                    None,
                    Some(&json!({ "phase": "planning", "error": &why })),
                    None,
                    Some((TeamRunStatus::AwaitingUser, Some(&why))),
                )?;
                self.emit_worker_updated(&w, "invalid_lead_tool");
                self.emit_team_updated(&awaiting, "awaiting_user");
                return Ok(false);
            }
        };

        for call in tool_calls {
            if let Err(e) = self.execute_lead_tool_call(&team.team_id, project, &call) {
                let why = format!("ERR_INVALID_LEAD_TOOL_CALL: {e}");
                let (w, awaiting) = self.team_store.settle_execution_and_advance(
                    &exec.execution_id,
                    TeamWorkerStatus::Waiting,
                    None,
                    None,
                    None,
                    Some(&json!({ "phase": "planning", "error": &why })),
                    None,
                    Some((TeamRunStatus::AwaitingUser, Some(&why))),
                )?;
                self.emit_worker_updated(&w, "invalid_lead_tool");
                self.emit_team_updated(&awaiting, "awaiting_user");
                return Ok(false);
            }
        }

        let (updated_lead, running) = self.team_store.settle_execution_and_advance(
            &exec.execution_id,
            TeamWorkerStatus::Waiting,
            None,
            None,
            None,
            Some(&json!({ "phase": "planning", "summary": scrub(&result.summary) })),
            None,
            Some((TeamRunStatus::Running, None)),
        )?;
        self.emit_worker_updated(&updated_lead, "planned");
        self.emit_team_updated(&running, "running");
        Ok(true)
    }

    /// Validates, executes, and persists ALL 5 Lead tool calls (#6, #7).
    pub fn execute_lead_tool_call(
        &self,
        team_id: &str,
        project: &ProjectRecord,
        call: &LeadToolCall,
    ) -> Result<Value, M1Error> {
        let team = self.team_store.get_team(team_id)?;
        match call {
            LeadToolCall::CreateTeamPlan { features, role_bindings, loop_policy } => {
                if features.is_empty() {
                    let err = M1Error::new(
                        ErrorCode::InvalidArgument,
                        "create_team_plan requires at least one feature",
                    );
                    let _ = self.team_store.record_tool_call(
                        team_id,
                        "create_team_plan",
                        &serde_json::to_value(call)?,
                        Some(&json!({ "error": err.to_string() })),
                        "failed",
                    );
                    return Err(err);
                }
                validate_loop_policy(loop_policy)?;
                // Lead may NOT silently downgrade or swap preflight-validated role bindings!
                for (role, proposed) in role_bindings {
                    let Some(bound) = team.role_bindings.get(role) else {
                        let err = M1Error::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "ERR_UNBOUND_ROLE: Lead attempted to introduce unvalidated role {role:?}"
                            ),
                        );
                        let _ = self.team_store.record_tool_call(
                            team_id,
                            "create_team_plan",
                            &serde_json::to_value(call)?,
                            Some(&json!({ "error": err.to_string() })),
                            "failed",
                        );
                        return Err(err);
                    };
                    if proposed.harness != bound.harness || proposed.model != bound.model {
                        let err = M1Error::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "ERR_SILENT_FALLBACK_FORBIDDEN: Lead cannot swap role {role:?} from {}/{} to {}/{}",
                                bound.harness, bound.model, proposed.harness, proposed.model
                            ),
                        );
                        let _ = self.team_store.record_tool_call(
                            team_id,
                            "create_team_plan",
                            &serde_json::to_value(call)?,
                            Some(&json!({ "error": err.to_string() })),
                            "failed",
                        );
                        return Err(err);
                    }
                }
                let mut seen = HashSet::new();
                let mut valid = Vec::with_capacity(features.len());
                for f in features {
                    let fid = f.feature_id.trim();
                    if fid.is_empty() || !seen.insert(fid.to_owned()) {
                        let err = M1Error::new(
                            ErrorCode::InvalidArgument,
                            format!("invalid or duplicate feature_id {fid:?} in create_team_plan"),
                        );
                        let _ = self.team_store.record_tool_call(
                            team_id,
                            "create_team_plan",
                            &serde_json::to_value(call)?,
                            Some(&json!({ "error": err.to_string() })),
                            "failed",
                        );
                        return Err(err);
                    }
                    let role = normalize_role_name(&f.role)?;
                    // #7: Strict writer role whitelist — lead/reviewer or unbound role REJECTED!
                    if let Err(err) = validate_writer_role(&role, &team.role_bindings) {
                        let _ = self.team_store.record_tool_call(
                            team_id,
                            "create_team_plan",
                            &serde_json::to_value(call)?,
                            Some(&json!({ "error": err.to_string() })),
                            "failed",
                        );
                        return Err(err);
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
                let updated = self.team_store.replace_features_cas(
                    team_id,
                    team.version,
                    &valid,
                    loop_policy,
                    team.max_review_rounds,
                )?;
                let res = json!({
                    "feature_count": updated.features.len(),
                    "loop_policy": updated.loop_policy,
                    "status": "planned",
                });
                let _ = self.team_store.record_tool_call(
                    team_id,
                    "create_team_plan",
                    &json!({
                        "features": updated.features.iter().map(|f| json!({
                            "feature_id": f.feature_id,
                            "title": f.title,
                            "role": f.role
                        })).collect::<Vec<_>>(),
                        "role_bindings": updated.role_bindings,
                        "loop_policy": updated.loop_policy,
                    }),
                    Some(&res),
                    "completed",
                );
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
                // #7: Enforce reserved read-only roles & writer workspace modes strictly!
                validate_worker_workspace_mode(&role_key, *workspace_mode)?;
                let bound = team.role_bindings.get(&role_key).ok_or_else(|| {
                    M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!("ERR_UNBOUND_ROLE: role {role_key:?} is not bound in team {team_id:?}"),
                    )
                })?;
                if bound.harness != *harness || bound.model != *model {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_SILENT_FALLBACK_FORBIDDEN: spawn_worker requested {harness}/{model}, bound is {}/{}",
                            bound.harness, bound.model
                        ),
                    ));
                }
                let is_reviewer = role_key == "reviewer";
                let worker = if let Some(fid) = feature_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    let (w, created) = self.team_store.spawn_or_get_feature_worker(
                        team_id,
                        fid,
                        is_reviewer,
                        NewTeamWorkerInput {
                            team_id: team_id.to_owned(),
                            feature_id: Some(fid.to_owned()),
                            name: name.clone(),
                            role: role_key.clone(),
                            harness: bound.harness.clone(),
                            model: bound.model.clone(),
                            effort: effort.clone().or_else(|| bound.effort.clone()),
                            workspace_mode: *workspace_mode,
                            worktree_path: None,
                            branch_name: None,
                            status: TeamWorkerStatus::Pending,
                        },
                    )?;
                    if created {
                        self.emit_worker_updated(&w, "spawned");
                    }
                    w
                } else {
                    let w = self.team_store.create_worker(NewTeamWorkerInput {
                        team_id: team_id.to_owned(),
                        feature_id: None,
                        name: name.clone(),
                        role: role_key.clone(),
                        harness: bound.harness.clone(),
                        model: bound.model.clone(),
                        effort: effort.clone().or_else(|| bound.effort.clone()),
                        workspace_mode: *workspace_mode,
                        worktree_path: None,
                        branch_name: None,
                        status: TeamWorkerStatus::Pending,
                    })?;
                    self.emit_worker_updated(&w, "spawned");
                    w
                };
                if !brief.trim().is_empty() {
                    let msg = self.team_store.append_worker_message(
                        &worker.worker_id,
                        team_id,
                        "lead_brief",
                        "lead",
                        brief.trim(),
                        false,
                    )?;
                    self.emit_worker_message(&msg);
                }
                let res = json!({ "worker_id": worker.worker_id, "name": worker.name, "role": worker.role });
                let _ = self.team_store.record_tool_call(
                    team_id,
                    "spawn_worker",
                    &serde_json::to_value(call)?,
                    Some(&res),
                    "completed",
                );
                Ok(res)
            }
            LeadToolCall::SendToWorker { worker_id, message } => {
                let w = self.team_store.get_worker(worker_id)?;
                if w.team_id != team_id {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!("worker {worker_id:?} does not belong to team {team_id:?}"),
                    ));
                }
                if w.status.is_terminal() {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!("ERR_WORKER_TERMINAL: worker {worker_id:?} is {:?}", w.status),
                    ));
                }
                let msg = self.team_store.append_worker_message(
                    worker_id,
                    team_id,
                    "lead_to_worker",
                    "lead",
                    message.trim(),
                    false,
                )?;
                self.emit_worker_message(&msg);
                let res = json!({ "message_id": msg.id, "worker_id": worker_id, "delivered": true });
                let _ = self.team_store.record_tool_call(
                    team_id,
                    "send_to_worker",
                    &serde_json::to_value(call)?,
                    Some(&res),
                    "completed",
                );
                Ok(res)
            }
            LeadToolCall::ReadWorkerReport { worker_id } => {
                let w = self.team_store.get_worker(worker_id)?;
                if w.team_id != team_id {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!("worker {worker_id:?} does not belong to team {team_id:?}"),
                    ));
                }
                let res = w.report_json.unwrap_or_else(|| json!({ "ready": false }));
                let _ = self.team_store.record_tool_call(
                    team_id,
                    "read_worker_report",
                    &json!({ "worker_id": worker_id }),
                    Some(&res),
                    "completed",
                );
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
                let prop = self.run_propose_integration(&team, project)?;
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

        let repo_dir = PathBuf::from(&project.repo_path);
        let is_fix = feature.status == TeamFeatureStatus::Fixing;
        let next_round = feature.current_round + 1;

        // #1: Atomically get or create+bind the Implementer worker in ONE DB transaction.
        let (worker, spawned_now) = self.team_store.spawn_or_get_feature_worker(
            &team.team_id,
            &feature.feature_id,
            false,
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
        if worker.status == TeamWorkerStatus::Paused || worker.status.is_terminal() {
            return Ok(false);
        }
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
        let worker = self.team_store.get_worker(&worker.worker_id)?;

        let next_feat_status =
            if is_fix { TeamFeatureStatus::Fixing } else { TeamFeatureStatus::Implementing };
        let team = self.team_store.update_feature_cas(
            &team.team_id,
            None,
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
        )?;
        self.emit_team_updated(&team, next_feat_status.as_str());

        // Peek pending user steers + any Lead-supplied custom briefs/messages (#5, #6).
        let steers = self.team_store.list_pending_steers(&worker.worker_id)?;
        let steer_ids: Vec<i64> = steers.iter().map(|m| m.id).collect();
        let steer_section = format_steer_section(&steers);

        let extra_lead_msgs: Vec<String> = self
            .team_store
            .list_worker_messages(&worker.worker_id, None, 100)?
            .into_iter()
            .filter(|m| m.direction == "lead_brief" || (m.direction == "lead_to_worker" && !m.consumed))
            .map(|m| m.content)
            .collect();
        let lead_brief_section = if extra_lead_msgs.is_empty() {
            String::new()
        } else {
            format!("\n\n[Lead Directives]\n{}\n", extra_lead_msgs.join("\n"))
        };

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

        // Only log lead_to_worker brief once per execution (not on restart resume of same execution).
        if self.team_store.active_execution_for_worker(&worker.worker_id)?.is_none() {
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

        let (exec, out) = match self.execute_worker_turn(
            &team,
            project,
            &worker,
            Some(&feature.feature_id),
            if is_fix { "fix" } else { "implement" },
            next_round,
            &worktree_path,
            &brief,
            &steer_ids,
            WorkspaceMode::WriteSubset,
        )? {
            WorkerTurnOutcome::Completed(e, o) => (*e, o),
            WorkerTurnOutcome::WaitingForApproval
            | WorkerTurnOutcome::Paused
            | WorkerTurnOutcome::Stopped => return Ok(false),
            WorkerTurnOutcome::Failed(why) => {
                let w = self.team_store.update_worker(
                    &worker.worker_id,
                    TeamWorkerStatus::Failed,
                    None,
                    None,
                    None,
                    Some(None),
                    Some(None),
                    Some(&json!({ "error": scrub(&why) })),
                )?;
                self.emit_worker_updated(&w, "failed");
                let _ = self.team_store.update_feature_cas(
                    &team.team_id,
                    None,
                    &feature.feature_id,
                    TeamFeatureStatus::Failed,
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
                    Some(&why),
                );
                if let Ok(failed_team) = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    None,
                    &[TeamRunStatus::Running],
                    TeamRunStatus::Failed,
                    Some(&why),
                ) {
                    self.emit_team_updated(&failed_team, "feature_failed");
                }
                return Ok(false);
            }
        };

        self.fire_stage_hook("after_model_completed");

        // #14 & #15: Byte-lossless Git bundle transfer from M1Engine GraphRepo into the worker's
        // isolated worktree (supports non-UTF-8 & binary files, zero `git add -A`, idempotent on crash recovery!).
        let (commit_sha, tree_sha) = self.land_node_bundle_into_worktree(
            &exec.graph_id,
            &worktree_path,
            &expected_head,
            worker
                .branch_name
                .as_deref()
                .ok_or_else(|| M1Error::new(ErrorCode::Internal, "implementer worker missing branch_name"))?,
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

        let next_status = if team.role_bindings.contains_key("reviewer") {
            TeamFeatureStatus::Reviewing
        } else {
            TeamFeatureStatus::Passed
        };

        // #2: Atomically settle execution, clear active_graph_id, update worktree_expected_head,
        // and advance feature status in ONE transaction!
        let (w, updated_team) = self.team_store.settle_execution_and_advance(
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
        )?;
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
            let updated = self.team_store.update_feature_cas(
                &team.team_id,
                None,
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
            )?;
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
        let worktree_path =
            PathBuf::from(impl_worker.worktree_path.as_deref().ok_or_else(|| {
                M1Error::new(ErrorCode::Internal, "implementer worker has no worktree_path")
            })?);
        let repo_dir = PathBuf::from(&project.repo_path);

        // #1: Atomically bind Reviewer worker to `(team_id, feature_id)` in ONE transaction!
        let (reviewer_worker, spawned_now) = self.team_store.spawn_or_get_feature_worker(
            &team.team_id,
            &feature.feature_id,
            true,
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
        )?;
        if reviewer_worker.status == TeamWorkerStatus::Paused || reviewer_worker.status.is_terminal() {
            return Ok(false);
        }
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
        let existing_exec = self.team_store.active_execution_for_worker(&reviewer_worker.worker_id)?;
        let review_round = existing_exec
            .as_ref()
            .filter(|e| e.phase == "review")
            .map(|e| e.round)
            .unwrap_or(feature.current_round + 1);

        let diff_ref = feature.diff_ref.as_deref().unwrap_or("HEAD~1..HEAD");
        let raw_diff = run_git(&worktree_path, &["diff", "--no-color", diff_ref], None)
            .map(|o| o.stdout)
            .unwrap_or_default();
        // #17: Scrub prompt diff excerpt & metadata before handing to reviewer model!
        let diff_truncated = raw_diff.len() > MAX_DIFF_IN_PROMPT;
        let diff_excerpt = scrub(&clip_str(&raw_diff, MAX_DIFF_IN_PROMPT));
        let trunc_note = if diff_truncated {
            "\n[NOTE: unified diff excerpt truncated for prompt budget; inspect files in ReadOnlySnapshot directly]\n"
        } else {
            ""
        };

        let steers = self.team_store.list_pending_steers(&reviewer_worker.worker_id)?;
        let steer_ids: Vec<i64> = steers.iter().map(|m| m.id).collect();
        let steer_section = format_steer_section(&steers);

        let prompt = format!(
            "[WOVRA_TEAM_ROLE=reviewer]\n[WOVRA_TEAM_MODE=ReadOnlySnapshot]\n\
             [WOVRA_TEAM_FEATURE={}]\n[WOVRA_TEAM_ROUND={}/{}]\n\
             Review this feature in READ-ONLY mode. Do NOT modify any files.\n\
             Overall Team Goal: {}\n\
             Feature: {}\nDescription: {}\nDiff Ref: {}\nDiff Stat:\n{}\n\n\
             Unified Diff Preview:{}\n{}\n\nTest Log:\n{}{}\n\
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
            steer_section,
        );

        if existing_exec.is_none() {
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

        let outcome = self.execute_worker_turn(
            team,
            project,
            &reviewer_worker,
            Some(&feature.feature_id),
            "review",
            review_round,
            &worktree_path,
            &prompt,
            &steer_ids,
            WorkspaceMode::ReadOnlySnapshot,
        )?;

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
            WorkerTurnOutcome::Failed(why) => {
                let w = self.team_store.update_worker(
                    &reviewer_worker.worker_id,
                    TeamWorkerStatus::Failed,
                    Some(review_round),
                    None,
                    None,
                    Some(None),
                    Some(None),
                    Some(&json!({ "error": scrub(&why) })),
                )?;
                self.emit_worker_updated(&w, "review_failed");
                let _ = self.team_store.update_feature_cas(
                    &team.team_id,
                    None,
                    &feature.feature_id,
                    TeamFeatureStatus::Failed,
                    Some(review_round),
                    None,
                    None,
                    Some(&reviewer_worker.worker_id),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&why),
                );
                if let Ok(failed) = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    None,
                    &[TeamRunStatus::Running],
                    TeamRunStatus::Failed,
                    Some(&why),
                ) {
                    self.emit_team_updated(&failed, "review_failed");
                }
                return Ok(false);
            }
        };

        // #10: Strict Review JSON parsing (requires `findings` array, single clean JSON object).
        let report = match parse_review_report(&out.summary) {
            Ok(r) => r,
            Err(e) => {
                let err_str = e.to_string();
                let (w, failed) = self.team_store.settle_execution_and_advance(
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
                let (w, updated) = self.team_store.settle_execution_and_advance(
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
                    let (w, awaiting) = self.team_store.settle_execution_and_advance(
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
                    )?;
                    self.emit_worker_updated(&w, "review_completed");
                    self.emit_team_updated(&awaiting, "awaiting_user");
                    return Ok(false);
                }

                // Bounce P0/P1 findings back to Implementer Worker via real `send_to_worker` tool call.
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
                let _ = self.execute_lead_tool_call(
                    &team.team_id,
                    project,
                    &LeadToolCall::SendToWorker { worker_id: impl_wid.to_owned(), message: bounce_text },
                )?;

                let (w, updated) = self.team_store.settle_execution_and_advance(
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
                )?;
                self.emit_worker_updated(&w, "review_completed");
                self.emit_team_updated(&updated, "feature_fixing");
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
    /// project's isolated `combo_test_cmd` (if configured), checks complete diff bytes, and
    /// persists `IntegrationProposal` bound to `(candidate_sha, expected_target_sha, test_digest, policy_version)`.
    fn run_propose_integration(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
    ) -> Result<IntegrationProposal, M1Error> {
        let repo_dir = PathBuf::from(&project.repo_path);
        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        let expected_target_sha = git_rev_parse_branch(&repo_dir, &team.target_branch)?;
        let candidate_branch = format!("wovra-team/{}/candidate", team.team_id);
        let temp_wt = self.worktree_root.join(&team.team_id).join(format!("candidate-{}", now_wall_ms()));
        if let Some(parent) = temp_wt.parent() {
            ensure_private_dir(parent)?;
        }
        let _ = run_git(&repo_dir, &["branch", "-D", &candidate_branch], None);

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

        // #11: For `compete_and_select`, integrate ONLY the selected winner!
        let features_to_compose: Vec<&TeamFeature> = team
            .features
            .iter()
            .filter(|f| {
                f.status == TeamFeatureStatus::Passed
                    && team.selected_feature_id.as_deref().is_none_or(|winner| f.feature_id == winner)
            })
            .collect();

        let mut feature_commits = Vec::new();
        let compose_res: Result<(), M1Error> = (|| {
            for feat in features_to_compose {
                let (Some(base), Some(commit)) = (feat.base_sha.as_deref(), feat.commit_sha.as_deref())
                else {
                    continue;
                };
                if base != commit {
                    let range = format!("{base}..{commit}");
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

        // Resolve combo_test_cmd from team or `.wovra/verify.json` (#12).
        let combo_cmd = match &team.combo_test_cmd {
            Some(c) if !c.trim().is_empty() => Some(c.clone()),
            _ => self.m1.project_combo_test_cmd(&repo_dir)?,
        };

        let verification_res = compose_res.and_then(|()| {
            let sha = git_rev_parse_head(&temp_wt)?;
            let range = format!("{expected_target_sha}..{sha}");
            let stat = scrub(run_git(&temp_wt, &["diff", "--stat", &range], None)?.stdout.trim());
            let raw_diff = run_git_bytes(&temp_wt, &["diff", "--binary", &range])?;
            let diff_total_bytes = raw_diff.len() as u64;
            let diff_complete = diff_total_bytes <= MAX_DIFF_BYTES;

            let (tests_run, tests_passed, test_digest, test_output) = if let Some(cmd) = combo_cmd.as_deref()
            {
                let out = self.m1.run_isolated_combo_test(&temp_wt, cmd)?;
                let passed = out.exit_code == 0;
                let digest_body = json!({
                    "candidate_sha": sha,
                    "expected_target_sha": expected_target_sha,
                    "command": cmd,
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
                tests_run,
                tests_passed,
                test_digest,
                test_output,
            ))
        });

        let _ = run_git(&repo_dir, &["worktree", "remove", "--force", &temp_wt.display().to_string()], None);
        let _ = fs::remove_dir_all(&temp_wt);

        let (
            candidate_sha,
            diff_stat,
            diff_total_bytes,
            diff_complete,
            tests_run,
            tests_passed,
            test_digest,
            test_output,
        ) = verification_res?;

        // Assert target_branch was NOT moved by propose_integration!
        let still_target = git_rev_parse_branch(&repo_dir, &team.target_branch)?;
        if still_target != expected_target_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_TARGET_BRANCH_DRIFT: target branch moved during integration proposal",
            ));
        }

        let proposal = IntegrationProposal {
            target_branch: team.target_branch.clone(),
            candidate_branch,
            candidate_sha: candidate_sha.clone(),
            expected_target_sha: expected_target_sha.clone(),
            policy_version: project.policy_version,
            diff_stat: diff_stat.clone(),
            diff_total_bytes,
            diff_complete,
            combo_test_cmd: combo_cmd,
            tests_run,
            tests_passed,
            test_digest: test_digest.clone(),
            test_output,
            feature_commits,
            approved_at_ms: None,
            merged_sha: None,
        };

        let _ = self.team_store.record_tool_call(
            &team.team_id,
            "propose_integration",
            &json!({ "target_branch": team.target_branch }),
            Some(&json!({
                "candidate_sha": candidate_sha,
                "expected_target_sha": expected_target_sha,
                "policy_version": project.policy_version,
                "diff_stat": diff_stat,
                "diff_total_bytes": diff_total_bytes,
                "diff_complete": diff_complete,
                "tests_run": tests_run,
                "tests_passed": tests_passed,
                "test_digest": test_digest,
            })),
            if tests_run && !tests_passed { "failed" } else { "completed" },
        );

        let next_team_status = if tests_run && !tests_passed {
            TeamRunStatus::AwaitingUser
        } else {
            TeamRunStatus::AwaitingIntegration
        };
        let updated =
            self.team_store.set_integration_proposal_cas(&team.team_id, None, &proposal, next_team_status)?;
        if tests_run && !tests_passed {
            let _ = self.team_store.transition_team_status_cas(
                &team.team_id,
                Some(updated.version),
                &[TeamRunStatus::AwaitingUser],
                TeamRunStatus::AwaitingUser,
                Some("ERR_COMBO_TEST_FAILED: candidate combo test failed; cannot approve integration"),
            );
        }
        let latest = self.team_store.get_team(&team.team_id)?;
        self.emit_team_updated(
            &latest,
            if tests_run && !tests_passed { "combo_test_failed" } else { "awaiting_integration" },
        );
        Ok(proposal)
    }

    // ------------------------------------------------------------------ M1Engine Execution Bridge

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
        workspace_mode: WorkspaceMode,
    ) -> Result<WorkerTurnOutcome, M1Error> {
        let engine_kind = harness_to_engine_kind(&worker.harness)?;
        let prompt_digest = sha256_hex(prompt.as_bytes());

        // #1 & #2: Check for an existing open execution for this worker FIRST!
        // NEVER blindly create a new graph on get_graph error — transition to `awaiting_user` reconciling!
        let exec = if let Some(existing) = self.team_store.active_execution_for_worker(&worker.worker_id)? {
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
                if project.is_strict() {
                    match self.v2_store.approval_of_graph(&existing.graph_id)? {
                        Some(a) if a.state == "pending" => {
                            let awaiting = self.team_store.set_team_approval_cas(
                                &team.team_id,
                                None,
                                &[],
                                TeamRunStatus::AwaitingApproval,
                                Some(&a.approval_id),
                            )?;
                            self.emit_team_updated(&awaiting, "awaiting_approval");
                            return Ok(WorkerTurnOutcome::WaitingForApproval);
                        }
                        Some(a) if a.state == "approved" => {
                            let owner = GraphOwner {
                                project_id: project.project_id.clone(),
                                policy_version: project.policy_version,
                            };
                            let _ = self.m1.set_graph_owner(&existing.graph_id, &owner);
                            let _ = self.m1.start_graph(&existing.graph_id);
                            let _ = self.team_store.mark_execution_running(&existing.execution_id);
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
                                &[],
                                TeamRunStatus::Paused,
                                Some("ERR_APPROVAL_OUTDATED: pending approval invalidated"),
                            )?;
                            self.emit_team_updated(&paused, "approval_invalidated");
                            return Ok(WorkerTurnOutcome::Paused);
                        }
                        _ => {}
                    }
                } else {
                    let _ = self.m1.start_graph(&existing.graph_id);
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
                workspace_mode,
            )?
        };

        let latest_team = self.team_store.get_team(&team.team_id)?;
        if latest_team.status == TeamRunStatus::AwaitingApproval {
            return Ok(WorkerTurnOutcome::WaitingForApproval);
        }

        // Poll M1Engine graph until settled; NEVER clear `active_graph_id` here (#2)!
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
            if cur_worker.status.is_terminal() {
                return Ok(WorkerTurnOutcome::Stopped);
            }
            let cur_proj = self.v2_store.get_project(&team.project_id)?;
            if cur_proj.policy_version != team.policy_version {
                self.revoke_execution_and_approval(&exec);
                if let Ok(paused) = self.team_store.transition_team_status_cas(
                    &team.team_id,
                    Some(cur_team.version),
                    &[TeamRunStatus::Planning, TeamRunStatus::Running],
                    TeamRunStatus::Paused,
                    Some("ERR_POLICY_CHANGED: project policy changed while worker was running"),
                ) {
                    self.emit_team_updated(&paused, "policy_frozen");
                }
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
                        let _ = self.team_store.cancel_execution(&exec.execution_id);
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
                        let _ = self.team_store.cancel_execution(&exec.execution_id);
                        Ok(WorkerTurnOutcome::Failed(if node.summary.trim().is_empty() {
                            g.last_error.unwrap_or_else(|| "worker task failed".into())
                        } else {
                            node.summary.clone()
                        }))
                    }
                };
            }
            if let Some(err) = g.last_error.as_deref()
                && node.status != NodeStatus::Running
            {
                let _ = self.team_store.cancel_execution(&exec.execution_id);
                return Ok(WorkerTurnOutcome::Failed(err.to_owned()));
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
        workspace_mode: WorkspaceMode,
    ) -> Result<TeamExecutionRecord, M1Error> {
        let paths = match workspace_mode {
            WorkspaceMode::WriteSubset => allowed_paths(work_dir)?,
            WorkspaceMode::ReadOnlySnapshot => vec![READONLY_SENTINEL.to_owned()],
        };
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
                }),
            },
        )?;

        if project.is_strict() {
            // #3: Create approval AND atomically bind team/execution/approval BEFORE emitting any event!
            let approval = match self.v2_store.request_approval(&ApprovalRequest {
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
            }) {
                Ok(a) => a,
                Err(e) => {
                    let _ = self.m1.discard_node(&graph.id, NODE);
                    return Err(e);
                }
            };

            let (exec, awaiting) =
                match self.team_store.bind_execution_and_consume_steers(&NewExecutionInput {
                    team_id: team.team_id.clone(),
                    worker_id: worker.worker_id.clone(),
                    feature_id: feature_id.map(str::to_owned),
                    phase: phase.to_owned(),
                    round,
                    graph_id: graph.id.clone(),
                    approval_id: Some(approval.approval_id.clone()),
                    prompt_digest: prompt_digest.to_owned(),
                    steer_ids: steer_ids.to_vec(),
                    team_status_if_approval: true,
                }) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = self.m1.discard_node(&graph.id, NODE);
                        self.drop_graph_approval(&graph.id);
                        return Err(e);
                    }
                };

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

        // Standard project: bind execution + consume steers atomically, then start graph.
        let (exec, _) = match self.team_store.bind_execution_and_consume_steers(&NewExecutionInput {
            team_id: team.team_id.clone(),
            worker_id: worker.worker_id.clone(),
            feature_id: feature_id.map(str::to_owned),
            phase: phase.to_owned(),
            round,
            graph_id: graph.id.clone(),
            approval_id: None,
            prompt_digest: prompt_digest.to_owned(),
            steer_ids: steer_ids.to_vec(),
            team_status_if_approval: false,
        }) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = self.m1.discard_node(&graph.id, NODE);
                return Err(e);
            }
        };

        if let Err(e) = self.m1.start_graph(&graph.id) {
            let _ = self.m1.discard_node(&graph.id, NODE);
            let _ = self.team_store.cancel_execution(&exec.execution_id);
            return Err(e);
        }
        Ok(exec)
    }

    // ------------------------------------------------------------------ Byte-Lossless Bundle Landing (#14, #15)

    /// Exports a raw byte-lossless Git bundle from `M1Engine`'s `GraphRepo` and lands it cleanly
    /// onto `branch_name` inside `worktree_path` without `git apply` or `git add -A`.
    /// Idempotent across crash-restart: if `HEAD` is already at `candidate_sha` with matching
    /// `tree_sha`, returns immediately without failing!
    fn land_node_bundle_into_worktree(
        &self,
        graph_id: &str,
        worktree_path: &Path,
        expected_head: &str,
        branch_name: &str,
    ) -> Result<(String, String), M1Error> {
        let bundle_dir = tempfile::Builder::new().prefix("wovra-team-bundle").tempdir()?;
        let bundle_path = bundle_dir.path().join("node.bundle");
        let Some((baseline, candidate, expected_tree)) =
            self.m1.export_node_bundle(graph_id, NODE, &bundle_path)?
        else {
            // Node produced no file changes; verify worktree is still clean at expected_head.
            let head = git_rev_parse_head(worktree_path)?;
            let tree = git_rev_parse_tree(worktree_path, &head)?;
            return Ok((head, tree));
        };

        // Crash-recovery idempotency: did a previous run already land `candidate` before crashing?
        let current_head = git_rev_parse_head(worktree_path)?;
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
            return Ok((candidate, actual_tree));
        }

        // Verify clean worktree at exact expected_head == baseline before landing (#15).
        let st = run_git(worktree_path, &["status", "--porcelain"], None)?;
        if !st.stdout.trim().is_empty() {
            return Err(M1Error::new(
                ErrorCode::Git,
                "ERR_WORKTREE_DIRTY: refusing to land worker bundle into a dirty worktree",
            ));
        }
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
        let branch_ref = format!("refs/heads/{branch_name}");
        let upd = run_git(worktree_path, &["update-ref", &branch_ref, &candidate, &current_head], None)?;
        if !upd.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("atomic worktree update-ref failed: {}", upd.stderr.trim()),
            ));
        }
        let sync = run_git(worktree_path, &["read-tree", "-u", "-m", &current_head, &candidate], None)?;
        if !sync.success() {
            let _ = run_git(worktree_path, &["update-ref", &branch_ref, &current_head, &candidate], None);
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("worktree read-tree sync failed: {}", sync.stderr.trim()),
            ));
        }
        Ok((candidate, fetched_tree))
    }

    // ------------------------------------------------------------------ Worktree Management (#15)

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
        let canon_repo = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
        let repo_str = canon_repo.display().to_string();

        if let (Some(wt), Some(br)) = (worker.worktree_path.as_deref(), worker.branch_name.as_deref()) {
            let wt_path = PathBuf::from(wt);
            if wt_path.is_dir() {
                if let Some(owner_repo) = worker.worktree_repo_path.as_deref()
                    && owner_repo != repo_str
                {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree belongs to {owner_repo}, not {repo_str}"
                        ),
                    ));
                }
                let st = run_git(&wt_path, &["status", "--porcelain"], None)?;
                if !st.stdout.trim().is_empty() {
                    return Err(M1Error::new(
                        ErrorCode::Git,
                        "ERR_WORKTREE_DIRTY: worker worktree has uncommitted dirt; refusing to proceed",
                    ));
                }
                let head = git_rev_parse_head(&wt_path)?;
                let expected = worker
                    .worktree_expected_head
                    .as_deref()
                    .or(feature.commit_sha.as_deref())
                    .or(worker.worktree_base_sha.as_deref())
                    .unwrap_or(&head);
                // Allow matching either expected_head OR an already-landed execution commit on restart!
                let active_matches = self
                    .team_store
                    .active_execution_for_worker(&worker.worker_id)?
                    .and_then(|e| self.m1.get_graph(&e.graph_id).ok())
                    .and_then(|g| g.node(NODE).ok().and_then(|n| n.candidate_commit.clone()))
                    .is_some_and(|c| c == head);
                if head != expected && !active_matches {
                    return Err(M1Error::new(
                        ErrorCode::VersionConflict,
                        format!(
                            "ERR_WORKTREE_OWNERSHIP_MISMATCH: worktree HEAD is {head}, expected {expected}"
                        ),
                    ));
                }
                self.v2_store.register_team_worktree(&project.project_id, &wt_path)?;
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
        // #15: Unique `worker_id` branch & directory — zero collision on non-ASCII/long `feature_id` or `"candidate"`!
        let branch_name = format!("wovra-team/{}/{}", team.team_id, worker.worker_id);
        let wt_parent = self.worktree_root.join(&team.team_id);
        ensure_private_dir(&wt_parent)?;
        let wt_path = wt_parent.join(&worker.worker_id);

        if wt_path.exists() {
            let _ =
                run_git(repo_dir, &["worktree", "remove", "--force", &wt_path.display().to_string()], None);
            let _ = fs::remove_dir_all(&wt_path);
        }
        let _ = run_git(repo_dir, &["branch", "-D", &branch_name], None);

        let add = run_git(
            repo_dir,
            &["worktree", "add", "-b", &branch_name, &wt_path.display().to_string(), &base_sha],
            None,
        )?;
        if !add.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("git worktree add failed: {}", add.stderr.trim()),
            ));
        }
        let canon = fs::canonicalize(&wt_path).unwrap_or(wt_path);
        self.v2_store.register_team_worktree(&project.project_id, &canon)?;
        let _ = self.team_store.bind_worker_worktree(
            &worker.worker_id,
            &WorktreeOwnershipUpdate {
                worktree_path: &canon.display().to_string(),
                branch_name: &branch_name,
                repo_path: &repo_str,
                base_sha: &base_sha,
                expected_head: &base_sha,
            },
        )?;
        Ok((canon, branch_name, base_sha.clone(), base_sha))
    }

    /// Removes a worktree ONLY after verifying it lies strictly under `self.worktree_root` (#15).
    fn cleanup_worktree_checked(&self, repo_dir: Option<&Path>, wt: &Path, branch: Option<&str>) -> bool {
        let canon_root = fs::canonicalize(&self.worktree_root).unwrap_or_else(|_| self.worktree_root.clone());
        let canon_wt = fs::canonicalize(wt).unwrap_or_else(|_| wt.to_path_buf());
        if !canon_wt.starts_with(&canon_root) {
            return false;
        }
        let _ = self.v2_store.unregister_team_worktree(&canon_wt);
        let _ = self.m1.forget_project(&canon_wt);
        let mut removed = false;
        if let Some(repo) = repo_dir {
            if let Ok(out) =
                run_git(repo, &["worktree", "remove", "--force", &canon_wt.display().to_string()], None)
                && out.success()
            {
                removed = true;
            }
            let _ = run_git(repo, &["worktree", "prune"], None);
            if let Some(br) = branch
                && br.starts_with("wovra-team/")
            {
                let _ = run_git(repo, &["branch", "-D", br], None);
            }
        }
        if canon_wt.exists() && fs::remove_dir_all(&canon_wt).is_ok() {
            removed = true;
        }
        removed || !canon_wt.exists()
    }

    fn cleanup_team_worktrees(&self, repo_dir: &Path, team_id: &str, candidate_branch: Option<&str>) {
        if let Ok(workers) = self.team_store.list_workers(team_id) {
            for w in workers {
                if let Some(wt) = w.worktree_path.as_deref() {
                    self.cleanup_worktree_checked(Some(repo_dir), Path::new(wt), w.branch_name.as_deref());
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
            let _ = run_git(repo_dir, &["branch", "-D", br], None);
        }
        let team_dir = self.worktree_root.join(team_id);
        if team_dir.starts_with(&self.worktree_root) {
            let _ = fs::remove_dir_all(&team_dir);
        }
    }

    // ------------------------------------------------------------------ Helpers & Validation

    fn revoke_execution_and_approval(&self, exec: &TeamExecutionRecord) {
        let _ = self.m1.discard_node(&exec.graph_id, NODE);
        self.drop_graph_approval(&exec.graph_id);
        let _ = self.team_store.cancel_execution(&exec.execution_id);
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
        Ok(project)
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

enum WorkerTurnOutcome {
    Completed(Box<TeamExecutionRecord>, WorkerTurnOutput),
    WaitingForApproval,
    Paused,
    Stopped,
    Failed(String),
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

    // Must be a single fenced code block with no conflicting outer JSON or verdict statements.
    let first_fence = trimmed.find("```").ok_or("reviewer output does not contain a valid JSON object")?;
    let before = trimmed[..first_fence].trim();
    let after_open = &trimmed[first_fence + 3..];
    let body_start = after_open.find('\n').map(|i| i + 1).ok_or("malformed JSON code fence")?;
    let lang = after_open[..body_start].trim().to_ascii_lowercase();
    if !lang.is_empty() && lang != "json" {
        return Err("fenced code block must be json");
    }
    let rest = &after_open[body_start..];
    let close_rel = rest.find("```").ok_or("unclosed JSON code fence")?;
    let body = rest[..close_rel].trim();
    let after = rest[close_rel + 3..].trim();

    // Reject multiple code blocks or outer braces/verdict tokens that contradict/pollute the JSON!
    if after.contains("```") {
        return Err("multiple fenced code blocks are not allowed in review output");
    }
    for outer in [before, after] {
        if outer.contains('{')
            || outer.contains('}')
            || outer.contains("CHANGES_REQUESTED")
            || outer.contains("PASS")
            || outer.to_ascii_lowercase().contains("verdict")
        {
            return Err(
                "outer text around review JSON contains contradictory or malformed JSON/verdict content",
            );
        }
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

/// Strictly parses one or more `LeadToolCall` JSON values from a real LLM Lead response (#6).
pub fn parse_lead_tool_calls_strict(raw: &str) -> Result<Vec<LeadToolCall>, M1Error> {
    let trimmed = raw.trim();
    let json_text = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        trimmed
    } else if let Some(first_fence) = trimmed.find("```") {
        let after_open = &trimmed[first_fence + 3..];
        let body_start = after_open.find('\n').map(|i| i + 1).ok_or_else(|| {
            M1Error::new(ErrorCode::InvalidArgument, "ERR_INVALID_LEAD_TOOL_CALL: malformed code fence")
        })?;
        let rest = &after_open[body_start..];
        let close_rel = rest.find("```").ok_or_else(|| {
            M1Error::new(ErrorCode::InvalidArgument, "ERR_INVALID_LEAD_TOOL_CALL: unclosed code fence")
        })?;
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
        Ok(calls)
    } else {
        let single: LeadToolCall = serde_json::from_str(json_text).map_err(|e| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_INVALID_LEAD_TOOL_CALL: invalid Lead tool call JSON: {e}"),
            )
        })?;
        Ok(vec![single])
    }
}

// ------------------------------------------------------------------ Natural Language Parsing (#8)

pub struct NlParseResult {
    pub bindings: BTreeMap<String, String>,
    pub unresolved: Vec<(String, String)>,
    pub review_requested: bool,
}

/// Extracts role -> alias OR explicit `harness/model` bindings from Chinese or English instructions
/// AND captures unresolved role-model slots so review or models are NEVER silently dropped (#8).
pub fn parse_nl_roles_strict(goal: &str, aliases: &[crate::v2_store::ModelAliasRecord]) -> NlParseResult {
    let mut bindings = BTreeMap::new();
    let mut unresolved = Vec::new();
    let lower = goal.to_ascii_lowercase();

    let impl_verbs =
        ["实现", "编写", "开发", "编码", "写", "做", "implement", "build", "code", "write", "develop"];
    let rev_verbs = ["审查", "评审", "复审", "验收", "检查", "审核", "review", "audit", "verify", "check"];
    let lead_verbs = ["编排", "统筹", "协调", "带队", "主控", "lead", "orchestrate", "coordinate"];

    let review_requested = rev_verbs.iter().any(|v| lower.contains(v));

    let mut mentions: Vec<(usize, usize, String)> = Vec::new();
    let mut occupied: Vec<(usize, usize)> = Vec::new();

    // 1. Scan explicit `<harness>/<model>` mentions first (`codex/gpt-6.3-astra`, `claude/claude-opus-4-1`, etc.).
    for harness in crate::v2_store::VALID_HARNESSES {
        let prefix = format!("{harness}/");
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(prefix.as_str()) {
            let start = search_from + rel;
            let left_ok = start == 0
                || !lower[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
            let after_slash = start + prefix.len();
            let model_len = lower[after_slash..]
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                .count();
            let end = after_slash + model_len;
            search_from = end.max(start + 1);
            if left_ok && model_len > 0 && !occupied.iter().any(|&(s, e)| start < e && end > s) {
                occupied.push((start, end));
                mentions.push((start, end, goal[start..end].to_owned()));
            }
        }
    }

    // 2. Scan registered aliases (longer aliases first so `neon-xhigh` beats `neon`).
    let mut alias_names: Vec<String> = aliases.iter().map(|a| a.alias.to_ascii_lowercase()).collect();
    alias_names.sort_by_key(|a| std::cmp::Reverse(a.len()));
    for alias in &alias_names {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(alias.as_str()) {
            let start = search_from + rel;
            let end = start + alias.len();
            search_from = end;
            let left_ok = start == 0
                || !lower[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/'));
            let right_ok = end == lower.len()
                || !lower[end..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/'));
            let overlaps = occupied.iter().any(|&(s, e)| start < e && end > s);
            if left_ok && right_ok && !overlaps {
                occupied.push((start, end));
                mentions.push((start, end, alias.clone()));
            }
        }
    }
    mentions.sort_by_key(|m| m.0);

    for (idx, (start, end, spec)) in mentions.iter().enumerate() {
        let mut win_start = if idx == 0 { 0 } else { mentions[idx - 1].1 };
        let mut win_end = if idx + 1 < mentions.len() { mentions[idx + 1].0 } else { lower.len() };
        if let Some(cut) = last_clause_boundary(&lower[win_start..*start]) {
            win_start += cut;
        }
        if let Some(cut) = first_clause_boundary(&lower[*end..win_end]) {
            win_end = *end + cut;
        }
        let before = &lower[win_start..*start];
        let after = &lower[*end..win_end];
        if let Some(role) = infer_role_from_window(before, after, &impl_verbs, &rev_verbs, &lead_verbs) {
            bindings.entry(role.to_owned()).or_insert_with(|| spec.clone());
        }
    }

    // 3. Detect explicit unresolved model/alias slots in clauses like `"用 foo_model 审查"` or
    //    `"review with unknown_agent"` so they hard-stop instead of being silently dropped (#8).
    for clause in split_clauses(&lower) {
        let has_known = mentions.iter().any(|(s, e, _)| *s >= clause.start && *e <= clause.end);
        if has_known {
            continue;
        }
        let text = clause.text;
        let role = if rev_verbs.iter().any(|v| text.contains(v)) {
            Some("reviewer")
        } else if impl_verbs.iter().any(|v| text.contains(v)) {
            Some("implementer")
        } else if lead_verbs.iter().any(|v| text.contains(v)) {
            Some("lead")
        } else {
            None
        };
        let Some(role) = role else { continue };
        if bindings.contains_key(role) {
            continue;
        }
        if let Some(tok) = extract_unresolved_model_token(text) {
            unresolved.push((role.to_owned(), tok));
        }
    }

    NlParseResult { bindings, unresolved, review_requested }
}

fn infer_role_from_window(
    before: &str,
    after: &str,
    impl_verbs: &[&str],
    rev_verbs: &[&str],
    lead_verbs: &[&str],
) -> Option<&'static str> {
    let after_rev = earliest_match(after, rev_verbs);
    let after_impl = earliest_match(after, impl_verbs);
    let after_lead = earliest_match(after, lead_verbs);

    let before_rev = latest_match(before, rev_verbs);
    let before_impl = latest_match(before, impl_verbs);
    let before_lead = latest_match(before, lead_verbs);

    if after_rev.is_some() || after_impl.is_some() || after_lead.is_some() {
        [("reviewer", after_rev), ("implementer", after_impl), ("lead", after_lead)]
            .into_iter()
            .filter_map(|(r, pos)| pos.map(|p| (r, p)))
            .min_by_key(|(_, p)| *p)
            .map(|(r, _)| r)
    } else {
        [("reviewer", before_rev), ("implementer", before_impl), ("lead", before_lead)]
            .into_iter()
            .filter_map(|(r, pos)| pos.map(|p| (r, p)))
            .max_by_key(|(_, p)| *p)
            .map(|(r, _)| r)
    }
}

struct ClauseSpan<'a> {
    start: usize,
    end: usize,
    text: &'a str,
}

fn split_clauses(s: &str) -> Vec<ClauseSpan<'_>> {
    let mut out = Vec::new();
    let mut cur = 0;
    while cur < s.len() {
        let rest = &s[cur..];
        if let Some((rel, sep_len)) = CLAUSE_SEPS
            .iter()
            .filter_map(|sep| rest.find(sep).map(|p| (p, sep.len())))
            .min_by_key(|&(p, _)| p)
        {
            out.push(ClauseSpan { start: cur, end: cur + rel, text: &s[cur..cur + rel] });
            cur += rel + sep_len;
        } else {
            out.push(ClauseSpan { start: cur, end: s.len(), text: &s[cur..] });
            break;
        }
    }
    out
}

fn extract_unresolved_model_token(clause: &str) -> Option<String> {
    let stop_words =
        ["the", "a", "an", "this", "that", "it", "each", "all", "code", "tests", "feature", "features"];
    for marker in ["用 ", "用", "使用 ", "使用", "with ", "using ", "by "] {
        if let Some(pos) = clause.find(marker) {
            let after = clause[pos + marker.len()..].trim_start();
            let tok: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))
                .collect();
            if tok.len() >= 2
                && !tok.chars().all(|c| c.is_ascii_digit())
                && !stop_words.contains(&tok.as_str())
            {
                return Some(tok);
            }
        }
    }
    None
}

fn earliest_match(haystack: &str, needles: &[&str]) -> Option<usize> {
    needles.iter().filter_map(|n| haystack.find(n)).min()
}

fn latest_match(haystack: &str, needles: &[&str]) -> Option<usize> {
    needles.iter().filter_map(|n| haystack.rfind(n)).max()
}

const CLAUSE_SEPS: &[&str] = &[",", "，", "。", ";", "；", "\n", " and ", " then ", "并", "然后"];

fn first_clause_boundary(s: &str) -> Option<usize> {
    CLAUSE_SEPS.iter().filter_map(|sep| s.find(sep)).min()
}

fn last_clause_boundary(s: &str) -> Option<usize> {
    CLAUSE_SEPS.iter().filter_map(|sep| s.rfind(sep).map(|pos| pos + sep.len())).max()
}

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

fn run_git_bytes(dir: &Path, args: &[&str]) -> Result<Vec<u8>, M1Error> {
    let mut cmd = build_git_cmd(dir, args)?;
    cmd.stdin(Stdio::null());
    let out = cmd.output().map_err(|e| M1Error::new(ErrorCode::Git, format!("run git: {e}")))?;
    if !out.status.success() {
        return Err(M1Error::new(
            ErrorCode::Git,
            format!("git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr).trim()),
        ));
    }
    Ok(out.stdout)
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
            current_wt = Some(fs::canonicalize(&path).unwrap_or(path));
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

fn format_steer_section(steers: &[TeamWorkerMessage]) -> String {
    if steers.is_empty() {
        return String::new();
    }
    let joined = steers.iter().map(|m| format!("- {}", scrub(&m.content))).collect::<Vec<_>>().join("\n");
    format!("\n\n[User Steer Guidance]\n{joined}\n")
}

fn is_auth_or_quota_error(msg: &str) -> bool {
    msg.contains("ERR_PROVIDER_NOT_AUTHENTICATED")
        || msg.contains("ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE")
        || msg.contains("ERR_LOGIN_EXPIRES_SOON")
        || msg.contains("ERR_QUOTA_EXHAUSTED")
        || msg.contains("ERR_STRICT_CREDENTIAL_MISSING")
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
        assert_eq!(r_bad.unresolved, vec![("reviewer".into(), "mystery_model".into())]);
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

        // #10: Contradictory outer text around fenced JSON MUST be rejected
        let outer_contradiction = "CHANGES_REQUESTED! Found issues.\n```json\n{\"verdict\":\"PASS\",\"summary\":\"ok\",\"findings\":[]}\n```";
        assert!(parse_review_report(outer_contradiction).is_err());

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
