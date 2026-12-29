//! Real LLM Lead orchestrator & structured Review Gate loop for Wovra Phase 6.
//!
//! Responsibilities:
//! - Natural-language & structured role-model binding resolution backed by `ModelAliasRegistry`
//! - Strict no-silent-fallback preflight (`ModelCatalogService::check_for_project` + `EgressManager::prepare`)
//! - Real LLM Lead tool contract (`create_team_plan`, `spawn_worker`, `send_to_worker`,
//!   `read_worker_report`, `propose_integration`) persisted in `TeamStore` for crash recovery
//! - Isolated Git worktree (`WriteSubset`) per Implementer Worker via hardened absolute `git_program()`
//! - Strict `ReadOnlySnapshot` enforcement and strict structured Review JSON parsing for Reviewer Workers
//! - Automatic P0/P1 fix-and-re-review loop bounded by `max_review_rounds` (default 3, hard cap 5)
//! - Explicit CAS `approve_integration` against `expected_target_sha` (never auto-merges)

use crate::{
    EventBus,
    egress::EgressManager,
    events::{TEAM_UPDATED, TEAM_WORKER_MESSAGE, TEAM_WORKER_UPDATED},
    model_catalog::ModelCatalogService,
    provider_auth::ProviderAuthManager,
    redaction::scrub,
    team_store::{
        CollaborationTemplate, DEFAULT_MAX_REVIEW_ROUNDS, FeatureCommitRef, HARD_MAX_REVIEW_ROUNDS,
        IntegrationProposal, MissingProviderDetail, NewTeamFeatureInput, NewTeamRunInput, NewTeamWorkerInput,
        ReviewFinding, ReviewReport, ReviewVerdict, RoleRuntimeBinding, SaveTemplateInput, TeamFeature,
        TeamFeatureStatus, TeamRun, TeamRunStatus, TeamStore, TeamWorker, TeamWorkerMessage,
        TeamWorkerStatus, WorkspaceMode,
    },
    v2_store::{
        ApprovalRecord, ApprovalRequest, DEFAULT_TASK_BUDGET_USD, MAX_TASK_BUDGET_USD, ProjectRecord,
        V2Store, allowed_paths, inspect_git_snapshot,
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
    AgentEngineKind, ErrorCode, GraphOwner, M1Engine, M1Error, NewTask, NodeStatus, now_wall_ms,
    util::ensure_private_dir, views::DiffQuery,
};

const NODE: &str = "worker-1";
const POLL_INTERVAL: Duration = Duration::from_millis(60);
const READONLY_SENTINEL: &str = ".wovra-readonly-sentinel";
const MAX_DIFF_IN_PROMPT: usize = 32 * 1024;
const MAX_DIFF_APPLY_BYTES: u64 = 16 * 1024 * 1024;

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
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum LeadToolCall {
    CreateTeamPlan {
        features: Vec<ParsedFeatureSpec>,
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

    /// Resumes any teams that were `planning` or `running` when the daemon last stopped.
    pub fn resume(self: &Arc<Self>) -> Result<(), M1Error> {
        for team in self.team_store.resumable_teams()? {
            self.spawn_driver(&team.team_id);
        }
        Ok(())
    }

    /// Reports currently active teams so `daemon.update.preflight` / `daemon.shutdown` do not
    /// interrupt in-flight multi-agent orchestration.
    pub fn active_update_blockers(&self) -> Result<Vec<Value>, M1Error> {
        let active = self.team_store.resumable_teams()?;
        Ok(active
            .into_iter()
            .map(|t| {
                json!({
                    "kind": "v2_team",
                    "id": t.team_id,
                    "status": t.status.as_str(),
                    "detail": format!("team {} ({})", t.team_id, t.goal.chars().take(60).collect::<String>()),
                })
            })
            .collect())
    }

    // ------------------------------------------------------------------ Templates

    pub fn list_templates(&self, project_id: Option<&str>) -> Result<Vec<CollaborationTemplate>, M1Error> {
        self.team_store.list_templates(project_id)
    }

    pub fn save_template(&self, req: SaveTemplateRequest) -> Result<CollaborationTemplate, M1Error> {
        let _ = self.open_project(&req.project_id)?;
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
            loop_policy: req.loop_policy.unwrap_or_else(default_loop_policy),
            max_review_rounds: req.max_review_rounds.unwrap_or(DEFAULT_MAX_REVIEW_ROUNDS),
        })
    }

    pub fn delete_template(&self, template_id: &str, project_id: Option<&str>) -> Result<bool, M1Error> {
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

        // 1. Seed from template if provided.
        let template = match input.template_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(tid) => Some(self.team_store.get_template(tid)?.ok_or_else(|| {
                M1Error::new(ErrorCode::NotFound, format!("collaboration template {tid:?} not found"))
            })?),
            None => None,
        };
        let mut loop_policy =
            template.as_ref().map(|t| t.loop_policy.clone()).unwrap_or_else(default_loop_policy);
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

        // 2. Parse natural-language role-model mentions from `goal`.
        let aliases = self.v2_store.list_aliases()?;
        let nl_roles = parse_nl_role_bindings(goal, &aliases);
        for (role, alias_or_spec) in nl_roles {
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

        // 3. Apply explicit role_bindings overrides (never silently ignored).
        if let Some(explicit) = &input.role_bindings {
            for (role, spec) in explicit {
                let key = normalize_role_name(role)?;
                raw_bindings.insert(key, spec.clone());
            }
        }

        // 4. Default roles if neither template nor NL nor explicit bindings named an implementer.
        if !raw_bindings.keys().any(|r| r != "lead" && r != "reviewer") {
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
            let lead_src = raw_bindings.get("implementer").or_else(|| raw_bindings.values().next()).cloned();
            if let Some(src) = lead_src {
                raw_bindings.insert("lead".into(), src);
            }
        }

        // 5. Strict resolution & preflight against EVERY role (NO silent fallback!).
        let mut role_bindings = BTreeMap::new();
        let mut missing_providers = Vec::new();
        for (role, spec) in raw_bindings {
            match self.resolve_and_preflight_role(&project, &role, &spec) {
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

        // 6. Determine default implementer role & feature list.
        let default_impl_role = if role_bindings.contains_key("implementer") {
            "implementer".to_owned()
        } else {
            role_bindings
                .keys()
                .find(|r| r.as_str() != "lead" && r.as_str() != "reviewer")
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
                    if !role_bindings.contains_key(&role) {
                        return Err(M1Error::new(
                            ErrorCode::InvalidArgument,
                            format!("feature {fid:?} references unbound role {role:?}"),
                        ));
                    }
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

        if loop_policy.is_empty() {
            loop_policy = default_loop_policy();
        }

        let snap = inspect_git_snapshot(Path::new(&project.repo_path));
        if !snap.is_git_repo {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("project {:?} is not a Git repository", project.repo_path),
            ));
        }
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
                sessions.first().map(|s| s.session_id.clone()).unwrap_or_else(|| "main".into())
            }
        };

        let parsed = self.parse_plan(&PlanParseInput {
            project_id: input.project_id,
            goal: input.goal,
            template_id: input.template_id,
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

        // Strict preflight gate: NEVER silently downgrade if any required provider/model is missing!
        if !parsed.preflight_ok {
            let team = self.team_store.create_team(NewTeamRunInput {
                project_id: project.project_id,
                policy_version: project.policy_version,
                session_id,
                goal: parsed.goal,
                template_id: parsed.template_id,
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

        // Verify target branch exists in the repository before starting.
        let repo_dir = Path::new(&project.repo_path);
        let _ = git_rev_parse_branch(repo_dir, &parsed.target_branch)?;

        let team = self.team_store.create_team(NewTeamRunInput {
            project_id: project.project_id.clone(),
            policy_version: project.policy_version,
            session_id,
            goal: parsed.goal,
            template_id: parsed.template_id,
            role_bindings: parsed.role_bindings.clone(),
            features,
            max_review_rounds: parsed.max_review_rounds,
            budget_cap_usd: parsed.budget_cap_usd,
            target_branch: parsed.target_branch,
            status: TeamRunStatus::Planning,
            missing_providers: Vec::new(),
            approval_id: None,
        })?;

        // Create Lead worker record immediately (ReadOnlySnapshot).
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

    pub fn steer_worker(self: &Arc<Self>, worker_id: &str, message: &str) -> Result<Value, M1Error> {
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "steer message must not be empty"));
        }
        let worker = self.team_store.get_worker(worker_id)?;
        if matches!(worker.status, TeamWorkerStatus::Discarded | TeamWorkerStatus::Cancelled) {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("cannot steer worker in status {:?}", worker.status),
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
        Ok(json!({ "message": msg, "worker": worker }))
    }

    pub fn pause_worker(self: &Arc<Self>, worker_id: &str, resume: bool) -> Result<TeamWorker, M1Error> {
        let worker = self.team_store.get_worker(worker_id)?;
        if matches!(worker.status, TeamWorkerStatus::Discarded | TeamWorkerStatus::Cancelled) {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!("cannot pause/resume worker in status {:?}", worker.status),
            ));
        }
        if !resume {
            if let Some(gid) = worker.active_graph_id.as_deref() {
                let _ = self.m1.discard_node(gid, NODE);
            }
            let updated = self.team_store.update_worker(
                worker_id,
                TeamWorkerStatus::Paused,
                None,
                None,
                None,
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
            let team = self.team_store.get_team(&worker.team_id)?;
            if team.status == TeamRunStatus::Paused {
                let resumed_team =
                    self.team_store.set_team_status(&team.team_id, TeamRunStatus::Running, None)?;
                self.emit_team_updated(&resumed_team, "resumed");
            }
            if matches!(team.status, TeamRunStatus::Running | TeamRunStatus::Paused) {
                self.spawn_driver(&team.team_id);
            }
            Ok(updated)
        }
    }

    pub fn discard_worker(&self, worker_id: &str, reason: Option<&str>) -> Result<Value, M1Error> {
        let worker = self.team_store.get_worker(worker_id)?;
        let team = self.team_store.get_team(&worker.team_id)?;
        let project = self.v2_store.get_project(&team.project_id).ok();

        if let Some(gid) = worker.active_graph_id.as_deref() {
            let _ = self.m1.discard_node(gid, NODE);
        }

        let mut worktree_removed = false;
        if let Some(wt) = worker.worktree_path.as_deref() {
            let repo_dir = project.as_ref().map(|p| PathBuf::from(&p.repo_path));
            worktree_removed =
                self.cleanup_worktree(repo_dir.as_deref(), Path::new(wt), worker.branch_name.as_deref());
        }

        let updated = self.team_store.update_worker(
            worker_id,
            TeamWorkerStatus::Discarded,
            None,
            Some(None),
            Some(None),
            Some(None),
            None,
        )?;
        let note = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|r| format!("Worker discarded by user: {r}"))
            .unwrap_or_else(|| "Worker discarded by user; isolated worktree cleaned up.".to_owned());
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

        if let Some(fid) = worker.feature_id.as_deref()
            && let Some(feat) = team.features.iter().find(|f| f.feature_id == fid)
            && !matches!(feat.status, TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled)
        {
            let next_team = self.team_store.update_feature(
                &team.team_id,
                fid,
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
                Some("worker discarded by user"),
            )?;
            self.emit_team_updated(&next_team, "feature_discarded");
        }

        Ok(json!({
            "worker": updated,
            "worktree_removed": worktree_removed,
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
                if target_feature.max_rounds >= HARD_MAX_REVIEW_ROUNDS {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_MAX_REVIEW_ROUNDS_HARD_CAP: feature {:?} already reached hard cap ({HARD_MAX_REVIEW_ROUNDS} rounds)",
                            target_feature.feature_id
                        ),
                    ));
                }
                let next_max = target_feature.max_rounds + 1;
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
                self.team_store.update_feature(
                    team_id,
                    &target_feature.feature_id,
                    TeamFeatureStatus::Fixing,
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
                let updated = self.team_store.set_team_status(team_id, TeamRunStatus::Running, None)?;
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
                self.team_store.update_feature(
                    team_id,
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
                let updated = self.team_store.set_team_status(team_id, TeamRunStatus::Running, None)?;
                self.emit_team_updated(&updated, "user_accept_candidate");
                self.spawn_driver(team_id);
                Ok(updated)
            }
            UserDecisionKind::Cancel => unreachable!(),
        }
    }

    pub fn approve_integration(
        &self,
        team_id: &str,
        candidate_sha: &str,
        expected_target_sha: &str,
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
        if proposal.candidate_sha != candidate_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_CANDIDATE_MISMATCH: expected candidate_sha {}, got {}",
                    proposal.candidate_sha, candidate_sha
                ),
            ));
        }
        if proposal.expected_target_sha != expected_target_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_TARGET_BRANCH_DRIFT: proposal expected_target_sha {}, caller sent {}",
                    proposal.expected_target_sha, expected_target_sha
                ),
            ));
        }

        let project = self.open_project(&team.project_id)?;
        let repo_dir = PathBuf::from(&project.repo_path);
        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        // Live Git CAS check: target branch MUST still point to expected_target_sha!
        let actual_target_sha = git_rev_parse_branch(&repo_dir, &proposal.target_branch)?;
        if actual_target_sha != expected_target_sha {
            return Err(M1Error::new(
                ErrorCode::VersionConflict,
                format!(
                    "ERR_TARGET_BRANCH_DRIFT: branch {:?} moved from {} to {}; refusing to merge",
                    proposal.target_branch, expected_target_sha, actual_target_sha
                ),
            ));
        }

        let current_head_ref = git_current_branch(&repo_dir)?;
        let target_ref = format!("refs/heads/{}", proposal.target_branch);
        if current_head_ref.as_deref() == Some(proposal.target_branch.as_str()) {
            // Ensure main working tree is clean before fast-forwarding checked-out branch.
            let status = run_git(&repo_dir, &["status", "--porcelain"], None)?;
            if !status.stdout.trim().is_empty() {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    "ERR_WORKING_TREE_DIRTY: main working tree has uncommitted changes; clean it before approving integration",
                ));
            }
            // Fast-forward cleanly to candidate_sha.
            let merge = run_git(&repo_dir, &["merge", "--ff-only", &proposal.candidate_sha], None)?;
            if !merge.success() {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!("ERR_INTEGRATION_MERGE_FAILED: {}", merge.stderr.trim()),
                ));
            }
        } else {
            // Atomic Git CAS ref update when target branch is not checked out in repo_dir.
            let upd = run_git(
                &repo_dir,
                &["update-ref", &target_ref, &proposal.candidate_sha, expected_target_sha],
                None,
            )?;
            if !upd.success() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_TARGET_BRANCH_DRIFT: atomic update-ref failed: {}", upd.stderr.trim()),
                ));
            }
        }

        let merged_sha = git_rev_parse_branch(&repo_dir, &proposal.target_branch)?;
        if merged_sha != proposal.candidate_sha {
            return Err(M1Error::new(
                ErrorCode::Internal,
                format!(
                    "post-merge verification failed: expected {}, got {}",
                    proposal.candidate_sha, merged_sha
                ),
            ));
        }

        proposal.approved_at_ms = Some(now_wall_ms());
        proposal.merged_sha = Some(merged_sha.clone());
        let updated =
            self.team_store.set_integration_proposal(team_id, &proposal, TeamRunStatus::Completed)?;

        // Clean up temporary feature worktrees and candidate branch (audit rows stay in SQLite).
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
        let project = self.v2_store.get_project(&team.project_id).ok();
        let repo_dir = project.as_ref().map(|p| PathBuf::from(&p.repo_path));

        for worker in self.team_store.list_workers(team_id)? {
            if let Some(gid) = worker.active_graph_id.as_deref() {
                let _ = self.m1.discard_node(gid, NODE);
            }
            if let Some(wt) = worker.worktree_path.as_deref() {
                self.cleanup_worktree(repo_dir.as_deref(), Path::new(wt), worker.branch_name.as_deref());
            }
            if !matches!(
                worker.status,
                TeamWorkerStatus::Completed | TeamWorkerStatus::Discarded | TeamWorkerStatus::Cancelled
            ) && let Ok(w) = self.team_store.update_worker(
                &worker.worker_id,
                TeamWorkerStatus::Cancelled,
                None,
                Some(None),
                Some(None),
                Some(None),
                None,
            ) {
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
                let _ = self.team_store.update_feature(
                    team_id,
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
        let updated = self.team_store.set_team_status(team_id, TeamRunStatus::Cancelled, Some(err_msg))?;
        self.emit_team_updated(&updated, "cancelled");
        Ok(updated)
    }

    /// Called by `V2Manager` when `v2.project.update` changes a project's sensitivity/policy.
    /// Freezes and stops any running subscription-based workers immediately.
    pub fn on_project_policy_changed(&self, project_id: &str, new_policy_version: u64, is_strict: bool) {
        let Ok(teams) = self.team_store.active_teams_for_project(project_id) else {
            return;
        };
        for team in teams {
            if team.policy_version == new_policy_version {
                continue;
            }
            if is_strict {
                for worker in self.team_store.list_workers(&team.team_id).unwrap_or_default() {
                    if let Some(gid) = worker.active_graph_id.as_deref() {
                        let _ = self.m1.discard_node(gid, NODE);
                    }
                    if matches!(worker.status, TeamWorkerStatus::Running | TeamWorkerStatus::Pending)
                        && let Ok(w) = self.team_store.update_worker(
                            &worker.worker_id,
                            TeamWorkerStatus::Paused,
                            None,
                            None,
                            None,
                            Some(None),
                            None,
                        )
                    {
                        self.emit_worker_updated(&w, "frozen_policy_change");
                    }
                }
                if let Ok(updated) = self.team_store.set_team_status(
                    &team.team_id,
                    TeamRunStatus::Paused,
                    Some("ERR_POLICY_CHANGED: project switched to high sensitivity; subscription workers frozen"),
                ) {
                    self.emit_team_updated(&updated, "policy_frozen");
                }
            }
        }
    }

    /// Called by `V2Manager` when `v2.project.remove` deletes a project.
    pub fn on_project_removed(&self, project_id: &str) {
        if let Ok(teams) = self.team_store.active_teams_for_project(project_id) {
            for team in teams {
                let _ = self.cancel_team(&team.team_id, Some("project removed"));
            }
        }
    }

    /// Called by `V2Manager` after `v2.approval.decide` settles a HighSensitivity approval.
    pub fn on_approval_decided(self: &Arc<Self>, approval: &ApprovalRecord, approved: bool) {
        let Ok(Some(team)) = self.team_store.find_team_by_approval(&approval.approval_id) else {
            return;
        };
        if team.status != TeamRunStatus::AwaitingApproval {
            return;
        }
        if approved {
            let lead_active = self
                .team_store
                .list_workers(&team.team_id)
                .unwrap_or_default()
                .iter()
                .any(|w| w.role == "lead" && w.active_graph_id.is_some());
            let resume_status = if lead_active { TeamRunStatus::Planning } else { TeamRunStatus::Running };
            if let Ok(updated) = self.team_store.set_team_approval(&team.team_id, resume_status, None) {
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
                if current.is_some_and(|t| t.status.is_active())
                    && let Ok(failed) =
                        this.team_store.set_team_status(&tid, TeamRunStatus::Failed, Some(&e.to_string()))
                {
                    this.emit_team_updated(&failed, "failed");
                }
            }
            let mut set = this.running_teams.lock().unwrap_or_else(|e| e.into_inner());
            set.remove(&tid);
            this.ended.notify_all();
        });
    }

    fn drive_team(&self, team_id: &str) -> Result<(), M1Error> {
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
                let paused = self.team_store.set_team_status(
                    team_id,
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

            // Pick next unfinished feature in order.
            let next_feature = team
                .features
                .iter()
                .find(|f| !matches!(f.status, TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled))
                .cloned();

            let Some(feature) = next_feature else {
                // Every non-cancelled feature has passed! Propose integration.
                let passed_count =
                    team.features.iter().filter(|f| f.status == TeamFeatureStatus::Passed).count();
                if passed_count == 0 {
                    let failed = self.team_store.set_team_status(
                        team_id,
                        TeamRunStatus::Failed,
                        Some("no passed features available for integration"),
                    )?;
                    self.emit_team_updated(&failed, "failed");
                    return Ok(());
                }
                self.run_propose_integration(&team, &project)?;
                return Ok(());
            };

            match feature.status {
                TeamFeatureStatus::Pending | TeamFeatureStatus::Implementing | TeamFeatureStatus::Fixing => {
                    if !self.run_implement_or_fix(&team, &project, &feature)? {
                        return Ok(());
                    }
                }
                TeamFeatureStatus::Reviewing => {
                    if !self.run_review_gate(&team, &project, &feature)? {
                        return Ok(());
                    }
                }
                TeamFeatureStatus::AwaitingUser => {
                    let paused = self.team_store.set_team_status(
                        team_id,
                        TeamRunStatus::AwaitingUser,
                        feature.error.as_deref(),
                    )?;
                    self.emit_team_updated(&paused, "awaiting_user");
                    return Ok(());
                }
                TeamFeatureStatus::Failed => {
                    let failed = self.team_store.set_team_status(
                        team_id,
                        TeamRunStatus::Failed,
                        feature.error.as_deref(),
                    )?;
                    self.emit_team_updated(&failed, "failed");
                    return Ok(());
                }
                TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled => {}
            }
        }
    }

    /// Real LLM Lead planning phase: invokes the Lead worker in `ReadOnlySnapshot`, parses any
    /// structured `LeadToolCall` JSON (`create_team_plan`), journals it in `team_tool_calls`, and
    /// advances the team to `running`.
    fn run_planning_phase(&self, team: &TeamRun, project: &ProjectRecord) -> Result<bool, M1Error> {
        let workers = self.team_store.list_workers(&team.team_id)?;
        let lead_worker = match workers.into_iter().find(|w| w.role == "lead") {
            Some(w) => w,
            None => {
                let rb = team
                    .role_bindings
                    .get("lead")
                    .or_else(|| team.role_bindings.values().next())
                    .ok_or_else(|| M1Error::new(ErrorCode::Internal, "missing lead binding"))?;
                self.team_store.create_worker(NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: None,
                    name: format!("Lead ({})", rb.alias.as_deref().unwrap_or(&rb.model)),
                    role: "lead".into(),
                    harness: rb.harness.clone(),
                    model: rb.model.clone(),
                    effort: rb.effort.clone(),
                    workspace_mode: WorkspaceMode::ReadOnlySnapshot,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                })?
            }
        };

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
             Validated role bindings (immutable, no silent fallback):\n{}\n\n\
             Initial features:\n{}\n\n\
             Emit a JSON tool call matching:\n\
             {{\"tool\":\"create_team_plan\",\"features\":[{{\"feature_id\":\"...\",\"title\":\"...\",\"description\":\"...\",\"role\":\"implementer\"}}],\"role_bindings\":{{...}},\"loop_policy\":\"per_feature_review\"}}\n",
            team.team_id,
            team.goal,
            serde_json::to_string_pretty(&team.role_bindings)?,
            serde_json::to_string_pretty(&feature_json)?,
        );

        let result = match self.execute_worker_turn(
            team,
            project,
            &lead_worker,
            Path::new(&project.repo_path),
            &prompt,
            WorkspaceMode::ReadOnlySnapshot,
        )? {
            WorkerTurnOutcome::Completed(out) => out,
            WorkerTurnOutcome::WaitingForApproval
            | WorkerTurnOutcome::Paused
            | WorkerTurnOutcome::Stopped => {
                return Ok(false);
            }
            WorkerTurnOutcome::Failed(why) => {
                let failed =
                    self.team_store.set_team_status(&team.team_id, TeamRunStatus::Failed, Some(&why))?;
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

        // If Lead emitted a structured `create_team_plan` tool call, apply its feature refinements
        // while strictly preserving preflight-validated role_bindings (never allowing silent swap).
        let tool_calls = parse_lead_tool_calls(&result.summary);
        let mut applied_features: Option<Vec<NewTeamFeatureInput>> = None;
        let mut loop_policy = default_loop_policy();
        for call in tool_calls {
            if let LeadToolCall::CreateTeamPlan { features, loop_policy: lp, .. } = call
                && !features.is_empty()
            {
                let mut valid = Vec::new();
                for (i, f) in features.into_iter().enumerate() {
                    let fid = if f.feature_id.trim().is_empty() {
                        format!("feature-{}", i + 1)
                    } else {
                        f.feature_id.trim().to_owned()
                    };
                    let role = if team.role_bindings.contains_key(&f.role) {
                        f.role
                    } else {
                        team.features.first().map(|x| x.role.clone()).unwrap_or_else(|| "implementer".into())
                    };
                    valid.push(NewTeamFeatureInput {
                        feature_id: fid,
                        title: f.title,
                        description: f.description,
                        role,
                    });
                }
                if !valid.is_empty() {
                    applied_features = Some(valid);
                    loop_policy = lp;
                }
            }
        }

        let team = if let Some(feats) = applied_features {
            self.team_store.replace_features(&team.team_id, &feats, team.max_review_rounds)?
        } else {
            team.clone()
        };

        let _ = self.team_store.record_tool_call(
            &team.team_id,
            "create_team_plan",
            &json!({
                "features": team.features.iter().map(|f| json!({"feature_id": f.feature_id, "title": f.title, "role": f.role})).collect::<Vec<_>>(),
                "role_bindings": team.role_bindings,
                "loop_policy": loop_policy,
            }),
            Some(&json!({ "feature_count": team.features.len(), "status": "planned" })),
            "completed",
        );

        let updated_lead = self.team_store.update_worker(
            &lead_worker.worker_id,
            TeamWorkerStatus::Waiting,
            None,
            None,
            None,
            Some(None),
            Some(&json!({ "phase": "planning", "summary": scrub(&result.summary) })),
        )?;
        self.emit_worker_updated(&updated_lead, "planned");

        let running = self.team_store.set_team_status(&team.team_id, TeamRunStatus::Running, None)?;
        self.emit_team_updated(&running, "running");
        Ok(true)
    }

    /// Runs the Implementer Worker in an isolated Git worktree (`WriteSubset`), applies its diff
    /// and commits to the feature branch, and advances the feature to `reviewing`.
    fn run_implement_or_fix(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
    ) -> Result<bool, M1Error> {
        let rb = team.role_bindings.get(&feature.role).ok_or_else(|| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("role {:?} not bound in team {}", feature.role, team.team_id),
            )
        })?;
        // Re-check provider auth & project sensitivity before launching worker (no silent downgrade).
        self.ensure_runtime_allowed(project, rb)?;

        let repo_dir = PathBuf::from(&project.repo_path);
        let is_fix = feature.status == TeamFeatureStatus::Fixing;
        let next_round = feature.current_round + 1;

        // Spawn or reuse the feature's Implementer Worker.
        let worker = match feature.implementer_worker_id.as_deref() {
            Some(wid) => {
                let w = self.team_store.get_worker(wid)?;
                if w.status == TeamWorkerStatus::Paused {
                    return Ok(false);
                }
                if matches!(w.status, TeamWorkerStatus::Discarded | TeamWorkerStatus::Cancelled) {
                    return Ok(false);
                }
                w
            }
            None => {
                let created = self.team_store.create_worker(NewTeamWorkerInput {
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
                })?;
                let _ = self.team_store.record_tool_call(
                    &team.team_id,
                    "spawn_worker",
                    &json!({
                        "worker_id": created.worker_id,
                        "name": created.name,
                        "role": created.role,
                        "feature_id": feature.feature_id,
                        "harness": created.harness,
                        "model": created.model,
                        "effort": created.effort,
                        "workspace_mode": WorkspaceMode::WriteSubset,
                    }),
                    Some(&json!({ "worker_id": created.worker_id })),
                    "completed",
                );
                self.emit_worker_updated(&created, "spawned");
                created
            }
        };

        // Ensure isolated Git worktree exists for this Implementer Worker.
        let (worktree_path, branch_name, base_sha) =
            self.ensure_worker_worktree(&repo_dir, project, team, feature, &worker)?;
        let worker = self.team_store.update_worker(
            &worker.worker_id,
            TeamWorkerStatus::Running,
            Some(next_round),
            Some(Some(&worktree_path.display().to_string())),
            Some(Some(&branch_name)),
            None,
            None,
        )?;
        self.emit_worker_updated(&worker, "running");

        let next_feat_status =
            if is_fix { TeamFeatureStatus::Fixing } else { TeamFeatureStatus::Implementing };
        let team = self.team_store.update_feature(
            &team.team_id,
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

        // Drain any pending user steer messages for this worker (already scrubbed!).
        let steers = self.team_store.drain_pending_steers(&worker.worker_id)?;
        let steer_section = if steers.is_empty() {
            String::new()
        } else {
            let joined = steers.iter().map(|m| format!("- {}", m.content)).collect::<Vec<_>>().join("\n");
            format!("\n\n[User Steer Guidance]\n{joined}\n")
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
             Feature: {}\nDescription: {}\nOverall Team Goal: {}{}{}",
            feature.feature_id,
            next_round,
            if is_fix { "fix" } else { "implement" },
            feature.title,
            feature.description,
            team.goal,
            review_fix_section,
            steer_section,
        );

        let brief_msg = self.team_store.append_worker_message(
            &worker.worker_id,
            &team.team_id,
            "lead_to_worker",
            "lead",
            &brief,
            true,
        )?;
        self.emit_worker_message(&brief_msg);

        let outcome = self.execute_worker_turn(
            &team,
            project,
            &worker,
            &worktree_path,
            &brief,
            WorkspaceMode::WriteSubset,
        )?;
        let out = match outcome {
            WorkerTurnOutcome::Completed(o) => o,
            WorkerTurnOutcome::WaitingForApproval
            | WorkerTurnOutcome::Paused
            | WorkerTurnOutcome::Stopped => {
                return Ok(false);
            }
            WorkerTurnOutcome::Failed(why) => {
                let w = self.team_store.update_worker(
                    &worker.worker_id,
                    TeamWorkerStatus::Failed,
                    None,
                    None,
                    None,
                    Some(None),
                    Some(&json!({ "error": scrub(&why) })),
                )?;
                self.emit_worker_updated(&w, "failed");
                let failed_team = self.team_store.update_feature(
                    &team.team_id,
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
                )?;
                let failed_team = self.team_store.set_team_status(
                    &failed_team.team_id,
                    TeamRunStatus::Failed,
                    Some(&why),
                )?;
                self.emit_team_updated(&failed_team, "feature_failed");
                return Ok(false);
            }
        };

        // Apply the agent's diff (if any) into the isolated feature worktree and commit.
        if !out.diff.trim().is_empty() {
            apply_patch_and_commit(
                &worktree_path,
                &out.diff,
                &format!(
                    "team({}): {} ({} round {})",
                    team.team_id,
                    feature.feature_id,
                    if is_fix { "fix" } else { "implement" },
                    next_round
                ),
            )?;
        }

        let commit_sha = git_rev_parse_head(&worktree_path)?;
        let diff_ref = format!("{base_sha}..{commit_sha}");
        let diff_stat =
            run_git(&worktree_path, &["diff", "--stat", &diff_ref], None)?.stdout.trim().to_owned();
        let test_log = if out.log.trim().is_empty() { out.summary.clone() } else { out.log.clone() };

        let report_val = json!({
            "feature_id": feature.feature_id,
            "round": next_round,
            "commit_sha": commit_sha,
            "base_sha": base_sha,
            "diff_ref": diff_ref,
            "diff_stat": diff_stat,
            "changed_files": out.changed_files,
            "summary": scrub(&out.summary),
            "test_log": scrub(&test_log),
        });
        let w = self.team_store.update_worker(
            &worker.worker_id,
            TeamWorkerStatus::Waiting,
            Some(next_round),
            None,
            None,
            Some(None),
            Some(&report_val),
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

        let next_status = if team.role_bindings.contains_key("reviewer") {
            TeamFeatureStatus::Reviewing
        } else {
            TeamFeatureStatus::Passed
        };
        let updated_team = self.team_store.update_feature(
            &team.team_id,
            &feature.feature_id,
            next_status,
            None,
            None,
            Some(&worker.worker_id),
            None,
            Some(&base_sha),
            Some(&commit_sha),
            Some(&diff_ref),
            Some(&diff_stat),
            Some(&test_log),
            None,
            None,
        )?;
        self.emit_team_updated(&updated_team, next_status.as_str());
        Ok(true)
    }

    /// Runs the Reviewer Worker strictly in `ReadOnlySnapshot`, parses and enforces the structured
    /// Review JSON Gate (P0/P1 -> automatic fix bounce, P2-only -> PASS, max rounds -> awaiting_user).
    fn run_review_gate(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        feature: &TeamFeature,
    ) -> Result<bool, M1Error> {
        let Some(rev_rb) = team.role_bindings.get("reviewer") else {
            let updated = self.team_store.update_feature(
                &team.team_id,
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
        self.ensure_runtime_allowed(project, rev_rb)?;

        let impl_wid = feature.implementer_worker_id.as_deref().ok_or_else(|| {
            M1Error::new(ErrorCode::Internal, "feature in reviewing state has no implementer worker")
        })?;
        let impl_worker = self.team_store.get_worker(impl_wid)?;
        let worktree_path =
            PathBuf::from(impl_worker.worktree_path.as_deref().ok_or_else(|| {
                M1Error::new(ErrorCode::Internal, "implementer worker has no worktree_path")
            })?);
        let repo_dir = PathBuf::from(&project.repo_path);

        let review_round = feature.current_round + 1;
        let reviewer_worker = match feature.reviewer_worker_id.as_deref() {
            Some(wid) => {
                let w = self.team_store.get_worker(wid)?;
                if w.status == TeamWorkerStatus::Paused {
                    return Ok(false);
                }
                if matches!(w.status, TeamWorkerStatus::Discarded | TeamWorkerStatus::Cancelled) {
                    return Ok(false);
                }
                w
            }
            None => {
                let created = self.team_store.create_worker(NewTeamWorkerInput {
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
                    // Reviewer is ALWAYS forced to ReadOnlySnapshot.
                    workspace_mode: WorkspaceMode::ReadOnlySnapshot,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                })?;
                let _ = self.team_store.record_tool_call(
                    &team.team_id,
                    "spawn_worker",
                    &json!({
                        "worker_id": created.worker_id,
                        "name": created.name,
                        "role": "reviewer",
                        "feature_id": feature.feature_id,
                        "harness": created.harness,
                        "model": created.model,
                        "effort": created.effort,
                        "workspace_mode": WorkspaceMode::ReadOnlySnapshot,
                    }),
                    Some(&json!({ "worker_id": created.worker_id })),
                    "completed",
                );
                self.emit_worker_updated(&created, "spawned");
                created
            }
        };

        let reviewer_worker = self.team_store.update_worker(
            &reviewer_worker.worker_id,
            TeamWorkerStatus::Running,
            Some(review_round),
            None,
            None,
            None,
            None,
        )?;
        self.emit_worker_updated(&reviewer_worker, "reviewing");

        let diff_ref = feature.diff_ref.as_deref().unwrap_or("HEAD~1..HEAD");
        let full_diff =
            run_git(&worktree_path, &["diff", diff_ref], None).map(|o| o.stdout).unwrap_or_default();
        let diff_excerpt = clip_str(&full_diff, MAX_DIFF_IN_PROMPT);

        let steers = self.team_store.drain_pending_steers(&reviewer_worker.worker_id)?;
        let steer_section = if steers.is_empty() {
            String::new()
        } else {
            let joined = steers.iter().map(|m| format!("- {}", m.content)).collect::<Vec<_>>().join("\n");
            format!("\n\n[User Steer Guidance]\n{joined}\n")
        };

        let prompt = format!(
            "[WOVRA_TEAM_ROLE=reviewer]\n[WOVRA_TEAM_MODE=ReadOnlySnapshot]\n\
             [WOVRA_TEAM_FEATURE={}]\n[WOVRA_TEAM_ROUND={}/{}]\n\
             Review this feature in READ-ONLY mode. Do NOT modify any files.\n\
             Overall Team Goal: {}\n\
             Feature: {}\nDescription: {}\nDiff Ref: {}\nDiff Stat:\n{}\n\n\
             Unified Diff:\n{}\n\nTest Log:\n{}{}\n\
             Return ONLY a valid JSON object matching this exact schema:\n\
             {{\"verdict\":\"PASS\"|\"CHANGES_REQUESTED\",\"summary\":\"...\",\"findings\":[{{\"severity\":\"P0\"|\"P1\"|\"P2\",\"file\":\"...\",\"line\":1,\"issue\":\"...\",\"suggestion\":\"...\"}}]}}",
            feature.feature_id,
            review_round,
            feature.max_rounds,
            team.goal,
            feature.title,
            feature.description,
            diff_ref,
            feature.diff_stat.as_deref().unwrap_or(""),
            diff_excerpt,
            feature.test_log.as_deref().unwrap_or(""),
            steer_section,
        );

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

        // Capture pre-review repo & implementer worktree state to assert ReadOnlySnapshot integrity.
        let main_head_before = git_rev_parse_head(&repo_dir)?;
        let main_status_before = run_git(&repo_dir, &["status", "--porcelain"], None)?.stdout;
        let wt_head_before = git_rev_parse_head(&worktree_path)?;
        let wt_status_before = run_git(&worktree_path, &["status", "--porcelain"], None)?.stdout;

        let outcome = self.execute_worker_turn(
            team,
            project,
            &reviewer_worker,
            &worktree_path,
            &prompt,
            WorkspaceMode::ReadOnlySnapshot,
        )?;

        // Assert ReadOnlySnapshot: neither main repo nor implementer worktree was mutated.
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

        let out = match outcome {
            WorkerTurnOutcome::Completed(o) => o,
            WorkerTurnOutcome::WaitingForApproval
            | WorkerTurnOutcome::Paused
            | WorkerTurnOutcome::Stopped => {
                return Ok(false);
            }
            WorkerTurnOutcome::Failed(why) => {
                let w = self.team_store.update_worker(
                    &reviewer_worker.worker_id,
                    TeamWorkerStatus::Failed,
                    Some(review_round),
                    None,
                    None,
                    Some(None),
                    Some(&json!({ "error": scrub(&why) })),
                )?;
                self.emit_worker_updated(&w, "review_failed");
                let _ = self.team_store.update_feature(
                    &team.team_id,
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
                )?;
                let failed =
                    self.team_store.set_team_status(&team.team_id, TeamRunStatus::Failed, Some(&why))?;
                self.emit_team_updated(&failed, "review_failed");
                return Ok(false);
            }
        };

        // Strict structured Review JSON parsing — NEVER misclassify corrupted/invalid output as PASS!
        let report = match parse_review_report(&out.summary) {
            Ok(r) => r,
            Err(e) => {
                let err_str = e.to_string();
                let w = self.team_store.update_worker(
                    &reviewer_worker.worker_id,
                    TeamWorkerStatus::Failed,
                    Some(review_round),
                    None,
                    None,
                    Some(None),
                    Some(&json!({ "error": scrub(&err_str), "raw": scrub(&out.summary) })),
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
                let _ = self.team_store.update_feature(
                    &team.team_id,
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
                    Some(&err_str),
                )?;
                let failed =
                    self.team_store.set_team_status(&team.team_id, TeamRunStatus::Failed, Some(&err_str))?;
                self.emit_team_updated(&failed, "invalid_review_report");
                return Ok(false);
            }
        };

        let report_val = serde_json::to_value(&report)?;
        let w = self.team_store.update_worker(
            &reviewer_worker.worker_id,
            TeamWorkerStatus::Waiting,
            Some(review_round),
            None,
            None,
            Some(None),
            Some(&report_val),
        )?;
        self.emit_worker_updated(&w, "review_completed");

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
                let updated = self.team_store.update_feature(
                    &team.team_id,
                    &feature.feature_id,
                    TeamFeatureStatus::Passed,
                    Some(review_round),
                    None,
                    None,
                    Some(&reviewer_worker.worker_id),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&report),
                    None,
                )?;
                self.emit_team_updated(&updated, "feature_passed");
                Ok(true)
            }
            ReviewVerdict::ChangesRequested => {
                if review_round >= feature.max_rounds {
                    let pause_reason = format!(
                        "ERR_MAX_REVIEW_ROUNDS_REACHED: feature {:?} reached {review_round}/{} review rounds without PASS; awaiting user decision",
                        feature.feature_id, feature.max_rounds
                    );
                    let _ = self.team_store.update_feature(
                        &team.team_id,
                        &feature.feature_id,
                        TeamFeatureStatus::AwaitingUser,
                        Some(review_round),
                        None,
                        None,
                        Some(&reviewer_worker.worker_id),
                        None,
                        None,
                        None,
                        None,
                        None,
                        Some(&report),
                        Some(&pause_reason),
                    )?;
                    let awaiting = self.team_store.set_team_status(
                        &team.team_id,
                        TeamRunStatus::AwaitingUser,
                        Some(&pause_reason),
                    )?;
                    self.emit_team_updated(&awaiting, "awaiting_user");
                    return Ok(false);
                }

                // Bounce P0/P1 findings back to Implementer Worker via `send_to_worker`.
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
                let _ = self.team_store.record_tool_call(
                    &team.team_id,
                    "send_to_worker",
                    &json!({
                        "worker_id": impl_wid,
                        "round": review_round,
                        "message": scrub(&bounce_text),
                    }),
                    Some(&json!({ "delivered": true })),
                    "completed",
                );
                let bounce_msg = self.team_store.append_worker_message(
                    impl_wid,
                    &team.team_id,
                    "lead_to_worker",
                    "lead",
                    &bounce_text,
                    true,
                )?;
                self.emit_worker_message(&bounce_msg);

                let updated = self.team_store.update_feature(
                    &team.team_id,
                    &feature.feature_id,
                    TeamFeatureStatus::Fixing,
                    Some(review_round),
                    None,
                    None,
                    Some(&reviewer_worker.worker_id),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&report),
                    None,
                )?;
                self.emit_team_updated(&updated, "feature_fixing");
                Ok(true)
            }
        }
    }

    /// Composes all passed feature commits onto a candidate branch without touching `target_branch`,
    /// persists `IntegrationProposal`, and enters `awaiting_integration`.
    fn run_propose_integration(&self, team: &TeamRun, project: &ProjectRecord) -> Result<(), M1Error> {
        let repo_dir = PathBuf::from(&project.repo_path);
        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        let expected_target_sha = git_rev_parse_branch(&repo_dir, &team.target_branch)?;
        let candidate_branch = format!("wovra-team/{}/candidate", team.team_id);
        let temp_wt = self.worktree_root.join(&team.team_id).join(format!("candidate-{}", now_wall_ms()));
        if let Some(parent) = temp_wt.parent() {
            ensure_private_dir(parent)?;
        }
        // Clean up any stale candidate branch from an interrupted previous attempt.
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

        let mut feature_commits = Vec::new();
        let compose_res: Result<(), M1Error> = (|| {
            for feat in &team.features {
                if feat.status != TeamFeatureStatus::Passed {
                    continue;
                }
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

        let candidate_sha_res = compose_res.and_then(|()| {
            let sha = git_rev_parse_head(&temp_wt)?;
            let range = format!("{expected_target_sha}..{sha}");
            let stat = run_git(&temp_wt, &["diff", "--stat", &range], None)?.stdout.trim().to_owned();
            Ok((sha, stat))
        });

        let _ = run_git(&repo_dir, &["worktree", "remove", "--force", &temp_wt.display().to_string()], None);
        let _ = fs::remove_dir_all(&temp_wt);

        let (candidate_sha, diff_stat) = candidate_sha_res?;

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
            diff_stat: diff_stat.clone(),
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
                "diff_stat": diff_stat,
            })),
            "completed",
        );

        let awaiting = self.team_store.set_integration_proposal(
            &team.team_id,
            &proposal,
            TeamRunStatus::AwaitingIntegration,
        )?;
        self.emit_team_updated(&awaiting, "awaiting_integration");
        Ok(())
    }

    // ------------------------------------------------------------------ M1Engine Execution Bridge

    fn execute_worker_turn(
        &self,
        team: &TeamRun,
        project: &ProjectRecord,
        worker: &TeamWorker,
        work_dir: &Path,
        prompt: &str,
        workspace_mode: WorkspaceMode,
    ) -> Result<WorkerTurnOutcome, M1Error> {
        let engine_kind = harness_to_engine_kind(&worker.harness)?;

        // Check for crash-recovery: if this worker already has an active_graph_id, resume polling it!
        let graph_id = if let Some(existing_gid) = worker.active_graph_id.clone() {
            if let Ok(g) = self.m1.get_graph(&existing_gid) {
                let ended = g.node(NODE).is_ok_and(|n| {
                    !matches!(n.status, NodeStatus::Pending | NodeStatus::Queued | NodeStatus::Running)
                });
                if !ended {
                    if project.is_strict() {
                        // If waiting for approval, stay in awaiting_approval.
                        if let Some(a) = self.v2_store.approval_of_graph(&existing_gid)?
                            && a.state == "pending"
                        {
                            let awaiting = self.team_store.set_team_approval(
                                &team.team_id,
                                TeamRunStatus::AwaitingApproval,
                                Some(&a.approval_id),
                            )?;
                            self.emit_team_updated(&awaiting, "awaiting_approval");
                            return Ok(WorkerTurnOutcome::WaitingForApproval);
                        }
                    }
                    let _ = self.m1.start_graph(&existing_gid);
                }
                existing_gid
            } else {
                self.create_and_start_worker_graph(
                    team,
                    project,
                    worker,
                    engine_kind,
                    work_dir,
                    prompt,
                    workspace_mode,
                )?
            }
        } else {
            self.create_and_start_worker_graph(
                team,
                project,
                worker,
                engine_kind,
                work_dir,
                prompt,
                workspace_mode,
            )?
        };

        // If `create_and_start_worker_graph` paused for HighSensitivity approval, stop here.
        let latest_team = self.team_store.get_team(&team.team_id)?;
        if latest_team.status == TeamRunStatus::AwaitingApproval {
            return Ok(WorkerTurnOutcome::WaitingForApproval);
        }

        // Poll M1Engine graph until completion, cancel, pause, policy change, or daemon shutdown.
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
            if matches!(cur_worker.status, TeamWorkerStatus::Discarded | TeamWorkerStatus::Cancelled) {
                return Ok(WorkerTurnOutcome::Stopped);
            }
            let cur_proj = self.v2_store.get_project(&team.project_id)?;
            if cur_proj.policy_version != team.policy_version {
                let _ = self.m1.discard_node(&graph_id, NODE);
                let paused = self.team_store.set_team_status(
                    &team.team_id,
                    TeamRunStatus::Paused,
                    Some("ERR_POLICY_CHANGED: project policy changed while worker was running"),
                )?;
                self.emit_team_updated(&paused, "policy_frozen");
                return Ok(WorkerTurnOutcome::Paused);
            }

            let g = self.m1.get_graph(&graph_id)?;
            let node = g.node(NODE)?;
            let ended =
                !matches!(node.status, NodeStatus::Pending | NodeStatus::Queued | NodeStatus::Running);
            if ended {
                let _ = self.team_store.update_worker(
                    &worker.worker_id,
                    cur_worker.status,
                    None,
                    None,
                    None,
                    Some(None),
                    None,
                );
                return match node.status {
                    NodeStatus::Completed => {
                        let diff = if workspace_mode == WorkspaceMode::WriteSubset {
                            self.read_full_node_diff(&graph_id)?
                        } else {
                            String::new()
                        };
                        let log = self.m1.node_log(&graph_id, NODE).unwrap_or_default();
                        Ok(WorkerTurnOutcome::Completed(WorkerTurnOutput {
                            summary: node.summary.clone(),
                            diff,
                            log,
                            changed_files: node.changed_files.clone(),
                        }))
                    }
                    NodeStatus::Discarded => Ok(WorkerTurnOutcome::Stopped),
                    NodeStatus::Reconciling => {
                        let why = format!(
                            "ERR_INTERRUPTED_RECONCILING: {}",
                            if node.summary.trim().is_empty() {
                                "worker interrupted by daemon restart; cost and progress unknown"
                            } else {
                                node.summary.trim()
                            }
                        );
                        let _ = self.m1.discard_node(&graph_id, NODE);
                        let awaiting = self.team_store.set_team_status(
                            &team.team_id,
                            TeamRunStatus::AwaitingUser,
                            Some(&why),
                        )?;
                        self.emit_team_updated(&awaiting, "awaiting_user_reconcile");
                        Ok(WorkerTurnOutcome::Paused)
                    }
                    _ => Ok(WorkerTurnOutcome::Failed(if node.summary.trim().is_empty() {
                        g.last_error.unwrap_or_else(|| "worker task failed".into())
                    } else {
                        node.summary.clone()
                    })),
                };
            }
            if let Some(err) = g.last_error.as_deref()
                && node.status != NodeStatus::Running
            {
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
        engine_kind: AgentEngineKind,
        work_dir: &Path,
        prompt: &str,
        workspace_mode: WorkspaceMode,
    ) -> Result<String, M1Error> {
        let paths = match workspace_mode {
            WorkspaceMode::WriteSubset => allowed_paths(work_dir)?,
            // ReadOnlySnapshot locks allowed_paths to a nonexistent sentinel so any attempted
            // modification to repository files is caught and rejected by M1Engine.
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

        self.team_store.update_worker(
            &worker.worker_id,
            TeamWorkerStatus::Running,
            None,
            None,
            None,
            Some(Some(&graph.id)),
            None,
        )?;

        if project.is_strict() {
            // HighSensitivity projects ALWAYS require per-task user approval via V2Store!
            let approval = self.v2_store.request_approval(&ApprovalRequest {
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
            })?;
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
            let awaiting = self.team_store.set_team_approval(
                &team.team_id,
                TeamRunStatus::AwaitingApproval,
                Some(&approval.approval_id),
            )?;
            self.emit_team_updated(&awaiting, "awaiting_approval");
            return Ok(graph.id);
        }

        if let Err(e) = self.m1.start_graph(&graph.id) {
            let _ = self.m1.discard_node(&graph.id, NODE);
            let _ = self.team_store.update_worker(
                &worker.worker_id,
                TeamWorkerStatus::Failed,
                None,
                None,
                None,
                Some(None),
                None,
            );
            return Err(e);
        }
        Ok(graph.id)
    }

    fn read_full_node_diff(&self, graph_id: &str) -> Result<String, M1Error> {
        let mut out = String::new();
        let mut offset = 0u64;
        loop {
            let v = self.m1.diff_chunk(&DiffQuery {
                graph_id: graph_id.to_owned(),
                candidate_id: None,
                attempt_id: None,
                node_id: NODE.to_owned(),
                offset,
                limit: 128 * 1024,
            })?;
            if !v["ready"].as_bool().unwrap_or(false) {
                break;
            }
            if let Some(chunk) = v["chunk"].as_str() {
                out.push_str(chunk);
            }
            if out.len() as u64 > MAX_DIFF_APPLY_BYTES {
                return Err(M1Error::new(
                    ErrorCode::Git,
                    format!("worker diff exceeds {MAX_DIFF_APPLY_BYTES} bytes limit"),
                ));
            }
            if v["eof"].as_bool().unwrap_or(true) {
                break;
            }
            let next = v["next_offset"].as_u64().unwrap_or(offset);
            if next <= offset {
                break;
            }
            offset = next;
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ Worktree Management

    fn ensure_worker_worktree(
        &self,
        repo_dir: &Path,
        project: &ProjectRecord,
        team: &TeamRun,
        feature: &TeamFeature,
        worker: &TeamWorker,
    ) -> Result<(PathBuf, String, String), M1Error> {
        if let (Some(wt), Some(br)) = (worker.worktree_path.as_deref(), worker.branch_name.as_deref()) {
            let wt_path = PathBuf::from(wt);
            if wt_path.is_dir() {
                self.v2_store.register_team_worktree(&project.project_id, &wt_path)?;
                let base = feature.base_sha.clone().unwrap_or_else(|| {
                    git_rev_parse_branch(repo_dir, &team.target_branch).unwrap_or_default()
                });
                return Ok((wt_path, br.to_owned(), base));
            }
        }

        let lock = self.repo_lock(&project.repo_path);
        let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());

        let base_sha = match feature.base_sha.clone() {
            Some(s) => s,
            None => git_rev_parse_branch(repo_dir, &team.target_branch)?,
        };
        let safe_fid = sanitize_branch_part(&feature.feature_id);
        let branch_name = format!("wovra-team/{}/{}", team.team_id, safe_fid);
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
        Ok((canon, branch_name, base_sha))
    }

    fn cleanup_worktree(&self, repo_dir: Option<&Path>, wt: &Path, branch: Option<&str>) -> bool {
        let _ = self.v2_store.unregister_team_worktree(wt);
        let _ = self.m1.forget_project(wt);
        let mut removed = false;
        if let Some(repo) = repo_dir {
            if let Ok(out) =
                run_git(repo, &["worktree", "remove", "--force", &wt.display().to_string()], None)
                && out.success()
            {
                removed = true;
            }
            let _ = run_git(repo, &["worktree", "prune"], None);
            if let Some(br) = branch {
                let _ = run_git(repo, &["branch", "-D", br], None);
            }
        }
        if wt.exists() && fs::remove_dir_all(wt).is_ok() {
            removed = true;
        }
        removed || !wt.exists()
    }

    fn cleanup_team_worktrees(&self, repo_dir: &Path, team_id: &str, candidate_branch: Option<&str>) {
        if let Ok(workers) = self.team_store.list_workers(team_id) {
            for w in workers {
                if let Some(wt) = w.worktree_path.as_deref() {
                    self.cleanup_worktree(Some(repo_dir), Path::new(wt), w.branch_name.as_deref());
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
                        None,
                    );
                }
            }
        }
        if let Some(br) = candidate_branch {
            let _ = run_git(repo_dir, &["branch", "-D", br], None);
        }
        let _ = fs::remove_dir_all(self.worktree_root.join(team_id));
    }

    // ------------------------------------------------------------------ Helpers & Validation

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

    /// Resolves a role binding AND runs strict preflight against `ModelCatalogService` + `EgressManager`.
    /// Never silently falls back to another model/harness!
    fn resolve_and_preflight_role(
        &self,
        project: &ProjectRecord,
        role: &str,
        spec: &RoleBindingInput,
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

        if let Err(e) = self.ensure_runtime_allowed(project, &binding) {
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

    fn ensure_runtime_allowed(
        &self,
        project: &ProjectRecord,
        rb: &RoleRuntimeBinding,
    ) -> Result<(), M1Error> {
        // ADR-002 redline: HighSensitivity projects NEVER allow Antigravity (no brokered strict route).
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
        Ok(())
    }

    fn emit_team_updated(&self, team: &TeamRun, action: &str) {
        self.events.emit(
            TEAM_UPDATED,
            json!({
                "action": action,
                "team_id": team.team_id,
                "project_id": team.project_id,
                "session_id": team.session_id,
                "status": team.status,
                "version": team.version,
                "team": team,
            }),
        );
    }

    fn emit_worker_updated(&self, worker: &TeamWorker, action: &str) {
        self.events.emit(
            TEAM_WORKER_UPDATED,
            json!({
                "action": action,
                "team_id": worker.team_id,
                "worker_id": worker.worker_id,
                "feature_id": worker.feature_id,
                "role": worker.role,
                "status": worker.status,
                "worker": worker,
            }),
        );
    }

    fn emit_worker_message(&self, msg: &TeamWorkerMessage) {
        self.events.emit(
            TEAM_WORKER_MESSAGE,
            json!({
                "team_id": msg.team_id,
                "worker_id": msg.worker_id,
                "message": msg,
            }),
        );
    }
}

struct WorkerTurnOutput {
    summary: String,
    diff: String,
    log: String,
    changed_files: Vec<String>,
}

enum WorkerTurnOutcome {
    Completed(WorkerTurnOutput),
    WaitingForApproval,
    Paused,
    Stopped,
    Failed(String),
}

// ------------------------------------------------------------------ Strict Review JSON Parsing

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReviewReport {
    verdict: ReviewVerdict,
    summary: String,
    #[serde(default)]
    findings: Vec<ReviewFinding>,
}

/// Strictly parses a Reviewer Worker's structured Review JSON and enforces the Review Gate rule:
/// - Any corrupted JSON or invalid verdict returns `Err(ERR_INVALID_REVIEW_REPORT)` (never PASS!).
/// - Any `P0` or `P1` finding forces `verdict = ReviewVerdict::ChangesRequested` even if the model
///   claimed `PASS` (setting `verdict_overridden = true`).
/// - P2-only findings are preserved and allow `PASS`.
pub fn parse_review_report(raw: &str) -> Result<ReviewReport, M1Error> {
    let json_slice = extract_json_object(raw).ok_or_else(|| {
        M1Error::new(
            ErrorCode::InvalidArgument,
            "ERR_INVALID_REVIEW_REPORT: reviewer output does not contain a valid JSON object",
        )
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
    let findings: Vec<ReviewFinding> = parsed
        .findings
        .into_iter()
        .map(|f| ReviewFinding {
            severity: f.severity,
            file: scrub(f.file.trim()),
            line: f.line,
            issue: scrub(f.issue.trim()),
            suggestion: scrub(f.suggestion.trim()),
        })
        .collect();
    let has_blocking = findings.iter().any(|f| f.severity.is_blocking());
    let (verdict, verdict_overridden) = if has_blocking && parsed.verdict == ReviewVerdict::Pass {
        (ReviewVerdict::ChangesRequested, true)
    } else {
        (parsed.verdict, false)
    };
    Ok(ReviewReport { verdict, summary, findings, verdict_overridden })
}

/// Parses one or more structured `LeadToolCall` JSON objects from a real LLM Lead response.
pub fn parse_lead_tool_calls(raw: &str) -> Vec<LeadToolCall> {
    let trimmed = raw.trim();
    if let Ok(single) = serde_json::from_str::<LeadToolCall>(trimmed) {
        return vec![single];
    }
    if let Ok(many) = serde_json::from_str::<Vec<LeadToolCall>>(trimmed) {
        return many;
    }
    if let Some(fenced) = extract_fenced_json(trimmed) {
        if let Ok(single) = serde_json::from_str::<LeadToolCall>(fenced) {
            return vec![single];
        }
        if let Ok(many) = serde_json::from_str::<Vec<LeadToolCall>>(fenced) {
            return many;
        }
    }
    if let Some(obj) = extract_json_object(trimmed)
        && let Ok(single) = serde_json::from_str::<LeadToolCall>(obj)
    {
        return vec![single];
    }
    Vec::new()
}

fn extract_fenced_json(raw: &str) -> Option<&str> {
    let start = raw.find("```json").map(|i| i + 7).or_else(|| raw.find("```").map(|i| i + 3))?;
    let rest = &raw[start..];
    let end = rest.find("```")?;
    Some(rest[..end].trim())
}

fn extract_json_object(raw: &str) -> Option<&str> {
    if let Some(fenced) = extract_fenced_json(raw)
        && fenced.starts_with('{')
        && fenced.ends_with('}')
    {
        return Some(fenced);
    }
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    (end >= start).then(|| raw[start..=end].trim())
}

// ------------------------------------------------------------------ Natural Language Parsing

/// Extracts role -> alias (or `harness/model`) bindings from Chinese or English goal instructions,
/// e.g. `"用 neon 实现 3 个 feature，每完成一个用 astra 审查"`.
pub fn parse_nl_role_bindings(
    goal: &str,
    aliases: &[crate::v2_store::ModelAliasRecord],
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let lower = goal.to_ascii_lowercase();
    let mut alias_names: Vec<String> = aliases.iter().map(|a| a.alias.to_ascii_lowercase()).collect();
    // Match longer aliases first (`neon-xhigh` before `neon`).
    alias_names.sort_by_key(|a| std::cmp::Reverse(a.len()));

    // Find every alias occurrence with its byte span in `lower`.
    let mut mentions: Vec<(usize, usize, String)> = Vec::new();
    let mut occupied: Vec<(usize, usize)> = Vec::new();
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
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            let right_ok = end == lower.len()
                || !lower[end..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            let overlaps = occupied.iter().any(|&(s, e)| start < e && end > s);
            if left_ok && right_ok && !overlaps {
                occupied.push((start, end));
                mentions.push((start, end, alias.clone()));
            }
        }
    }
    mentions.sort_by_key(|m| m.0);

    let impl_verbs =
        ["实现", "编写", "开发", "编码", "写", "做", "implement", "build", "code", "write", "develop"];
    let rev_verbs = ["审查", "评审", "复审", "验收", "检查", "审核", "review", "audit", "verify", "check"];
    let lead_verbs = ["编排", "统筹", "协调", "带队", "主控", "lead", "orchestrate", "coordinate"];

    for (idx, (start, end, alias)) in mentions.iter().enumerate() {
        // Bound the context window by neighboring alias mentions AND clause boundaries so one
        // clause's verb (e.g. "... using neon and review each with astra") never bleeds into
        // another alias.
        let mut win_start = if idx == 0 { 0 } else { mentions[idx - 1].1 };
        let mut win_end = if idx + 1 < mentions.len() { mentions[idx + 1].0 } else { lower.len() };
        let raw_before = &lower[win_start..*start];
        if let Some(cut) = last_clause_boundary(raw_before) {
            win_start += cut;
        }
        let raw_after = &lower[*end..win_end];
        if let Some(cut) = first_clause_boundary(raw_after) {
            win_end = *end + cut;
        }
        let before = &lower[win_start..*start];
        let after = &lower[*end..win_end];

        let after_rev = earliest_match(after, &rev_verbs);
        let after_impl = earliest_match(after, &impl_verbs);
        let after_lead = earliest_match(after, &lead_verbs);

        let before_rev = latest_match(before, &rev_verbs);
        let before_impl = latest_match(before, &impl_verbs);
        let before_lead = latest_match(before, &lead_verbs);

        let role = if after_rev.is_some() || after_impl.is_some() || after_lead.is_some() {
            // Chinese/English pattern: "用 <alias> 审查/实现" or "with <alias> to review/implement"
            let candidates = [("reviewer", after_rev), ("implementer", after_impl), ("lead", after_lead)];
            candidates
                .into_iter()
                .filter_map(|(r, pos)| pos.map(|p| (r, p)))
                .min_by_key(|(_, p)| *p)
                .map(|(r, _)| r)
        } else {
            // English pattern: "review with <alias>" / "implement ... using <alias>"
            let candidates = [("reviewer", before_rev), ("implementer", before_impl), ("lead", before_lead)];
            candidates
                .into_iter()
                .filter_map(|(r, pos)| pos.map(|p| (r, p)))
                .max_by_key(|(_, p)| *p)
                .map(|(r, _)| r)
        };

        if let Some(role) = role {
            out.entry(role.to_owned()).or_insert_with(|| alias.clone());
        }
    }

    out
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

/// Parses feature specs from numbered/bulleted lines or a feature count in `goal`.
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

fn run_git(dir: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<GitOut, M1Error> {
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

fn apply_patch_and_commit(worktree: &Path, diff: &str, commit_msg: &str) -> Result<(), M1Error> {
    let apply = run_git(worktree, &["apply", "--whitespace=nowarn"], Some(diff.as_bytes()))?;
    if !apply.success() {
        let retry = run_git(worktree, &["apply", "--3way", "--whitespace=nowarn"], Some(diff.as_bytes()))?;
        if !retry.success() {
            return Err(M1Error::new(
                ErrorCode::Git,
                format!("git apply failed in worktree: {}", retry.stderr.trim()),
            ));
        }
    }
    let add = run_git(worktree, &["add", "-A"], None)?;
    if !add.success() {
        return Err(M1Error::new(ErrorCode::Git, format!("git add failed: {}", add.stderr.trim())));
    }
    let st = run_git(worktree, &["status", "--porcelain"], None)?;
    if st.stdout.trim().is_empty() {
        return Ok(());
    }
    let commit = run_git(worktree, &["commit", "-m", commit_msg], None)?;
    if !commit.success() {
        return Err(M1Error::new(ErrorCode::Git, format!("git commit failed: {}", commit.stderr.trim())));
    }
    Ok(())
}

// ------------------------------------------------------------------ Misc Helpers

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

fn sanitize_branch_part(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .take(40)
        .collect()
}

fn action_for_error(msg: &str, harness: &str) -> Option<String> {
    if msg.contains("ERR_PROVIDER_NOT_AUTHENTICATED") || msg.contains("ERR_SUBSCRIPTION_TOKEN_UNAVAILABLE") {
        Some(format!("login_{harness}"))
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
    fn parses_chinese_and_english_nl_role_bindings_and_features() {
        let aliases = sample_aliases();
        let zh = "用 neon 实现 3 个 feature，每完成一个用 astra 审查";
        let roles = parse_nl_role_bindings(zh, &aliases);
        assert_eq!(roles.get("implementer").map(String::as_str), Some("neon"));
        assert_eq!(roles.get("reviewer").map(String::as_str), Some("astra"));
        let feats = parse_nl_features(zh, "implementer");
        assert_eq!(feats.len(), 3);

        let en = "Implement 2 features using neon and review each with astra";
        let roles_en = parse_nl_role_bindings(en, &aliases);
        assert_eq!(roles_en.get("implementer").map(String::as_str), Some("neon"));
        assert_eq!(roles_en.get("reviewer").map(String::as_str), Some("astra"));
        let feats_en = parse_nl_features(en, "implementer");
        assert_eq!(feats_en.len(), 2);
    }

    #[test]
    fn review_gate_overrides_pass_with_p1_and_allows_p2_only_and_rejects_corrupt() {
        // Model claims PASS, but includes P1 -> forced CHANGES_REQUESTED!
        let sneaky = r#"{"verdict":"PASS","summary":"looks good","findings":[{"severity":"P1","file":"a.rs","line":10,"issue":"null deref","suggestion":"check None"}]}"#;
        let r = parse_review_report(sneaky).unwrap();
        assert_eq!(r.verdict, ReviewVerdict::ChangesRequested);
        assert!(r.verdict_overridden);

        // P2-only -> allowed PASS!
        let p2_only = r#"```json
{"verdict":"PASS","summary":"solid work","findings":[{"severity":"P2","file":"a.rs","line":4,"issue":"minor style","suggestion":"rename var"}]}
```"#;
        let r2 = parse_review_report(p2_only).unwrap();
        assert_eq!(r2.verdict, ReviewVerdict::Pass);
        assert!(!r2.verdict_overridden);
        assert_eq!(r2.findings.len(), 1);

        // Corrupted JSON or invalid verdict -> error, never PASS!
        assert!(parse_review_report("LGTM! looks great").is_err());
        assert!(parse_review_report(r#"{"verdict":"MAYBE","summary":"idk","findings":[]}"#).is_err());
        assert!(parse_review_report(r#"{"verdict":"PASS","summary":"ok","findings":[{"severity":"P9","file":"a","issue":"x","suggestion":"y"}]}"#).is_err());
    }
}
