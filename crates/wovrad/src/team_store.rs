//! SQLite-backed persistence for Wovra Phase 6 multi-agent teams (`teams_v2.db`).
//!
//! Each `(account, workspace)` [`RoleBinding`] gets its own private SQLite database under
//! `binding.workbench_dir(state_root)/teams_v2.db` with `PRAGMA foreign_keys = ON` and
//! `ON DELETE CASCADE`. Team, worker, execution and template IDs are tracked in `team_used_ids`
//! and are never reused, even after deletion.
//!
//! All state transitions execute inside `IMMEDIATE` transactions with conditional version/state
//! CAS guards so terminal states (`completed`, `failed`, `cancelled`) can never be overwritten.

use crate::{
    redaction::{scrub, scrub_value},
    role::RoleBinding,
    v2_store::DirColumn,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use wovra_m1::{
    ErrorCode, M1Error, now_wall_ms,
    util::{ensure_private_dir, is_respelled, path_spellings, validate_id},
};

const FILE_NAME: &str = "teams_v2.db";
const SCHEMA_VERSION: i64 = 8;

pub const DEFAULT_MAX_REVIEW_ROUNDS: u32 = 3;
pub const HARD_MAX_REVIEW_ROUNDS: u32 = 5;
pub const DEFAULT_ORCHESTRATE_SUB_ROUND_CAP: u32 = 4;
pub const HARD_MAX_ORCHESTRATE_SUB_ROUND_CAP: u32 = 12;

pub const SUPPORTED_LOOP_POLICIES: &[&str] =
    &["per_feature_review", "compete_and_select", "parallel_and_verify"];

/// Keys preserved verbatim during recursive [`scrub_value`] so IDs, hashes, and paths of our
/// internal identifiers are never mangled while free-form strings/diffs/logs are always redacted.
pub const SCRUB_KEEP_KEYS: &[&str] = &[
    "team_id",
    "worker_id",
    "execution_id",
    "feature_id",
    "project_id",
    "session_id",
    "template_id",
    "approval_id",
    "graph_id",
    "base_sha",
    "commit_sha",
    "candidate_sha",
    "expected_target_sha",
    "merged_sha",
    "tree_sha",
    "test_digest",
    "diff_object_sha256",
    "publish_ref",
    "publish_auth_id",
    "publisher_id",
    "binding_digest",
    "verification_trust",
    "diff_ref",
    "harness",
    "model",
    "effort",
    "role",
    "status",
    "verdict",
    "severity",
    "workspace_mode",
    "loop_policy",
    "tool",
    "tool_name",
    "direction",
    "sender",
    "required_action",
    "target_branch",
    "candidate_branch",
    "branch_name",
];

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS team_runs (
    team_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    session_id TEXT NOT NULL,
    goal TEXT NOT NULL,
    template_id TEXT,
    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review',
    combo_test_cmd TEXT,
    selected_feature_id TEXT,
    role_bindings_json TEXT NOT NULL,
    required_roles_json TEXT NOT NULL DEFAULT '[]',
    unresolved_roles_json TEXT NOT NULL DEFAULT '[]',
    max_review_rounds INTEGER NOT NULL DEFAULT 3,
    budget_cap_usd REAL NOT NULL DEFAULT 20.0,
    target_branch TEXT NOT NULL,
    status TEXT NOT NULL,
    missing_providers_json TEXT NOT NULL DEFAULT '[]',
    integration_proposal_json TEXT,
    pending_merge_json TEXT,
    publish_receipt_json TEXT,
    legacy_merge_evidence_json TEXT,
    publish_send_gen INTEGER NOT NULL DEFAULT 0,
    planning_round INTEGER NOT NULL DEFAULT 0,
    planning_completed INTEGER NOT NULL DEFAULT 0,
    orchestrate_sub_round INTEGER NOT NULL DEFAULT 0,
    orchestrate_sub_round_cap INTEGER NOT NULL DEFAULT 4,
    lead_step_pending INTEGER NOT NULL DEFAULT 0,
    lead_trigger TEXT,
    pending_lead_tool_results_json TEXT NOT NULL DEFAULT '[]',
    approval_id TEXT,
    needs_resume INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_team_runs_project
    ON team_runs(project_id, created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_team_runs_session
    ON team_runs(session_id, created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_team_runs_status
    ON team_runs(status);

CREATE TABLE IF NOT EXISTS team_features (
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    feature_id TEXT NOT NULL,
    ord INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'implementer',
    status TEXT NOT NULL DEFAULT 'pending',
    current_round INTEGER NOT NULL DEFAULT 0,
    max_rounds INTEGER NOT NULL DEFAULT 3,
    implementer_worker_id TEXT,
    reviewer_worker_id TEXT,
    active_execution_id TEXT,
    base_sha TEXT,
    commit_sha TEXT,
    diff_ref TEXT,
    diff_stat TEXT,
    test_log TEXT,
    latest_review_json TEXT,
    error TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (team_id, feature_id)
);

CREATE INDEX IF NOT EXISTS idx_team_features_team_ord
    ON team_features(team_id, ord ASC);

CREATE TABLE IF NOT EXISTS team_workers (
    worker_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    feature_id TEXT,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    effort TEXT,
    workspace_mode TEXT NOT NULL,
    worktree_path TEXT,
    branch_name TEXT,
    worktree_repo_path TEXT,
    worktree_base_sha TEXT,
    worktree_expected_head TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    current_round INTEGER NOT NULL DEFAULT 0,
    active_graph_id TEXT,
    active_approval_id TEXT,
    superseded_by_rebind INTEGER NOT NULL DEFAULT 0,
    stop_gen INTEGER NOT NULL DEFAULT 0,
    report_json TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_team_workers_team
    ON team_workers(team_id, created_at_ms ASC);

CREATE TABLE IF NOT EXISTS team_executions (
    execution_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL REFERENCES team_workers(worker_id) ON DELETE CASCADE,
    feature_id TEXT,
    phase TEXT NOT NULL,
    round INTEGER NOT NULL,
    graph_id TEXT NOT NULL,
    approval_id TEXT,
    prompt_digest TEXT NOT NULL,
    steer_ids_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL,
    result_commit_sha TEXT,
    result_tree_sha TEXT,
    result_json TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_team_executions_team
    ON team_executions(team_id, created_at_ms ASC);
CREATE INDEX IF NOT EXISTS idx_team_executions_worker
    ON team_executions(worker_id, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS team_worker_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    worker_id TEXT NOT NULL REFERENCES team_workers(worker_id) ON DELETE CASCADE,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    content TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_team_worker_messages_worker
    ON team_worker_messages(worker_id, id ASC);

CREATE TABLE IF NOT EXISTS team_tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    execution_id TEXT,
    call_seq INTEGER,
    tool_name TEXT NOT NULL,
    args_json TEXT NOT NULL,
    result_json TEXT,
    status TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_team_tool_calls_team
    ON team_tool_calls(team_id, id ASC);

CREATE TABLE IF NOT EXISTS team_templates (
    template_id TEXT PRIMARY KEY,
    project_id TEXT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    builtin INTEGER NOT NULL DEFAULT 0,
    role_bindings_json TEXT NOT NULL,
    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review',
    max_review_rounds INTEGER NOT NULL DEFAULT 3,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_team_templates_project
    ON team_templates(project_id, builtin DESC, name ASC);

-- Tracked ownership & expected SHA of every candidate & worker branch so cleanup NEVER blindly `branch -D`s (#15).
CREATE TABLE IF NOT EXISTS team_owned_branches (
    repo_path TEXT NOT NULL,
    branch_ref TEXT NOT NULL,
    project_id TEXT NOT NULL,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    worker_id TEXT,
    expected_sha TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (repo_path, branch_ref)
);

-- Explicitly migrated pending inputs (`lead_brief`, `lead_to_worker`, `user_steer`) carried across
-- a role rebind ONLY when the user opts into `pending_input_action = "migrate"`, bound strictly
-- to the authorized target runtime `(target_harness, target_model, target_effort, rebind_gen)` (#5, #6).
CREATE TABLE IF NOT EXISTS team_role_pending_inputs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    feature_id TEXT,
    target_harness TEXT NOT NULL DEFAULT '',
    target_model TEXT NOT NULL DEFAULT '',
    target_effort TEXT,
    rebind_gen INTEGER NOT NULL DEFAULT 0,
    direction TEXT NOT NULL,
    sender TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_team_role_pending_inputs_lookup
    ON team_role_pending_inputs(team_id, role, feature_id, id ASC);

-- Independent durable single-publisher authorization & consumption ledger (ADR-002 §1.6, #10).
CREATE TABLE IF NOT EXISTS team_publish_authorizations (
    publish_auth_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    send_gen INTEGER NOT NULL,
    publisher_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    repo_path TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    publish_ref TEXT NOT NULL UNIQUE,
    expected_target_sha TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    test_digest TEXT NOT NULL,
    diff_object_sha256 TEXT NOT NULL,
    verification_trust TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    binding_digest TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL,
    finalized_at_ms INTEGER,
    UNIQUE(team_id, send_gen)
);

CREATE INDEX IF NOT EXISTS idx_team_publish_auth_team
    ON team_publish_authorizations(team_id, send_gen DESC);

CREATE INDEX IF NOT EXISTS idx_team_owned_branches_team
    ON team_owned_branches(team_id);

-- Persistent ownership registry for EVERY M1 graph created by TeamOrchestrator (#2, #9).
-- Used both to isolate team graphs from generic M1 startup resume AND to block ordinary `m1.graph.*` write RPCs!
CREATE TABLE IF NOT EXISTS team_graphs (
    graph_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_team_graphs_team
    ON team_graphs(team_id);

-- IDs are never reused, even after deletion.
CREATE TABLE IF NOT EXISTS team_used_ids (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    PRIMARY KEY (kind, id)
) WITHOUT ROWID;
"#;

/// How often a team and its workers were stopped, which they are before anything of them is given to
/// somebody else or up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeamGeneration {
    /// Its policy and the stops of its lead. Changes whenever the team as a whole is stopped.
    pub team: (u64, u64),
    /// The stops of all its workers. Changes also if only one of them is paused or discarded.
    pub workers: u64,
}

/// What a change of a feature was decided on.
#[derive(Debug, Clone, Copy)]
pub enum ExpectedTeam<'a> {
    /// Just this version of the team.
    Version(u64),
    /// A team that is running under this policy, with the feature still in this phase and its
    /// worker, if given, not stopped since it had this `stop_gen`. Anything else may have changed.
    Running { policy_version: u64, feature: TeamFeatureStatus, worker: Option<(&'a str, u64)> },
}

pub fn validate_loop_policy(policy: &str) -> Result<(), M1Error> {
    if SUPPORTED_LOOP_POLICIES.contains(&policy) {
        return Ok(());
    }
    Err(M1Error::new(
        ErrorCode::InvalidArgument,
        format!(
            "ERR_UNSUPPORTED_LOOP_POLICY: unsupported loop_policy {policy:?}; expected one of {}",
            SUPPORTED_LOOP_POLICIES.join(", ")
        ),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleRuntimeBinding {
    #[serde(default)]
    pub alias: Option<String>,
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    #[serde(alias = "WriteSubset")]
    WriteSubset,
    #[serde(alias = "ReadOnlySnapshot")]
    ReadOnlySnapshot,
}

impl WorkspaceMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WriteSubset => "write_subset",
            Self::ReadOnlySnapshot => "read_only_snapshot",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "write_subset" | "WriteSubset" => Self::WriteSubset,
            _ => Self::ReadOnlySnapshot,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PendingInputAction {
    Migrate,
    Discard,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TeamRunStatus {
    Planning,
    AwaitingAuth,
    AwaitingApproval,
    Running,
    Stopping,
    AwaitingUser,
    AwaitingIntegration,
    Completed,
    Paused,
    Failed,
    Cancelled,
}

impl TeamRunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planning => "planning",
            Self::AwaitingAuth => "awaiting_auth",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::AwaitingUser => "awaiting_user",
            Self::AwaitingIntegration => "awaiting_integration",
            Self::Completed => "completed",
            Self::Paused => "paused",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "planning" => Self::Planning,
            "awaiting_auth" => Self::AwaitingAuth,
            "awaiting_approval" => Self::AwaitingApproval,
            "running" => Self::Running,
            "stopping" => Self::Stopping,
            "awaiting_user" => Self::AwaitingUser,
            "awaiting_integration" => Self::AwaitingIntegration,
            "completed" => Self::Completed,
            "paused" => Self::Paused,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Failed,
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::Planning | Self::Running)
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TeamFeatureStatus {
    Pending,
    Implementing,
    Reviewing,
    Fixing,
    Passed,
    AwaitingUser,
    Failed,
    Cancelled,
}

impl TeamFeatureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Implementing => "implementing",
            Self::Reviewing => "reviewing",
            Self::Fixing => "fixing",
            Self::Passed => "passed",
            Self::AwaitingUser => "awaiting_user",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "implementing" => Self::Implementing,
            "reviewing" => Self::Reviewing,
            "fixing" => Self::Fixing,
            "passed" => Self::Passed,
            "awaiting_user" => Self::AwaitingUser,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TeamWorkerStatus {
    Pending,
    Running,
    Waiting,
    Stopping,
    Paused,
    Completed,
    Failed,
    Discarded,
    Cancelled,
}

impl TeamWorkerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Stopping => "stopping",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Discarded => "discarded",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "running" => Self::Running,
            "waiting" => Self::Waiting,
            "stopping" => Self::Stopping,
            "paused" => Self::Paused,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "discarded" => Self::Discarded,
            "cancelled" => Self::Cancelled,
            _ => Self::Failed,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Discarded | Self::Cancelled)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum FindingSeverity {
    P0,
    P1,
    P2,
}

impl FindingSeverity {
    pub fn is_blocking(self) -> bool {
        matches!(self, Self::P0 | Self::P1)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ReviewVerdict {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "CHANGES_REQUESTED")]
    ChangesRequested,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewFinding {
    pub severity: FindingSeverity,
    pub file: String,
    #[serde(default)]
    pub line: Option<u32>,
    pub issue: String,
    #[serde(default)]
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewReport {
    pub verdict: ReviewVerdict,
    pub summary: String,
    pub findings: Vec<ReviewFinding>,
    #[serde(default)]
    pub verdict_overridden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MissingProviderDetail {
    pub role: String,
    #[serde(default)]
    pub alias: Option<String>,
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub effort: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub required_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeatureCommitRef {
    pub feature_id: String,
    pub title: String,
    pub base_sha: String,
    pub commit_sha: String,
    pub diff_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnresolvedRoleSlot {
    pub role: String,
    #[serde(default)]
    pub token: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureWorkerSlot {
    Implementer,
    Reviewer,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrationProposal {
    pub target_branch: String,
    pub candidate_branch: String,
    pub candidate_sha: String,
    pub expected_target_sha: String,
    pub policy_version: u64,
    pub diff_stat: String,
    pub diff_total_bytes: u64,
    pub diff_complete: bool,
    #[serde(default)]
    pub diff_object_sha256: String,
    #[serde(default)]
    pub combo_test_cmd: Option<String>,
    pub tests_run: bool,
    pub tests_passed: bool,
    #[serde(default)]
    pub test_digest: Option<String>,
    #[serde(default)]
    pub test_output: String,
    #[serde(default)]
    pub feature_commits: Vec<FeatureCommitRef>,
    #[serde(default)]
    pub publish_ref: Option<String>,
    #[serde(default)]
    pub publish_auth_id: Option<String>,
    #[serde(default)]
    pub publisher_id: Option<String>,
    #[serde(default)]
    pub send_gen: Option<u64>,
    #[serde(default)]
    pub approved_at_ms: Option<u64>,
    #[serde(default)]
    pub merged_sha: Option<String>,
}

/// Durably persisted single-publisher authorization & merge intent written BEFORE executing the
/// atomic `git update-ref --stdin` transaction (`verify target` + `create publish_ref`, ADR-002 §1.6).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingTeamMerge {
    pub publish_auth_id: String,
    pub publisher_id: String,
    pub project_id: String,
    pub repo_path: String,
    pub send_gen: u64,
    pub target_branch: String,
    pub target_ref: String,
    pub publish_ref: String,
    pub expected_target_sha: String,
    pub candidate_sha: String,
    pub test_digest: String,
    pub diff_object_sha256: String,
    pub verification_trust: String,
    pub policy_version: u64,
    pub expires_at_ms: u64,
    pub consumed_at_ms: u64,
    pub recorded_at_ms: u64,
    #[serde(default)]
    pub publish_ref_absent_verified: bool,
    #[serde(default)]
    pub binding_digest: String,
}

/// Independent durable authorization & consumption row stored in `team_publish_authorizations` (#10).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishAuthorizationRecord {
    pub publish_auth_id: String,
    pub team_id: String,
    pub send_gen: u64,
    pub publisher_id: String,
    pub project_id: String,
    pub repo_path: String,
    pub target_branch: String,
    pub target_ref: String,
    pub publish_ref: String,
    pub expected_target_sha: String,
    pub candidate_sha: String,
    pub test_digest: String,
    pub diff_object_sha256: String,
    pub verification_trust: String,
    pub policy_version: u64,
    pub binding_digest: String,
    pub expires_at_ms: u64,
    pub consumed_at_ms: u64,
    pub state: String,
    pub finalized_at_ms: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
pub fn compute_publish_binding_digest(
    publish_auth_id: &str,
    team_id: &str,
    send_gen: u64,
    publisher_id: &str,
    project_id: &str,
    repo_path: &str,
    target_branch: &str,
    target_ref: &str,
    publish_ref: &str,
    expected_target_sha: &str,
    candidate_sha: &str,
    test_digest: &str,
    diff_object_sha256: &str,
    verification_trust: &str,
    policy_version: u64,
    expires_at_ms: u64,
    consumed_at_ms: u64,
) -> String {
    let payload = serde_json::json!({
        "publish_auth_id": publish_auth_id,
        "team_id": team_id,
        "send_gen": send_gen,
        "publisher_id": publisher_id,
        "project_id": project_id,
        "repo_path": repo_path,
        "target_branch": target_branch,
        "target_ref": target_ref,
        "publish_ref": publish_ref,
        "expected_target_sha": expected_target_sha,
        "candidate_sha": candidate_sha,
        "test_digest": test_digest,
        "diff_object_sha256": diff_object_sha256,
        "verification_trust": verification_trust,
        "policy_version": policy_version,
        "expires_at_ms": expires_at_ms,
        "consumed_at_ms": consumed_at_ms,
    })
    .to_string();
    let digest = Sha256::digest(payload.as_bytes());
    wovra_protocol::hex(&digest)
}

/// Permanent post-publish receipt retained on `TeamRun` after completion (ADR-002 §1.6, #12).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishReceipt {
    pub publish_auth_id: String,
    pub publisher_id: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub repo_path: String,
    pub send_gen: u64,
    pub target_branch: String,
    pub target_ref: String,
    pub publish_ref: String,
    pub expected_target_sha: String,
    pub candidate_sha: String,
    pub test_digest: String,
    pub diff_object_sha256: String,
    pub verification_trust: String,
    pub policy_version: u64,
    pub expires_at_ms: u64,
    pub published_at_ms: u64,
}

/// Snapshot captured BEFORE running `combo_test_cmd` so `set_integration_proposal_cas` refuses
/// stale writebacks if a worker was discarded, policy changed, or feature SHA changed mid-test (#11).
#[derive(Debug, Clone)]
pub struct ProposalSnapshot {
    pub team_version: u64,
    pub policy_version: u64,
    pub loop_policy: String,
    pub selected_feature_id: Option<String>,
    pub feature_states: Vec<(String, TeamFeatureStatus, Option<String>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedBranchRecord {
    pub repo_path: String,
    pub branch_ref: String,
    pub project_id: String,
    pub team_id: String,
    pub worker_id: Option<String>,
    pub expected_sha: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamFeature {
    pub feature_id: String,
    pub ord: u32,
    pub title: String,
    pub description: String,
    pub role: String,
    pub status: TeamFeatureStatus,
    pub current_round: u32,
    pub max_rounds: u32,
    pub implementer_worker_id: Option<String>,
    pub reviewer_worker_id: Option<String>,
    pub active_execution_id: Option<String>,
    pub base_sha: Option<String>,
    pub commit_sha: Option<String>,
    pub diff_ref: Option<String>,
    pub diff_stat: Option<String>,
    pub test_log: Option<String>,
    pub latest_review: Option<ReviewReport>,
    pub error: Option<String>,
    pub updated_at_ms: u64,
}

fn default_orchestrate_sub_round_cap() -> u32 {
    DEFAULT_ORCHESTRATE_SUB_ROUND_CAP
}

/// Maximum serialized JSON payload for one `v2.team.list` page (2 MiB, well below the 4 MiB
/// `MAX_LOCAL_FRAME` IPC frame limit so large goals/features/reviews never fail with
/// `ERR_RESPONSE_TOO_LARGE`).
pub const MAX_TEAM_LIST_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TeamListCursor {
    pub created_at_ms: i64,
    pub team_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamListPage {
    pub teams: Vec<TeamRun>,
    pub has_more: bool,
    pub next_offset: Option<usize>,
    pub next_cursor: Option<TeamListCursor>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push('…');
    out
}

/// Compacts a single oversized `TeamRun` for `v2.team.list` summary rendering when that single row
/// alone exceeds `max_bytes`. Applies progressive bounded compaction across ALL variable-length
/// fields so the serialized row is strictly `<= max_bytes`, marks `list_summary_truncated = true`,
/// and preserves all identity, routing, status, version, approval, and integration proposal 5-tuple
/// fields so the team remains locatable and inspectable via `v2.team.get`.
fn compact_team_for_list(mut team: TeamRun, max_bytes: usize) -> TeamRun {
    team.list_summary_truncated = true;
    team.pending_lead_tool_results.clear();
    team.legacy_merge_evidence = None;
    team.goal = truncate_utf8_bytes(&team.goal, 512);
    if let Some(err) = team.error.take() {
        team.error = Some(truncate_utf8_bytes(&err, 512));
    }
    if let Some(cmd) = team.combo_test_cmd.take() {
        team.combo_test_cmd = Some(truncate_utf8_bytes(&cmd, 512));
    }
    if let Some(lt) = team.lead_trigger.take() {
        team.lead_trigger = Some(truncate_utf8_bytes(&lt, 256));
    }
    if let Some(tpl) = team.template_id.take() {
        team.template_id = Some(truncate_utf8_bytes(&tpl, 256));
    }
    if let Some(sf) = team.selected_feature_id.take() {
        team.selected_feature_id = Some(truncate_utf8_bytes(&sf, 256));
    }
    team.loop_policy = truncate_utf8_bytes(&team.loop_policy, 128);
    team.target_branch = truncate_utf8_bytes(&team.target_branch, 256);
    if let Some(prop) = team.integration_proposal.as_mut() {
        prop.diff_stat = truncate_utf8_bytes(&prop.diff_stat, 512);
        prop.test_output = truncate_utf8_bytes(&prop.test_output, 512);
        if let Some(cmd) = prop.combo_test_cmd.take() {
            prop.combo_test_cmd = Some(truncate_utf8_bytes(&cmd, 256));
        }
        prop.feature_commits.clear();
    }
    for feat in &mut team.features {
        feat.title = truncate_utf8_bytes(&feat.title, 256);
        feat.description = truncate_utf8_bytes(&feat.description, 256);
        feat.diff_stat = None;
        feat.test_log = None;
        if let Some(err) = feat.error.take() {
            feat.error = Some(truncate_utf8_bytes(&err, 256));
        }
        if let Some(rev) = feat.latest_review.as_mut() {
            rev.summary = truncate_utf8_bytes(&rev.summary, 256);
            rev.findings.clear();
        }
    }

    // Stage 1: Halve feature list until serialized row fits or features is empty.
    while !team.features.is_empty()
        && serde_json::to_vec(&team).map(|b| b.len()).unwrap_or(usize::MAX) > max_bytes
    {
        let keep = team.features.len() / 2;
        team.features.truncate(keep);
    }

    // Stage 2: If STILL over budget (e.g. huge `role_bindings`, `missing_providers`,
    // `unresolved_roles`, `pending_merge`, `publish_receipt`, or non-empty `combo_test_cmd`),
    // drop all non-essential collections and optional blobs while keeping identity, status,
    // approval_id, and the exact integration proposal 5-tuple intact.
    if serde_json::to_vec(&team).map(|b| b.len()).unwrap_or(usize::MAX) > max_bytes {
        team.role_bindings.clear();
        team.required_roles.clear();
        team.unresolved_roles.clear();
        team.missing_providers.clear();
        team.pending_merge = None;
        team.publish_receipt = None;
        team.combo_test_cmd = None;
        team.lead_trigger = None;
        team.template_id = None;
        team.selected_feature_id = None;
        team.goal = truncate_utf8_bytes(&team.goal, 128);
        if let Some(err) = team.error.take() {
            team.error = Some(truncate_utf8_bytes(&err, 128));
        }
        if let Some(prop) = team.integration_proposal.as_mut() {
            prop.diff_stat.clear();
            prop.test_output.clear();
            prop.combo_test_cmd = None;
            prop.feature_commits.clear();
            prop.publish_ref = None;
            prop.publish_auth_id = None;
            prop.publisher_id = None;
            prop.target_branch = truncate_utf8_bytes(&prop.target_branch, 128);
            prop.candidate_branch = truncate_utf8_bytes(&prop.candidate_branch, 128);
        }
    }

    // Stage 3: Absolute hard floor for extreme budgets (still preserving identity, status,
    // approval_id, and integration proposal 5-tuple hashes).
    if serde_json::to_vec(&team).map(|b| b.len()).unwrap_or(usize::MAX) > max_bytes {
        team.goal = "[摘要截断]".to_string();
        team.error = None;
        team.loop_policy = truncate_utf8_bytes(&team.loop_policy, 64);
        team.target_branch = truncate_utf8_bytes(&team.target_branch, 64);
        if let Some(prop) = team.integration_proposal.as_mut() {
            prop.target_branch = truncate_utf8_bytes(&prop.target_branch, 64);
            prop.candidate_branch = truncate_utf8_bytes(&prop.candidate_branch, 64);
        }
    }
    team
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TeamRun {
    pub team_id: String,
    pub project_id: String,
    pub policy_version: u64,
    pub session_id: String,
    pub goal: String,
    pub template_id: Option<String>,
    pub loop_policy: String,
    pub combo_test_cmd: Option<String>,
    pub selected_feature_id: Option<String>,
    pub role_bindings: BTreeMap<String, RoleRuntimeBinding>,
    #[serde(default)]
    pub required_roles: Vec<String>,
    #[serde(default)]
    pub unresolved_roles: Vec<UnresolvedRoleSlot>,
    pub features: Vec<TeamFeature>,
    pub max_review_rounds: u32,
    pub budget_cap_usd: f64,
    pub target_branch: String,
    pub status: TeamRunStatus,
    pub missing_providers: Vec<MissingProviderDetail>,
    pub integration_proposal: Option<IntegrationProposal>,
    pub pending_merge: Option<PendingTeamMerge>,
    #[serde(default)]
    pub publish_receipt: Option<PublishReceipt>,
    #[serde(default)]
    pub legacy_merge_evidence: Option<Value>,
    #[serde(default)]
    pub publish_send_gen: u64,
    #[serde(default)]
    pub planning_round: u32,
    #[serde(default)]
    pub planning_completed: bool,
    #[serde(default)]
    pub orchestrate_sub_round: u32,
    #[serde(default = "default_orchestrate_sub_round_cap")]
    pub orchestrate_sub_round_cap: u32,
    #[serde(default)]
    pub lead_step_pending: bool,
    #[serde(default)]
    pub lead_trigger: Option<String>,
    #[serde(default)]
    pub pending_lead_tool_results: Vec<Value>,
    pub approval_id: Option<String>,
    pub needs_resume: bool,
    pub error: Option<String>,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    /// True ONLY when this row was compacted for `v2.team.list` to stay strictly within the IPC
    /// frame byte budget; omitted on normal rows and full `v2.team.get` reads.
    #[serde(default, skip_serializing_if = "is_false")]
    pub list_summary_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TeamWorker {
    pub worker_id: String,
    pub team_id: String,
    pub feature_id: Option<String>,
    pub name: String,
    pub role: String,
    pub harness: String,
    pub model: String,
    pub effort: Option<String>,
    pub workspace_mode: WorkspaceMode,
    pub worktree_path: Option<String>,
    pub branch_name: Option<String>,
    pub worktree_repo_path: Option<String>,
    pub worktree_base_sha: Option<String>,
    pub worktree_expected_head: Option<String>,
    pub status: TeamWorkerStatus,
    pub current_round: u32,
    pub active_graph_id: Option<String>,
    pub active_approval_id: Option<String>,
    #[serde(default)]
    pub superseded_by_rebind: bool,
    #[serde(default)]
    pub stop_gen: u64,
    pub report_json: Option<Value>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl TeamWorker {
    /// Whether it may be given something to do.
    pub fn is_dispatchable(&self) -> bool {
        !self.status.is_terminal()
            && !matches!(self.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TeamExecutionRecord {
    pub execution_id: String,
    pub team_id: String,
    pub worker_id: String,
    pub feature_id: Option<String>,
    pub phase: String,
    pub round: u32,
    pub graph_id: String,
    pub approval_id: Option<String>,
    pub prompt_digest: String,
    pub steer_ids: Vec<i64>,
    pub status: String,
    pub result_commit_sha: Option<String>,
    pub result_tree_sha: Option<String>,
    pub result_json: Option<Value>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TeamWorkerMessage {
    pub id: i64,
    pub worker_id: String,
    pub team_id: String,
    pub direction: String,
    pub sender: String,
    pub content: String,
    pub consumed: bool,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TeamToolCallRecord {
    pub id: i64,
    pub team_id: String,
    #[serde(default)]
    pub execution_id: Option<String>,
    #[serde(default)]
    pub call_seq: Option<i64>,
    pub tool_name: String,
    pub args_json: Value,
    pub result_json: Option<Value>,
    pub status: String,
    pub created_at_ms: u64,
    pub completed_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollaborationTemplate {
    pub template_id: String,
    pub project_id: Option<String>,
    pub name: String,
    pub description: String,
    pub builtin: bool,
    pub role_bindings: BTreeMap<String, RoleRuntimeBinding>,
    pub loop_policy: String,
    pub max_review_rounds: u32,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct NewTeamFeatureInput {
    pub feature_id: String,
    pub title: String,
    pub description: String,
    pub role: String,
}

#[derive(Debug, Clone)]
pub struct NewTeamRunInput {
    pub project_id: String,
    pub policy_version: u64,
    pub session_id: String,
    pub goal: String,
    pub template_id: Option<String>,
    pub loop_policy: String,
    pub combo_test_cmd: Option<String>,
    pub role_bindings: BTreeMap<String, RoleRuntimeBinding>,
    pub required_roles: Vec<String>,
    pub unresolved_roles: Vec<UnresolvedRoleSlot>,
    pub features: Vec<NewTeamFeatureInput>,
    pub max_review_rounds: u32,
    pub budget_cap_usd: f64,
    pub target_branch: String,
    pub status: TeamRunStatus,
    pub missing_providers: Vec<MissingProviderDetail>,
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewTeamWorkerInput {
    pub team_id: String,
    pub feature_id: Option<String>,
    pub name: String,
    pub role: String,
    pub harness: String,
    pub model: String,
    pub effort: Option<String>,
    pub workspace_mode: WorkspaceMode,
    pub worktree_path: Option<String>,
    pub branch_name: Option<String>,
    pub status: TeamWorkerStatus,
}

#[derive(Debug, Clone)]
pub struct NewExecutionIntentInput {
    pub team_id: String,
    pub expected_policy_version: u64,
    pub worker_id: String,
    pub feature_id: Option<String>,
    pub phase: String,
    pub round: u32,
    pub graph_id: String,
    /// `stop_gen` of the worker when it was given this. It has been stopped since if that changed.
    pub expected_stop_gen: u64,
    pub prompt_digest: String,
    pub steer_ids: Vec<i64>,
    pub expected_max_steer_id: i64,
}

#[derive(Debug, Clone)]
pub struct WorktreeOwnershipUpdate<'a> {
    pub worktree_path: &'a str,
    pub branch_name: &'a str,
    pub repo_path: &'a str,
    pub base_sha: &'a str,
    pub expected_head: &'a str,
}

#[derive(Debug, Clone)]
pub struct SaveTemplateInput {
    pub template_id: Option<String>,
    pub project_id: String,
    pub name: String,
    pub description: String,
    pub role_bindings: BTreeMap<String, RoleRuntimeBinding>,
    pub loop_policy: String,
    pub max_review_rounds: u32,
}

type Spellings = fn(&Path) -> [String; 2];

pub struct TeamStore {
    conn: Mutex<Connection>,
    /// [`path_spellings`], but for tests.
    spellings: Mutex<Spellings>,
}

fn has_column(tx: &Transaction<'_>, table: &str, column: &str) -> Result<bool, M1Error> {
    let n: i64 = tx.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        params![table, column],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

const DIR_COLUMNS: [DirColumn; 3] = [
    DirColumn { table: "team_owned_branches", column: "repo_path", key: Some(&["branch_ref"]) },
    DirColumn { table: "team_workers", column: "worktree_path", key: None },
    DirColumn { table: "team_workers", column: "worktree_repo_path", key: None },
];

/// The entries of a branch, one for each spelling the path of its repository was stored in.
fn owned_branches(
    conn: &Connection,
    [now, old]: &[String; 2],
    branch_ref: &str,
) -> Result<Vec<OwnedBranchRecord>, M1Error> {
    let mut found = conn.prepare(
        "SELECT repo_path, branch_ref, project_id, team_id, worker_id, expected_sha, created_at_ms
         FROM team_owned_branches WHERE repo_path IN (?1, ?2) AND branch_ref = ?3",
    )?;
    let rows = found.query_map([now.as_str(), old.as_str(), branch_ref], |r| {
        Ok(OwnedBranchRecord {
            repo_path: r.get(0)?,
            branch_ref: r.get(1)?,
            project_id: r.get(2)?,
            team_id: r.get(3)?,
            worker_id: r.get(4)?,
            expected_sha: r.get(5)?,
            created_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The entry of a branch. Refused if there is one for each of two spellings: then it is not
/// certain whose the branch is, nor where it should be.
fn owned_branch(
    conn: &Connection,
    repo_path: &[String; 2],
    branch_ref: &str,
) -> Result<Option<OwnedBranchRecord>, M1Error> {
    let mut found = owned_branches(conn, repo_path, branch_ref)?;
    if found.len() > 1 {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            format!(
                "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {branch_ref:?} of {} is registered twice, under two spellings of that path",
                repo_path[0]
            ),
        ));
    }
    Ok(found.pop())
}

/// Registers the graphs of a store from before there was a register of them, so that what is being
/// done then does not look as if it were of nobody. But only those that all that is known of them
/// says are of the same team. Of any other it cannot be told whose it is, least of all by which was
/// first: it stays known, so nobody else touches it, and what is being done with it is frozen.
fn register_old_graphs(tx: &Transaction<'_>) -> Result<(), M1Error> {
    tx.execute_batch(
        "CREATE TEMP TABLE graph_teams AS
           SELECT graph_id, team_id FROM team_graphs
           UNION SELECT graph_id, team_id FROM team_executions
           UNION SELECT e.graph_id, COALESCE(w.team_id, '') FROM team_executions e
                 LEFT JOIN team_workers w ON w.worker_id = e.worker_id
           UNION SELECT active_graph_id, team_id FROM team_workers WHERE active_graph_id IS NOT NULL;
         INSERT OR IGNORE INTO team_graphs (graph_id, team_id, created_at_ms)
           SELECT e.graph_id, e.team_id, MIN(e.created_at_ms) FROM team_executions e
           JOIN team_runs t ON t.team_id = e.team_id
           WHERE (SELECT COUNT(*) FROM graph_teams g WHERE g.graph_id = e.graph_id) = 1
           GROUP BY e.graph_id, e.team_id;
         DELETE FROM team_graphs
           WHERE (SELECT COUNT(*) FROM graph_teams g WHERE g.graph_id = team_graphs.graph_id) > 1;",
    )?;
    let mut st = tx.prepare(
        "SELECT execution_id FROM team_executions e
         WHERE status IN ('intent', 'pending_approval', 'starting', 'running')
           AND (SELECT COUNT(*) FROM graph_teams g WHERE g.graph_id = e.graph_id) > 1",
    )?;
    let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    drop(st);
    for id in ids {
        let exec = load_execution_in(tx, &id)?;
        let status: Option<String> = tx
            .query_row("SELECT status FROM team_runs WHERE team_id = ?1", [&exec.team_id], |r| r.get(0))
            .optional()?;
        if status.is_none_or(|s| matches!(s.as_str(), "completed" | "failed" | "cancelled")) {
            // Nobody goes on with that one.
            tx.execute("UPDATE team_executions SET status = 'reconciling' WHERE execution_id = ?1", [&id])?;
            continue;
        }
        let why = ownership_mismatch(&format!("graph {:?} of {id:?} is of several teams", exec.graph_id));
        let of = (exec.feature_id.as_deref(), Some(exec.worker_id.as_str()));
        freeze_executions_in(tx, &exec.team_id, of, &[&exec], &why.to_string())?;
    }
    tx.execute_batch("DROP TABLE graph_teams")?;
    Ok(())
}

fn migrate(conn: &mut Connection) -> Result<(), M1Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(M1Error::new(
            ErrorCode::SchemaUnsupported,
            format!("{FILE_NAME} has schema {version}, expected {SCHEMA_VERSION}"),
        ));
    }
    if version < SCHEMA_VERSION {
        tx.execute_batch(SCHEMA_SQL)?;
        for (table, column, ty) in [
            ("team_runs", "loop_policy", "TEXT NOT NULL DEFAULT 'per_feature_review'"),
            ("team_runs", "combo_test_cmd", "TEXT"),
            ("team_runs", "selected_feature_id", "TEXT"),
            ("team_runs", "required_roles_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("team_runs", "unresolved_roles_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("team_runs", "pending_merge_json", "TEXT"),
            ("team_runs", "publish_receipt_json", "TEXT"),
            ("team_runs", "legacy_merge_evidence_json", "TEXT"),
            ("team_runs", "publish_send_gen", "INTEGER NOT NULL DEFAULT 0"),
            ("team_runs", "planning_round", "INTEGER NOT NULL DEFAULT 0"),
            ("team_runs", "planning_completed", "INTEGER NOT NULL DEFAULT 0"),
            ("team_runs", "orchestrate_sub_round", "INTEGER NOT NULL DEFAULT 0"),
            ("team_runs", "orchestrate_sub_round_cap", "INTEGER NOT NULL DEFAULT 4"),
            ("team_runs", "lead_step_pending", "INTEGER NOT NULL DEFAULT 0"),
            ("team_runs", "lead_trigger", "TEXT"),
            ("team_runs", "pending_lead_tool_results_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("team_runs", "needs_resume", "INTEGER NOT NULL DEFAULT 0"),
            ("team_features", "active_execution_id", "TEXT"),
            ("team_workers", "worktree_repo_path", "TEXT"),
            ("team_workers", "worktree_base_sha", "TEXT"),
            ("team_workers", "worktree_expected_head", "TEXT"),
            ("team_workers", "active_approval_id", "TEXT"),
            ("team_workers", "superseded_by_rebind", "INTEGER NOT NULL DEFAULT 0"),
            ("team_workers", "stop_gen", "INTEGER NOT NULL DEFAULT 0"),
            ("team_role_pending_inputs", "target_harness", "TEXT NOT NULL DEFAULT ''"),
            ("team_role_pending_inputs", "target_model", "TEXT NOT NULL DEFAULT ''"),
            ("team_role_pending_inputs", "target_effort", "TEXT"),
            ("team_role_pending_inputs", "rebind_gen", "INTEGER NOT NULL DEFAULT 0"),
            ("team_tool_calls", "execution_id", "TEXT"),
            ("team_tool_calls", "call_seq", "INTEGER"),
        ] {
            if !has_column(&tx, table, column)? {
                tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"))?;
            }
        }
        tx.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_team_tool_calls_exec_seq
             ON team_tool_calls(team_id, execution_id, call_seq)
             WHERE execution_id IS NOT NULL AND call_seq IS NOT NULL;",
        )?;

        // Safe upgrade from legacy schema (v1 / v2 / v3 -> v4) (#1):
        if version > 0 && version < SCHEMA_VERSION {
            let now = now_wall_ms() as i64;
            // 1. Backfill any active_graph_id on workers that has no execution row into `reconciling`.
            let orphan_workers: Vec<(String, String, Option<String>, String, i64)> = {
                let mut st = tx.prepare(
                    "SELECT worker_id, team_id, feature_id, active_graph_id, current_round
                     FROM team_workers
                     WHERE active_graph_id IS NOT NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM team_executions e
                           WHERE e.worker_id = team_workers.worker_id
                             AND e.graph_id = team_workers.active_graph_id
                       )",
                )?;
                let rows =
                    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
                rows.collect::<Result<_, _>>()?
            };
            for (wid, tid, fid, gid, round) in orphan_workers {
                let exec_id = next_unique_id(&tx, "execution", "exec")?;
                tx.execute(
                    "INSERT INTO team_executions
                     (execution_id, team_id, worker_id, feature_id, phase, round, graph_id, approval_id,
                      prompt_digest, steer_ids_json, status, created_at_ms, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, 'migrated', ?5, ?6, NULL, 'migrated', '[]', 'reconciling', ?7, ?7)",
                    params![exec_id, tid, wid, fid, round, gid, now],
                )?;
                tx.execute(
                    "UPDATE team_workers SET active_graph_id = NULL, active_approval_id = NULL,
                       status = CASE WHEN status IN ('completed','failed','cancelled','discarded') THEN status ELSE 'waiting' END,
                       updated_at_ms = ?2
                     WHERE worker_id = ?1",
                    params![wid, now],
                )?;
                if let Some(fid_s) = fid.as_deref() {
                    tx.execute(
                        "UPDATE team_features SET status = 'awaiting_user', active_execution_id = NULL,
                           error = 'ERR_MIGRATED_EXECUTION_RECONCILING: active legacy execution frozen for manual reconciliation',
                           updated_at_ms = ?3
                         WHERE team_id = ?1 AND feature_id = ?2 AND status NOT IN ('passed','cancelled','failed')",
                        params![tid, fid_s, now],
                    )?;
                }
                tx.execute(
                    "UPDATE team_runs SET status = 'awaiting_user', approval_id = NULL, needs_resume = 0,
                       error = 'ERR_MIGRATED_EXECUTION_RECONCILING: active legacy execution frozen for manual reconciliation',
                       version = version + 1, updated_at_ms = ?2
                     WHERE team_id = ?1 AND status NOT IN ('completed','failed','cancelled')",
                    params![tid, now],
                )?;
            }

            // 2. Explicitly invalidate any legacy integration_proposal_json missing new mandatory fields.
            let proposals: Vec<(String, String, String)> = {
                let mut st = tx.prepare(
                    "SELECT team_id, status, integration_proposal_json
                     FROM team_runs WHERE integration_proposal_json IS NOT NULL",
                )?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                rows.collect::<Result<_, _>>()?
            };
            for (tid, status, raw) in proposals {
                let valid = serde_json::from_str::<IntegrationProposal>(&raw)
                    .ok()
                    .is_some_and(|p| p.policy_version > 0 && !p.diff_object_sha256.is_empty());
                if !valid {
                    let next_st = if status == "awaiting_integration" { "paused" } else { &status };
                    tx.execute(
                        "UPDATE team_runs
                         SET integration_proposal_json = NULL,
                             status = ?2,
                             needs_resume = 0,
                             error = CASE WHEN status IN ('completed','failed','cancelled') THEN error
                                     ELSE 'ERR_LEGACY_PROPOSAL_INVALIDATED: schema upgraded; re-propose integration before approving' END,
                             version = version + 1,
                             updated_at_ms = ?3
                         WHERE team_id = ?1",
                        params![tid, next_st, now],
                    )?;
                }
            }

            // 3. Migrate/quarantine legacy `pending_merge_json` missing v4 fields (publish_auth_id /
            //    publisher_id / send_gen / publish_ref / verification_trust) into `legacy_merge_evidence_json`
            //    and freeze non-terminal team to `awaiting_user` so daemon startup NEVER crashes (#1)!
            let pending_merges: Vec<(String, String, String)> = {
                let mut st = tx.prepare(
                    "SELECT team_id, status, pending_merge_json
                     FROM team_runs WHERE pending_merge_json IS NOT NULL",
                )?;
                let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                rows.collect::<Result<_, _>>()?
            };
            for (tid, status, raw) in pending_merges {
                let valid = serde_json::from_str::<PendingTeamMerge>(&raw).ok().is_some_and(|m| {
                    !m.publish_auth_id.is_empty()
                        && !m.publish_ref.is_empty()
                        && !m.project_id.is_empty()
                        && !m.repo_path.is_empty()
                });
                if !valid {
                    let next_st = if matches!(status.as_str(), "completed" | "failed" | "cancelled") {
                        status.as_str()
                    } else {
                        "awaiting_user"
                    };
                    tx.execute(
                        "UPDATE team_runs
                         SET legacy_merge_evidence_json = ?2,
                             pending_merge_json = NULL,
                             status = ?3,
                             needs_resume = 0,
                             error = CASE WHEN status IN ('completed','failed','cancelled') THEN error
                                     ELSE 'ERR_MIGRATED_MERGE_RECONCILING: legacy pending_merge requires manual reconciliation (evidence preserved)' END,
                             version = version + 1,
                             updated_at_ms = ?4
                         WHERE team_id = ?1",
                        params![tid, raw, next_st, now],
                    )?;
                }
            }

            // 4. Backfill `required_roles_json` & `unresolved_roles_json` for legacy `awaiting_auth`
            //    teams so empty-arg `v2.team.resume` can NEVER silently skip unresolved roles (#1)!
            let legacy_auth_rows: Vec<(String, String, String, String, String)> = {
                let mut st = tx.prepare(
                    "SELECT team_id, role_bindings_json, missing_providers_json, required_roles_json, unresolved_roles_json
                     FROM team_runs WHERE status = 'awaiting_auth'",
                )?;
                let rows =
                    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
                rows.collect::<Result<_, _>>()?
            };
            for (tid, rb_raw, mp_raw, req_raw, unres_raw) in legacy_auth_rows {
                let req_existing: Vec<String> = serde_json::from_str(&req_raw).unwrap_or_default();
                let unres_existing: Vec<UnresolvedRoleSlot> =
                    serde_json::from_str(&unres_raw).unwrap_or_default();
                if req_existing.is_empty() && unres_existing.is_empty() {
                    let bindings: BTreeMap<String, RoleRuntimeBinding> =
                        serde_json::from_str(&rb_raw).unwrap_or_default();
                    let missing: Vec<MissingProviderDetail> =
                        serde_json::from_str(&mp_raw).unwrap_or_default();
                    let mut req_set: std::collections::BTreeSet<String> = bindings.keys().cloned().collect();
                    let mut unres = Vec::new();
                    for m in &missing {
                        req_set.insert(m.role.clone());
                        if m.harness == "unknown"
                            || !bindings.contains_key(&m.role)
                            || m.reason.contains("ERR_UNRESOLVED")
                            || m.reason.contains("ERR_AMBIGUOUS")
                        {
                            unres.push(UnresolvedRoleSlot {
                                role: m.role.clone(),
                                token: m
                                    .alias
                                    .clone()
                                    .or_else(|| (!m.model.is_empty()).then(|| m.model.clone())),
                                reason: m.reason.clone(),
                            });
                        }
                    }
                    if req_set.is_empty() {
                        req_set.insert("implementer".into());
                        req_set.insert("reviewer".into());
                        unres.push(UnresolvedRoleSlot {
                            role: "reviewer".into(),
                            token: None,
                            reason: "ERR_MIGRATED_ROLES_UNKNOWN: legacy awaiting_auth team requires explicit role_bindings on resume".into(),
                        });
                    }
                    let req_vec: Vec<String> = req_set.into_iter().collect();
                    tx.execute(
                        "UPDATE team_runs
                         SET required_roles_json = ?2, unresolved_roles_json = ?3,
                             version = version + 1, updated_at_ms = ?4
                         WHERE team_id = ?1",
                        params![tid, serde_json::to_string(&req_vec)?, serde_json::to_string(&unres)?, now,],
                    )?;
                }
            }

            // 5. Backfill `planning_completed = 1` for teams already past `planning`.
            tx.execute(
                "UPDATE team_runs SET planning_completed = 1
                 WHERE planning_completed = 0
                   AND status NOT IN ('planning', 'awaiting_auth')
                   AND EXISTS (
                       SELECT 1 FROM team_tool_calls tc
                       WHERE tc.team_id = team_runs.team_id
                         AND tc.tool_name = 'create_team_plan'
                         AND tc.status = 'completed'
                   )",
                [],
            )?;

            // 6. Backfill `superseded_by_rebind = 1` from legacy `report_json` markers AND
            //    cancelled workers whose binding no longer matches their team's current `role_bindings`
            //    (e.g. v5 Reviewing features retired before v6 added the dedicated column, #11)!
            tx.execute(
                "UPDATE team_workers SET superseded_by_rebind = 1
                 WHERE superseded_by_rebind = 0
                   AND report_json IS NOT NULL
                   AND report_json LIKE '%\"superseded_by_rebind\":true%'",
                [],
            )?;
            let legacy_cancelled: Vec<(String, String, String, String, String, Option<String>)> = {
                let mut st = tx.prepare(
                    "SELECT w.worker_id, w.team_id, w.role, w.harness, w.model, w.effort
                     FROM team_workers w
                     WHERE w.status = 'cancelled'
                       AND w.superseded_by_rebind = 0
                       AND EXISTS (
                           SELECT 1 FROM team_features f
                           WHERE f.team_id = w.team_id
                             AND (f.implementer_worker_id = w.worker_id
                                  OR f.reviewer_worker_id = w.worker_id)
                       )",
                )?;
                let rows = st.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                })?;
                rows.collect::<Result<_, _>>()?
            };
            for (wid, tid, role, harness, model, effort) in legacy_cancelled {
                let rb_raw: Option<String> = tx
                    .query_row("SELECT role_bindings_json FROM team_runs WHERE team_id = ?1", [&tid], |r| {
                        r.get(0)
                    })
                    .optional()?;
                if let Some(raw) = rb_raw
                    && let Ok(bindings) = serde_json::from_str::<BTreeMap<String, RoleRuntimeBinding>>(&raw)
                {
                    let matches_current = bindings
                        .get(&role)
                        .is_some_and(|b| b.harness == harness && b.model == model && b.effort == effort);
                    if !matches_current {
                        tx.execute(
                            "UPDATE team_workers SET superseded_by_rebind = 1, updated_at_ms = ?2
                             WHERE worker_id = ?1",
                            params![wid, now],
                        )?;
                    }
                }
            }
        }

        if version < 8 {
            register_old_graphs(&tx)?;
        }

        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
    }
    // The intents to publish keep theirs: it is part of what was signed.
    crate::v2_store::respell_dirs(&tx, &DIR_COLUMNS, is_respelled)?;
    tx.commit()?;
    Ok(())
}

impl TeamStore {
    /// Opens the team database isolated per `(account, workspace)` [`RoleBinding`].
    pub fn open_bound(state_root: &Path, binding: &RoleBinding<'_>) -> Result<Self, M1Error> {
        let root = ensure_private_dir(state_root)?;
        ensure_private_dir(&root.join("workbench"))?;
        let dir = ensure_private_dir(&binding.workbench_dir(&root))?;
        Self::open(&dir)
    }

    pub fn open(dir: &Path) -> Result<Self, M1Error> {
        fs::create_dir_all(dir)?;
        let db_path = dir.join(FILE_NAME);
        let mut conn = Connection::open(&db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
        }
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;",
        )?;
        migrate(&mut conn)?;
        let store = Self { conn: Mutex::new(conn), spellings: Mutex::new(path_spellings) };
        store.seed_builtin_templates()?;
        Ok(store)
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write<T>(&self, f: impl FnOnce(&Transaction<'_>) -> Result<T, M1Error>) -> Result<T, M1Error> {
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    fn seed_builtin_templates(&self) -> Result<(), M1Error> {
        let now = now_wall_ms() as i64;
        let neon = || RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let astra = || RoleRuntimeBinding {
            alias: Some("astra".into()),
            harness: "codex".into(),
            model: "gpt-6.3-astra".into(),
            effort: Some("high".into()),
        };
        let opus = || RoleRuntimeBinding {
            alias: Some("opus".into()),
            harness: "claude".into(),
            model: "claude-opus-4-1".into(),
            effort: Some("high".into()),
        };

        type BuiltinTemplateRow<'a> =
            (&'a str, &'a str, &'a str, BTreeMap<String, RoleRuntimeBinding>, &'a str, u32);
        let builtins: [BuiltinTemplateRow<'_>; 3] = [
            (
                "impl-and-review",
                "实现 + 跨模型审查（Neon 写 + Astra 审）",
                "用 Neon 逐个在隔离 worktree 中实现 feature，每个 feature 完成后由 Astra 在只读快照下审查，存在 P0/P1 自动打回修复直到通过。",
                BTreeMap::from([
                    ("lead".into(), neon()),
                    ("implementer".into(), neon()),
                    ("reviewer".into(), astra()),
                ]),
                "per_feature_review",
                3u32,
            ),
            (
                "dual-model-compete",
                "双模型方案竞写",
                "由 Neon 与 Astra 在各自隔离 worktree 独立实现同一需求，再由 Opus 只读对比评审并由用户选定胜出方案集成。",
                BTreeMap::from([
                    ("lead".into(), neon()),
                    ("candidate_a".into(), neon()),
                    ("candidate_b".into(), astra()),
                    ("reviewer".into(), opus()),
                ]),
                "compete_and_select",
                2u32,
            ),
            (
                "parallel-fe-be",
                "前后端并行 + 统一验收",
                "前端（Neon）与后端（Astra）在隔离 worktree 中并行开发，完成后由 Opus 统一只读验收并生成候选集成提案。",
                BTreeMap::from([
                    ("lead".into(), neon()),
                    ("frontend".into(), neon()),
                    ("backend".into(), astra()),
                    ("reviewer".into(), opus()),
                ]),
                "parallel_and_verify",
                3u32,
            ),
        ];

        self.write(|tx| {
            for (id, name, desc, bindings, loop_policy, rounds) in builtins {
                let bindings_json = serde_json::to_string(&bindings)?;
                tx.execute(
                    "INSERT OR IGNORE INTO team_templates
                     (template_id, project_id, name, description, builtin, role_bindings_json, loop_policy, max_review_rounds, created_at_ms, updated_at_ms)
                     VALUES (?1, NULL, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?7)",
                    params![id, name, desc, bindings_json, loop_policy, rounds as i64, now],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO team_used_ids (kind, id) VALUES ('template', ?1)",
                    params![id],
                )?;
            }
            Ok(())
        })
    }

    // ------------------------------------------------------------------ Templates

    pub fn list_templates(&self, project_id: Option<&str>) -> Result<Vec<CollaborationTemplate>, M1Error> {
        let conn = self.db();
        let mut out = Vec::new();
        if let Some(pid) = project_id {
            let mut stmt = conn.prepare(
                "SELECT template_id, project_id, name, description, builtin, role_bindings_json, loop_policy, max_review_rounds, created_at_ms, updated_at_ms
                 FROM team_templates
                 WHERE builtin = 1 OR project_id = ?1
                 ORDER BY builtin DESC, updated_at_ms DESC, template_id ASC",
            )?;
            let rows = stmt.query_map([pid], map_template_row)?;
            for row in rows {
                out.push(row??);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT template_id, project_id, name, description, builtin, role_bindings_json, loop_policy, max_review_rounds, created_at_ms, updated_at_ms
                 FROM team_templates
                 WHERE builtin = 1
                 ORDER BY template_id ASC",
            )?;
            let rows = stmt.query_map([], map_template_row)?;
            for row in rows {
                out.push(row??);
            }
        }
        Ok(out)
    }

    /// Reads a template strictly scoped to `project_id`: built-in templates are globally readable,
    /// while custom templates are ONLY readable by their owning project.
    pub fn get_template_for_project(
        &self,
        template_id: &str,
        project_id: &str,
    ) -> Result<CollaborationTemplate, M1Error> {
        let conn = self.db();
        let tpl = conn
            .query_row(
                "SELECT template_id, project_id, name, description, builtin, role_bindings_json, loop_policy, max_review_rounds, created_at_ms, updated_at_ms
                 FROM team_templates WHERE template_id = ?1",
                [template_id],
                map_template_row,
            )
            .optional()?
            .transpose()?
            .ok_or_else(|| {
                M1Error::new(ErrorCode::NotFound, format!("collaboration template {template_id:?} not found"))
            })?;
        if !tpl.builtin && tpl.project_id.as_deref() != Some(project_id) {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_TEMPLATE_PROJECT_MISMATCH: template {template_id:?} does not belong to project {project_id:?}"
                ),
            ));
        }
        Ok(tpl)
    }

    pub fn save_template(&self, input: SaveTemplateInput) -> Result<CollaborationTemplate, M1Error> {
        let name = input.name.trim();
        if name.is_empty() || name.len() > 120 {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "template name must be 1..=120 bytes"));
        }
        if input.max_review_rounds == 0 || input.max_review_rounds > HARD_MAX_REVIEW_ROUNDS {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("max_review_rounds must be 1..={HARD_MAX_REVIEW_ROUNDS}"),
            ));
        }
        validate_loop_policy(&input.loop_policy)?;
        if input.role_bindings.is_empty() {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "template role_bindings must not be empty"));
        }
        let now = now_wall_ms() as i64;
        let bindings_json = serde_json::to_string(&input.role_bindings)?;

        self.write(|tx| {
            let (id, created_at) = match input.template_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw_id) => {
                    validate_id("template_id", raw_id)?;
                    let existing: Option<(bool, Option<String>, i64)> = tx
                        .query_row(
                            "SELECT builtin, project_id, created_at_ms FROM team_templates WHERE template_id = ?1",
                            [raw_id],
                            |r| Ok((r.get::<_, i64>(0)? != 0, r.get(1)?, r.get(2)?)),
                        )
                        .optional()?;
                    match existing {
                        Some((true, _, _)) => {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                format!("ERR_BUILTIN_TEMPLATE_IMMUTABLE: cannot overwrite built-in template {raw_id:?}"),
                            ));
                        }
                        Some((false, owner, created)) => {
                            if owner.as_deref() != Some(input.project_id.as_str()) {
                                return Err(M1Error::new(
                                    ErrorCode::PolicyDenied,
                                    format!("ERR_TEMPLATE_PROJECT_MISMATCH: template {raw_id:?} belongs to another project"),
                                ));
                            }
                            (raw_id.to_owned(), created)
                        }
                        None => {
                            if id_used(tx, "template", raw_id)? {
                                return Err(M1Error::new(
                                    ErrorCode::InvalidArgument,
                                    format!("ERR_ID_REUSED: template_id {raw_id:?} was already used"),
                                ));
                            }
                            mark_id_used(tx, "template", raw_id)?;
                            (raw_id.to_owned(), now)
                        }
                    }
                }
                None => {
                    let id = next_unique_id(tx, "template", "tpl")?;
                    (id, now)
                }
            };
            tx.execute(
                "INSERT INTO team_templates
                 (template_id, project_id, name, description, builtin, role_bindings_json, loop_policy, max_review_rounds, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(template_id) DO UPDATE SET
                   name = excluded.name,
                   description = excluded.description,
                   role_bindings_json = excluded.role_bindings_json,
                   loop_policy = excluded.loop_policy,
                   max_review_rounds = excluded.max_review_rounds,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    id,
                    input.project_id,
                    scrub(name),
                    scrub(input.description.trim()),
                    bindings_json,
                    input.loop_policy,
                    input.max_review_rounds as i64,
                    created_at,
                    now
                ],
            )?;
            let tpl = tx.query_row(
                "SELECT template_id, project_id, name, description, builtin, role_bindings_json, loop_policy, max_review_rounds, created_at_ms, updated_at_ms
                 FROM team_templates WHERE template_id = ?1",
                [&id],
                map_template_row,
            )??;
            Ok(tpl)
        })
    }

    /// Deletes a custom template strictly verifying owning `project_id`.
    pub fn delete_template(&self, template_id: &str, project_id: &str) -> Result<bool, M1Error> {
        let pid = project_id.trim();
        if pid.is_empty() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "project_id is required to delete a collaboration template",
            ));
        }
        self.write(|tx| {
            let row: Option<(bool, Option<String>)> = tx
                .query_row(
                    "SELECT builtin, project_id FROM team_templates WHERE template_id = ?1",
                    [template_id],
                    |r| Ok((r.get::<_, i64>(0)? != 0, r.get(1)?)),
                )
                .optional()?;
            let Some((builtin, owner)) = row else {
                return Ok(false);
            };
            if builtin {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_BUILTIN_TEMPLATE_IMMUTABLE: built-in template {template_id:?} cannot be deleted"),
                ));
            }
            if owner.as_deref() != Some(pid) {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_TEMPLATE_PROJECT_MISMATCH: template {template_id:?} does not belong to project {pid:?}"
                    ),
                ));
            }
            mark_id_used(tx, "template", template_id)?;
            let n = tx.execute("DELETE FROM team_templates WHERE template_id = ?1", [template_id])?;
            Ok(n > 0)
        })
    }

    // ------------------------------------------------------------------ Team Runs

    pub fn create_team(&self, input: NewTeamRunInput) -> Result<TeamRun, M1Error> {
        if input.max_review_rounds == 0 || input.max_review_rounds > HARD_MAX_REVIEW_ROUNDS {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("max_review_rounds must be 1..={HARD_MAX_REVIEW_ROUNDS}"),
            ));
        }
        validate_loop_policy(&input.loop_policy)?;
        let now = now_wall_ms() as i64;
        let bindings_json = serde_json::to_string(&input.role_bindings)?;
        let required_roles_json = serde_json::to_string(&input.required_roles)?;
        let unresolved_roles_json = serde_json::to_string(&input.unresolved_roles)?;
        let missing_json = serde_json::to_string(&input.missing_providers)?;
        let goal = scrub(input.goal.trim());
        self.write(|tx| {
            let team_id = next_unique_id(tx, "team", "team")?;
            tx.execute(
                "INSERT INTO team_runs
                 (team_id, project_id, policy_version, session_id, goal, template_id, loop_policy,
                  combo_test_cmd, role_bindings_json, required_roles_json, unresolved_roles_json,
                  max_review_rounds, budget_cap_usd, target_branch, status, missing_providers_json,
                  approval_id, needs_resume, version, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, 0, 1, ?18, ?18)",
                params![
                    team_id,
                    input.project_id,
                    input.policy_version as i64,
                    input.session_id,
                    goal,
                    input.template_id,
                    input.loop_policy,
                    input.combo_test_cmd,
                    bindings_json,
                    required_roles_json,
                    unresolved_roles_json,
                    input.max_review_rounds as i64,
                    input.budget_cap_usd,
                    input.target_branch,
                    input.status.as_str(),
                    missing_json,
                    input.approval_id,
                    now,
                ],
            )?;
            for (idx, f) in input.features.iter().enumerate() {
                tx.execute(
                    "INSERT INTO team_features
                     (team_id, feature_id, ord, title, description, role, status, current_round, max_rounds, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', 0, ?7, ?8)",
                    params![
                        team_id,
                        f.feature_id,
                        idx as i64,
                        scrub(f.title.trim()),
                        scrub(f.description.trim()),
                        f.role,
                        input.max_review_rounds as i64,
                        now,
                    ],
                )?;
            }
            load_team_in(tx, &team_id)
        })
    }

    pub fn get_team(&self, team_id: &str) -> Result<TeamRun, M1Error> {
        let conn = self.db();
        load_team_in(&conn, team_id)
    }

    /// Returns the raw (unscrubbed) execution `combo_test_cmd` for running inside the isolated
    /// sandbox, while `TeamRun.combo_test_cmd` returned to callers/events is ALWAYS scrubbed (#15).
    pub fn raw_combo_test_cmd(&self, team_id: &str) -> Result<Option<String>, M1Error> {
        let conn = self.db();
        let cmd: Option<Option<String>> = conn
            .query_row("SELECT combo_test_cmd FROM team_runs WHERE team_id = ?1", [team_id], |r| r.get(0))
            .optional()?;
        Ok(cmd.flatten())
    }

    pub fn team_generation(&self, team_id: &str) -> Result<TeamGeneration, M1Error> {
        let sql = "SELECT policy_version,
                     (SELECT COALESCE(SUM(stop_gen), 0) FROM team_workers w
                      WHERE w.team_id = t.team_id AND w.role = 'lead'),
                     (SELECT COALESCE(SUM(stop_gen), 0) FROM team_workers w WHERE w.team_id = t.team_id)
                   FROM team_runs t WHERE team_id = ?1";
        let row = |r: &rusqlite::Row<'_>| {
            let team = (r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64);
            Ok(TeamGeneration { team, workers: r.get::<_, i64>(2)? as u64 })
        };
        let found = self.db().query_row(sql, [team_id], row).optional()?;
        found.ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("team {team_id:?} not found")))
    }

    /// That `implementer`, as it was then, still is the one whose work on a feature is reviewed.
    /// Fails with `ERR_DISPATCH_SUPERSEDED` and the like if not.
    pub fn check_reviewable(
        &self,
        team_id: &str,
        policy_version: u64,
        feature_id: &str,
        implementer: &TeamWorker,
    ) -> Result<(), M1Error> {
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::Running])?;
            if cur.policy_version != policy_version {
                return Err(superseded(format!("team is under policy {}", cur.policy_version)));
            }
            require_reviewable(tx, &cur, feature_id, Some(implementer))
        })
    }

    pub fn set_needs_resume(&self, team_id: &str, needs: bool) -> Result<(), M1Error> {
        self.write(|tx| {
            tx.execute(
                "UPDATE team_runs SET needs_resume = ?2 WHERE team_id = ?1",
                params![team_id, i64::from(needs)],
            )?;
            Ok(())
        })
    }

    pub fn take_needs_resume(&self, team_id: &str) -> Result<bool, M1Error> {
        self.write(|tx| {
            let cur: Option<(String, i64)> = tx
                .query_row("SELECT status, needs_resume FROM team_runs WHERE team_id = ?1", [team_id], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let Some((st, flag)) = cur else { return Ok(false) };
            let active = TeamRunStatus::parse(&st).is_active();
            if flag != 0 {
                tx.execute("UPDATE team_runs SET needs_resume = 0 WHERE team_id = ?1", [team_id])?;
            }
            Ok(active && flag != 0)
        })
    }

    pub fn find_team_by_approval(&self, approval_id: &str) -> Result<Option<TeamRun>, M1Error> {
        let conn = self.db();
        let id: Option<String> = conn
            .query_row("SELECT team_id FROM team_runs WHERE approval_id = ?1", [approval_id], |r| r.get(0))
            .optional()?;
        if let Some(tid) = id {
            return Ok(Some(load_team_in(&conn, &tid)?));
        }
        let exec_tid: Option<String> = conn
            .query_row(
                "SELECT team_id FROM team_executions WHERE approval_id = ?1 ORDER BY created_at_ms DESC LIMIT 1",
                [approval_id],
                |r| r.get(0),
            )
            .optional()?;
        exec_tid.map(|tid| load_team_in(&conn, &tid)).transpose()
    }

    #[allow(dead_code)]
    pub fn list_teams(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TeamRun>, M1Error> {
        let (teams, _) = self.list_teams_filtered(project_id, session_id, None, 0, limit)?;
        Ok(teams)
    }

    #[allow(dead_code)]
    pub fn list_teams_filtered(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        statuses: Option<&[TeamRunStatus]>,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<TeamRun>, bool), M1Error> {
        let page = self.list_teams_page_budgeted(
            project_id,
            session_id,
            statuses,
            None,
            offset,
            limit,
            MAX_TEAM_LIST_RESPONSE_BYTES,
        )?;
        Ok((page.teams, page.has_more))
    }

    /// Paginated, optionally status-filtered team listing with:
    /// - Deterministic `(created_at_ms DESC, team_id ASC)` ordering
    /// - Keyset cursor continuation (`cursor`) so concurrent mutations/completions in earlier pages
    ///   NEVER shift or skip older rows at page boundaries (while retaining backward-compatible
    ///   `offset` when `cursor` is omitted)
    /// - Strict serialized JSON byte budget (`max_bytes`) so a single page NEVER exceeds the 4 MiB
    ///   local IPC frame limit (`ERR_RESPONSE_TOO_LARGE`); if the very first row alone exceeds the
    ///   budget, returns a locatable compacted summary for that row and advances the cursor cleanly.
    #[allow(clippy::too_many_arguments)]
    pub fn list_teams_page_budgeted(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        statuses: Option<&[TeamRunStatus]>,
        cursor: Option<&TeamListCursor>,
        offset: usize,
        limit: usize,
        max_bytes: usize,
    ) -> Result<TeamListPage, M1Error> {
        if matches!(statuses, Some([])) {
            return Ok(TeamListPage {
                teams: Vec::new(),
                has_more: false,
                next_offset: None,
                next_cursor: None,
            });
        }
        if let Some(c) = cursor
            && (c.team_id.is_empty() || c.team_id.len() > 256 || c.team_id.contains('\0'))
        {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "invalid team list cursor.team_id"));
        }
        let conn = self.db();
        let limit = limit.clamp(1, 200);
        let limit_plus_one = (limit + 1) as i64;
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX / 2);

        let mut clauses: Vec<String> = Vec::new();
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(pid) = project_id {
            bind_vals.push(rusqlite::types::Value::from(pid.to_string()));
            clauses.push(format!("project_id = ?{}", bind_vals.len()));
        }
        if let Some(sid) = session_id {
            bind_vals.push(rusqlite::types::Value::from(sid.to_string()));
            clauses.push(format!("session_id = ?{}", bind_vals.len()));
        }
        if let Some(st_slice) = statuses {
            let mut seen = HashSet::new();
            let mut placeholders = Vec::new();
            for st in st_slice {
                let s = st.as_str();
                if seen.insert(s) {
                    bind_vals.push(rusqlite::types::Value::from(s.to_string()));
                    placeholders.push(format!("?{}", bind_vals.len()));
                }
            }
            if !placeholders.is_empty() {
                clauses.push(format!("status IN ({})", placeholders.join(", ")));
            }
        }
        if let Some(c) = cursor {
            bind_vals.push(rusqlite::types::Value::from(c.created_at_ms));
            let ts_idx = bind_vals.len();
            bind_vals.push(rusqlite::types::Value::from(c.team_id.clone()));
            let id_idx = bind_vals.len();
            clauses.push(format!(
                "(created_at_ms < ?{ts_idx} OR (created_at_ms = ?{ts_idx} AND team_id > ?{id_idx}))"
            ));
        }

        let where_sql =
            if clauses.is_empty() { String::new() } else { format!("WHERE {} ", clauses.join(" AND ")) };
        let sql = if cursor.is_some() {
            bind_vals.push(rusqlite::types::Value::from(limit_plus_one));
            let limit_idx = bind_vals.len();
            format!(
                "SELECT team_id FROM team_runs {where_sql}ORDER BY created_at_ms DESC, team_id ASC LIMIT ?{limit_idx}"
            )
        } else {
            bind_vals.push(rusqlite::types::Value::from(limit_plus_one));
            let limit_idx = bind_vals.len();
            bind_vals.push(rusqlite::types::Value::from(offset_i64));
            let offset_idx = bind_vals.len();
            format!(
                "SELECT team_id FROM team_runs {where_sql}ORDER BY created_at_ms DESC, team_id ASC LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
            )
        };

        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map(rusqlite::params_from_iter(bind_vals), |r| r.get(0))?;
        let mut ids: Vec<String> = rows.collect::<Result<_, _>>()?;
        let more_beyond_limit = ids.len() > limit;
        if more_beyond_limit {
            ids.truncate(limit);
        }

        let envelope_overhead = 512usize;
        let effective_budget = max_bytes.max(envelope_overhead + 512);
        let mut accumulated_bytes = envelope_overhead;
        let mut out = Vec::with_capacity(ids.len());
        let mut stopped_by_budget = false;

        for (idx, id) in ids.iter().enumerate() {
            let mut team = load_team_in(&conn, id)?;
            let team_bytes = serde_json::to_vec(&team)?.len() + 1;
            if !out.is_empty() && accumulated_bytes.saturating_add(team_bytes) > effective_budget {
                stopped_by_budget = true;
                break;
            }
            if out.is_empty() && accumulated_bytes.saturating_add(team_bytes) > effective_budget {
                team = compact_team_for_list(team, effective_budget.saturating_sub(envelope_overhead));
                let compacted_bytes = serde_json::to_vec(&team)?.len() + 1;
                accumulated_bytes = accumulated_bytes.saturating_add(compacted_bytes);
                out.push(team);
                if idx + 1 < ids.len() {
                    stopped_by_budget = true;
                    break;
                }
            } else {
                accumulated_bytes = accumulated_bytes.saturating_add(team_bytes);
                out.push(team);
            }
        }

        let build_page = |teams: Vec<TeamRun>, stopped: bool| -> TeamListPage {
            let has_more = stopped || more_beyond_limit;
            let next_cursor = if has_more {
                teams.last().map(|t| TeamListCursor {
                    created_at_ms: t.created_at_ms as i64,
                    team_id: t.team_id.clone(),
                })
            } else {
                None
            };
            let next_offset =
                if has_more && cursor.is_none() { Some(offset.saturating_add(teams.len())) } else { None };
            TeamListPage { teams, has_more, next_offset, next_cursor }
        };

        // Final full-response verification (INCLUDING `next_cursor` & `next_offset` in the exact
        // serialized JSON envelope): guarantees final response bytes <= `effective_budget`!
        let mut page = build_page(out, stopped_by_budget);
        while page.teams.len() > 1 && serde_json::to_vec(&page)?.len() > effective_budget {
            let mut trimmed = page.teams;
            trimmed.pop();
            stopped_by_budget = true;
            page = build_page(trimmed, stopped_by_budget);
        }
        if page.teams.len() == 1 && serde_json::to_vec(&page)?.len() > effective_budget {
            let empty_envelope = TeamListPage {
                teams: Vec::new(),
                has_more: page.has_more,
                next_offset: page.next_offset,
                next_cursor: page.next_cursor.clone(),
            };
            let empty_len = serde_json::to_vec(&empty_envelope)?.len();
            let row_budget = effective_budget.saturating_sub(empty_len);
            let only = page.teams.pop().unwrap();
            let compacted = compact_team_for_list(only, row_budget);
            page = build_page(vec![compacted], stopped_by_budget);
        }

        Ok(page)
    }

    /// Teams needing orchestration, approval reconciliation, worker stop reconciliation, or pending merge reconciliation on startup.
    pub fn resumable_teams(&self) -> Result<Vec<TeamRun>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT team_id FROM team_runs
             WHERE status IN ('planning', 'running', 'awaiting_approval', 'stopping')
                OR pending_merge_json IS NOT NULL
                OR needs_resume = 1
                OR EXISTS (
                    SELECT 1 FROM team_workers w
                    WHERE w.team_id = team_runs.team_id AND w.status = 'stopping'
                )
                OR EXISTS (
                    SELECT 1 FROM team_executions e
                    WHERE e.team_id = team_runs.team_id AND e.status = 'starting'
                )
             ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_team_in(&conn, &id)?);
        }
        Ok(out)
    }

    pub fn active_running_teams(&self) -> Result<Vec<TeamRun>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT team_id FROM team_runs
             WHERE status IN ('planning', 'running') OR pending_merge_json IS NOT NULL
             ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_team_in(&conn, &id)?);
        }
        Ok(out)
    }

    pub fn active_teams_for_project(&self, project_id: &str) -> Result<Vec<TeamRun>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT team_id FROM team_runs
             WHERE project_id = ?1 AND status NOT IN ('completed', 'failed', 'cancelled')
             ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([project_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_team_in(&conn, &id)?);
        }
        Ok(out)
    }

    /// Returns a team ID under `project_id` that currently holds a persisted `pending_merge`
    /// intent (even if frozen in `awaiting_user`) so project removal cannot strand it (#14).
    pub fn has_pending_merge_for_project(&self, project_id: &str) -> Result<Option<String>, M1Error> {
        let conn = self.db();
        conn.query_row(
            "SELECT team_id FROM team_runs
             WHERE project_id = ?1 AND pending_merge_json IS NOT NULL
             ORDER BY updated_at_ms DESC LIMIT 1",
            [project_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(M1Error::from)
    }

    /// Conditional CAS status transition: refuses stale `expected_version`, unexpected current
    /// status, or any attempt to overwrite a terminal team (`completed` / `failed` / `cancelled`).
    pub fn transition_team_status_cas(
        &self,
        team_id: &str,
        expected_version: Option<u64>,
        allowed_from: &[TeamRunStatus],
        status: TeamRunStatus,
        error: Option<&str>,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let finished = status.is_terminal().then_some(now);
        let scrubbed_err = error.map(scrub);
        let needs_resume = i64::from(status.is_active());
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, expected_version, allowed_from)?;
            tx.execute(
                "UPDATE team_runs
                 SET status = ?2, error = ?3, needs_resume = ?4,
                     version = version + 1, updated_at_ms = ?5,
                     finished_at_ms = COALESCE(?6, finished_at_ms)
                 WHERE team_id = ?1",
                params![team_id, status.as_str(), scrubbed_err, needs_resume, now, finished],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Suspends a non-terminal team to `awaiting_auth` with explicit `missing_providers`
    /// (mid-run auth revocation or quota exhaustion) preserving all completed progress.
    pub fn suspend_for_auth_cas(
        &self,
        team_id: &str,
        expected_version: Option<u64>,
        missing: &[MissingProviderDetail],
        error: &str,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let missing_json = serde_json::to_string(missing)?;
        let scrubbed_err = scrub(error);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, expected_version, &[])?;
            tx.execute(
                "UPDATE team_runs
                 SET status = 'awaiting_auth', missing_providers_json = ?2, error = ?3,
                     needs_resume = 0, version = version + 1, updated_at_ms = ?4
                 WHERE team_id = ?1",
                params![team_id, missing_json, scrubbed_err, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Resumes a team from `awaiting_auth` / `paused` after re-passing preflight under the
    /// project's current `policy_version`, optionally updating resolved role bindings (#4, #5, #10).
    /// - Refuses if open/starting/stopping executions exist.
    /// - Sets dedicated `superseded_by_rebind = 1` column on retired workers (never relying on
    ///   `COALESCE(report_json, ...)`!).
    /// - If a retired worker has undelivered `lead_brief`/`lead_to_worker`/`user_steer` messages,
    ///   requires explicit `pending_input_action` (`migrate` -> stage into `team_role_pending_inputs`
    ///   and mark old consumed; `discard` -> mark old consumed without copying; `None` -> reject!).
    pub fn resume_after_preflight_cas(
        &self,
        team_id: &str,
        expected_version: u64,
        new_policy_version: u64,
        updated_bindings: &BTreeMap<String, RoleRuntimeBinding>,
        next_status: TeamRunStatus,
        pending_input_action: Option<PendingInputAction>,
    ) -> Result<(TeamRun, Vec<TeamWorker>), M1Error> {
        let now = now_wall_ms() as i64;
        let bindings_json = serde_json::to_string(updated_bindings)?;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingAuth, TeamRunStatus::Paused],
            )?;

            let mut changed_roles: Vec<String> = Vec::new();
            for (role, new_b) in updated_bindings {
                if cur.role_bindings.get(role) != Some(new_b) {
                    changed_roles.push(role.clone());
                }
            }
            for role in cur.role_bindings.keys() {
                if !updated_bindings.contains_key(role) && !changed_roles.contains(role) {
                    changed_roles.push(role.clone());
                }
            }

            let mut retired_workers = Vec::new();
            let mut pending_by_worker: Vec<(TeamWorker, Vec<TeamWorkerMessage>)> = Vec::new();
            let mut total_pending_inputs = 0usize;
            let mut to_retire_final: Vec<TeamWorker> = Vec::new();

            if !changed_roles.is_empty() {
                let open_count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM team_executions
                     WHERE team_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                    [team_id],
                    |r| r.get(0),
                )?;
                let stopping_count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM team_workers WHERE team_id = ?1 AND status = 'stopping'",
                    [team_id],
                    |r| r.get(0),
                )?;
                if open_count > 0 || stopping_count > 0 {
                    return Err(M1Error::new(
                        ErrorCode::VersionConflict,
                        format!(
                            "ERR_ACTIVE_EXECUTION_BLOCKS_REBIND: cannot rebind roles {changed_roles:?} while {open_count} open execution(s) and {stopping_count} stopping worker(s) exist"
                        ),
                    ));
                }

                let mut st = tx.prepare(
                    "SELECT worker_id FROM team_workers
                     WHERE team_id = ?1 AND status NOT IN ('completed', 'failed', 'cancelled', 'discarded')",
                )?;
                let worker_ids: Vec<String> =
                    st.query_map([team_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
                drop(st);

                for wid in worker_ids {
                    let w = load_worker_in(tx, &wid)?;
                    let matches_new = updated_bindings.get(&w.role).is_some_and(|b| {
                        b.harness == w.harness && b.model == w.model && b.effort == w.effort
                    });
                    if !matches_new {
                        to_retire_final.push(w);
                    }
                }

                for w in &to_retire_final {
                    let mut mst = tx.prepare(
                        "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
                         FROM team_worker_messages
                         WHERE worker_id = ?1
                           AND ((direction = 'lead_brief' AND consumed = 0)
                                OR (direction IN ('user_steer', 'lead_to_worker') AND consumed = 0))
                         ORDER BY id ASC",
                    )?;
                    let msgs: Vec<TeamWorkerMessage> =
                        mst.query_map([&w.worker_id], map_message_row)?.collect::<Result<_, _>>()?;
                    drop(mst);
                    total_pending_inputs += msgs.len();
                    pending_by_worker.push((w.clone(), msgs));
                }
            }

            // #6 & #7: ALWAYS inspect staged `team_role_pending_inputs` rows for this team — EVEN
            // when `changed_roles.is_empty()` — so legacy upgraded rows (with empty `target_harness`
            // / `target_model`) or mismatched staged rows are NEVER silently stranded!
            let mut stale_staged: Vec<(i64, String)> = Vec::new();
            {
                let mut pst = tx.prepare(
                    "SELECT id, role, target_harness, target_model, target_effort
                     FROM team_role_pending_inputs
                     WHERE team_id = ?1 ORDER BY id ASC",
                )?;
                let rows: Vec<(i64, String, String, String, Option<String>)> = pst
                    .query_map([team_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
                    .collect::<Result<_, _>>()?;
                for (pid, role, th, tm, te) in rows {
                    let matches_new = updated_bindings.get(&role).is_some_and(|b| {
                        !th.is_empty()
                            && !tm.is_empty()
                            && b.harness == th
                            && b.model == tm
                            && b.effort == te
                    });
                    if !matches_new {
                        stale_staged.push((pid, role));
                    }
                }
            }
            total_pending_inputs += stale_staged.len();

            if total_pending_inputs > 0 && pending_input_action.is_none() {
                let wids: Vec<&str> = pending_by_worker
                    .iter()
                    .filter(|(_, m)| !m.is_empty())
                    .map(|(w, _)| w.worker_id.as_str())
                    .collect();
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED: retiring worker(s) {wids:?} / staged rebind inputs ({} staged) have {total_pending_inputs} undelivered brief/directive/steer message(s); pass pending_input_action=\"migrate\" or \"discard\" explicitly",
                        stale_staged.len()
                    ),
                ));
            }

            let next_rebind_gen = (cur.version + 1) as i64;
            if !stale_staged.is_empty() {
                match pending_input_action {
                    Some(PendingInputAction::Migrate) => {
                        for (pid, role) in &stale_staged {
                            if let Some(target_b) = updated_bindings.get(role) {
                                tx.execute(
                                    "UPDATE team_role_pending_inputs
                                     SET target_harness = ?2, target_model = ?3, target_effort = ?4, rebind_gen = ?5
                                     WHERE id = ?1",
                                    params![
                                        pid,
                                        target_b.harness,
                                        target_b.model,
                                        target_b.effort,
                                        next_rebind_gen,
                                    ],
                                )?;
                            } else {
                                tx.execute("DELETE FROM team_role_pending_inputs WHERE id = ?1", [pid])?;
                            }
                        }
                    }
                    Some(PendingInputAction::Discard) => {
                        for (pid, _) in &stale_staged {
                            tx.execute("DELETE FROM team_role_pending_inputs WHERE id = ?1", [pid])?;
                        }
                    }
                    None => unreachable!("checked above"),
                }
            }

            for (w, msgs) in pending_by_worker {
                let wid = &w.worker_id;
                if !msgs.is_empty() {
                    match pending_input_action {
                        Some(PendingInputAction::Migrate) => {
                            if let Some(target_b) = updated_bindings.get(&w.role) {
                                for m in &msgs {
                                    tx.execute(
                                        "INSERT INTO team_role_pending_inputs
                                         (team_id, role, feature_id, target_harness, target_model, target_effort, rebind_gen, direction, sender, content, created_at_ms)
                                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                                        params![
                                            team_id,
                                            w.role,
                                            w.feature_id,
                                            target_b.harness,
                                            target_b.model,
                                            target_b.effort,
                                            next_rebind_gen,
                                            m.direction,
                                            m.sender,
                                            m.content,
                                            now,
                                        ],
                                    )?;
                                }
                            }
                            tx.execute(
                                "UPDATE team_worker_messages SET consumed = 1
                                 WHERE worker_id = ?1
                                   AND direction IN ('user_steer', 'lead_to_worker', 'lead_brief')",
                                [wid],
                            )?;
                        }
                        Some(PendingInputAction::Discard) => {
                            tx.execute(
                                "UPDATE team_worker_messages SET consumed = 1
                                 WHERE worker_id = ?1
                                   AND direction IN ('user_steer', 'lead_to_worker', 'lead_brief')",
                                [wid],
                            )?;
                        }
                        None => unreachable!("checked above"),
                    }
                }

                // #4: Dedicated `superseded_by_rebind = 1` column (NEVER depends on `report_json` being NULL!).
                tx.execute(
                    "UPDATE team_workers
                     SET status = 'cancelled', superseded_by_rebind = 1,
                         active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                     WHERE worker_id = ?1",
                    params![wid, now],
                )?;
                // Clear superseded implementer slot ONLY on pending/implementing/fixing features:
                // NEVER clear `implementer_worker_id` on `reviewing` features so the Reviewer
                // can still inspect the retired implementer's worktree snapshot (#4, #10)!
                tx.execute(
                    "UPDATE team_features
                     SET implementer_worker_id = NULL, updated_at_ms = ?3
                     WHERE team_id = ?1 AND implementer_worker_id = ?2
                       AND status IN ('pending', 'implementing', 'fixing')",
                    params![team_id, wid, now],
                )?;
                tx.execute(
                    "UPDATE team_features
                     SET reviewer_worker_id = NULL, updated_at_ms = ?3
                     WHERE team_id = ?1 AND reviewer_worker_id = ?2
                       AND status NOT IN ('passed', 'cancelled')",
                    params![team_id, wid, now],
                )?;
                retired_workers.push(load_worker_in(tx, wid)?);
            }

            // Re-enable paused workers when resuming a paused/awaiting_auth team (never touch stopping/terminal).
            tx.execute(
                "UPDATE team_workers SET status = 'waiting', updated_at_ms = ?2
                 WHERE team_id = ?1 AND status = 'paused'",
                params![team_id, now],
            )?;

            tx.execute(
                "UPDATE team_runs
                 SET status = ?2, policy_version = ?3, role_bindings_json = ?4,
                     unresolved_roles_json = '[]', missing_providers_json = '[]',
                     approval_id = NULL, error = NULL, needs_resume = 1,
                     version = version + 1, updated_at_ms = ?5
                 WHERE team_id = ?1",
                params![team_id, next_status.as_str(), new_policy_version as i64, bindings_json, now],
            )?;
            Ok((load_team_in(tx, team_id)?, retired_workers))
        })
    }

    /// Explicitly extends `orchestrate_sub_round_cap` by `extra_turns` (up to `HARD_MAX_ORCHESTRATE_SUB_ROUND_CAP`)
    /// when a team is paused at `ERR_LEAD_MAX_TURNS`, resuming the team into `running` (#6)!
    pub fn extend_orchestrate_sub_round_cap_cas(
        &self,
        team_id: &str,
        expected_version: u64,
        extra_turns: u32,
        note: Option<&str>,
    ) -> Result<(TeamRun, Option<TeamWorkerMessage>), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingUser, TeamRunStatus::Paused],
            )?;
            let next_cap = cur.orchestrate_sub_round_cap.saturating_add(extra_turns);
            if next_cap > HARD_MAX_ORCHESTRATE_SUB_ROUND_CAP {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_LEAD_MAX_TURNS_HARD_CAP: orchestrate sub-round cap already at hard limit ({HARD_MAX_ORCHESTRATE_SUB_ROUND_CAP})"
                    ),
                ));
            }
            let mut steer_msg = None;
            if let Some(text) = note.map(str::trim).filter(|s| !s.is_empty())
                && let Some(lead_wid) = tx
                    .query_row(
                        "SELECT worker_id FROM team_workers
                         WHERE team_id = ?1 AND role = 'lead'
                           AND status NOT IN ('completed', 'failed', 'cancelled', 'discarded')
                         ORDER BY created_at_ms DESC LIMIT 1",
                        [team_id],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
            {
                let clean = scrub(text);
                tx.execute(
                    "INSERT INTO team_worker_messages
                     (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                     VALUES (?1, ?2, 'user_steer', 'user', ?3, 0, ?4)",
                    params![lead_wid, team_id, clean, now],
                )?;
                let mid = tx.last_insert_rowid();
                steer_msg = Some(tx.query_row(
                    "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
                     FROM team_worker_messages WHERE id = ?1",
                    [mid],
                    map_message_row,
                )?);
            }
            tx.execute(
                "UPDATE team_runs
                 SET status = 'running', orchestrate_sub_round_cap = ?2, error = NULL,
                     needs_resume = 1, version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, next_cap as i64, now],
            )?;
            Ok((load_team_in(tx, team_id)?, steer_msg))
        })
    }

    /// Explicitly finishes a capped Lead orchestration turn (`lead_step_pending = 0`, resets
    /// `orchestrate_sub_round`/`cap`) and resumes the team into `running` (#6)!
    pub fn finish_lead_orchestration_cas(
        &self,
        team_id: &str,
        expected_version: u64,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingUser, TeamRunStatus::Paused],
            )?;
            tx.execute(
                "UPDATE team_runs
                 SET status = 'running', lead_step_pending = 0, lead_trigger = NULL,
                     orchestrate_sub_round = 0, orchestrate_sub_round_cap = ?2,
                     error = NULL, needs_resume = 1, version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, DEFAULT_ORCHESTRATE_SUB_ROUND_CAP as i64, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    pub fn set_team_approval_cas(
        &self,
        team_id: &str,
        expected_version: Option<u64>,
        allowed_from: &[TeamRunStatus],
        status: TeamRunStatus,
        approval_id: Option<&str>,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let needs_resume = i64::from(status.is_active() || status == TeamRunStatus::AwaitingApproval);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, expected_version, allowed_from)?;
            tx.execute(
                "UPDATE team_runs
                 SET status = ?2, approval_id = ?3, needs_resume = ?4,
                     version = version + 1, updated_at_ms = ?5
                 WHERE team_id = ?1",
                params![team_id, status.as_str(), approval_id, needs_resume, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    pub fn set_selected_feature_cas(
        &self,
        team_id: &str,
        expected_version: u64,
        winner_feature_id: &str,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            // #10: `select_candidate` is STRICTLY restricted to `compete_and_select` while in
            // candidate-selection `awaiting_user` phase and ONLY for a reviewed `Passed` candidate!
            require_cas_and_non_terminal(&cur, Some(expected_version), &[TeamRunStatus::AwaitingUser])?;
            if cur.loop_policy != "compete_and_select" {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_INVALID_DECISION_FOR_POLICY: select_candidate is only valid for loop_policy=\"compete_and_select\", not {:?}",
                        cur.loop_policy
                    ),
                ));
            }
            if cur.selected_feature_id.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_CANDIDATE_ALREADY_SELECTED: a winner has already been selected for this team",
                ));
            }
            let any_pending = cur
                .features
                .iter()
                .any(|f| !matches!(f.status, TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled));
            if any_pending {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_COMPETE_NOT_READY: all active candidates must finish review before selecting a winner",
                ));
            }
            let winner = cur
                .features
                .iter()
                .find(|f| f.feature_id == winner_feature_id)
                .ok_or_else(|| {
                    M1Error::new(
                        ErrorCode::NotFound,
                        format!("feature {winner_feature_id:?} not found in team {team_id:?}"),
                    )
                })?;
            if winner.status != TeamFeatureStatus::Passed || winner.commit_sha.is_none() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_CANDIDATE_NOT_PASSED: candidate {winner_feature_id:?} is {:?} and cannot be selected",
                        winner.status
                    ),
                ));
            }
            tx.execute(
                "UPDATE team_runs
                 SET selected_feature_id = ?2, status = 'running', error = NULL, needs_resume = 1,
                     version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, winner_feature_id, now],
            )?;
            for f in &cur.features {
                if f.feature_id != winner_feature_id && f.status != TeamFeatureStatus::Cancelled {
                    tx.execute(
                        "UPDATE team_features SET status = 'cancelled', error = 'not selected in compete_and_select', updated_at_ms = ?3
                         WHERE team_id = ?1 AND feature_id = ?2",
                        params![team_id, f.feature_id, now],
                    )?;
                }
            }
            load_team_in(tx, team_id)
        })
    }

    /// Strict snapshot-CAS writeback of an integration proposal AND its `propose_integration` tool
    /// call log in ONE atomic SQLite transaction (#7, #11):
    /// refuses stale writebacks if `version`, `policy_version`, `status == Running`, `loop_policy`,
    /// `selected_feature_id`, or ANY feature's `(status, commit_sha)` changed during combo testing!
    #[allow(clippy::too_many_arguments)]
    pub fn set_integration_proposal_cas(
        &self,
        team_id: &str,
        snapshot: &ProposalSnapshot,
        proposal: &IntegrationProposal,
        status: TeamRunStatus,
        exec_seq: Option<(&str, i64)>,
        tool_result_val: &Value,
        tool_status: &str,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let finished = status.is_terminal().then_some(now);
        let mut clean = proposal.clone();
        clean.diff_stat = scrub(&clean.diff_stat);
        clean.test_output = scrub(&clean.test_output);
        clean.combo_test_cmd = clean.combo_test_cmd.as_deref().map(scrub);
        let json_str = serde_json::to_string(&clean)?;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, Some(snapshot.team_version), &[TeamRunStatus::Running])?;
            if cur.policy_version != snapshot.policy_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_POLICY_CHANGED: team policy_version changed from {} to {} during combo test",
                        snapshot.policy_version, cur.policy_version
                    ),
                ));
            }
            if cur.loop_policy != snapshot.loop_policy
                || cur.selected_feature_id != snapshot.selected_feature_id
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_PROPOSAL_STALE: team loop_policy or selected candidate changed during combo test",
                ));
            }
            if cur.pending_merge.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_PROPOSAL_STALE: pending publish already recorded on team",
                ));
            }
            let cur_states: Vec<(String, TeamFeatureStatus, Option<String>)> =
                cur.features.iter().map(|f| (f.feature_id.clone(), f.status, f.commit_sha.clone())).collect();
            if cur_states != snapshot.feature_states {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_PROPOSAL_STALE: feature statuses or commit SHAs changed during combo test",
                ));
            }
            let err_opt: Option<&str> = (clean.tests_run && !clean.tests_passed)
                .then_some("ERR_COMBO_TEST_FAILED: candidate combo test failed; cannot approve integration");
            tx.execute(
                "UPDATE team_runs
                 SET integration_proposal_json = ?2, status = ?3, error = ?4,
                     lead_step_pending = 0, lead_trigger = NULL, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?5,
                     finished_at_ms = COALESCE(?6, finished_at_ms)
                 WHERE team_id = ?1",
                params![team_id, json_str, status.as_str(), err_opt, now, finished],
            )?;
            if check_cached_tool_call_in(tx, team_id, exec_seq)?.is_none() {
                insert_tool_call_in(
                    tx,
                    team_id,
                    exec_seq,
                    "propose_integration",
                    &serde_json::json!({ "target_branch": clean.target_branch }),
                    Some(tool_result_val),
                    tool_status,
                    now,
                )?;
            }
            load_team_in(tx, team_id)
        })
    }

    /// Returns the next monotonic `send_gen` (`publish_send_gen + 1`) so callers can prove
    /// `refs/heads/wovra/<team_id>-g<send_gen>` does NOT pre-exist in Git BEFORE persisting
    /// `PendingTeamMerge` (#10).
    pub fn peek_next_publish_send_gen(&self, team_id: &str) -> Result<u64, M1Error> {
        let conn = self.db();
        let prev_gen: i64 =
            conn.query_row("SELECT publish_send_gen FROM team_runs WHERE team_id = ?1", [team_id], |r| {
                r.get(0)
            })?;
        Ok(prev_gen.max(0) as u64 + 1)
    }

    /// Freezes a single-publisher `PendingTeamMerge` intent with unique `publish_auth_id`,
    /// real publisher identity, monotonic `send_gen` (verified against `expected_send_gen`),
    /// trust level, expiry, pre-absence verification bit, and independent `publish_ref`
    /// BEFORE mutating Git (ADR-002 §1.6, #10, #12).
    #[allow(clippy::too_many_arguments)]
    pub fn begin_pending_merge(
        &self,
        team_id: &str,
        expected_version: u64,
        expected_policy_version: u64,
        expected_send_gen: u64,
        publish_ref_absent_verified: bool,
        publisher_id: &str,
        project_id: &str,
        repo_path: &str,
        target_branch: &str,
        target_ref: &str,
        expected_target_sha: &str,
        candidate_sha: &str,
        test_digest: &str,
        diff_object_sha256: &str,
        verification_trust: &str,
        ttl_ms: u64,
    ) -> Result<(TeamRun, PendingTeamMerge), M1Error> {
        let now = now_wall_ms();
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingIntegration],
            )?;
            if cur.project_id != project_id {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_PUBLISH_BINDING_MISMATCH: team project_id {:?} does not match {:?}",
                        cur.project_id, project_id
                    ),
                ));
            }
            if cur.policy_version != expected_policy_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_POLICY_CHANGED: team policy_version is {}, expected {expected_policy_version}",
                        cur.policy_version
                    ),
                ));
            }
            if cur.pending_merge.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_MERGE_IN_PROGRESS: another merge is already recorded for this team",
                ));
            }
            let prev_gen: i64 =
                tx.query_row("SELECT publish_send_gen FROM team_runs WHERE team_id = ?1", [team_id], |r| {
                    r.get(0)
                })?;
            let send_gen = prev_gen.max(0) as u64 + 1;
            if send_gen != expected_send_gen {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_PUBLISH_GEN_CONFLICT: expected send_gen {expected_send_gen}, computed {send_gen}"
                    ),
                ));
            }
            let publish_auth_id = next_unique_id_128(tx, "publish_auth", "pub")?;
            let publish_ref = format!("refs/heads/wovra/{team_id}-g{send_gen}-{publish_auth_id}");
            if publish_ref == target_ref {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_PUBLISH_REF_COLLISION: publish_ref must be distinct from target_ref",
                ));
            }
            let expires_at_ms = now.saturating_add(ttl_ms);
            let binding_digest = compute_publish_binding_digest(
                &publish_auth_id,
                team_id,
                send_gen,
                publisher_id,
                project_id,
                repo_path,
                target_branch,
                target_ref,
                &publish_ref,
                expected_target_sha,
                candidate_sha,
                test_digest,
                diff_object_sha256,
                verification_trust,
                expected_policy_version,
                expires_at_ms,
                now,
            );
            let intent = PendingTeamMerge {
                publish_auth_id: publish_auth_id.clone(),
                publisher_id: publisher_id.to_owned(),
                project_id: project_id.to_owned(),
                repo_path: repo_path.to_owned(),
                send_gen,
                target_branch: target_branch.to_owned(),
                target_ref: target_ref.to_owned(),
                publish_ref: publish_ref.clone(),
                expected_target_sha: expected_target_sha.to_owned(),
                candidate_sha: candidate_sha.to_owned(),
                test_digest: test_digest.to_owned(),
                diff_object_sha256: diff_object_sha256.to_owned(),
                verification_trust: verification_trust.to_owned(),
                policy_version: expected_policy_version,
                expires_at_ms,
                consumed_at_ms: now,
                recorded_at_ms: now,
                publish_ref_absent_verified,
                binding_digest: binding_digest.clone(),
            };
            let intent_json = serde_json::to_string(&intent)?;
            // #10: Persist independent consumption ledger row (`state = 'issued'`) in the SAME tx!
            tx.execute(
                "INSERT INTO team_publish_authorizations
                 (publish_auth_id, team_id, send_gen, publisher_id, project_id, repo_path,
                  target_branch, target_ref, publish_ref, expected_target_sha, candidate_sha,
                  test_digest, diff_object_sha256, verification_trust, policy_version,
                  binding_digest, expires_at_ms, consumed_at_ms, state, finalized_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, 'issued', NULL)",
                params![
                    publish_auth_id,
                    team_id,
                    send_gen as i64,
                    publisher_id,
                    project_id,
                    repo_path,
                    target_branch,
                    target_ref,
                    publish_ref,
                    expected_target_sha,
                    candidate_sha,
                    test_digest,
                    diff_object_sha256,
                    verification_trust,
                    expected_policy_version as i64,
                    binding_digest,
                    expires_at_ms as i64,
                    now as i64,
                ],
            )?;
            tx.execute(
                "UPDATE team_runs
                 SET pending_merge_json = ?2, publish_send_gen = ?3,
                     version = version + 1, updated_at_ms = ?4
                 WHERE team_id = ?1",
                params![team_id, intent_json, send_gen as i64, now as i64],
            )?;
            Ok((load_team_in(tx, team_id)?, intent))
        })
    }

    /// Marks the durable publish authorization as `tx_attempted` immediately BEFORE executing
    /// `git update-ref --stdin` (#10). A crash before this point leaves `state = 'issued'`,
    /// proving our daemon NEVER ran Git so any external same-SHA ref is rejected on recovery!
    pub fn mark_publish_tx_attempted(
        &self,
        team_id: &str,
        publish_auth_id: &str,
        send_gen: u64,
    ) -> Result<(), M1Error> {
        self.write(|tx| {
            let n = tx.execute(
                "UPDATE team_publish_authorizations SET state = 'tx_attempted'
                 WHERE publish_auth_id = ?1 AND team_id = ?2 AND send_gen = ?3 AND state = 'issued'",
                params![publish_auth_id, team_id, send_gen as i64],
            )?;
            if n != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_PUBLISH_AUTH_STATE_CONFLICT: publish authorization ({publish_auth_id}, gen={send_gen}) is not in 'issued' state"
                    ),
                ));
            }
            Ok(())
        })
    }

    /// Loads the independent durable authorization row for `(team_id, send_gen)` (#10).
    pub fn get_publish_authorization(
        &self,
        team_id: &str,
        send_gen: u64,
    ) -> Result<Option<PublishAuthorizationRecord>, M1Error> {
        let conn = self.db();
        load_publish_auth_in(&conn, team_id, send_gen)
    }

    /// Conditionally finalizes a persisted publish intent into `completed` ONLY if:
    /// - team is in `awaiting_integration` or `awaiting_user` (deterministic post-freeze convergence #14),
    /// - independent `team_publish_authorizations` row exists in `state = 'tx_attempted'` AND matches
    ///   `publish_auth_id`, `send_gen`, `publish_ref`, `consumed_at_ms`, and `binding_digest` (#10),
    /// - PERMANENTLY retains `PublishReceipt` in `publish_receipt_json` and marks the auth row `finalized`.
    pub fn finalize_pending_merge(
        &self,
        team_id: &str,
        expected_publish_auth_id: &str,
        expected_send_gen: u64,
        proposal: &IntegrationProposal,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                None,
                &[TeamRunStatus::AwaitingIntegration, TeamRunStatus::AwaitingUser],
            )?;
            let Some(pm) = cur.pending_merge.as_ref() else {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_MERGE_INTENT_MISSING: pending merge intent disappeared before finalization",
                ));
            };
            if pm.publish_auth_id != expected_publish_auth_id || pm.send_gen != expected_send_gen {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_MERGE_INTENT_MISMATCH: expected ({expected_publish_auth_id}, {expected_send_gen}), got ({}, {})",
                        pm.publish_auth_id, pm.send_gen
                    ),
                ));
            }
            let Some(auth) = load_publish_auth_in(tx, team_id, expected_send_gen)? else {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_PUBLISH_BINDING_MISMATCH: independent publish authorization row missing for ({team_id}, gen={expected_send_gen})"
                    ),
                ));
            };
            let recomputed = compute_publish_binding_digest(
                &pm.publish_auth_id,
                team_id,
                pm.send_gen,
                &pm.publisher_id,
                &pm.project_id,
                &pm.repo_path,
                &pm.target_branch,
                &pm.target_ref,
                &pm.publish_ref,
                &pm.expected_target_sha,
                &pm.candidate_sha,
                &pm.test_digest,
                &pm.diff_object_sha256,
                &pm.verification_trust,
                pm.policy_version,
                pm.expires_at_ms,
                pm.consumed_at_ms,
            );
            if auth.state != "tx_attempted"
                || auth.publish_auth_id != pm.publish_auth_id
                || auth.publish_ref != pm.publish_ref
                || auth.consumed_at_ms != pm.consumed_at_ms
                || auth.binding_digest != recomputed
                || pm.binding_digest != auth.binding_digest
            {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_PUBLISH_BINDING_MISMATCH: independent publish authorization ({}, state={}) does not match pending merge ({})",
                        auth.publish_auth_id, auth.state, pm.publish_auth_id
                    ),
                ));
            }
            let n_auth = tx.execute(
                "UPDATE team_publish_authorizations
                 SET state = 'finalized', finalized_at_ms = ?4
                 WHERE publish_auth_id = ?1 AND team_id = ?2 AND send_gen = ?3 AND state = 'tx_attempted'",
                params![auth.publish_auth_id, team_id, expected_send_gen as i64, now],
            )?;
            if n_auth != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_MERGE_FINALIZE_CONFLICT: publish authorization state changed concurrently",
                ));
            }
            let receipt = PublishReceipt {
                publish_auth_id: pm.publish_auth_id.clone(),
                publisher_id: pm.publisher_id.clone(),
                project_id: pm.project_id.clone(),
                repo_path: pm.repo_path.clone(),
                send_gen: pm.send_gen,
                target_branch: pm.target_branch.clone(),
                target_ref: pm.target_ref.clone(),
                publish_ref: pm.publish_ref.clone(),
                expected_target_sha: pm.expected_target_sha.clone(),
                candidate_sha: pm.candidate_sha.clone(),
                test_digest: pm.test_digest.clone(),
                diff_object_sha256: pm.diff_object_sha256.clone(),
                verification_trust: pm.verification_trust.clone(),
                policy_version: pm.policy_version,
                expires_at_ms: pm.expires_at_ms,
                published_at_ms: now as u64,
            };
            let mut clean = proposal.clone();
            clean.diff_stat = scrub(&clean.diff_stat);
            clean.test_output = scrub(&clean.test_output);
            clean.combo_test_cmd = clean.combo_test_cmd.as_deref().map(scrub);
            clean.publish_ref = Some(pm.publish_ref.clone());
            clean.publish_auth_id = Some(pm.publish_auth_id.clone());
            clean.publisher_id = Some(pm.publisher_id.clone());
            clean.send_gen = Some(pm.send_gen);
            let prop_json = serde_json::to_string(&clean)?;
            let receipt_json = serde_json::to_string(&receipt)?;
            let n = tx.execute(
                "UPDATE team_runs
                 SET integration_proposal_json = ?2, pending_merge_json = NULL,
                     publish_receipt_json = ?3,
                     status = 'completed', error = NULL, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?4, finished_at_ms = ?4
                 WHERE team_id = ?1 AND status IN ('awaiting_integration', 'awaiting_user')",
                params![team_id, prop_json, receipt_json, now],
            )?;
            if n != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_MERGE_FINALIZE_CONFLICT: team state changed concurrently during finalize",
                ));
            }
            load_team_in(tx, team_id)
        })
    }

    /// Freezes a team with an ambiguous post-crash Git/index state into `awaiting_user` so it
    /// NEVER falsely marks `completed` or silently re-publishes (#12, #14).
    pub fn freeze_pending_merge_ambiguous(&self, team_id: &str, reason: &str) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed_err = scrub(reason);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            tx.execute(
                "UPDATE team_runs
                 SET status = 'awaiting_user', error = ?2, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, scrubbed_err, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Clears a proven-unapplied merge intent without marking the team completed.
    pub fn clear_pending_merge(&self, team_id: &str, error: Option<&str>) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed_err = error.map(scrub);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            if let Some(pm) = cur.pending_merge.as_ref() {
                tx.execute(
                    "UPDATE team_publish_authorizations SET state = 'cleared'
                     WHERE team_id = ?1 AND send_gen = ?2 AND state IN ('issued', 'tx_attempted')",
                    params![team_id, pm.send_gen as i64],
                )?;
            }
            tx.execute(
                "UPDATE team_runs
                 SET pending_merge_json = NULL, error = COALESCE(?2, error),
                     version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, scrubbed_err, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Phase 1 of two-phase team cancel (#1, #13):
    /// Atomically persists team-wide `status = 'stopping'` and marks ALL non-terminal workers
    /// `stopping` (blocking any concurrent worker creation / `intent` / bind / start while
    /// preserving `active_graph_id` and open `team_executions` until M1 confirms stop!).
    pub fn begin_cancel_team_stop_cas(&self, team_id: &str) -> Result<Option<PolicyFreezeOutcome>, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            if cur.status == TeamRunStatus::Cancelled {
                return Ok(None);
            }
            if cur.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_TEAM_TERMINAL: cannot cancel team in terminal status {:?}", cur.status),
                ));
            }
            if cur.pending_merge.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_MERGE_IN_PROGRESS: cannot cancel while publish transaction is active",
                ));
            }
            let (graphs_to_stop, approvals_to_drop) = collect_team_open_handles(tx, &cur)?;
            tx.execute(
                "UPDATE team_workers
                 SET status = 'stopping', stop_gen = stop_gen + 1, updated_at_ms = ?2
                 WHERE team_id = ?1
                   AND status NOT IN ('completed', 'failed', 'cancelled', 'discarded')",
                params![team_id, now],
            )?;
            let n = tx.execute(
                "UPDATE team_runs
                 SET status = 'stopping', needs_resume = 0, version = version + 1, updated_at_ms = ?2
                 WHERE team_id = ?1 AND version = ?3 AND pending_merge_json IS NULL
                   AND status NOT IN ('completed', 'failed', 'cancelled')",
                params![team_id, now, cur.version as i64],
            )?;
            if n != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_TEAM_VERSION_CONFLICT: team state changed concurrently during cancel stop",
                ));
            }
            Ok(Some((load_team_in(tx, team_id)?, graphs_to_stop, approvals_to_drop)))
        })
    }

    /// Phase 2 of two-phase team cancel AFTER M1 confirmed all graphs stopped (#1, #13):
    /// Verifies `cur.status == Stopping`, exact Phase-1 `expected_stop_version`, AND that NO new
    /// graph appeared outside `stopped_graphs` before cancelling executions and finalizing `cancelled`!
    pub fn finish_cancel_team_cas(
        &self,
        team_id: &str,
        expected_stop_version: u64,
        stopped_graphs: &[String],
        reason: &str,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed = scrub(reason);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            if cur.status == TeamRunStatus::Cancelled {
                return Ok(cur);
            }
            if cur.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_TEAM_TERMINAL: cannot cancel team in terminal status {:?}", cur.status),
                ));
            }
            if cur.pending_merge.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_MERGE_IN_PROGRESS: cannot cancel while publish transaction is active",
                ));
            }
            if cur.status != TeamRunStatus::Stopping || cur.version != expected_stop_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_TEAM_STOP_VERSION_CONFLICT: expected stopping@{expected_stop_version}, got {:?}@{}",
                        cur.status, cur.version
                    ),
                ));
            }
            let (live_graphs, _) = collect_team_open_handles(tx, &cur)?;
            if live_graphs.iter().any(|g| !stopped_graphs.iter().any(|sg| sg == g)) {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_STOP_HANDLES_CHANGED: unstopped graph appeared during cancel phase 2; refusing cleanup",
                ));
            }
            tx.execute(
                "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2
                 WHERE team_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running', 'reconciling')",
                params![team_id, now],
            )?;
            tx.execute(
                "UPDATE team_workers
                 SET status = CASE WHEN status IN ('completed','failed','cancelled','discarded') THEN status ELSE 'cancelled' END,
                     active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                 WHERE team_id = ?1",
                params![team_id, now],
            )?;
            tx.execute(
                "UPDATE team_features
                 SET status = CASE WHEN status IN ('passed','cancelled') THEN status ELSE 'cancelled' END,
                     active_execution_id = NULL,
                     error = CASE WHEN status IN ('passed','cancelled') THEN error ELSE ?2 END,
                     updated_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, scrubbed, now],
            )?;
            let n = tx.execute(
                "UPDATE team_runs
                 SET status = 'cancelled', approval_id = NULL, integration_proposal_json = NULL,
                     lead_step_pending = 0, lead_trigger = NULL, needs_resume = 0,
                     error = ?2, version = version + 1, updated_at_ms = ?3, finished_at_ms = ?3
                 WHERE team_id = ?1 AND version = ?4 AND status = 'stopping' AND pending_merge_json IS NULL",
                params![team_id, scrubbed, now, expected_stop_version as i64],
            )?;
            if n != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_TEAM_VERSION_CONFLICT: team state changed concurrently during cancel finalize",
                ));
            }
            load_team_in(tx, team_id)
        })
    }

    /// Freezes a team when M1 stop timed out or failed during cancel or policy freeze (#1):
    /// marks open/starting executions `reconciling`, preserves `stopping` status & `active_graph_id` on
    /// affected workers (NEVER deletes worktrees or resets them to `paused`), and freezes the team
    /// in `awaiting_user` for manual reconciliation!
    pub fn mark_team_stop_failed_reconciling(
        &self,
        team_id: &str,
        new_policy_version: Option<u64>,
        reason: &str,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed = scrub(reason);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            if cur.status.is_terminal() {
                return Ok(cur);
            }
            tx.execute(
                "UPDATE team_executions SET status = 'reconciling', updated_at_ms = ?2
                 WHERE team_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                params![team_id, now],
            )?;
            tx.execute(
                "UPDATE team_workers SET status = 'stopping', updated_at_ms = ?2
                 WHERE team_id = ?1
                   AND status NOT IN ('completed', 'failed', 'cancelled', 'discarded')
                   AND (active_graph_id IS NOT NULL OR status = 'stopping'
                        OR EXISTS (
                            SELECT 1 FROM team_executions e
                            WHERE e.worker_id = team_workers.worker_id AND e.status = 'reconciling'
                        ))",
                params![team_id, now],
            )?;
            tx.execute(
                "UPDATE team_features SET status = 'awaiting_user', error = ?2, updated_at_ms = ?3
                 WHERE team_id = ?1 AND status != 'cancelled'
                   AND EXISTS (
                       SELECT 1 FROM team_executions e
                       WHERE e.team_id = team_features.team_id
                         AND e.feature_id = team_features.feature_id
                         AND e.status = 'reconciling'
                   )",
                params![team_id, scrubbed, now],
            )?;
            let pv = new_policy_version.unwrap_or(cur.policy_version) as i64;
            tx.execute(
                "UPDATE team_runs
                 SET status = 'awaiting_user', policy_version = ?2, approval_id = NULL,
                     integration_proposal_json = NULL, error = ?3, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?4
                 WHERE team_id = ?1 AND status NOT IN ('completed', 'failed', 'cancelled')",
                params![team_id, pv, scrubbed, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Phase 1 of two-phase policy-change freeze (#1, #13):
    /// Persists team-wide `status = 'stopping'` and marks ALL non-terminal workers `stopping`
    /// (blocking concurrent dispatch/bind/start while keeping `active_graph_id` and open executions
    /// intact until M1 confirms stop!).
    pub fn begin_policy_freeze_stop_cas(
        &self,
        team_id: &str,
        new_policy_version: u64,
    ) -> Result<Option<PolicyFreezeOutcome>, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            // Whoever found out about an older policy comes late: it must not come back.
            if cur.status.is_terminal()
                || cur.policy_version >= new_policy_version
                || cur.pending_merge.is_some()
            {
                return Ok(None);
            }
            let (graphs_to_stop, approvals_to_drop) = collect_team_open_handles(tx, &cur)?;
            tx.execute(
                "UPDATE team_workers
                 SET status = 'stopping', stop_gen = stop_gen + 1, updated_at_ms = ?2
                 WHERE team_id = ?1
                   AND status NOT IN ('completed', 'failed', 'cancelled', 'discarded')",
                params![team_id, now],
            )?;
            tx.execute(
                "UPDATE team_runs
                 SET status = 'stopping', needs_resume = 0, version = version + 1, updated_at_ms = ?2
                 WHERE team_id = ?1 AND pending_merge_json IS NULL
                   AND status NOT IN ('completed', 'failed', 'cancelled')",
                params![team_id, now],
            )?;
            Ok(Some((load_team_in(tx, team_id)?, graphs_to_stop, approvals_to_drop)))
        })
    }

    /// Phase 2 of two-phase policy-change freeze AFTER M1 confirmed all graphs stopped (#1, #13):
    /// Verifies `cur.status == Stopping`, exact Phase-1 `expected_stop_version`, and that NO new
    /// graph appeared outside `stopped_graphs`. Updates `policy_version`, invalidates stale proposals,
    /// restores pending inputs from unstarted executions, and transitions non-reconciling workers to `paused`.
    /// NEVER resets any worker with a `reconciling` execution out of `stopping`!
    pub fn finish_policy_freeze_cas(
        &self,
        team_id: &str,
        expected_stop_version: u64,
        stopped_graphs: &[String],
        new_policy_version: u64,
        reason: &str,
    ) -> Result<Option<TeamRun>, M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed = scrub(reason);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            if cur.status.is_terminal() || cur.pending_merge.is_some() {
                return Ok(None);
            }
            if cur.status != TeamRunStatus::Stopping || cur.version != expected_stop_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_TEAM_STOP_VERSION_CONFLICT: expected stopping@{expected_stop_version}, got {:?}@{}",
                        cur.status, cur.version
                    ),
                ));
            }
            let (live_graphs, _) = collect_team_open_handles(tx, &cur)?;
            if live_graphs.iter().any(|g| !stopped_graphs.iter().any(|sg| sg == g)) {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_STOP_HANDLES_CHANGED: unstopped graph appeared during policy freeze phase 2",
                ));
            }
            // Restore pending inputs (`user_steer` + `lead_to_worker`) from unstarted executions (#6).
            let input_rows: Vec<(String, String)> = {
                let mut st = tx.prepare(
                    "SELECT worker_id, steer_ids_json FROM team_executions
                     WHERE team_id = ?1 AND status IN ('intent', 'pending_approval')",
                )?;
                let rows = st.query_map([team_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                rows.collect::<Result<_, _>>()?
            };
            for (wid, raw) in input_rows {
                if let Ok(sids) = serde_json::from_str::<Vec<i64>>(&raw) {
                    for sid in sids {
                        tx.execute(
                            "UPDATE team_worker_messages SET consumed = 0
                             WHERE id = ?1 AND worker_id = ?2
                               AND direction IN ('user_steer', 'lead_to_worker')",
                            params![sid, wid],
                        )?;
                    }
                }
            }
            tx.execute(
                "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2
                 WHERE team_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                params![team_id, now],
            )?;
            // #1: NEVER reset any worker that has a `reconciling` execution out of `stopping`!
            tx.execute(
                "UPDATE team_workers
                 SET status = CASE WHEN status IN ('running','pending','stopping') THEN 'paused' ELSE status END,
                     active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                 WHERE team_id = ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM team_executions e
                       WHERE e.worker_id = team_workers.worker_id AND e.status = 'reconciling'
                   )",
                params![team_id, now],
            )?;
            tx.execute(
                "UPDATE team_features SET active_execution_id = NULL, updated_at_ms = ?2
                 WHERE team_id = ?1
                   AND (active_execution_id IS NULL OR NOT EXISTS (
                       SELECT 1 FROM team_executions e
                       WHERE e.execution_id = team_features.active_execution_id AND e.status = 'reconciling'
                   ))",
                params![team_id, now],
            )?;
            let has_reconciling: bool = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM team_executions WHERE team_id = ?1 AND status = 'reconciling'
                ) OR EXISTS(
                    SELECT 1 FROM team_workers WHERE team_id = ?1 AND status = 'stopping'
                )",
                [team_id],
                |r| r.get(0),
            )?;
            let next_st = if has_reconciling { "awaiting_user" } else { "paused" };
            let next_err = if has_reconciling {
                cur.error.clone().unwrap_or(scrubbed)
            } else {
                scrubbed
            };
            tx.execute(
                "UPDATE team_runs
                 SET status = ?2, policy_version = ?3, approval_id = NULL,
                     integration_proposal_json = NULL, needs_resume = 0,
                     error = ?4, version = version + 1, updated_at_ms = ?5
                 WHERE team_id = ?1 AND version = ?6 AND status = 'stopping' AND pending_merge_json IS NULL",
                params![team_id, next_st, new_policy_version as i64, next_err, now, expected_stop_version as i64],
            )?;
            Ok(Some(load_team_in(tx, team_id)?))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_feature_cas(
        &self,
        team_id: &str,
        expected: ExpectedTeam<'_>,
        feature_id: &str,
        status: TeamFeatureStatus,
        current_round: Option<u32>,
        max_rounds: Option<u32>,
        implementer_worker_id: Option<&str>,
        reviewer_worker_id: Option<&str>,
        base_sha: Option<&str>,
        commit_sha: Option<&str>,
        diff_ref: Option<&str>,
        diff_stat: Option<&str>,
        test_log: Option<&str>,
        latest_review: Option<&ReviewReport>,
        error: Option<&str>,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let review_json = latest_review.map(serde_json::to_string).transpose()?;
        let scrubbed_stat = diff_stat.map(scrub);
        let scrubbed_log = test_log.map(scrub);
        let scrubbed_err = error.map(scrub);
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            match expected {
                ExpectedTeam::Version(v) => require_cas_and_non_terminal(&cur, Some(v), &[])?,
                ExpectedTeam::Running { policy_version, feature, worker } => {
                    require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::Running])?;
                    if cur.policy_version != policy_version {
                        return Err(M1Error::new(
                            ErrorCode::VersionConflict,
                            format!(
                                "ERR_POLICY_CHANGED: team policy_version is {}, expected {policy_version}",
                                cur.policy_version
                            ),
                        ));
                    }
                    let is_now = cur.features.iter().find(|f| f.feature_id == feature_id);
                    if is_now.is_none_or(|f| f.status != feature) {
                        return Err(M1Error::new(
                            ErrorCode::VersionConflict,
                            format!(
                                "ERR_DISPATCH_SUPERSEDED: feature {feature_id:?} is {:?}, expected {feature:?}",
                                is_now.map(|f| f.status)
                            ),
                        ));
                    }
                    if let Some((worker_id, stop_gen)) = worker {
                        require_dispatchable(&load_worker_in(tx, worker_id)?, stop_gen)?;
                        let slot = is_now.and_then(|f| f.implementer_worker_id.as_deref());
                        if slot != Some(worker_id) {
                            return Err(M1Error::new(
                                ErrorCode::VersionConflict,
                                format!(
                                    "ERR_DISPATCH_SUPERSEDED: feature {feature_id:?} is of worker {slot:?}, not {worker_id:?}"
                                ),
                            ));
                        }
                    }
                }
            }
            let n = tx.execute(
                "UPDATE team_features SET
                   status = ?3,
                   current_round = COALESCE(?4, current_round),
                   max_rounds = COALESCE(?5, max_rounds),
                   implementer_worker_id = COALESCE(?6, implementer_worker_id),
                   reviewer_worker_id = COALESCE(?7, reviewer_worker_id),
                   base_sha = COALESCE(?8, base_sha),
                   commit_sha = COALESCE(?9, commit_sha),
                   diff_ref = COALESCE(?10, diff_ref),
                   diff_stat = COALESCE(?11, diff_stat),
                   test_log = COALESCE(?12, test_log),
                   latest_review_json = COALESCE(?13, latest_review_json),
                   error = ?14,
                   updated_at_ms = ?15
                 WHERE team_id = ?1 AND feature_id = ?2",
                params![
                    team_id,
                    feature_id,
                    status.as_str(),
                    current_round.map(i64::from),
                    max_rounds.map(i64::from),
                    implementer_worker_id,
                    reviewer_worker_id,
                    base_sha,
                    commit_sha,
                    diff_ref,
                    scrubbed_stat,
                    scrubbed_log,
                    review_json,
                    scrubbed_err,
                    now,
                ],
            )?;
            if n == 0 {
                return Err(M1Error::new(
                    ErrorCode::NotFound,
                    format!("feature {feature_id:?} not found in team {team_id:?}"),
                ));
            }
            tx.execute(
                "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                params![team_id, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    // ------------------------------------------------------------------ Workers & Atomic Binding

    pub fn create_worker(&self, input: NewTeamWorkerInput) -> Result<TeamWorker, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, &input.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            insert_worker_in(tx, &input, now)
        })
    }

    /// Atomically returns the existing worker bound to `(team_id, feature_id, slot)` OR creates one
    /// AND binds it onto `team_features` in the SAME `IMMEDIATE` transaction.
    /// Enforces strict slot/role/workspace_mode consistency AND verifies ALL 5 binding fields
    /// `(role, harness, model, effort, workspace_mode)` on reuse (#1, #6).
    pub fn spawn_or_get_feature_worker(
        &self,
        team_id: &str,
        expected_policy_version: u64,
        feature_id: &str,
        slot: FeatureWorkerSlot,
        input: NewTeamWorkerInput,
    ) -> Result<(TeamWorker, bool), M1Error> {
        self.spawn_or_get_worker_for(team_id, expected_policy_version, feature_id, slot, None, input)
    }

    /// The same for a reviewer, if [`Self::check_reviewable`] holds in the same transaction.
    pub fn spawn_or_get_reviewer(
        &self,
        team_id: &str,
        expected_policy_version: u64,
        feature_id: &str,
        implementer: &TeamWorker,
        input: NewTeamWorkerInput,
    ) -> Result<(TeamWorker, bool), M1Error> {
        let (slot, of) = (FeatureWorkerSlot::Reviewer, Some(implementer));
        self.spawn_or_get_worker_for(team_id, expected_policy_version, feature_id, slot, of, input)
    }

    fn spawn_or_get_worker_for(
        &self,
        team_id: &str,
        expected_policy_version: u64,
        feature_id: &str,
        slot: FeatureWorkerSlot,
        reviewed: Option<&TeamWorker>,
        input: NewTeamWorkerInput,
    ) -> Result<(TeamWorker, bool), M1Error> {
        match slot {
            FeatureWorkerSlot::Implementer => {
                if input.role == "lead" || input.role == "reviewer" {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_ROLE_READONLY: reserved role {:?} cannot occupy a feature implementer slot",
                            input.role
                        ),
                    ));
                }
                if input.workspace_mode != WorkspaceMode::WriteSubset {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_WORKSPACE_MODE_MISMATCH: feature implementer slot requires WriteSubset",
                    ));
                }
            }
            FeatureWorkerSlot::Reviewer => {
                if input.role != "reviewer" {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_ROLE_MISMATCH: reviewer slot requires role \"reviewer\", got {:?}",
                            input.role
                        ),
                    ));
                }
                if input.workspace_mode != WorkspaceMode::ReadOnlySnapshot {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_ROLE_READONLY: reviewer slot requires ReadOnlySnapshot",
                    ));
                }
            }
        }
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            // #3: Strictly require active dispatch state AND matching `expected_policy_version`!
            require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::Planning, TeamRunStatus::Running])?;
            if cur.policy_version != expected_policy_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_POLICY_CHANGED: team policy_version is {}, expected {expected_policy_version}",
                        cur.policy_version
                    ),
                ));
            }
            if reviewed.is_some() {
                require_reviewable(tx, &cur, feature_id, reviewed)?;
            }
            let feat = cur
                .features
                .iter()
                .find(|f| f.feature_id == feature_id)
                .ok_or_else(|| {
                    M1Error::new(ErrorCode::NotFound, format!("feature {feature_id:?} not found"))
                })?;
            if slot == FeatureWorkerSlot::Implementer && feat.role != input.role {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_WORKER_BINDING_MISMATCH: feature {feature_id:?} expects role {:?}, got {:?}",
                        feat.role, input.role
                    ),
                ));
            }
            let existing_id = match slot {
                FeatureWorkerSlot::Reviewer => feat.reviewer_worker_id.as_deref(),
                FeatureWorkerSlot::Implementer => feat.implementer_worker_id.as_deref(),
            };
            if let Some(wid) = existing_id {
                let existing = load_worker_in(tx, wid)?;
                if !existing.superseded_by_rebind {
                    if existing.role != input.role
                        || existing.harness != input.harness
                        || existing.model != input.model
                        || existing.effort != input.effort
                        || existing.workspace_mode != input.workspace_mode
                    {
                        return Err(M1Error::new(
                            ErrorCode::PolicyDenied,
                            format!(
                                "ERR_WORKER_BINDING_MISMATCH: existing worker {wid:?} is ({}, {}/{}, {:?}, {:?}), requested ({}, {}/{}, {:?}, {:?})",
                                existing.role,
                                existing.harness,
                                existing.model,
                                existing.effort,
                                existing.workspace_mode,
                                input.role,
                                input.harness,
                                input.model,
                                input.effort,
                                input.workspace_mode,
                            ),
                        ));
                    }
                    return Ok((existing, false));
                }
            }
            let created = insert_worker_in(tx, &input, now)?;
            let col = match slot {
                FeatureWorkerSlot::Reviewer => "reviewer_worker_id",
                FeatureWorkerSlot::Implementer => "implementer_worker_id",
            };
            tx.execute(
                &format!("UPDATE team_features SET {col} = ?3, updated_at_ms = ?4 WHERE team_id = ?1 AND feature_id = ?2"),
                params![team_id, feature_id, created.worker_id, now],
            )?;
            tx.execute(
                "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                params![team_id, now],
            )?;
            Ok((created, true))
        })
    }

    pub fn get_worker(&self, worker_id: &str) -> Result<TeamWorker, M1Error> {
        let conn = self.db();
        load_worker_in(&conn, worker_id)
    }

    pub fn list_workers(&self, team_id: &str) -> Result<Vec<TeamWorker>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT worker_id, team_id, feature_id, name, role, harness, model, effort,
                    workspace_mode, worktree_path, branch_name, worktree_repo_path,
                    worktree_base_sha, worktree_expected_head, status, current_round,
                    active_graph_id, active_approval_id, superseded_by_rebind, stop_gen,
                    report_json, created_at_ms, updated_at_ms
             FROM team_workers WHERE team_id = ?1 ORDER BY created_at_ms ASC, worker_id ASC",
        )?;
        let rows = st.query_map([team_id], map_worker_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    pub fn bind_worker_worktree(
        &self,
        worker_id: &str,
        expected_policy_version: u64,
        owner: &WorktreeOwnershipUpdate<'_>,
    ) -> Result<TeamWorker, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_worker_in(tx, worker_id)?;
            // #3 & #12: Refuse late worktree binding during stopping/paused/terminal OR policy drift!
            let team = load_team_in(tx, &cur.team_id)?;
            require_cas_and_non_terminal(&team, None, &[TeamRunStatus::Planning, TeamRunStatus::Running])?;
            if team.policy_version != expected_policy_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_POLICY_CHANGED: team policy_version is {}, expected {expected_policy_version}",
                        team.policy_version
                    ),
                ));
            }
            if cur.status.is_terminal()
                || matches!(cur.status, TeamWorkerStatus::Stopping | TeamWorkerStatus::Paused)
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("worker {worker_id:?} is in non-bindable status {:?}", cur.status),
                ));
            }
            tx.execute(
                "UPDATE team_workers SET
                   worktree_path = ?2, branch_name = ?3, worktree_repo_path = ?4,
                   worktree_base_sha = ?5, worktree_expected_head = ?6, updated_at_ms = ?7
                 WHERE worker_id = ?1",
                params![
                    worker_id,
                    owner.worktree_path,
                    owner.branch_name,
                    owner.repo_path,
                    owner.base_sha,
                    owner.expected_head,
                    now,
                ],
            )?;
            load_worker_in(tx, worker_id)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_worker(
        &self,
        worker_id: &str,
        status: TeamWorkerStatus,
        current_round: Option<u32>,
        worktree_path: Option<Option<&str>>,
        branch_name: Option<Option<&str>>,
        active_graph_id: Option<Option<&str>>,
        active_approval_id: Option<Option<&str>>,
        report_json: Option<&Value>,
    ) -> Result<TeamWorker, M1Error> {
        let now = now_wall_ms() as i64;
        let report_str = report_json
            .map(|v| {
                let mut cloned = v.clone();
                scrub_value(&mut cloned, SCRUB_KEEP_KEYS);
                serde_json::to_string(&cloned)
            })
            .transpose()?;
        self.write(|tx| {
            let cur = load_worker_in(tx, worker_id)?;
            let next_wt = match worktree_path {
                Some(v) => v.map(str::to_owned),
                None => cur.worktree_path,
            };
            let next_branch = match branch_name {
                Some(v) => v.map(str::to_owned),
                None => cur.branch_name,
            };
            let next_graph = match active_graph_id {
                Some(v) => v.map(str::to_owned),
                None => cur.active_graph_id,
            };
            let next_approval = match active_approval_id {
                Some(v) => v.map(str::to_owned),
                None => cur.active_approval_id,
            };
            tx.execute(
                "UPDATE team_workers SET
                   status = ?2,
                   current_round = COALESCE(?3, current_round),
                   worktree_path = ?4,
                   branch_name = ?5,
                   active_graph_id = ?6,
                   active_approval_id = ?7,
                   report_json = COALESCE(?8, report_json),
                   updated_at_ms = ?9
                 WHERE worker_id = ?1",
                params![
                    worker_id,
                    status.as_str(),
                    current_round.map(i64::from),
                    next_wt,
                    next_branch,
                    next_graph,
                    next_approval,
                    report_str,
                    now,
                ],
            )?;
            load_worker_in(tx, worker_id)
        })
    }

    /// Phase 1 of two-phase worker stop (`pause` or `discard`) (#2, #5):
    /// Atomically persists `status = 'stopping'` (freezing new dispatch & bumping `team.version`
    /// so in-flight proposal CAS fails), while keeping `team_executions` and `active_graph_id`
    /// intact until M1 actually confirms stop!
    /// For `discard`, collects ALL open executions for this worker AND its feature (#5).
    pub fn begin_stop_worker_cas(
        &self,
        worker_id: &str,
        for_discard: bool,
    ) -> Result<(TeamWorker, TeamRun, Vec<String>, Vec<String>), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            if for_discard {
                if worker.status == TeamWorkerStatus::Discarded {
                    let team = load_team_in(tx, &worker.team_id)?;
                    return Ok((worker, team, Vec::new(), Vec::new()));
                }
            } else if worker.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_WORKER_TERMINAL: cannot pause worker in status {:?}", worker.status),
                ));
            }
            let team = load_team_in(tx, &worker.team_id)?;
            // #1: Single-worker pause/discard MUST NEVER mutate or bump version while team-wide
            // `stopping` (cancel or policy freeze) is in progress!
            if team.status == TeamRunStatus::Stopping {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_TEAM_STOPPING: team {:?} is in team-wide stopping state; refusing concurrent worker stop",
                        team.team_id
                    ),
                ));
            }
            if worker.status == TeamWorkerStatus::Stopping {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_WORKER_ALREADY_STOPPING: worker {worker_id:?} is already stopping"),
                ));
            }
            if for_discard {
                if team.status == TeamRunStatus::Completed {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "cannot discard worker of an already completed team",
                    ));
                }
                if team.pending_merge.is_some() {
                    return Err(M1Error::new(
                        ErrorCode::VersionConflict,
                        "cannot discard worker while a publish transaction is active",
                    ));
                }
            } else if team.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_TEAM_TERMINAL: team is in terminal status {:?}", team.status),
                ));
            }

            let mut graphs = Vec::new();
            let mut approvals = Vec::new();
            let mut add_pair = |gid: String, aid: Option<String>| {
                if !gid.is_empty() && !graphs.iter().any(|g| g == &gid) {
                    graphs.push(gid);
                }
                if let Some(a) = aid
                    && !a.is_empty()
                    && !approvals.iter().any(|x| x == &a)
                {
                    approvals.push(a);
                }
            };

            if for_discard && let Some(fid) = worker.feature_id.as_deref() {
                let mut st = tx.prepare(
                    "SELECT graph_id, approval_id FROM team_executions
                     WHERE team_id = ?1 AND (worker_id = ?2 OR feature_id = ?3)
                       AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                )?;
                let rows: Vec<(String, Option<String>)> = st
                    .query_map(params![team.team_id, worker_id, fid], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                drop(st);
                for (g, a) in rows {
                    add_pair(g, a);
                }
                // Also mark any peer worker on this feature that has an active graph as stopping.
                let mut pst = tx.prepare(
                    "SELECT worker_id, active_graph_id, active_approval_id FROM team_workers
                     WHERE team_id = ?1 AND feature_id = ?2 AND worker_id != ?3
                       AND status NOT IN ('completed','failed','cancelled','discarded')",
                )?;
                let peers: Vec<(String, Option<String>, Option<String>)> = pst
                    .query_map(params![team.team_id, fid, worker_id], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<Result<_, _>>()?;
                drop(pst);
                for (pwid, pg, pa) in peers {
                    if let Some(g) = pg {
                        add_pair(g, pa);
                        tx.execute(
                            "UPDATE team_workers SET status = 'stopping', updated_at_ms = ?2 WHERE worker_id = ?1",
                            params![pwid, now],
                        )?;
                    }
                }
            } else {
                let mut st = tx.prepare(
                    "SELECT graph_id, approval_id FROM team_executions
                     WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                )?;
                let rows: Vec<(String, Option<String>)> = st
                    .query_map([worker_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                drop(st);
                for (g, a) in rows {
                    add_pair(g, a);
                }
            }
            if let Some(g) = worker.active_graph_id.clone() {
                add_pair(g, worker.active_approval_id.clone());
            }

            tx.execute(
                "UPDATE team_workers SET status = 'stopping', stop_gen = stop_gen + 1, updated_at_ms = ?2 WHERE worker_id = ?1",
                params![worker_id, now],
            )?;
            // Bump team.version immediately so any concurrent combo-test proposal CAS fails (#11).
            tx.execute(
                "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                params![team.team_id, now],
            )?;
            Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?, graphs, approvals))
        })
    }

    /// Phase 2 of pause AFTER M1 confirmed all graphs stopped (#2, #3, #5):
    /// Strictly requires `worker.status == Stopping && worker.stop_gen == expected_stop_gen` AND
    /// verifies every currently open execution graph is in `stopped_graphs` so a delayed single-worker
    /// pause can NEVER cancel a newer execution created after policy freeze + resume!
    pub fn finish_pause_worker_cas(
        &self,
        worker_id: &str,
        expected_stop_gen: u64,
        stopped_graphs: &[String],
    ) -> Result<(TeamWorker, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            if worker.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_WORKER_TERMINAL: worker is {:?}", worker.status),
                ));
            }
            let team = load_team_in(tx, &worker.team_id)?;
            // #1: Never settle single-worker pause if team entered team-wide `stopping` or terminal!
            require_cas_and_non_terminal(&team, None, &[])?;
            // #3: Verify exact stop generation & stopping ownership!
            if worker.status != TeamWorkerStatus::Stopping || worker.stop_gen != expected_stop_gen {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_WORKER_STOP_SUPERSEDED: worker {worker_id:?} is {:?}@gen={} (expected Stopping@gen={expected_stop_gen})",
                        worker.status, worker.stop_gen
                    ),
                ));
            }

            let mut st = tx.prepare(
                "SELECT execution_id, graph_id, approval_id, steer_ids_json
                 FROM team_executions
                 WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
            )?;
            let open_rows: Vec<(String, String, Option<String>, String)> = st
                .query_map([worker_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<_, _>>()?;
            drop(st);
            if open_rows.iter().any(|(_, gid, _, _)| !stopped_graphs.iter().any(|sg| sg == gid)) {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_STOP_HANDLES_CHANGED: unstopped graph appeared on worker before pause settlement",
                ));
            }

            let mut owned_team_approval = false;
            let mut cancelled_eids = Vec::new();
            for (eid, _, aid, steers_raw) in open_rows {
                if team.approval_id.is_some() && team.approval_id == aid {
                    owned_team_approval = true;
                }
                cancelled_eids.push(eid.clone());
                tx.execute(
                    "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2 WHERE execution_id = ?1",
                    params![eid, now],
                )?;
                if let Ok(sids) = serde_json::from_str::<Vec<i64>>(&steers_raw) {
                    for sid in sids {
                        tx.execute(
                            "UPDATE team_worker_messages SET consumed = 0
                             WHERE id = ?1 AND worker_id = ?2
                               AND direction IN ('user_steer', 'lead_to_worker')",
                            params![sid, worker_id],
                        )?;
                    }
                }
            }
            if team.approval_id.is_some() && team.approval_id == worker.active_approval_id {
                owned_team_approval = true;
            }

            tx.execute(
                "UPDATE team_workers
                 SET status = 'paused', active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![worker_id, now],
            )?;
            // #5: ONLY clear `team_features.active_execution_id` when it actually belongs to `worker_id`!
            if let Some(fid) = worker.feature_id.as_deref() {
                for eid in &cancelled_eids {
                    tx.execute(
                        "UPDATE team_features SET active_execution_id = NULL, updated_at_ms = ?3
                         WHERE team_id = ?1 AND feature_id = ?2 AND active_execution_id = ?4",
                        params![team.team_id, fid, now, eid],
                    )?;
                }
            }

            let should_pause_team = (worker.role == "lead"
                && matches!(
                    team.status,
                    TeamRunStatus::Planning | TeamRunStatus::Running | TeamRunStatus::AwaitingApproval
                ))
                || (team.status == TeamRunStatus::AwaitingApproval && owned_team_approval);
            if should_pause_team {
                let msg = if worker.role == "lead" {
                    "Lead worker paused by user"
                } else {
                    "Worker paused while awaiting approval"
                };
                tx.execute(
                    "UPDATE team_runs
                     SET status = 'paused', approval_id = NULL, needs_resume = 0, error = ?2,
                         version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![team.team_id, msg, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                    params![team.team_id, now],
                )?;
            }
            Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?))
        })
    }

    /// Resumes a `paused` worker (STRICTLY requires `worker.status == Paused` — refuses `running`,
    /// `waiting`, `stopping`, or terminal workers, #1, #2, #5) and restores team status using
    /// persisted `planning_completed` (#8).
    pub fn resume_paused_worker_cas(&self, worker_id: &str) -> Result<(TeamWorker, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            if worker.status.is_terminal() || worker.status == TeamWorkerStatus::Stopping {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_WORKER_NOT_RESUMABLE: cannot resume worker in status {:?} (must reconcile first if stopping)",
                        worker.status
                    ),
                ));
            }
            if worker.status != TeamWorkerStatus::Paused {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_WORKER_NOT_PAUSED: cannot resume worker in status {:?} (must be paused)",
                        worker.status
                    ),
                ));
            }
            let team = load_team_in(tx, &worker.team_id)?;
            require_cas_and_non_terminal(&team, None, &[])?;
            tx.execute(
                "UPDATE team_workers SET status = 'waiting', updated_at_ms = ?2 WHERE worker_id = ?1",
                params![worker_id, now],
            )?;
            if team.status == TeamRunStatus::Paused {
                let next_st = if team.planning_completed { "running" } else { "planning" };
                tx.execute(
                    "UPDATE team_runs
                     SET status = ?2, approval_id = NULL, error = NULL, needs_resume = 1,
                         version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1 AND status = 'paused'",
                    params![team.team_id, next_st, now],
                )?;
            } else if team.status.is_active() {
                tx.execute(
                    "UPDATE team_runs SET needs_resume = 1, version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                    params![team.team_id, now],
                )?;
            }
            Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?))
        })
    }

    /// Phase 2 of discard AFTER M1 confirmed all graphs stopped (#2, #5):
    /// Atomically cancels ALL open executions for this worker AND its feature, marks worker
    /// `discarded`, cancels the feature, invalidates any proposal, and transitions team out of
    /// `awaiting_approval` -> `running` (`needs_resume = 1`) when it owned the pending approval!
    pub fn finish_discard_worker_cas(
        &self,
        worker_id: &str,
        expected_stop_gen: u64,
        stopped_graphs: &[String],
        reason: &str,
    ) -> Result<(TeamWorker, TeamRun, bool), M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed_reason = scrub(reason);
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            let team = load_team_in(tx, &worker.team_id)?;
            // #1: Never settle single-worker discard if team entered team-wide `stopping`!
            if team.status == TeamRunStatus::Stopping {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_TEAM_STOPPING: team {:?} is in team-wide stopping state; refusing late worker discard settlement",
                        team.team_id
                    ),
                ));
            }
            if team.status == TeamRunStatus::Completed {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "cannot discard worker of an already completed team",
                ));
            }
            if team.pending_merge.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "cannot discard worker while a publish transaction is active",
                ));
            }
            // #3: Strictly verify `worker.status == Stopping && worker.stop_gen == expected_stop_gen`
            // AND verify every currently open execution graph on this worker/feature is in `stopped_graphs`!
            if worker.status != TeamWorkerStatus::Stopping || worker.stop_gen != expected_stop_gen {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_WORKER_STOP_SUPERSEDED: worker {worker_id:?} is {:?}@gen={} (expected Stopping@gen={expected_stop_gen})",
                        worker.status, worker.stop_gen
                    ),
                ));
            }
            let live_gids: Vec<String> = if let Some(fid) = worker.feature_id.as_deref() {
                let mut st = tx.prepare(
                    "SELECT graph_id FROM team_executions
                     WHERE team_id = ?1 AND (worker_id = ?2 OR feature_id = ?3)
                       AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                )?;
                let rows = st.query_map(params![team.team_id, worker_id, fid], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            } else {
                let mut st = tx.prepare(
                    "SELECT graph_id FROM team_executions
                     WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                )?;
                let rows = st.query_map([worker_id], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            if live_gids.iter().any(|g| !stopped_graphs.iter().any(|sg| sg == g)) {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_STOP_HANDLES_CHANGED: unstopped graph appeared on worker/feature before discard settlement",
                ));
            }
            // #7: Snapshot pending/implementing/fixing count BEFORE cancelling this feature so we ONLY
            // trigger `parallel_implementers_done` on a real >0 -> 0 transition (NEVER when discarding
            // a Reviewer after convergence already happened!).
            let rem_impl_before: i64 = tx.query_row(
                "SELECT COUNT(*) FROM team_features
                 WHERE team_id = ?1 AND status IN ('pending', 'implementing', 'fixing')",
                [&team.team_id],
                |r| r.get(0),
            )?;
            let discarded_selected_winner = worker.feature_id.as_deref().is_some()
                && team.selected_feature_id.as_deref() == worker.feature_id.as_deref();
            let owned_team_approval: bool = team.approval_id.as_deref().is_some_and(|aid| {
                worker.active_approval_id.as_deref() == Some(aid)
                    || tx
                        .query_row(
                            "SELECT EXISTS(
                                SELECT 1 FROM team_executions
                                WHERE team_id = ?1 AND approval_id = ?2
                                  AND (worker_id = ?3 OR (?4 IS NOT NULL AND feature_id = ?4))
                             )",
                            params![team.team_id, aid, worker_id, worker.feature_id],
                            |r| r.get::<_, bool>(0),
                        )
                        .unwrap_or(false)
            });

            if let Some(fid) = worker.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?3
                     WHERE team_id = ?1 AND (worker_id = ?2 OR feature_id = ?4)
                       AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                    params![team.team_id, worker_id, now, fid],
                )?;
                tx.execute(
                    "UPDATE team_workers
                     SET status = CASE WHEN status IN ('completed','failed','cancelled','discarded') THEN status ELSE 'cancelled' END,
                         active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?3
                     WHERE team_id = ?1 AND feature_id = ?2 AND worker_id != ?4",
                    params![team.team_id, fid, now, worker_id],
                )?;
                tx.execute(
                    "UPDATE team_features
                     SET status = 'cancelled', active_execution_id = NULL, error = ?3, updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2",
                    params![team.team_id, fid, scrubbed_reason, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2
                     WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                    params![worker_id, now],
                )?;
            }

            tx.execute(
                "UPDATE team_workers SET
                   status = 'discarded', active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![worker_id, now],
            )?;

            // #7: Shared `parallel_and_verify` convergence check across ALL discard branches —
            // ONLY triggers when THIS discard actually transitioned `rem_impl` from >0 to 0!
            let parallel_converged = if team.loop_policy == "parallel_and_verify"
                && !team.lead_step_pending
                && rem_impl_before > 0
            {
                let rem_impl_after: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM team_features
                     WHERE team_id = ?1 AND status IN ('pending', 'implementing', 'fixing')",
                    [&team.team_id],
                    |r| r.get(0),
                )?;
                let any_ready: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM team_features
                     WHERE team_id = ?1 AND status IN ('reviewing', 'passed')",
                    [&team.team_id],
                    |r| r.get(0),
                )?;
                rem_impl_after == 0 && any_ready > 0
            } else {
                false
            };

            // #9: If we discarded the selected `compete_and_select` winner, atomically restore any
            // shelved non-selected competing candidates (those marked `not selected in compete_and_select`
            // with intact commit_sha and non-discarded implementer), clear `selected_feature_id`, and
            // transition to `awaiting_user` (`ERR_COMPETE_SELECTION_REQUIRED`) so the user can re-select!
            let remaining_passed_names: Vec<String> = if discarded_selected_winner
                && team.loop_policy == "compete_and_select"
            {
                tx.execute(
                    "UPDATE team_features
                     SET status = 'passed', error = NULL, updated_at_ms = ?2
                     WHERE team_id = ?1
                       AND status = 'cancelled'
                       AND error = 'not selected in compete_and_select'
                       AND commit_sha IS NOT NULL
                       AND (implementer_worker_id IS NULL OR NOT EXISTS (
                           SELECT 1 FROM team_workers w
                           WHERE w.worker_id = team_features.implementer_worker_id
                             AND w.status = 'discarded'
                       ))",
                    params![team.team_id, now],
                )?;
                let mut pst = tx.prepare(
                    "SELECT feature_id FROM team_features
                     WHERE team_id = ?1 AND status = 'passed' ORDER BY ord ASC",
                )?;
                let rows = pst.query_map([&team.team_id], |r| r.get::<_, String>(0))?;
                rows.collect::<Result<_, _>>()?
            } else {
                Vec::new()
            };

            let had_proposal = team.integration_proposal.is_some();
            if discarded_selected_winner && !remaining_passed_names.is_empty() {
                let err_msg = format!(
                    "ERR_COMPETE_SELECTION_REQUIRED: selected winner was discarded; choose from remaining passed candidate(s) ({})",
                    remaining_passed_names.join(", ")
                );
                tx.execute(
                    "UPDATE team_runs
                     SET selected_feature_id = NULL, integration_proposal_json = NULL, approval_id = NULL,
                         status = 'awaiting_user', error = ?2, needs_resume = 0,
                         version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![team.team_id, err_msg, now],
                )?;
            } else if had_proposal {
                let next_status = if team.status == TeamRunStatus::AwaitingIntegration {
                    "paused"
                } else {
                    team.status.as_str()
                };
                tx.execute(
                    "UPDATE team_runs
                     SET selected_feature_id = CASE WHEN ?4 THEN NULL ELSE selected_feature_id END,
                         integration_proposal_json = NULL, approval_id = NULL, status = ?2,
                         error = 'ERR_PROPOSAL_INVALIDATED: candidate invalidated because a worker was discarded',
                         needs_resume = 0, version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![team.team_id, next_status, now, discarded_selected_winner],
                )?;
            } else if team.status == TeamRunStatus::AwaitingApproval && owned_team_approval {
                let next_st = if team.planning_completed { "running" } else { "planning" };
                if parallel_converged {
                    tx.execute(
                        "UPDATE team_runs
                         SET selected_feature_id = CASE WHEN ?5 THEN NULL ELSE selected_feature_id END,
                             approval_id = NULL, status = ?2, needs_resume = 1,
                             lead_step_pending = 1, lead_trigger = 'parallel_implementers_done',
                             orchestrate_sub_round = 0, orchestrate_sub_round_cap = ?3,
                             version = version + 1, updated_at_ms = ?4
                         WHERE team_id = ?1",
                        params![
                            team.team_id,
                            next_st,
                            DEFAULT_ORCHESTRATE_SUB_ROUND_CAP as i64,
                            now,
                            discarded_selected_winner,
                        ],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE team_runs
                         SET selected_feature_id = CASE WHEN ?4 THEN NULL ELSE selected_feature_id END,
                             approval_id = NULL, status = ?2, needs_resume = 1,
                             version = version + 1, updated_at_ms = ?3
                         WHERE team_id = ?1",
                        params![team.team_id, next_st, now, discarded_selected_winner],
                    )?;
                }
            } else if parallel_converged {
                tx.execute(
                    "UPDATE team_runs
                     SET selected_feature_id = CASE WHEN ?4 THEN NULL ELSE selected_feature_id END,
                         lead_step_pending = 1, lead_trigger = 'parallel_implementers_done',
                         orchestrate_sub_round = 0, orchestrate_sub_round_cap = ?2,
                         version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![
                        team.team_id,
                        DEFAULT_ORCHESTRATE_SUB_ROUND_CAP as i64,
                        now,
                        discarded_selected_winner,
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs
                     SET selected_feature_id = CASE WHEN ?3 THEN NULL ELSE selected_feature_id END,
                         version = version + 1, updated_at_ms = ?2
                     WHERE team_id = ?1",
                    params![team.team_id, now, discarded_selected_winner],
                )?;
            }
            Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?, had_proposal))
        })
    }

    /// Freezes a worker whose M1 stop timed out or failed (#2):
    /// preserves `worker.status = 'stopping'` and `active_graph_id` (NEVER deletes worktree or
    /// allows blind resume), marks open executions `reconciling`, and moves team to `awaiting_user`!
    pub fn mark_stop_failed_reconciling(
        &self,
        worker_id: &str,
        expected_stop_gen: Option<u64>,
        reason: &str,
    ) -> Result<(TeamWorker, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed = scrub(reason);
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            let team = load_team_in(tx, &worker.team_id)?;
            // #1 & #3: Never overwrite team-wide `stopping` or a newer stop generation!
            require_cas_and_non_terminal(&team, None, &[])?;
            if let Some(eg) = expected_stop_gen
                && (worker.status != TeamWorkerStatus::Stopping || worker.stop_gen != eg)
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_WORKER_STOP_SUPERSEDED: worker {worker_id:?} is {:?}@gen={} (expected Stopping@gen={eg})",
                        worker.status, worker.stop_gen
                    ),
                ));
            }
            tx.execute(
                "UPDATE team_executions SET status = 'reconciling', updated_at_ms = ?2
                 WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                params![worker_id, now],
            )?;
            tx.execute(
                "UPDATE team_workers SET status = 'stopping', updated_at_ms = ?2 WHERE worker_id = ?1",
                params![worker_id, now],
            )?;
            if let Some(fid) = worker.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET status = 'awaiting_user', error = ?3, updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2 AND status != 'cancelled'",
                    params![worker.team_id, fid, scrubbed, now],
                )?;
            }
            tx.execute(
                "UPDATE team_runs
                 SET status = 'awaiting_user', approval_id = NULL, error = ?2, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1 AND status NOT IN ('completed', 'failed', 'cancelled')",
                params![worker.team_id, scrubbed, now],
            )?;
            Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &worker.team_id)?))
        })
    }

    pub fn list_stopping_workers(&self, team_id: &str) -> Result<Vec<TeamWorker>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT worker_id, team_id, feature_id, name, role, harness, model, effort,
                    workspace_mode, worktree_path, branch_name, worktree_repo_path,
                    worktree_base_sha, worktree_expected_head, status, current_round,
                    active_graph_id, active_approval_id, superseded_by_rebind, stop_gen,
                    report_json, created_at_ms, updated_at_ms
             FROM team_workers WHERE team_id = ?1 AND status = 'stopping' ORDER BY updated_at_ms ASC",
        )?;
        let rows = st.query_map([team_id], map_worker_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Lists every `stopping` worker across all teams so startup recovery can reconcile stopping
    /// workers BEFORE reconciling `intent` executions (#2).
    pub fn list_all_stopping_workers(&self) -> Result<Vec<TeamWorker>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT worker_id, team_id, feature_id, name, role, harness, model, effort,
                    workspace_mode, worktree_path, branch_name, worktree_repo_path,
                    worktree_base_sha, worktree_expected_head, status, current_round,
                    active_graph_id, active_approval_id, superseded_by_rebind, stop_gen,
                    report_json, created_at_ms, updated_at_ms
             FROM team_workers WHERE status = 'stopping' ORDER BY updated_at_ms ASC",
        )?;
        let rows = st.query_map([], map_worker_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Lists all teams currently in persisted team-wide `stopping` state so startup recovery
    /// freezes interrupted team stops before any dispatch (#1).
    pub fn list_stopping_teams(&self) -> Result<Vec<TeamRun>, M1Error> {
        let conn = self.db();
        let mut st = conn
            .prepare("SELECT team_id FROM team_runs WHERE status = 'stopping' ORDER BY updated_at_ms ASC")?;
        let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_team_in(&conn, &id)?);
        }
        Ok(out)
    }

    /// Clears persisted worktree columns on a worker ONLY after checked physical cleanup succeeded (#13).
    pub fn clear_worker_worktree_metadata(&self, worker_id: &str) -> Result<TeamWorker, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            tx.execute(
                "UPDATE team_workers SET
                   worktree_path = NULL, branch_name = NULL, worktree_repo_path = NULL,
                   worktree_base_sha = NULL, worktree_expected_head = NULL, updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![worker_id, now],
            )?;
            load_worker_in(tx, worker_id)
        })
    }

    /// Single-transaction `user_steer` (#6):
    /// Atomically verifies worker/team deliverable phase (rejecting terminal/stopping workers AND
    /// running Lead/worker on its final model call with no guaranteed subsequent turn), inserts
    /// the redacted steer message, records `send_to_worker`, and if the worker currently owns an
    /// unstarted `intent`/`pending_approval` execution, cancels it and transitions `team_runs` in
    /// the SAME transaction (strictly checking update row counts so `awaiting_approval` can NEVER
    /// be stranded without an approval!).
    pub fn steer_worker_tx(&self, worker_id: &str, message: &str) -> Result<SteerTxOutcome, M1Error> {
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "steer message must not be empty"));
        }
        let now = now_wall_ms() as i64;
        let clean = scrub(trimmed);
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            if worker.status.is_terminal() || worker.status == TeamWorkerStatus::Stopping {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_WORKER_TERMINAL: cannot steer worker in status {:?}", worker.status),
                ));
            }
            let team = load_team_in(tx, &worker.team_id)?;
            if team.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_TEAM_TERMINAL: cannot steer worker of terminal team {:?}", team.status),
                ));
            }
            if team.status == TeamRunStatus::AwaitingIntegration {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_WORKER_NO_NEXT_TURN: team is already awaiting_integration; no worker has a next turn",
                ));
            }

            let open_exec: Option<TeamExecutionRecord> = tx
                .query_row(
                    "SELECT execution_id FROM team_executions
                     WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')
                     ORDER BY created_at_ms DESC LIMIT 1",
                    [worker_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .map(|eid| load_execution_in(tx, &eid))
                .transpose()?;

            let all_active_features_done = !team.features.is_empty()
                && team.features.iter().all(|f| {
                    matches!(
                        f.status,
                        TeamFeatureStatus::Passed
                            | TeamFeatureStatus::Cancelled
                            | TeamFeatureStatus::Failed
                    )
                });

            if worker.role == "lead" {
                match open_exec.as_ref() {
                    Some(e) if e.status == "pending_approval" || e.status == "intent" => {
                        // Deliverable: revoking unstarted approval/intent rebuilds prompt with steer!
                    }
                    Some(e) if e.status == "running" || e.status == "starting" => {
                        // #3 & #6: `starting` is already claimed for launch (treat identically to `running`!):
                        // If Lead's final model call is already running/starting, refuse steer!
                        let final_turn_running = (e.phase == "orchestrate" && all_active_features_done)
                            || (e.phase == "planning" && team.planning_completed);
                        if final_turn_running {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                "ERR_WORKER_NO_NEXT_TURN: Lead's final model call is already running; steer would not be delivered",
                            ));
                        }
                    }
                    _ => {
                        let has_future_lead_turn = !team.planning_completed
                            || team.lead_step_pending
                            || !all_active_features_done;
                        if !has_future_lead_turn {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                "ERR_WORKER_NO_NEXT_TURN: Lead has no further scheduled turn",
                            ));
                        }
                    }
                }
            } else if let Some(fid) = worker.feature_id.as_deref()
                && let Some(feat) = team.features.iter().find(|f| f.feature_id == fid)
            {
                if matches!(
                    feat.status,
                    TeamFeatureStatus::Passed | TeamFeatureStatus::Cancelled | TeamFeatureStatus::Failed
                ) {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_WORKER_NO_NEXT_TURN: feature {fid:?} is already {:?}; worker has no upcoming turn",
                            feat.status
                        ),
                    ));
                }
                if let Some(e) = open_exec.as_ref()
                    && (e.status == "running" || e.status == "starting")
                {
                    // #3 & #4: Treat `starting` identically to `running` AND use `e.round >= feat.max_rounds`!
                    let no_next_round = (worker.role == "reviewer" && e.round >= feat.max_rounds)
                        || (worker.role != "reviewer" && !team.role_bindings.contains_key("reviewer"));
                    if no_next_round {
                        return Err(M1Error::new(
                            ErrorCode::PolicyDenied,
                            "ERR_WORKER_NO_NEXT_TURN: worker's final model call is already running",
                        ));
                    }
                }
            }

            tx.execute(
                "INSERT INTO team_worker_messages
                 (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                 VALUES (?1, ?2, 'user_steer', 'user', ?3, 0, ?4)",
                params![worker_id, team.team_id, clean, now],
            )?;
            let msg_id = tx.last_insert_rowid();
            let msg = tx.query_row(
                "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
                 FROM team_worker_messages WHERE id = ?1",
                [msg_id],
                map_message_row,
            )?;

            let args_str = serde_json::to_string(&serde_json::json!({
                "worker_id": worker_id,
                "sender": "user_steer",
                "message": msg.content,
            }))?;
            let res_str = serde_json::to_string(&serde_json::json!({
                "message_id": msg.id,
                "queued": true,
            }))?;
            tx.execute(
                "INSERT INTO team_tool_calls
                 (team_id, execution_id, call_seq, tool_name, args_json, result_json, status, created_at_ms, completed_at_ms)
                 VALUES (?1, NULL, NULL, 'send_to_worker', ?2, ?3, 'completed', ?4, ?4)",
                params![team.team_id, args_str, res_str, now],
            )?;

            let mut reapproval_triggered = false;
            let mut reschedule_needed = false;
            let mut graphs_to_stop = Vec::new();
            let mut approvals_to_drop = Vec::new();
            if let Some(exec) = open_exec
                && matches!(exec.status.as_str(), "intent" | "pending_approval")
            {
                let was_intent = exec.status == "intent";
                let was_pending_approval = exec.status == "pending_approval";
                graphs_to_stop.push(exec.graph_id.clone());
                if let Some(aid) = exec.approval_id.clone() {
                    approvals_to_drop.push(aid);
                }
                // #3: Mark pre-bind `intent` executions `cancelled_by_steer` so the binding thread's
                // `finalize_execution_intent` recognizes a retryable steer conflict instead of failing!
                let next_exec_st = if was_intent { "cancelled_by_steer" } else { "cancelled" };
                tx.execute(
                    "UPDATE team_executions SET status = ?2, updated_at_ms = ?3 WHERE execution_id = ?1",
                    params![exec.execution_id, next_exec_st, now],
                )?;
                tx.execute(
                    "UPDATE team_workers SET active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                     WHERE worker_id = ?1 AND active_graph_id = ?3",
                    params![worker_id, now, exec.graph_id],
                )?;
                if let Some(fid) = exec.feature_id.as_deref() {
                    tx.execute(
                        "UPDATE team_features SET active_execution_id = NULL, updated_at_ms = ?3
                         WHERE team_id = ?1 AND feature_id = ?2 AND active_execution_id = ?4",
                        params![team.team_id, fid, now, exec.execution_id],
                    )?;
                }
                for sid in &exec.steer_ids {
                    tx.execute(
                        "UPDATE team_worker_messages SET consumed = 0
                         WHERE id = ?1 AND worker_id = ?2
                           AND direction IN ('user_steer', 'lead_to_worker')",
                        params![sid, worker_id],
                    )?;
                }
                if was_pending_approval && team.status == TeamRunStatus::AwaitingApproval {
                    let resume_status = if exec.phase == "planning" && !team.planning_completed {
                        "planning"
                    } else {
                        "running"
                    };
                    let n = tx.execute(
                        "UPDATE team_runs
                         SET status = ?2, approval_id = NULL, needs_resume = 1,
                             version = version + 1, updated_at_ms = ?3
                         WHERE team_id = ?1 AND status = 'awaiting_approval'",
                        params![team.team_id, resume_status, now],
                    )?;
                    if n != 1 {
                        return Err(M1Error::new(
                            ErrorCode::VersionConflict,
                            "ERR_STEER_STATE_CONFLICT: failed to transition awaiting_approval team for steer re-approval",
                        ));
                    }
                    reapproval_triggered = true;
                    reschedule_needed = true;
                } else if was_intent || team.status.is_active() {
                    tx.execute(
                        "UPDATE team_runs SET needs_resume = 1, version = version + 1, updated_at_ms = ?2
                         WHERE team_id = ?1",
                        params![team.team_id, now],
                    )?;
                    reschedule_needed = true;
                }
            }

            Ok(SteerTxOutcome {
                message: msg,
                worker: load_worker_in(tx, worker_id)?,
                team: load_team_in(tx, &team.team_id)?,
                reapproval_triggered,
                reschedule_needed,
                graphs_to_stop,
                approvals_to_drop,
            })
        })
    }

    // ------------------------------------------------------------------ Executions (Replayable Intent & No Double Billing)

    /// Phase 1 of replayable cross-DB execution binding (#2, #4):
    /// Persists an `intent` row in `team_executions` BEFORE creating any approval in `V2Store` or
    /// starting the graph, and CAS-checks that no newer `user_steer` arrived after `expected_max_steer_id`.
    pub fn begin_execution_intent(
        &self,
        input: &NewExecutionIntentInput,
    ) -> Result<TeamExecutionRecord, M1Error> {
        let now = now_wall_ms() as i64;
        let steer_ids_json = serde_json::to_string(&input.steer_ids)?;
        self.write(|tx| {
            let cur = load_team_in(tx, &input.team_id)?;
            // #3: Strictly require active dispatch state AND matching `expected_policy_version`!
            require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::Planning, TeamRunStatus::Running])?;
            if cur.policy_version != input.expected_policy_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_POLICY_CHANGED: team policy_version is {}, expected {}",
                        cur.policy_version, input.expected_policy_version
                    ),
                ));
            }
            let worker = load_worker_in(tx, &input.worker_id)?;
            require_dispatchable(&worker, input.expected_stop_gen)?;
            if worker.role == "reviewer"
                && let Some(fid) = input.feature_id.as_deref()
            {
                require_reviewable(tx, &cur, fid, None)?;
                // Nor may there be another review by now, or anything that points to one.
                if let Some(feature) = cur.features.iter().find(|f| f.feature_id == fid) {
                    let open = unsettled_reviews(tx, &cur, feature, Some(&worker))?;
                    let open = open.first().map(|e| format!("{:?} is not settled", e.execution_id));
                    if let Some(why) = open.or_else(|| dangling_review(feature, Some(&worker))) {
                        return Err(ownership_mismatch(&format!("a new review of {fid:?}: {why}")));
                    }
                }
            }
            let actual_max_steer: i64 = tx.query_row(
                "SELECT COALESCE(MAX(id), 0) FROM team_worker_messages
                 WHERE worker_id = ?1 AND direction IN ('user_steer', 'lead_to_worker') AND consumed = 0",
                [&input.worker_id],
                |r| r.get(0),
            )?;
            if actual_max_steer > input.expected_max_steer_id {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_STEER_ARRIVED_DURING_BIND: new user steer #{actual_max_steer} arrived after snapshot #{}",
                        input.expected_max_steer_id
                    ),
                ));
            }
            let execution_id = next_unique_id(tx, "execution", "exec")?;
            tx.execute(
                "INSERT INTO team_executions
                 (execution_id, team_id, worker_id, feature_id, phase, round, graph_id, approval_id,
                  prompt_digest, steer_ids_json, status, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, 'intent', ?10, ?10)",
                params![
                    execution_id,
                    input.team_id,
                    input.worker_id,
                    input.feature_id,
                    input.phase,
                    input.round as i64,
                    input.graph_id,
                    input.prompt_digest,
                    steer_ids_json,
                    now,
                ],
            )?;
            tx.execute(
                "UPDATE team_workers
                 SET active_graph_id = ?2, updated_at_ms = ?3
                 WHERE worker_id = ?1",
                params![input.worker_id, input.graph_id, now],
            )?;
            if let Some(fid) = input.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET active_execution_id = ?3, updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2",
                    params![input.team_id, fid, execution_id, now],
                )?;
            }
            load_execution_in(tx, &execution_id)
        })
    }

    /// Phase 2 of replayable cross-DB execution binding (#2, #4):
    /// Atomically transitions `intent` -> `pending_approval` or `running`, re-verifies steer CAS
    /// (`MAX(id) <= expected_max_steer_id`), marks ONLY `steer_ids` consumed, binds `approval_id`,
    /// and transitions `team_runs` to `awaiting_approval` BEFORE any event is published!
    pub fn finalize_execution_intent(
        &self,
        execution_id: &str,
        expected_policy_version: u64,
        approval_id: Option<&str>,
        expected_max_steer_id: i64,
        team_status_if_approval: bool,
    ) -> Result<(TeamExecutionRecord, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        // #3: For standard (no approval), enter `starting` until `m1.start_graph` completes and
        // `mark_execution_running` promotes `starting -> running`!
        let exec_status = if approval_id.is_some() { "pending_approval" } else { "starting" };
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            if exec.status == "cancelled_by_steer" {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_STEER_ARRIVED_DURING_BIND: execution {execution_id:?} was invalidated by concurrent user steer before bind completed"
                    ),
                ));
            }
            if exec.status != "intent" {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_NOT_INTENT: execution {execution_id:?} is {:?}", exec.status),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            // #3: Strictly require active dispatch state AND matching `expected_policy_version`!
            require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::Planning, TeamRunStatus::Running])?;
            if cur.policy_version != expected_policy_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_POLICY_CHANGED: team policy_version is {}, expected {expected_policy_version}",
                        cur.policy_version
                    ),
                ));
            }
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal()
                || matches!(worker.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping)
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("worker {:?} became {:?} before dispatch finalized", worker.worker_id, worker.status),
                ));
            }
            let actual_max_steer: i64 = tx.query_row(
                "SELECT COALESCE(MAX(id), 0) FROM team_worker_messages
                 WHERE worker_id = ?1 AND direction IN ('user_steer', 'lead_to_worker') AND consumed = 0",
                [&exec.worker_id],
                |r| r.get(0),
            )?;
            if actual_max_steer > expected_max_steer_id {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_STEER_ARRIVED_DURING_BIND: new worker input #{actual_max_steer} arrived after snapshot #{expected_max_steer_id}"
                    ),
                ));
            }
            let updated_exec = tx.execute(
                "UPDATE team_executions
                 SET status = ?2, approval_id = ?3, updated_at_ms = ?4
                 WHERE execution_id = ?1 AND status = 'intent'",
                params![execution_id, exec_status, approval_id, now],
            )?;
            if updated_exec != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_NOT_INTENT: CAS update failed for {execution_id:?}"),
                ));
            }
            tx.execute(
                "UPDATE team_workers
                 SET status = 'running', current_round = ?2, active_graph_id = ?3,
                     active_approval_id = ?4, updated_at_ms = ?5
                 WHERE worker_id = ?1",
                params![exec.worker_id, exec.round as i64, exec.graph_id, approval_id, now],
            )?;
            for sid in &exec.steer_ids {
                tx.execute(
                    "UPDATE team_worker_messages SET consumed = 1
                     WHERE id = ?1 AND worker_id = ?2
                       AND direction IN ('user_steer', 'lead_to_worker')",
                    params![sid, exec.worker_id],
                )?;
            }
            if team_status_if_approval
                && let Some(aid) = approval_id
            {
                tx.execute(
                    "UPDATE team_runs
                     SET status = 'awaiting_approval', approval_id = ?2, needs_resume = 1,
                         version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![exec.team_id, aid, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                    params![exec.team_id, now],
                )?;
            }
            Ok((load_execution_in(tx, execution_id)?, load_team_in(tx, &exec.team_id)?))
        })
    }

    /// Single-transaction atomic claim `pending_approval -> starting` (#3):
    /// Verifies team is `AwaitingApproval` with matching `(approval_id, policy_version)` (independent
    /// of unrelated worker pauses that may have bumped `team.version`!), worker is not stopping/paused/terminal,
    /// and execution matches `(execution_id, approval_id, graph_id, status == 'pending_approval')`.
    /// ONLY the caller that wins this CAS may call `m1.set_graph_owner` + `m1.start_graph`!
    pub fn claim_approval_for_start_cas(
        &self,
        execution_id: &str,
        approval_id: &str,
        expected_graph_id: &str,
        expected_policy_version: u64,
    ) -> Result<(TeamExecutionRecord, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            if exec.status != "pending_approval" {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_APPROVAL_ALREADY_CLAIMED: execution {execution_id:?} is {:?}, not pending_approval",
                        exec.status
                    ),
                ));
            }
            if exec.approval_id.as_deref() != Some(approval_id) || exec.graph_id != expected_graph_id {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_APPROVAL_BINDING_MISMATCH: execution {execution_id:?} does not match approval {approval_id:?} / graph {expected_graph_id:?}"
                    ),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::AwaitingApproval])?;
            if cur.approval_id.as_deref() != Some(approval_id) {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_APPROVAL_STALE: team {:?} current approval is {:?}, not {approval_id:?}",
                        cur.team_id, cur.approval_id
                    ),
                ));
            }
            if cur.policy_version != expected_policy_version {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_POLICY_CHANGED: team policy_version is {}, expected {expected_policy_version}",
                        cur.policy_version
                    ),
                ));
            }
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal()
                || matches!(worker.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping)
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_WORKER_NOT_ELIGIBLE: worker {:?} is {:?} and cannot start approved graph",
                        worker.worker_id, worker.status
                    ),
                ));
            }
            let n_exec = tx.execute(
                "UPDATE team_executions SET status = 'starting', updated_at_ms = ?2
                 WHERE execution_id = ?1 AND status = 'pending_approval'",
                params![execution_id, now],
            )?;
            if n_exec != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_APPROVAL_ALREADY_CLAIMED: CAS failed for {execution_id:?}"),
                ));
            }
            let resume_status = if exec.phase == "planning" && !cur.planning_completed {
                "planning"
            } else {
                "running"
            };
            let n_team = tx.execute(
                "UPDATE team_runs
                 SET status = ?2, approval_id = NULL, needs_resume = 1,
                     version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1 AND status = 'awaiting_approval' AND approval_id = ?4",
                params![cur.team_id, resume_status, now, approval_id],
            )?;
            if n_team != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_APPROVAL_ALREADY_CLAIMED: team approval claim CAS failed",
                ));
            }
            Ok((load_execution_in(tx, execution_id)?, load_team_in(tx, &cur.team_id)?))
        })
    }

    pub fn list_starting_executions(&self) -> Result<Vec<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT execution_id FROM team_executions WHERE status = 'starting' ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_execution_in(&conn, &id)?);
        }
        Ok(out)
    }

    pub fn list_intent_executions(&self) -> Result<Vec<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT execution_id FROM team_executions WHERE status = 'intent' ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_execution_in(&conn, &id)?);
        }
        Ok(out)
    }

    pub fn find_execution_by_graph_id(&self, graph_id: &str) -> Result<Option<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let id: Option<String> = conn
            .query_row(
                "SELECT execution_id FROM team_executions WHERE graph_id = ?1 ORDER BY created_at_ms DESC LIMIT 1",
                [graph_id],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|eid| load_execution_in(&conn, &eid)).transpose()
    }

    /// Atomically loads the latest execution for `graph_id` AND its owning `TeamRun` in a single
    /// SQLite read lock so an `intent -> pending_approval` or `pending_approval -> starting` handoff
    /// can NEVER be split across two reads (Round-10 #1).
    pub fn load_execution_and_team_by_graph_id(
        &self,
        graph_id: &str,
    ) -> Result<Option<(TeamExecutionRecord, Option<TeamRun>)>, M1Error> {
        let conn = self.db();
        let id: Option<String> = conn
            .query_row(
                "SELECT execution_id FROM team_executions WHERE graph_id = ?1 ORDER BY created_at_ms DESC LIMIT 1",
                [graph_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(eid) = id else {
            return Ok(None);
        };
        let exec = load_execution_in(&conn, &eid)?;
        let team = match load_team_in(&conn, &exec.team_id) {
            Ok(t) => Some(t),
            Err(e) if e.code() == ErrorCode::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Some((exec, team)))
    }

    /// Loads an execution in `intent` or `pending_approval` (NEVER `starting`/`running`/terminal)
    /// associated with `approval_id` (or `graph_id` for pre-bind `intent`), together with its
    /// `TeamRun` in ONE consistent read lock (Round-10 #1).
    pub fn find_pending_execution_for_approval(
        &self,
        approval_id: &str,
        graph_id: Option<&str>,
    ) -> Result<Option<(TeamExecutionRecord, TeamRun)>, M1Error> {
        let conn = self.db();
        let by_aid: Option<String> = conn
            .query_row(
                "SELECT execution_id FROM team_executions
                 WHERE approval_id = ?1 AND status IN ('intent', 'pending_approval')
                 ORDER BY created_at_ms DESC LIMIT 1",
                [approval_id],
                |r| r.get(0),
            )
            .optional()?;
        let eid = match by_aid {
            Some(id) => Some(id),
            None => match graph_id {
                Some(gid) => conn
                    .query_row(
                        "SELECT execution_id FROM team_executions
                         WHERE graph_id = ?1 AND status IN ('intent', 'pending_approval')
                         ORDER BY created_at_ms DESC LIMIT 1",
                        [gid],
                        |r| r.get(0),
                    )
                    .optional()?,
                None => None,
            },
        };
        let Some(eid) = eid else {
            return Ok(None);
        };
        let exec = load_execution_in(&conn, &eid)?;
        let team = load_team_in(&conn, &exec.team_id)?;
        Ok(Some((exec, team)))
    }

    pub fn active_execution_for_worker(
        &self,
        worker_id: &str,
    ) -> Result<Option<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let id: Option<String> = conn
            .query_row(
                "SELECT execution_id FROM team_executions
                 WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')
                 ORDER BY created_at_ms DESC LIMIT 1",
                [worker_id],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|eid| load_execution_in(&conn, &eid)).transpose()
    }

    /// What there is of a review of a feature, looked at and, if it does not belong together, frozen
    /// in one transaction.
    pub fn claim_review(&self, team_id: &str, feature_id: &str) -> Result<ReviewClaim, M1Error> {
        self.write(|tx| {
            let team = load_team_in(tx, team_id)?;
            let feature = team.features.iter().find(|f| f.feature_id == feature_id);
            let feature = feature.filter(|f| f.status == TeamFeatureStatus::Reviewing);
            let (Some(feature), TeamRunStatus::Running) = (feature, team.status) else {
                return Ok(ReviewClaim::New); // which is refused then
            };
            let reviewer = feature.reviewer_worker_id.as_deref();
            let reviewer = reviewer.map(|id| load_worker_in(tx, id)).transpose()?;
            let mut open = unsettled_reviews(tx, &team, feature, reviewer.as_ref())?;
            let why = match (&open[..], reviewer) {
                // Nothing may point to one either: its graph may have been started.
                ([], reviewer) => match dangling_review(feature, reviewer.as_ref()) {
                    None => return Ok(ReviewClaim::New),
                    Some(why) => why,
                },
                ([exec], Some(reviewer)) => match review_mismatch(tx, &team, feature_id, exec, &reviewer)? {
                    None => {
                        let exec = Box::new(open.remove(0));
                        return Ok(if matches!(exec.status.as_str(), "starting" | "running") {
                            ReviewClaim::Claimed(Box::new(reviewer), exec)
                        } else {
                            ReviewClaim::Open(exec)
                        });
                    }
                    Some(why) => why,
                },
                ([_], None) => "it has no reviewer".to_owned(),
                _ => format!("{} executions are open", open.len()),
            };
            let ids: Vec<_> = open.iter().map(|e| e.execution_id.as_str()).collect();
            let why = ownership_mismatch(&format!("review of {feature_id:?} ({}): {why}", ids.join(", ")));
            let own: Vec<_> = open.iter().filter(|e| e.team_id == team_id).collect();
            let of = (Some(feature_id), feature.reviewer_worker_id.as_deref());
            freeze_executions_in(tx, team_id, of, &own, &why.to_string())?;
            Ok(ReviewClaim::Conflict(Box::new(load_team_in(tx, team_id)?)))
        })
    }

    /// Freezes what `worker` is doing, which turned out to belong to something else or not to be known.
    /// `None` if the team or the worker has been stopped since.
    pub fn freeze_mismatched_worker(
        &self,
        worker: &TeamWorker,
        why: &str,
    ) -> Result<Option<TeamRun>, M1Error> {
        self.write(|tx| {
            let team = load_team_in(tx, &worker.team_id)?;
            let mut st = tx.prepare(
                "SELECT execution_id FROM team_executions WHERE worker_id = ?1 AND team_id = ?2
                   AND status IN ('intent', 'pending_approval', 'starting', 'running')",
            )?;
            let ids: Vec<String> = st
                .query_map([&worker.worker_id, &worker.team_id], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            let now = load_worker_in(tx, &worker.worker_id)?;
            if !team.status.is_active() || !now.is_dispatchable() || now.stop_gen != worker.stop_gen {
                return Ok(None);
            }
            let open = ids.iter().map(|id| load_execution_in(tx, id)).collect::<Result<Vec<_>, _>>()?;
            let open: Vec<_> = open.iter().collect();
            let of = (worker.feature_id.as_deref(), Some(worker.worker_id.as_str()));
            freeze_executions_in(tx, &team.team_id, of, &open, why)?;
            Ok(Some(load_team_in(tx, &team.team_id)?))
        })
    }

    pub fn list_open_executions(&self, team_id: &str) -> Result<Vec<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT execution_id FROM team_executions
             WHERE team_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')
             ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([team_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_execution_in(&conn, &id)?);
        }
        Ok(out)
    }

    pub fn list_running_executions(&self, team_id: &str) -> Result<Vec<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT execution_id FROM team_executions
             WHERE team_id = ?1 AND status = 'running'
             ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([team_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_execution_in(&conn, &id)?);
        }
        Ok(out)
    }

    /// Registers persistent team ownership for an M1 graph the instant it is created (#2, #9).
    pub fn register_team_graph(&self, graph_id: &str, team_id: &str) -> Result<(), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO team_graphs (graph_id, team_id, created_at_ms)
                 VALUES (?1, ?2, ?3)",
                params![graph_id, team_id, now],
            )?;
            Ok(())
        })
    }

    /// Returns `true` iff `graph_id` is persistently owned by any multi-agent team (#2, #9).
    pub fn is_team_graph(&self, graph_id: &str) -> Result<bool, M1Error> {
        let conn = self.db();
        let owned: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM team_graphs WHERE graph_id = ?1)
                 OR EXISTS(SELECT 1 FROM team_executions WHERE graph_id = ?1)
                 OR EXISTS(SELECT 1 FROM team_workers WHERE active_graph_id = ?1)",
            [graph_id],
            |r| r.get(0),
        )?;
        Ok(owned)
    }

    /// Returns ALL graph IDs persistently owned by `TeamStore` (`team_graphs` + `team_executions`
    /// + `team_workers.active_graph_id`) so startup recovery isolates ONLY genuine team graphs (#2, #9).
    pub fn all_known_graph_ids(&self) -> Result<HashSet<String>, M1Error> {
        let conn = self.db();
        let mut out = HashSet::new();
        {
            let mut st = conn.prepare("SELECT graph_id FROM team_graphs")?;
            for row in st.query_map([], |r| r.get::<_, String>(0))? {
                out.insert(row?);
            }
        }
        {
            let mut st = conn.prepare("SELECT DISTINCT graph_id FROM team_executions")?;
            for row in st.query_map([], |r| r.get::<_, String>(0))? {
                out.insert(row?);
            }
        }
        {
            let mut st = conn.prepare(
                "SELECT DISTINCT active_graph_id FROM team_workers WHERE active_graph_id IS NOT NULL",
            )?;
            for row in st.query_map([], |r| r.get::<_, String>(0))? {
                out.insert(row?);
            }
        }
        Ok(out)
    }

    pub fn mark_execution_running(&self, execution_id: &str) -> Result<TeamExecutionRecord, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            // #5: Strictly require `starting` (or idempotently `running`) — NEVER bypass directly
            // from `intent` or `pending_approval` without winning `claim_approval_for_start_cas`!
            let n = tx.execute(
                "UPDATE team_executions SET status = 'running', updated_at_ms = ?2
                 WHERE execution_id = ?1 AND status IN ('starting', 'running')",
                params![execution_id, now],
            )?;
            if n != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_NOT_BOUND: cannot mark execution {execution_id:?} running (must be in starting/running)"
                    ),
                ));
            }
            load_execution_in(tx, execution_id)
        })
    }

    /// Promotes an execution whose approval was ALREADY `used` (i.e. M1 already launched the graph
    /// prior to a bind/crash race) cleanly to `running` without calling `start_graph` again (#5).
    pub fn promote_used_approval_execution_running_cas(
        &self,
        execution_id: &str,
        approval_id: &str,
    ) -> Result<TeamExecutionRecord, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let n = tx.execute(
                "UPDATE team_executions SET status = 'running', updated_at_ms = ?3
                 WHERE execution_id = ?1 AND approval_id = ?2
                   AND status IN ('pending_approval', 'starting', 'running')",
                params![execution_id, approval_id, now],
            )?;
            if n != 1 {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_NOT_BOUND: cannot promote used-approval execution {execution_id:?} for approval {approval_id:?}"
                    ),
                ));
            }
            load_execution_in(tx, execution_id)
        })
    }

    pub fn cancel_execution(&self, execution_id: &str) -> Result<(), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            // #2: If 0 rows updated (e.g. execution already moved to `reconciling`/`settled`/`cancelled`),
            // return IMMEDIATELY without clearing worker/feature pointers or restoring messages!
            let n = tx.execute(
                "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2
                 WHERE execution_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running')",
                params![execution_id, now],
            )?;
            if n == 0 {
                return Ok(());
            }
            tx.execute(
                "UPDATE team_workers SET active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                 WHERE worker_id = ?1 AND active_graph_id = ?3",
                params![exec.worker_id, now, exec.graph_id],
            )?;
            if let Some(fid) = exec.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET active_execution_id = NULL, updated_at_ms = ?3
                     WHERE team_id = ?1 AND feature_id = ?2 AND active_execution_id = ?4",
                    params![exec.team_id, fid, now, execution_id],
                )?;
            }
            // Restore any pending inputs bound to this cancelled unstarted execution (#6)!
            for sid in &exec.steer_ids {
                tx.execute(
                    "UPDATE team_worker_messages SET consumed = 0
                     WHERE id = ?1 AND worker_id = ?2
                       AND direction IN ('user_steer', 'lead_to_worker')",
                    params![sid, exec.worker_id],
                )?;
            }
            Ok(())
        })
    }

    /// Marks an execution as `reconciling` and transitions the team to `awaiting_user` so an
    /// unknown/missing/unstopped graph state NEVER triggers blind graph recreation or drops the
    /// handle before M1 confirms stop (#4):
    /// - Preserves `team_workers.active_graph_id` and non-dispatchable `status = 'stopping'`
    /// - Preserves `team_features.active_execution_id`
    /// - Remains visible to `collect_team_open_handles` for retry-cancel and startup recovery!
    pub fn mark_execution_reconciling(&self, execution_id: &str, reason: &str) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed = scrub(reason);
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            tx.execute(
                "UPDATE team_executions SET status = 'reconciling', updated_at_ms = ?2 WHERE execution_id = ?1",
                params![execution_id, now],
            )?;
            tx.execute(
                "UPDATE team_workers SET
                   active_graph_id = COALESCE(active_graph_id, ?3),
                   status = CASE WHEN status IN ('discarded','cancelled','completed','failed') THEN status ELSE 'stopping' END,
                   updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![exec.worker_id, now, exec.graph_id],
            )?;
            if let Some(fid) = exec.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET
                       status = 'awaiting_user',
                       active_execution_id = COALESCE(active_execution_id, ?5),
                       error = ?3,
                       updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2 AND status != 'cancelled'",
                    params![exec.team_id, fid, scrubbed, now, execution_id],
                )?;
            }
            tx.execute(
                "UPDATE team_runs SET status = 'awaiting_user', approval_id = NULL, error = ?2,
                 needs_resume = 0, version = version + 1, updated_at_ms = ?3 WHERE team_id = ?1",
                params![exec.team_id, scrubbed, now],
            )?;
            load_team_in(tx, &exec.team_id)
        })
    }

    /// Conditionally freezes an execution into `reconciling` and its team into `awaiting_user`
    /// ONLY if the execution is STILL in `expected_exec_statuses`, matches any expected
    /// `(approval_id, team_version)`, and the team is non-terminal (Round-10 #1).
    /// NEVER overwrites a concurrently claimed `starting`/`running` or settled/cancelled execution!
    pub fn mark_execution_reconciling_if_expected(
        &self,
        execution_id: &str,
        expected_exec_statuses: &[&str],
        expected_approval_id: Option<&str>,
        expected_team_version: Option<u64>,
        reason: &str,
    ) -> Result<Option<TeamRun>, M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed = scrub(reason);
        self.write(|tx| {
            let exec = match load_execution_in(tx, execution_id) {
                Ok(e) => e,
                Err(e) if e.code() == ErrorCode::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            if !expected_exec_statuses.contains(&exec.status.as_str()) {
                return Ok(None);
            }
            if let Some(exp_aid) = expected_approval_id
                && exec.approval_id.as_deref() != Some(exp_aid)
            {
                return Ok(None);
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            if cur.status.is_terminal() {
                return Ok(None);
            }
            if let Some(exp_v) = expected_team_version
                && cur.version != exp_v
            {
                return Ok(None);
            }
            let n = tx.execute(
                "UPDATE team_executions SET status = 'reconciling', updated_at_ms = ?2
                 WHERE execution_id = ?1 AND status = ?3",
                params![execution_id, now, exec.status],
            )?;
            if n != 1 {
                return Ok(None);
            }
            tx.execute(
                "UPDATE team_workers SET
                   active_graph_id = COALESCE(active_graph_id, ?3),
                   status = CASE WHEN status IN ('discarded','cancelled','completed','failed') THEN status ELSE 'stopping' END,
                   updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![exec.worker_id, now, exec.graph_id],
            )?;
            if let Some(fid) = exec.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET
                       status = 'awaiting_user',
                       active_execution_id = COALESCE(active_execution_id, ?5),
                       error = ?3,
                       updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2 AND status != 'cancelled'",
                    params![exec.team_id, fid, scrubbed, now, execution_id],
                )?;
            }
            tx.execute(
                "UPDATE team_runs SET status = 'awaiting_user', approval_id = NULL, error = ?2,
                 needs_resume = 0, version = version + 1, updated_at_ms = ?3 WHERE team_id = ?1",
                params![exec.team_id, scrubbed, now],
            )?;
            Ok(Some(load_team_in(tx, &exec.team_id)?))
        })
    }

    /// Atomically settles a FAILED or AUTH-SUSPENDED execution AND updates worker/feature/team in
    /// ONE transaction so a crash after model failure can NEVER recreate and double-bill the graph (#1, #8).
    #[allow(clippy::too_many_arguments)]
    pub fn fail_execution_and_advance(
        &self,
        execution_id: &str,
        worker_status: TeamWorkerStatus,
        report_json: Option<&Value>,
        feature_update: Option<FeatureAdvance<'_>>,
        next_team_status: Option<(TeamRunStatus, Option<&str>)>,
        auth_suspend: Option<(&[MissingProviderDetail], &str)>,
    ) -> Result<(TeamWorker, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        let report_str = report_json
            .map(|v| {
                let mut cloned = v.clone();
                scrub_value(&mut cloned, SCRUB_KEEP_KEYS);
                serde_json::to_string(&cloned)
            })
            .transpose()?;
        let exec_target_status = if auth_suspend.is_some() { "auth_suspended" } else { "failed" };
        self.write(|tx| {
            let exec = load_unsettled_in(tx, execution_id)?;
            if !matches!(exec.status.as_str(), "intent" | "pending_approval" | "starting" | "running") {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_STALE: execution {execution_id:?} is already {:?}", exec.status),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal()
                || matches!(worker.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping)
                || (!is_review(&exec, &worker)
                    && worker.active_graph_id.as_deref() != Some(exec.graph_id.as_str()))
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_STALE: worker {:?} changed before failing execution {execution_id:?} settled",
                        worker.worker_id
                    ),
                ));
            }
            let target = feature_update.as_ref().map(|f| f.feature_id);
            require_owned(tx, &cur, &exec, &worker, target)?;

            tx.execute(
                "UPDATE team_executions SET status = ?2, result_json = ?3, updated_at_ms = ?4
                 WHERE execution_id = ?1",
                params![execution_id, exec_target_status, report_str, now],
            )?;
            tx.execute(
                "UPDATE team_workers
                 SET status = ?2, active_graph_id = NULL, active_approval_id = NULL,
                     report_json = COALESCE(?3, report_json), updated_at_ms = ?4
                 WHERE worker_id = ?1",
                params![exec.worker_id, worker_status.as_str(), report_str, now],
            )?;
            if let Some(f) = feature_update {
                let scrubbed_err = f.error.map(scrub);
                tx.execute(
                    "UPDATE team_features SET
                       status = ?3,
                       current_round = COALESCE(?4, current_round),
                       active_execution_id = NULL,
                       error = ?5,
                       updated_at_ms = ?6
                     WHERE team_id = ?1 AND feature_id = ?2",
                    params![
                        exec.team_id,
                        f.feature_id,
                        f.status.as_str(),
                        f.current_round.map(i64::from),
                        scrubbed_err,
                        now,
                    ],
                )?;
            } else if let Some(fid) = exec.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET active_execution_id = NULL, updated_at_ms = ?3
                     WHERE team_id = ?1 AND feature_id = ?2",
                    params![exec.team_id, fid, now],
                )?;
            }

            if let Some((missing, err_str)) = auth_suspend {
                // Restore pending inputs on auth suspension so they are delivered once auth recovers (#6)!
                for sid in &exec.steer_ids {
                    tx.execute(
                        "UPDATE team_worker_messages SET consumed = 0
                         WHERE id = ?1 AND worker_id = ?2
                           AND direction IN ('user_steer', 'lead_to_worker')",
                        params![sid, exec.worker_id],
                    )?;
                }
                let missing_json = serde_json::to_string(missing)?;
                let scrubbed = scrub(err_str);
                tx.execute(
                    "UPDATE team_runs
                     SET status = 'awaiting_auth', missing_providers_json = ?2, approval_id = NULL,
                         error = ?3, needs_resume = 0, version = version + 1, updated_at_ms = ?4
                     WHERE team_id = ?1",
                    params![exec.team_id, missing_json, scrubbed, now],
                )?;
            } else if let Some((st, err)) = next_team_status {
                let finished = st.is_terminal().then_some(now);
                let scrubbed_err = err.map(scrub);
                let needs_resume = i64::from(st.is_active());
                tx.execute(
                    "UPDATE team_runs
                     SET status = ?2, approval_id = NULL, error = ?3, needs_resume = ?4,
                         version = version + 1, updated_at_ms = ?5,
                         finished_at_ms = COALESCE(?6, finished_at_ms)
                     WHERE team_id = ?1",
                    params![exec.team_id, st.as_str(), scrubbed_err, needs_resume, now, finished],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs SET approval_id = NULL, version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                    params![exec.team_id, now],
                )?;
            }
            Ok((load_worker_in(tx, &exec.worker_id)?, load_team_in(tx, &exec.team_id)?))
        })
    }

    /// Atomically settles a completed execution with strict conditional ownership guards (#1, #3, #5, #8):
    /// - Refuses late writebacks if execution was already cancelled/settled or worker/feature changed.
    /// - Optionally delivers an atomic Reviewer bounce (`lead_to_worker` + idempotent `team_tool_calls`
    ///   keyed by `(team_id, execution_id, 0)`) in the SAME transaction (#5).
    /// - For `parallel_and_verify`, atomically checks remaining `pending/implementing/fixing` features
    ///   and triggers `parallel_implementers_done` inside the SAME transaction (#8).
    #[allow(clippy::too_many_arguments)]
    pub fn settle_execution_and_advance(
        &self,
        execution_id: &str,
        worker_status: TeamWorkerStatus,
        new_expected_head: Option<&str>,
        result_commit_sha: Option<&str>,
        result_tree_sha: Option<&str>,
        report_json: Option<&Value>,
        feature_update: Option<FeatureAdvance<'_>>,
        next_team_status: Option<(TeamRunStatus, Option<&str>)>,
        lead_trigger: Option<&str>,
        bounce_message: Option<(&str, &str)>,
    ) -> Result<(TeamWorker, TeamRun, Option<TeamWorkerMessage>), M1Error> {
        let now = now_wall_ms() as i64;
        let report_str = report_json
            .map(|v| {
                let mut cloned = v.clone();
                scrub_value(&mut cloned, SCRUB_KEEP_KEYS);
                serde_json::to_string(&cloned)
            })
            .transpose()?;
        self.write(|tx| {
            let exec = load_unsettled_in(tx, execution_id)?;
            if !matches!(exec.status.as_str(), "pending_approval" | "starting" | "running") {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_STALE: execution {execution_id:?} is in status {:?}", exec.status),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal()
                || matches!(worker.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping)
                || (!is_review(&exec, &worker)
                    && worker.active_graph_id.as_deref() != Some(exec.graph_id.as_str()))
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_STALE: worker {:?} is {:?} (active_graph={:?}), refusing late settlement for {}",
                        worker.worker_id, worker.status, worker.active_graph_id, exec.graph_id
                    ),
                ));
            }
            let target = feature_update.as_ref().map(|f| f.feature_id);
            require_owned(tx, &cur, &exec, &worker, target)?;
            tx.execute(
                "UPDATE team_executions
                 SET status = 'settled', result_commit_sha = ?2, result_tree_sha = ?3,
                     result_json = ?4, updated_at_ms = ?5
                 WHERE execution_id = ?1",
                params![execution_id, result_commit_sha, result_tree_sha, report_str, now],
            )?;
            tx.execute(
                "UPDATE team_workers
                 SET status = ?2, active_graph_id = NULL, active_approval_id = NULL,
                     worktree_expected_head = COALESCE(?3, worktree_expected_head),
                     report_json = COALESCE(?4, report_json),
                     updated_at_ms = ?5
                 WHERE worker_id = ?1",
                params![exec.worker_id, worker_status.as_str(), new_expected_head, report_str, now],
            )?;

            // #5: Atomic Reviewer bounce (`lead_to_worker` + idempotent `team_tool_calls`) in SAME tx!
            let mut emitted_bounce: Option<TeamWorkerMessage> = None;
            if let Some((target_wid, raw_msg)) = bounce_message
                && check_cached_tool_call_in(tx, &exec.team_id, Some((execution_id, 0)))?.is_none()
            {
                let clean_bounce = scrub(raw_msg.trim());
                let target_w = load_worker_in(tx, target_wid)?;
                let res_val = if !target_w.status.is_terminal() {
                    tx.execute(
                        "INSERT INTO team_worker_messages
                         (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                         VALUES (?1, ?2, 'lead_to_worker', 'lead', ?3, 0, ?4)",
                        params![target_wid, exec.team_id, clean_bounce, now],
                    )?;
                    let mid = tx.last_insert_rowid();
                    let m = tx.query_row(
                        "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
                         FROM team_worker_messages WHERE id = ?1",
                        [mid],
                        map_message_row,
                    )?;
                    let rv = serde_json::json!({
                        "message_id": m.id,
                        "worker_id": target_wid,
                        "delivered": true,
                    });
                    emitted_bounce = Some(m);
                    rv
                } else {
                    // Retired implementer (e.g. rebind during Reviewing #10): feedback is also
                    // persisted in `feature.latest_review` for the replacement worker.
                    serde_json::json!({
                        "worker_id": target_wid,
                        "delivered": false,
                        "superseded_worker": true,
                    })
                };
                insert_tool_call_in(
                    tx,
                    &exec.team_id,
                    Some((execution_id, 0)),
                    "send_to_worker",
                    &serde_json::json!({
                        "worker_id": target_wid,
                        "message": clean_bounce,
                    }),
                    Some(&res_val),
                    "completed",
                    now,
                )?;
            }

            let feature_moved_to_post_impl = feature_update.as_ref().is_some_and(|f| {
                matches!(f.status, TeamFeatureStatus::Reviewing | TeamFeatureStatus::Passed)
            });
            if let Some(f) = feature_update {
                let review_json = f.latest_review.map(serde_json::to_string).transpose()?;
                let scrubbed_stat = f.diff_stat.map(scrub);
                let scrubbed_log = f.test_log.map(scrub);
                let scrubbed_err = f.error.map(scrub);
                tx.execute(
                    "UPDATE team_features SET
                       status = ?3,
                       current_round = COALESCE(?4, current_round),
                       active_execution_id = NULL,
                       base_sha = COALESCE(?5, base_sha),
                       commit_sha = COALESCE(?6, commit_sha),
                       diff_ref = COALESCE(?7, diff_ref),
                       diff_stat = COALESCE(?8, diff_stat),
                       test_log = COALESCE(?9, test_log),
                       latest_review_json = COALESCE(?10, latest_review_json),
                       error = ?11,
                       updated_at_ms = ?12
                     WHERE team_id = ?1 AND feature_id = ?2",
                    params![
                        exec.team_id,
                        f.feature_id,
                        f.status.as_str(),
                        f.current_round.map(i64::from),
                        f.base_sha,
                        f.commit_sha,
                        f.diff_ref,
                        scrubbed_stat,
                        scrubbed_log,
                        review_json,
                        scrubbed_err,
                        now,
                    ],
                )?;
                // #4 & #11: When a Reviewer bounces a feature to `Fixing`, atomically release any
                // superseded implementer worker slot (`superseded_by_rebind = 1` OR a legacy
                // cancelled worker whose binding no longer matches `cur.role_bindings`) so the
                // replacement model spawns cleanly from the prior `commit_sha`!
                if f.status == TeamFeatureStatus::Fixing {
                    let cur_impl_wid: Option<String> = tx
                        .query_row(
                            "SELECT implementer_worker_id FROM team_features
                             WHERE team_id = ?1 AND feature_id = ?2",
                            params![exec.team_id, f.feature_id],
                            |r| r.get(0),
                        )
                        .optional()?
                        .flatten();
                    if let Some(iwid) = cur_impl_wid
                        && let Ok(iw) = load_worker_in(tx, &iwid)
                    {
                        let binding_mismatch = cur.role_bindings.get(&iw.role).is_some_and(|b| {
                            b.harness != iw.harness || b.model != iw.model || b.effort != iw.effort
                        });
                        if iw.superseded_by_rebind
                            || (iw.status == TeamWorkerStatus::Cancelled && binding_mismatch)
                        {
                            tx.execute(
                                "UPDATE team_features SET implementer_worker_id = NULL, updated_at_ms = ?3
                                 WHERE team_id = ?1 AND feature_id = ?2 AND implementer_worker_id = ?4",
                                params![exec.team_id, f.feature_id, now, iwid],
                            )?;
                        }
                    }
                }
            }

            // #8: Atomic `parallel_and_verify` convergence inside the same SQLite transaction!
            let parallel_converged = cur.loop_policy == "parallel_and_verify"
                && lead_trigger.is_none()
                && feature_moved_to_post_impl
                && tx.query_row(
                    "SELECT COUNT(*) FROM team_features
                     WHERE team_id = ?1 AND status IN ('pending', 'implementing', 'fixing')",
                    [&exec.team_id],
                    |r| r.get::<_, i64>(0),
                )? == 0;

            let effective_trigger: Option<&str> =
                lead_trigger.or_else(|| parallel_converged.then_some("parallel_implementers_done"));
            let (set_lead_pending, lead_trig, next_sub_round, next_sub_cap) = match effective_trigger {
                Some(t) => (1i64, Some(t), 0i64, DEFAULT_ORCHESTRATE_SUB_ROUND_CAP as i64),
                None => (
                    i64::from(cur.lead_step_pending),
                    cur.lead_trigger.as_deref(),
                    cur.orchestrate_sub_round as i64,
                    cur.orchestrate_sub_round_cap as i64,
                ),
            };
            if let Some((st, err)) = next_team_status {
                let finished = st.is_terminal().then_some(now);
                let scrubbed_err = err.map(scrub);
                let needs_resume = i64::from(st.is_active());
                let lp = if st.is_active() { set_lead_pending } else { 0 };
                let lt = if st.is_active() { lead_trig } else { None };
                tx.execute(
                    "UPDATE team_runs
                     SET status = ?2, approval_id = NULL, error = ?3, needs_resume = ?4,
                         lead_step_pending = ?5, lead_trigger = ?6,
                         orchestrate_sub_round = ?7, orchestrate_sub_round_cap = ?8,
                         version = version + 1, updated_at_ms = ?9,
                         finished_at_ms = COALESCE(?10, finished_at_ms)
                     WHERE team_id = ?1",
                    params![
                        exec.team_id,
                        st.as_str(),
                        scrubbed_err,
                        needs_resume,
                        lp,
                        lt,
                        next_sub_round,
                        next_sub_cap,
                        now,
                        finished,
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs
                     SET approval_id = NULL, lead_step_pending = ?2, lead_trigger = ?3,
                         orchestrate_sub_round = ?4, orchestrate_sub_round_cap = ?5,
                         version = version + 1, updated_at_ms = ?6
                     WHERE team_id = ?1",
                    params![exec.team_id, set_lead_pending, lead_trig, next_sub_round, next_sub_cap, now],
                )?;
            }
            Ok((load_worker_in(tx, &exec.worker_id)?, load_team_in(tx, &exec.team_id)?, emitted_bounce))
        })
    }

    /// Atomically settles a Lead planning or orchestration turn, persisting exact `planning_round`,
    /// `planning_completed`, `orchestrate_sub_round`, `lead_step_pending`, `lead_trigger`, and
    /// `pending_lead_tool_results` (#7, #8).
    #[allow(clippy::too_many_arguments)]
    pub fn settle_lead_turn_cas(
        &self,
        execution_id: &str,
        report_json: &Value,
        planning_round: u32,
        planning_completed: bool,
        orchestrate_sub_round: u32,
        lead_step_pending: bool,
        lead_trigger: Option<&str>,
        pending_tool_results: &[Value],
        next_team_status: Option<(TeamRunStatus, Option<&str>)>,
    ) -> Result<(TeamWorker, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        let mut clean_report = report_json.clone();
        scrub_value(&mut clean_report, SCRUB_KEEP_KEYS);
        let report_str = serde_json::to_string(&clean_report)?;
        let mut clean_results: Vec<Value> = pending_tool_results.to_vec();
        for v in &mut clean_results {
            scrub_value(v, SCRUB_KEEP_KEYS);
        }
        let results_str = serde_json::to_string(&clean_results)?;
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            if !matches!(exec.status.as_str(), "pending_approval" | "starting" | "running") {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_STALE: lead execution {execution_id:?} is {:?}", exec.status),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal()
                || matches!(worker.status, TeamWorkerStatus::Paused | TeamWorkerStatus::Stopping)
                || worker.active_graph_id.as_deref() != Some(exec.graph_id.as_str())
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_STALE: lead worker {:?} changed before settlement",
                        worker.worker_id
                    ),
                ));
            }
            tx.execute(
                "UPDATE team_executions
                 SET status = 'settled', result_json = ?2, updated_at_ms = ?3
                 WHERE execution_id = ?1",
                params![execution_id, report_str, now],
            )?;
            tx.execute(
                "UPDATE team_workers
                 SET status = 'waiting', active_graph_id = NULL, active_approval_id = NULL,
                     report_json = ?2, updated_at_ms = ?3
                 WHERE worker_id = ?1",
                params![exec.worker_id, report_str, now],
            )?;
            let next_sub_cap = if lead_step_pending {
                cur.orchestrate_sub_round_cap as i64
            } else {
                DEFAULT_ORCHESTRATE_SUB_ROUND_CAP as i64
            };
            if let Some((st, err)) = next_team_status {
                let finished = st.is_terminal().then_some(now);
                let scrubbed_err = err.map(scrub);
                let needs_resume = i64::from(st.is_active());
                tx.execute(
                    "UPDATE team_runs
                     SET status = ?2, approval_id = NULL, error = ?3, needs_resume = ?4,
                         planning_round = ?5, planning_completed = ?6,
                         orchestrate_sub_round = ?7, orchestrate_sub_round_cap = ?8,
                         lead_step_pending = ?9, lead_trigger = ?10,
                         pending_lead_tool_results_json = ?11,
                         version = version + 1, updated_at_ms = ?12,
                         finished_at_ms = COALESCE(?13, finished_at_ms)
                     WHERE team_id = ?1",
                    params![
                        exec.team_id,
                        st.as_str(),
                        scrubbed_err,
                        needs_resume,
                        planning_round as i64,
                        i64::from(planning_completed),
                        orchestrate_sub_round as i64,
                        next_sub_cap,
                        i64::from(lead_step_pending),
                        lead_trigger,
                        results_str,
                        now,
                        finished,
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs
                     SET approval_id = NULL,
                         planning_round = ?2, planning_completed = ?3,
                         orchestrate_sub_round = ?4, orchestrate_sub_round_cap = ?5,
                         lead_step_pending = ?6, lead_trigger = ?7,
                         pending_lead_tool_results_json = ?8,
                         version = version + 1, updated_at_ms = ?9
                     WHERE team_id = ?1",
                    params![
                        exec.team_id,
                        planning_round as i64,
                        i64::from(planning_completed),
                        orchestrate_sub_round as i64,
                        next_sub_cap,
                        i64::from(lead_step_pending),
                        lead_trigger,
                        results_str,
                        now,
                    ],
                )?;
            }
            Ok((load_worker_in(tx, &exec.worker_id)?, load_team_in(tx, &exec.team_id)?))
        })
    }

    // ------------------------------------------------------------------ Worker Messages

    pub fn append_worker_message(
        &self,
        worker_id: &str,
        team_id: &str,
        direction: &str,
        sender: &str,
        content: &str,
        consumed: bool,
    ) -> Result<TeamWorkerMessage, M1Error> {
        let now = now_wall_ms() as i64;
        let clean = scrub(content);
        self.write(|tx| {
            tx.execute(
                "INSERT INTO team_worker_messages
                 (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![worker_id, team_id, direction, sender, clean, i64::from(consumed), now],
            )?;
            let id = tx.last_insert_rowid();
            tx.query_row(
                "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
                 FROM team_worker_messages WHERE id = ?1",
                [id],
                map_message_row,
            )
            .map_err(M1Error::from)
        })
    }

    pub fn list_worker_messages(
        &self,
        worker_id: &str,
        after_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<TeamWorkerMessage>, M1Error> {
        let conn = self.db();
        let limit = limit.clamp(1, 500) as i64;
        let after = after_id.unwrap_or(0);
        let mut st = conn.prepare(
            "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
             FROM team_worker_messages
             WHERE worker_id = ?1 AND id > ?2
             ORDER BY id ASC LIMIT ?3",
        )?;
        let rows = st.query_map(params![worker_id, after, limit], map_message_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Peeks unconsumed per-turn worker inputs (`user_steer` + `lead_to_worker`) WITHOUT marking
    /// them consumed, returning the messages together with the max sequence ID for CAS binding (#6).
    pub fn list_pending_worker_inputs(
        &self,
        worker_id: &str,
    ) -> Result<(Vec<TeamWorkerMessage>, i64), M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
             FROM team_worker_messages
             WHERE worker_id = ?1 AND direction IN ('user_steer', 'lead_to_worker') AND consumed = 0
             ORDER BY id ASC",
        )?;
        let msgs: Vec<TeamWorkerMessage> =
            st.query_map([worker_id], map_message_row)?.collect::<Result<_, _>>()?;
        let max_id = msgs.last().map_or(0, |m| m.id);
        Ok((msgs, max_id))
    }

    /// Lists persistent `lead_brief` spawn directives attached to a worker (no 100-row cap, #6).
    pub fn list_worker_role_briefs(&self, worker_id: &str) -> Result<Vec<TeamWorkerMessage>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
             FROM team_worker_messages
             WHERE worker_id = ?1 AND direction = 'lead_brief'
             ORDER BY id ASC",
        )?;
        let msgs: Vec<TeamWorkerMessage> =
            st.query_map([worker_id], map_message_row)?.collect::<Result<_, _>>()?;
        Ok(msgs)
    }

    // ------------------------------------------------------------------ Lead Tool Call Journal

    pub fn record_tool_call(
        &self,
        team_id: &str,
        tool_name: &str,
        args: &Value,
        result: Option<&Value>,
        status: &str,
    ) -> Result<TeamToolCallRecord, M1Error> {
        self.record_tool_call_idempotent(team_id, None, None, tool_name, args, result, status)
    }

    /// Idempotently records a Lead tool call keyed by `(team_id, execution_id, call_seq)` (#5).
    #[allow(clippy::too_many_arguments)]
    pub fn record_tool_call_idempotent(
        &self,
        team_id: &str,
        execution_id: Option<&str>,
        call_seq: Option<i64>,
        tool_name: &str,
        args: &Value,
        result: Option<&Value>,
        status: &str,
    ) -> Result<TeamToolCallRecord, M1Error> {
        let now = now_wall_ms() as i64;
        let mut clean_args = args.clone();
        scrub_value(&mut clean_args, SCRUB_KEEP_KEYS);
        let args_str = serde_json::to_string(&clean_args)?;
        let res_str = result
            .map(|v| {
                let mut cloned = v.clone();
                scrub_value(&mut cloned, SCRUB_KEEP_KEYS);
                serde_json::to_string(&cloned)
            })
            .transpose()?;
        let completed = (status != "running").then_some(now);
        self.write(|tx| {
            if let (Some(eid), Some(seq)) = (execution_id, call_seq)
                && let Some(existing_id) = tx
                    .query_row(
                        "SELECT id FROM team_tool_calls
                         WHERE team_id = ?1 AND execution_id = ?2 AND call_seq = ?3",
                        params![team_id, eid, seq],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()?
            {
                return tx.query_row(
                    "SELECT id, team_id, execution_id, call_seq, tool_name, args_json, result_json,
                            status, created_at_ms, completed_at_ms
                     FROM team_tool_calls WHERE id = ?1",
                    [existing_id],
                    map_tool_call_row,
                )?;
            }
            tx.execute(
                "INSERT INTO team_tool_calls
                 (team_id, execution_id, call_seq, tool_name, args_json, result_json, status, created_at_ms, completed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![team_id, execution_id, call_seq, tool_name, args_str, res_str, status, now, completed],
            )?;
            let id = tx.last_insert_rowid();
            tx.query_row(
                "SELECT id, team_id, execution_id, call_seq, tool_name, args_json, result_json,
                        status, created_at_ms, completed_at_ms
                 FROM team_tool_calls WHERE id = ?1",
                [id],
                map_tool_call_row,
            )?
        })
    }

    pub fn find_tool_call_by_exec_seq(
        &self,
        team_id: &str,
        execution_id: &str,
        call_seq: i64,
    ) -> Result<Option<TeamToolCallRecord>, M1Error> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, team_id, execution_id, call_seq, tool_name, args_json, result_json,
                    status, created_at_ms, completed_at_ms
             FROM team_tool_calls WHERE team_id = ?1 AND execution_id = ?2 AND call_seq = ?3",
            params![team_id, execution_id, call_seq],
            map_tool_call_row,
        )
        .optional()?
        .transpose()
    }

    pub fn list_tool_calls(&self, team_id: &str) -> Result<Vec<TeamToolCallRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT id, team_id, execution_id, call_seq, tool_name, args_json, result_json,
                    status, created_at_ms, completed_at_ms
             FROM team_tool_calls WHERE team_id = ?1 ORDER BY id ASC",
        )?;
        let rows = st.query_map([team_id], map_tool_call_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ Atomic Single-Tx Lead Tool Executors (#7)

    /// Atomically executes `create_team_plan` + persists `(team_id, execution_id, call_seq)` log in ONE tx (#7).
    #[allow(clippy::too_many_arguments)]
    pub fn exec_tool_create_team_plan_tx(
        &self,
        team_id: &str,
        exec_seq: Option<(&str, i64)>,
        expected_version: u64,
        features: &[NewTeamFeatureInput],
        loop_policy: &str,
        max_rounds: u32,
    ) -> Result<(Value, bool), M1Error> {
        validate_loop_policy(loop_policy)?;
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            if let Some(cached) = check_cached_tool_call_in(tx, team_id, exec_seq)? {
                return cached.map(|v| (v, true));
            }
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, Some(expected_version), &[TeamRunStatus::Planning])?;
            tx.execute("DELETE FROM team_features WHERE team_id = ?1", [team_id])?;
            for (idx, f) in features.iter().enumerate() {
                tx.execute(
                    "INSERT INTO team_features
                     (team_id, feature_id, ord, title, description, role, status, current_round, max_rounds, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', 0, ?7, ?8)",
                    params![
                        team_id,
                        f.feature_id,
                        idx as i64,
                        scrub(f.title.trim()),
                        scrub(f.description.trim()),
                        f.role,
                        max_rounds as i64,
                        now,
                    ],
                )?;
            }
            tx.execute(
                "UPDATE team_runs SET loop_policy = ?2, version = version + 1, updated_at_ms = ?3 WHERE team_id = ?1",
                params![team_id, loop_policy, now],
            )?;
            let updated = load_team_in(tx, team_id)?;
            let args_val = serde_json::json!({
                "features": updated.features.iter().map(|f| serde_json::json!({
                    "feature_id": f.feature_id,
                    "title": f.title,
                    "role": f.role
                })).collect::<Vec<_>>(),
                "role_bindings": updated.role_bindings,
                "loop_policy": updated.loop_policy,
            });
            let res = serde_json::json!({
                "feature_count": updated.features.len(),
                "loop_policy": updated.loop_policy,
                "status": "planned",
            });
            insert_tool_call_in(tx, team_id, exec_seq, "create_team_plan", &args_val, Some(&res), "completed", now)?;
            Ok((res, false))
        })
    }

    /// Atomically executes `spawn_worker` (creating/reusing worker + binding feature slot + optional
    /// `lead_brief` message) + persists `(team_id, execution_id, call_seq)` log in ONE tx (#7).
    #[allow(clippy::too_many_arguments)]
    pub fn exec_tool_spawn_worker_tx(
        &self,
        team_id: &str,
        exec_seq: Option<(&str, i64)>,
        feature_slot: Option<(&str, FeatureWorkerSlot)>,
        input: NewTeamWorkerInput,
        brief: &str,
        args_val: &Value,
    ) -> Result<(Value, Option<TeamWorker>, Option<TeamWorkerMessage>, bool), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            if let Some(cached) = check_cached_tool_call_in(tx, team_id, exec_seq)? {
                return cached.map(|v| (v, None, None, true));
            }
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::Planning, TeamRunStatus::Running])?;
            let (worker, created) = if let Some((fid, slot)) = feature_slot {
                match slot {
                    FeatureWorkerSlot::Implementer => {
                        if input.role == "lead" || input.role == "reviewer" {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                format!("ERR_ROLE_READONLY: reserved role {:?} cannot occupy a feature implementer slot", input.role),
                            ));
                        }
                        if input.workspace_mode != WorkspaceMode::WriteSubset {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                "ERR_WORKSPACE_MODE_MISMATCH: feature implementer slot requires WriteSubset",
                            ));
                        }
                    }
                    FeatureWorkerSlot::Reviewer => {
                        if input.role != "reviewer" {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                format!("ERR_ROLE_MISMATCH: reviewer slot requires role \"reviewer\", got {:?}", input.role),
                            ));
                        }
                        if input.workspace_mode != WorkspaceMode::ReadOnlySnapshot {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                "ERR_ROLE_READONLY: reviewer slot requires ReadOnlySnapshot",
                            ));
                        }
                    }
                }
                let feat = cur.features.iter().find(|f| f.feature_id == fid).ok_or_else(|| {
                    M1Error::new(ErrorCode::NotFound, format!("feature {fid:?} not found"))
                })?;
                if slot == FeatureWorkerSlot::Implementer && feat.role != input.role {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        format!(
                            "ERR_WORKER_BINDING_MISMATCH: feature {fid:?} expects role {:?}, got {:?}",
                            feat.role, input.role
                        ),
                    ));
                }
                let existing_id = match slot {
                    FeatureWorkerSlot::Reviewer => feat.reviewer_worker_id.as_deref(),
                    FeatureWorkerSlot::Implementer => feat.implementer_worker_id.as_deref(),
                };
                if let Some(wid) = existing_id {
                    let existing = load_worker_in(tx, wid)?;
                    if !existing.superseded_by_rebind {
                        if existing.role != input.role
                            || existing.harness != input.harness
                            || existing.model != input.model
                            || existing.effort != input.effort
                            || existing.workspace_mode != input.workspace_mode
                        {
                            return Err(M1Error::new(
                                ErrorCode::PolicyDenied,
                                format!(
                                    "ERR_WORKER_BINDING_MISMATCH: existing worker {wid:?} does not match requested binding"
                                ),
                            ));
                        }
                        (existing, false)
                    } else {
                        let w = insert_worker_in(tx, &input, now)?;
                        let col = match slot {
                            FeatureWorkerSlot::Reviewer => "reviewer_worker_id",
                            FeatureWorkerSlot::Implementer => "implementer_worker_id",
                        };
                        tx.execute(
                            &format!("UPDATE team_features SET {col} = ?3, updated_at_ms = ?4 WHERE team_id = ?1 AND feature_id = ?2"),
                            params![team_id, fid, w.worker_id, now],
                        )?;
                        tx.execute(
                            "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                            params![team_id, now],
                        )?;
                        (w, true)
                    }
                } else {
                    let w = insert_worker_in(tx, &input, now)?;
                    let col = match slot {
                        FeatureWorkerSlot::Reviewer => "reviewer_worker_id",
                        FeatureWorkerSlot::Implementer => "implementer_worker_id",
                    };
                    tx.execute(
                        &format!("UPDATE team_features SET {col} = ?3, updated_at_ms = ?4 WHERE team_id = ?1 AND feature_id = ?2"),
                        params![team_id, fid, w.worker_id, now],
                    )?;
                    tx.execute(
                        "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                        params![team_id, now],
                    )?;
                    (w, true)
                }
            } else {
                let w = insert_worker_in(tx, &input, now)?;
                (w, true)
            };

            let brief_msg = if !brief.trim().is_empty() {
                let clean_brief = scrub(brief.trim());
                tx.execute(
                    "INSERT INTO team_worker_messages
                     (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                     VALUES (?1, ?2, 'lead_brief', 'lead', ?3, 0, ?4)",
                    params![worker.worker_id, team_id, clean_brief, now],
                )?;
                let id = tx.last_insert_rowid();
                Some(tx.query_row(
                    "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
                     FROM team_worker_messages WHERE id = ?1",
                    [id],
                    map_message_row,
                )?)
            } else {
                None
            };

            let res = serde_json::json!({
                "worker_id": worker.worker_id,
                "name": worker.name,
                "role": worker.role,
                "feature_id": worker.feature_id,
                "workspace_mode": worker.workspace_mode,
            });
            insert_tool_call_in(tx, team_id, exec_seq, "spawn_worker", args_val, Some(&res), "completed", now)?;
            Ok((res, created.then_some(worker), brief_msg, false))
        })
    }

    /// Atomically executes `send_to_worker` (inserting message) + persists tool call log in ONE tx (#7).
    pub fn exec_tool_send_to_worker_tx(
        &self,
        team_id: &str,
        exec_seq: Option<(&str, i64)>,
        worker_id: &str,
        message: &str,
        args_val: &Value,
    ) -> Result<(Value, Option<TeamWorkerMessage>, bool), M1Error> {
        let now = now_wall_ms() as i64;
        let clean = scrub(message.trim());
        self.write(|tx| {
            if let Some(cached) = check_cached_tool_call_in(tx, team_id, exec_seq)? {
                return cached.map(|v| (v, None, true));
            }
            let w = load_worker_in(tx, worker_id)?;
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
            tx.execute(
                "INSERT INTO team_worker_messages
                 (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
                 VALUES (?1, ?2, 'lead_to_worker', 'lead', ?3, 0, ?4)",
                params![worker_id, team_id, clean, now],
            )?;
            let id = tx.last_insert_rowid();
            let msg = tx.query_row(
                "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
                 FROM team_worker_messages WHERE id = ?1",
                [id],
                map_message_row,
            )?;
            let res = serde_json::json!({ "message_id": msg.id, "worker_id": worker_id, "delivered": true });
            insert_tool_call_in(
                tx,
                team_id,
                exec_seq,
                "send_to_worker",
                args_val,
                Some(&res),
                "completed",
                now,
            )?;
            Ok((res, Some(msg), false))
        })
    }

    /// Atomically executes `read_worker_report` + persists tool call log in ONE tx (#7).
    pub fn exec_tool_read_worker_report_tx(
        &self,
        team_id: &str,
        exec_seq: Option<(&str, i64)>,
        worker_id: &str,
    ) -> Result<(Value, bool), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            if let Some(cached) = check_cached_tool_call_in(tx, team_id, exec_seq)? {
                return cached.map(|v| (v, true));
            }
            let w = load_worker_in(tx, worker_id)?;
            if w.team_id != team_id {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("worker {worker_id:?} does not belong to team {team_id:?}"),
                ));
            }
            let res = w.report_json.unwrap_or_else(|| serde_json::json!({ "ready": false }));
            insert_tool_call_in(
                tx,
                team_id,
                exec_seq,
                "read_worker_report",
                &serde_json::json!({ "worker_id": worker_id }),
                Some(&res),
                "completed",
                now,
            )?;
            Ok((res, false))
        })
    }

    // ------------------------------------------------------------------ Owned Branch Registry (#15)

    /// Registers a team-owned branch (`refs/heads/...`) with its expected SHA, refusing to overwrite
    /// an entry owned by a different team or worker (#15).
    pub fn register_owned_branch(
        &self,
        repo_path: &str,
        branch_ref: &str,
        project_id: &str,
        team_id: &str,
        worker_id: Option<&str>,
        expected_sha: &str,
    ) -> Result<(), M1Error> {
        let now = now_wall_ms() as i64;
        let paths = self.spellings(repo_path);
        self.write(|tx| {
            let existing = owned_branch(tx, &paths, branch_ref)?;
            // An entry that is there keeps its spelling.
            let repo_path = existing.as_ref().map_or(repo_path, |e| &e.repo_path);
            if let Some(OwnedBranchRecord { project_id: epid, team_id: etid, worker_id: ewid, .. }) = &existing
                && (epid != project_id || etid != team_id || ewid.as_deref() != worker_id)
            {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {branch_ref:?} is already owned by team {etid:?} worker {ewid:?}"
                    ),
                ));
            }
            tx.execute(
                "INSERT INTO team_owned_branches
                 (repo_path, branch_ref, project_id, team_id, worker_id, expected_sha, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(repo_path, branch_ref) DO UPDATE SET expected_sha = excluded.expected_sha",
                params![repo_path, branch_ref, project_id, team_id, worker_id, expected_sha, now],
            )?;
            Ok(())
        })
    }

    fn spellings(&self, path: &str) -> [String; 2] {
        let spellings = *self.spellings.lock().unwrap_or_else(|e| e.into_inner());
        spellings(Path::new(path))
    }

    /// Test-only: on other systems than Windows a directory has no second spelling.
    pub fn set_spellings_for_test(&self, spellings: fn(&Path) -> [String; 2]) {
        *self.spellings.lock().unwrap_or_else(|e| e.into_inner()) = spellings;
    }

    /// Fails if the branch is not one of this team.
    pub fn update_owned_branch_sha(
        &self,
        repo_path: &str,
        branch_ref: &str,
        team_id: &str,
        new_sha: &str,
    ) -> Result<(), M1Error> {
        let paths = self.spellings(repo_path);
        self.write(|tx| {
            let owned = owned_branch(tx, &paths, branch_ref)?.filter(|o| o.team_id == team_id);
            let Some(OwnedBranchRecord { repo_path, .. }) = owned else {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_BRANCH_OWNERSHIP_CONFLICT: branch {branch_ref:?} is not one of team {team_id:?}"
                    ),
                ));
            };
            tx.execute(
                "UPDATE team_owned_branches SET expected_sha = ?4
                 WHERE repo_path = ?1 AND branch_ref = ?2 AND team_id = ?3",
                params![repo_path, branch_ref, team_id, new_sha],
            )?;
            Ok(())
        })
    }

    pub fn get_owned_branch(
        &self,
        repo_path: &str,
        branch_ref: &str,
    ) -> Result<Option<OwnedBranchRecord>, M1Error> {
        owned_branch(&self.db(), &self.spellings(repo_path), branch_ref)
    }

    /// Lists distinct `(project_id, team_id)` pairs that still hold rows in `team_owned_branches`
    /// so startup recovery can reclaim cleaned branches of terminal teams (Round-8 #7).
    pub fn list_owned_branch_teams(&self) -> Result<Vec<(String, String)>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare("SELECT DISTINCT project_id, team_id FROM team_owned_branches")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(M1Error::from)
    }

    pub fn list_owned_branches_for_team(&self, team_id: &str) -> Result<Vec<OwnedBranchRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT repo_path, branch_ref, project_id, team_id, worker_id, expected_sha, created_at_ms
             FROM team_owned_branches WHERE team_id = ?1
             ORDER BY created_at_ms ASC",
        )?;
        let rows = st.query_map([team_id], |r| {
            Ok(OwnedBranchRecord {
                repo_path: r.get(0)?,
                branch_ref: r.get(1)?,
                project_id: r.get(2)?,
                team_id: r.get(3)?,
                worker_id: r.get(4)?,
                expected_sha: r.get(5)?,
                created_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(M1Error::from)
    }

    pub fn delete_owned_branch(
        &self,
        repo_path: &str,
        branch_ref: &str,
        team_id: &str,
    ) -> Result<bool, M1Error> {
        let paths = self.spellings(repo_path);
        self.write(|tx| {
            let Some(OwnedBranchRecord { repo_path, .. }) = owned_branch(tx, &paths, branch_ref)? else {
                return Ok(false);
            };
            let n = tx.execute(
                "DELETE FROM team_owned_branches
                 WHERE repo_path = ?1 AND branch_ref = ?2 AND team_id = ?3",
                params![repo_path, branch_ref, team_id],
            )?;
            Ok(n > 0)
        })
    }

    #[cfg(test)]
    pub fn delete_team(&self, team_id: &str) -> Result<bool, M1Error> {
        self.write(|tx| {
            mark_id_used(tx, "team", team_id)?;
            let n = tx.execute("DELETE FROM team_runs WHERE team_id = ?1", [team_id])?;
            Ok(n > 0)
        })
    }
}

pub type PolicyFreezeOutcome = (TeamRun, Vec<String>, Vec<String>);

pub struct SteerTxOutcome {
    pub message: TeamWorkerMessage,
    pub worker: TeamWorker,
    pub team: TeamRun,
    pub reapproval_triggered: bool,
    pub reschedule_needed: bool,
    pub graphs_to_stop: Vec<String>,
    pub approvals_to_drop: Vec<String>,
}

pub struct FeatureAdvance<'a> {
    pub feature_id: &'a str,
    pub status: TeamFeatureStatus,
    pub current_round: Option<u32>,
    pub base_sha: Option<&'a str>,
    pub commit_sha: Option<&'a str>,
    pub diff_ref: Option<&'a str>,
    pub diff_stat: Option<&'a str>,
    pub test_log: Option<&'a str>,
    pub latest_review: Option<&'a ReviewReport>,
    pub error: Option<&'a str>,
}

/// What there is of a review of a feature: see [`TeamStore::claim_review`].
#[derive(Debug)]
pub enum ReviewClaim {
    /// Nothing, so it may be given to a reviewer.
    New,
    /// One that has not been claimed: it waits for its approval or was not finished being given out.
    Open(Box<TeamExecutionRecord>),
    /// One that has been claimed, with its reviewer. Its graph may have been started, so it is to be
    /// settled whatever the implementer does by now.
    Claimed(Box<TeamWorker>, Box<TeamExecutionRecord>),
    /// Something that does not belong together. The team, which is frozen now, waits for the user.
    Conflict(Box<TeamRun>),
}

/// That something belongs to another feature, worker or team than it is used for.
fn ownership_mismatch(why: &str) -> M1Error {
    M1Error::new(ErrorCode::VersionConflict, format!("ERR_EXECUTION_OWNERSHIP_MISMATCH: {why}"))
}

/// Whatever may be a review of a feature and is not settled, also if the user has to look at it.
fn unsettled_reviews(
    tx: &Transaction<'_>,
    team: &TeamRun,
    feature: &TeamFeature,
    reviewer: Option<&TeamWorker>,
) -> Result<Vec<TeamExecutionRecord>, M1Error> {
    let mut st = tx.prepare(
        "SELECT execution_id FROM team_executions
         WHERE (worker_id = ?3 OR graph_id = ?4 OR execution_id = ?5
                OR (team_id = ?1 AND feature_id = ?2 AND (status != 'reconciling' OR phase = 'review')))
           AND status IN ('intent', 'pending_approval', 'starting', 'running', 'reconciling')
         ORDER BY created_at_ms ASC, execution_id ASC",
    )?;
    let of = params![
        team.team_id,
        feature.feature_id,
        reviewer.map(|w| w.worker_id.as_str()),
        reviewer.and_then(|w| w.active_graph_id.as_deref()),
        feature.active_execution_id,
    ];
    let ids: Vec<String> = st.query_map(of, |r| r.get(0))?.collect::<Result<_, _>>()?;
    ids.iter().map(|id| load_execution_in(tx, id)).collect()
}

/// What still points to a review of a feature of which no execution is known, if so.
fn dangling_review(feature: &TeamFeature, reviewer: Option<&TeamWorker>) -> Option<String> {
    let graph = reviewer.and_then(|w| w.active_graph_id.as_deref());
    let exec = feature.active_execution_id.as_deref();
    (graph.is_some() || exec.is_some())
        .then(|| format!("execution {exec:?} with graph {graph:?} is not known"))
}

/// Why `exec` is not the review of a feature by `reviewer`, if so.
fn review_mismatch(
    conn: &Connection,
    team: &TeamRun,
    feature_id: &str,
    exec: &TeamExecutionRecord,
    reviewer: &TeamWorker,
) -> Result<Option<String>, M1Error> {
    let feature = team.features.iter().find(|f| f.feature_id == feature_id);
    let Some(feature) = feature else { return Ok(Some("there is no such feature".into())) };
    let owner: Option<String> = conn
        .query_row("SELECT team_id FROM team_graphs WHERE graph_id = ?1", [&exec.graph_id], |r| r.get(0))
        .optional()?;
    let (id, is) = (Some(feature_id), |x: &Option<String>, y: &str| x.as_deref() == Some(y));
    let wrong = [
        (exec.team_id != team.team_id, "the team of the execution"),
        (exec.feature_id.as_deref() != id, "the feature of the execution"),
        (exec.phase != "review", "the phase of the execution"),
        (exec.status == "reconciling", "the status of the execution"),
        (exec.worker_id != reviewer.worker_id, "the worker of the execution"),
        (!is(&feature.reviewer_worker_id, &reviewer.worker_id), "the reviewer of the feature"),
        (!is(&feature.active_execution_id, &exec.execution_id), "the execution of the feature"),
        (feature.status != TeamFeatureStatus::Reviewing, "the status of the feature"),
        (reviewer.role != "reviewer", "the role of the reviewer"),
        (reviewer.team_id != team.team_id, "the team of the reviewer"),
        (reviewer.feature_id.as_deref() != id, "the feature of the reviewer"),
        (!is(&reviewer.active_graph_id, &exec.graph_id), "the graph of the reviewer"),
        (!is(&owner, &team.team_id), "the team of the graph"),
    ];
    Ok(wrong.iter().find(|(wrong, _)| *wrong).map(|(_, what)| format!("{what} is another one")))
}

/// Whether all of what belongs to a review has to agree with `exec`. Who has not been stopped then has
/// no other graph because of that, but because something is wrong.
fn is_review(exec: &TeamExecutionRecord, worker: &TeamWorker) -> bool {
    exec.phase == "review" || worker.role == "reviewer"
}

/// The execution that is to be settled. That it is gone, or a review that waits for the user, says
/// that something is wrong, unless its worker has been stopped.
fn load_unsettled_in(tx: &Transaction<'_>, execution_id: &str) -> Result<TeamExecutionRecord, M1Error> {
    match load_execution_in(tx, execution_id) {
        Err(e) if e.code() == ErrorCode::NotFound => {
            Err(ownership_mismatch(&format!("execution {execution_id:?} is not known any more")))
        }
        Ok(e) if e.status == "reconciling" && e.phase == "review" => {
            Err(ownership_mismatch(&format!("review {execution_id:?} waits for the user")))
        }
        res => res,
    }
}

/// That what `worker` has done in `exec` may be settled, and written to the feature `target`.
fn require_owned(
    tx: &Transaction<'_>,
    team: &TeamRun,
    exec: &TeamExecutionRecord,
    worker: &TeamWorker,
    target: Option<&str>,
) -> Result<(), M1Error> {
    let id = &exec.execution_id;
    let is_review = is_review(exec, worker);
    let Some(feature_id) = exec.feature_id.as_deref() else {
        if target.is_none() && !is_review {
            return Ok(());
        }
        return Err(ownership_mismatch(&format!("execution {id:?} is of no feature, not of {target:?}")));
    };
    if target.is_some_and(|t| t != feature_id) {
        return Err(ownership_mismatch(&format!("execution {id:?} is of {feature_id:?}, not of {target:?}")));
    }
    let Some(feature) = team.features.iter().find(|f| f.feature_id == feature_id) else {
        return Err(ownership_mismatch(&format!("execution {id:?} is of {feature_id:?}, which is unknown")));
    };
    let is_active = feature.active_execution_id.as_deref() == Some(id);
    if feature.status == TeamFeatureStatus::Cancelled || (!is_active && !is_review) {
        return Err(M1Error::new(
            ErrorCode::VersionConflict,
            format!(
                "ERR_EXECUTION_STALE: feature {feature_id:?} is {:?} (active_exec={:?}), refusing late settlement of {id:?}",
                feature.status, feature.active_execution_id
            ),
        ));
    }
    if is_review && let Some(why) = review_mismatch(tx, team, feature_id, exec, worker)? {
        return Err(ownership_mismatch(&format!("review {id:?} of {feature_id:?}: {why}")));
    }
    Ok(())
}

/// Leaves `open` executions of a team, their workers, a feature and its worker as they are for the
/// user to look at: nothing of it is dispatched or settled any more.
fn freeze_executions_in(
    tx: &Transaction<'_>,
    team_id: &str,
    (feature_id, worker_id): (Option<&str>, Option<&str>),
    open: &[&TeamExecutionRecord],
    why: &str,
) -> Result<(), M1Error> {
    let (now, why) = (now_wall_ms() as i64, scrub(why));
    // Also a worker with a graph of which no execution is known: that is still to be stopped.
    tx.execute(
        "UPDATE team_workers SET status = 'stopping', updated_at_ms = ?3
         WHERE worker_id = ?1 AND team_id = ?2 AND active_graph_id IS NOT NULL
           AND status NOT IN ('discarded','cancelled','completed','failed')",
        params![worker_id, team_id, now],
    )?;
    for exec in open {
        tx.execute(
            "UPDATE team_executions SET status = 'reconciling', updated_at_ms = ?2 WHERE execution_id = ?1",
            params![exec.execution_id, now],
        )?;
        tx.execute(
            "UPDATE team_workers SET
               active_graph_id = COALESCE(active_graph_id, ?3),
               status = CASE WHEN status IN ('discarded','cancelled','completed','failed') THEN status ELSE 'stopping' END,
               updated_at_ms = ?2
             WHERE worker_id = ?1 AND team_id = ?4",
            params![exec.worker_id, now, exec.graph_id, team_id],
        )?;
    }
    tx.execute(
        "UPDATE team_features SET status = 'awaiting_user',
           active_execution_id = COALESCE(active_execution_id, ?5), error = ?3, updated_at_ms = ?4
         WHERE team_id = ?1 AND feature_id = ?2 AND status != 'cancelled'",
        params![team_id, feature_id, why, now, open.first().map(|e| e.execution_id.as_str())],
    )?;
    tx.execute(
        "UPDATE team_runs SET status = 'awaiting_user', approval_id = NULL, error = ?2,
           needs_resume = 0, version = version + 1, updated_at_ms = ?3 WHERE team_id = ?1",
        params![team_id, why, now],
    )?;
    Ok(())
}

fn superseded(why: String) -> M1Error {
    M1Error::new(ErrorCode::VersionConflict, format!("ERR_DISPATCH_SUPERSEDED: {why}"))
}

/// That a feature waits for a review of what its implementer has done, who has not been stopped: not
/// since it was `seen`, if given, and its worktree is the same. One that was only replaced because
/// its role is bound to another model has still done it.
fn require_reviewable(
    tx: &Transaction<'_>,
    team: &TeamRun,
    feature_id: &str,
    seen: Option<&TeamWorker>,
) -> Result<(), M1Error> {
    let feature = team.features.iter().find(|f| f.feature_id == feature_id);
    let Some(feature) = feature.filter(|f| f.status == TeamFeatureStatus::Reviewing) else {
        return Err(superseded(format!("feature {feature_id:?} is {:?}", feature.map(|f| f.status))));
    };
    let Some(id) = feature.implementer_worker_id.as_deref() else {
        return Err(M1Error::new(
            ErrorCode::Internal,
            format!("feature {feature_id:?} in reviewing state has no implementer worker"),
        ));
    };
    let now = load_worker_in(tx, id)?;
    let is_same = seen.is_none_or(|s| {
        s.worker_id == id && s.stop_gen == now.stop_gen && s.worktree_path == now.worktree_path
    });
    // It keeps the mark of a replaced one also while it is discarded and after that.
    let is_replaced = now.status == TeamWorkerStatus::Cancelled && now.superseded_by_rebind;
    if is_same && (now.is_dispatchable() || is_replaced) {
        return Ok(());
    }
    Err(superseded(format!("implementer {id:?} is {:?}@gen={}", now.status, now.stop_gen)))
}

/// That a worker may be given something to do and has not been stopped since `stop_gen`.
fn require_dispatchable(worker: &TeamWorker, stop_gen: u64) -> Result<(), M1Error> {
    if worker.is_dispatchable() && worker.stop_gen == stop_gen {
        return Ok(());
    }
    Err(M1Error::new(
        ErrorCode::VersionConflict,
        format!(
            "ERR_DISPATCH_SUPERSEDED: worker {:?} is {:?}@gen={} and cannot start a new execution of gen={stop_gen}",
            worker.worker_id, worker.status, worker.stop_gen
        ),
    ))
}

fn require_cas_and_non_terminal(
    cur: &TeamRun,
    expected_version: Option<u64>,
    allowed_from: &[TeamRunStatus],
) -> Result<(), M1Error> {
    if cur.status.is_terminal() {
        return Err(M1Error::new(
            ErrorCode::VersionConflict,
            format!(
                "ERR_TEAM_TERMINAL: team {:?} is already in terminal status {:?}",
                cur.team_id, cur.status
            ),
        ));
    }
    if cur.status == TeamRunStatus::Stopping && !allowed_from.contains(&TeamRunStatus::Stopping) {
        return Err(M1Error::new(
            ErrorCode::VersionConflict,
            format!(
                "ERR_TEAM_STOPPING: team {:?} is in team-wide stopping state; refusing concurrent mutation/dispatch",
                cur.team_id
            ),
        ));
    }
    if let Some(ev) = expected_version
        && cur.version != ev
    {
        return Err(M1Error::new(
            ErrorCode::VersionConflict,
            format!(
                "ERR_TEAM_VERSION_CONFLICT: team {:?} version is {}, expected {ev}",
                cur.team_id, cur.version
            ),
        ));
    }
    if !allowed_from.is_empty() && !allowed_from.contains(&cur.status) {
        return Err(M1Error::new(
            ErrorCode::VersionConflict,
            format!(
                "ERR_TEAM_STATE_CONFLICT: team {:?} is in status {:?}, expected one of {allowed_from:?}",
                cur.team_id, cur.status
            ),
        ));
    }
    Ok(())
}

fn insert_worker_in(
    tx: &Transaction<'_>,
    input: &NewTeamWorkerInput,
    now: i64,
) -> Result<TeamWorker, M1Error> {
    let worker_id = next_unique_id(tx, "worker", "wrk")?;
    tx.execute(
        "INSERT INTO team_workers
         (worker_id, team_id, feature_id, name, role, harness, model, effort,
          workspace_mode, worktree_path, branch_name, status, current_round,
          created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13, ?13)",
        params![
            worker_id,
            input.team_id,
            input.feature_id,
            scrub(input.name.trim()),
            input.role,
            input.harness,
            input.model,
            input.effort,
            input.workspace_mode.as_str(),
            input.worktree_path,
            input.branch_name,
            input.status.as_str(),
            now,
        ],
    )?;
    // #5 & #6: Atomically deliver ONLY user-approved migrated pending inputs whose authorized
    // target runtime `(target_harness, target_model, target_effort)` strictly matches THIS worker!
    let migrated: Vec<(i64, String, String, String)> = {
        let mut st = tx.prepare(
            "SELECT id, direction, sender, content FROM team_role_pending_inputs
             WHERE team_id = ?1 AND role = ?2
               AND ((?3 IS NULL AND feature_id IS NULL) OR feature_id = ?3)
               AND target_harness = ?4 AND target_model = ?5 AND (target_effort IS ?6)
             ORDER BY id ASC",
        )?;
        let rows = st.query_map(
            params![input.team_id, input.role, input.feature_id, input.harness, input.model, input.effort],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        rows.collect::<Result<_, _>>()?
    };
    for (pid, direction, sender, content) in migrated {
        tx.execute(
            "INSERT INTO team_worker_messages
             (worker_id, team_id, direction, sender, content, consumed, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![worker_id, input.team_id, direction, sender, content, now],
        )?;
        tx.execute("DELETE FROM team_role_pending_inputs WHERE id = ?1", [pid])?;
    }
    load_worker_in(tx, &worker_id)
}

fn id_used(tx: &Transaction<'_>, kind: &str, id: &str) -> Result<bool, M1Error> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM team_used_ids WHERE kind = ?1 AND id = ?2)",
        params![kind, id],
        |r| r.get(0),
    )?;
    Ok(exists)
}

fn mark_id_used(tx: &Transaction<'_>, kind: &str, id: &str) -> Result<(), M1Error> {
    tx.execute("INSERT OR IGNORE INTO team_used_ids (kind, id) VALUES (?1, ?2)", params![kind, id])?;
    Ok(())
}

fn next_unique_id(tx: &Transaction<'_>, kind: &str, prefix: &str) -> Result<String, M1Error> {
    for _ in 0..64 {
        let bytes = wovra_net::pki::random_bytes(8)
            .map_err(|e| M1Error::new(ErrorCode::Internal, format!("cannot generate {kind} id: {e}")))?;
        let id = format!("{prefix}-{}", wovra_protocol::hex(&bytes));
        if !id_used(tx, kind, &id)? {
            mark_id_used(tx, kind, &id)?;
            return Ok(id);
        }
    }
    Err(M1Error::new(ErrorCode::Internal, format!("could not allocate unique {kind} id")))
}

fn next_unique_id_128(tx: &Transaction<'_>, kind: &str, prefix: &str) -> Result<String, M1Error> {
    for _ in 0..64 {
        let bytes = wovra_net::pki::random_bytes(16)
            .map_err(|e| M1Error::new(ErrorCode::Internal, format!("cannot generate {kind} id: {e}")))?;
        let id = format!("{prefix}-{}", wovra_protocol::hex(&bytes));
        if !id_used(tx, kind, &id)? {
            mark_id_used(tx, kind, &id)?;
            return Ok(id);
        }
    }
    Err(M1Error::new(ErrorCode::Internal, format!("could not allocate unique {kind} id")))
}

fn load_publish_auth_in(
    conn: &Connection,
    team_id: &str,
    send_gen: u64,
) -> Result<Option<PublishAuthorizationRecord>, M1Error> {
    conn.query_row(
        "SELECT publish_auth_id, team_id, send_gen, publisher_id, project_id, repo_path,
                target_branch, target_ref, publish_ref, expected_target_sha, candidate_sha,
                test_digest, diff_object_sha256, verification_trust, policy_version,
                binding_digest, expires_at_ms, consumed_at_ms, state, finalized_at_ms
         FROM team_publish_authorizations
         WHERE team_id = ?1 AND send_gen = ?2",
        params![team_id, send_gen as i64],
        |r| {
            Ok(PublishAuthorizationRecord {
                publish_auth_id: r.get(0)?,
                team_id: r.get(1)?,
                send_gen: r.get::<_, i64>(2)?.max(0) as u64,
                publisher_id: r.get(3)?,
                project_id: r.get(4)?,
                repo_path: r.get(5)?,
                target_branch: r.get(6)?,
                target_ref: r.get(7)?,
                publish_ref: r.get(8)?,
                expected_target_sha: r.get(9)?,
                candidate_sha: r.get(10)?,
                test_digest: r.get(11)?,
                diff_object_sha256: r.get(12)?,
                verification_trust: r.get(13)?,
                policy_version: r.get::<_, i64>(14)?.max(0) as u64,
                binding_digest: r.get(15)?,
                expires_at_ms: r.get::<_, i64>(16)?.max(0) as u64,
                consumed_at_ms: r.get::<_, i64>(17)?.max(0) as u64,
                state: r.get(18)?,
                finalized_at_ms: r.get::<_, Option<i64>>(19)?.map(|v| v.max(0) as u64),
            })
        },
    )
    .optional()
    .map_err(M1Error::from)
}

fn collect_team_open_handles(
    tx: &Transaction<'_>,
    cur: &TeamRun,
) -> Result<(Vec<String>, Vec<String>), M1Error> {
    let mut graphs = Vec::new();
    let mut approvals = Vec::new();
    let mut add = |g: Option<String>, a: Option<String>| {
        if let Some(gid) = g
            && !gid.is_empty()
            && !graphs.iter().any(|x| x == &gid)
        {
            graphs.push(gid);
        }
        if let Some(aid) = a
            && !aid.is_empty()
            && !approvals.iter().any(|x| x == &aid)
        {
            approvals.push(aid);
        }
    };
    add(None, cur.approval_id.clone());
    {
        let mut st = tx.prepare(
            "SELECT graph_id, approval_id FROM team_executions
             WHERE team_id = ?1 AND status IN ('intent', 'pending_approval', 'starting', 'running', 'reconciling')",
        )?;
        let rows: Vec<(String, Option<String>)> =
            st.query_map([&cur.team_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        for (g, a) in rows {
            add(Some(g), a);
        }
    }
    {
        let mut st =
            tx.prepare("SELECT active_graph_id, active_approval_id FROM team_workers WHERE team_id = ?1")?;
        let rows: Vec<(Option<String>, Option<String>)> =
            st.query_map([&cur.team_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        for (g, a) in rows {
            add(g, a);
        }
    }
    Ok((graphs, approvals))
}

fn check_cached_tool_call_in(
    tx: &Transaction<'_>,
    team_id: &str,
    exec_seq: Option<(&str, i64)>,
) -> Result<Option<Result<Value, M1Error>>, M1Error> {
    let Some((eid, seq)) = exec_seq else {
        return Ok(None);
    };
    let row = tx
        .query_row(
            "SELECT id, team_id, execution_id, call_seq, tool_name, args_json, result_json,
                    status, created_at_ms, completed_at_ms
             FROM team_tool_calls WHERE team_id = ?1 AND execution_id = ?2 AND call_seq = ?3",
            params![team_id, eid, seq],
            map_tool_call_row,
        )
        .optional()?
        .transpose()?;
    let Some(prev) = row else {
        return Ok(None);
    };
    if prev.status == "completed" {
        Ok(Some(Ok(prev.result_json.unwrap_or_else(|| serde_json::json!({ "idempotent": true })))))
    } else {
        let msg = prev
            .result_json
            .as_ref()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()))
            .unwrap_or("previous tool call failed");
        Ok(Some(Err(M1Error::new(ErrorCode::InvalidArgument, msg))))
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_tool_call_in(
    tx: &Transaction<'_>,
    team_id: &str,
    exec_seq: Option<(&str, i64)>,
    tool_name: &str,
    args: &Value,
    result: Option<&Value>,
    status: &str,
    now: i64,
) -> Result<(), M1Error> {
    let mut clean_args = args.clone();
    scrub_value(&mut clean_args, SCRUB_KEEP_KEYS);
    let args_str = serde_json::to_string(&clean_args)?;
    let res_str = result
        .map(|v| {
            let mut cloned = v.clone();
            scrub_value(&mut cloned, SCRUB_KEEP_KEYS);
            serde_json::to_string(&cloned)
        })
        .transpose()?;
    let completed = (status != "running").then_some(now);
    let (eid, seq) = match exec_seq {
        Some((e, s)) => (Some(e), Some(s)),
        None => (None, None),
    };
    tx.execute(
        "INSERT INTO team_tool_calls
         (team_id, execution_id, call_seq, tool_name, args_json, result_json, status, created_at_ms, completed_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![team_id, eid, seq, tool_name, args_str, res_str, status, now, completed],
    )?;
    Ok(())
}

fn load_team_in(conn: &Connection, team_id: &str) -> Result<TeamRun, M1Error> {
    let mut team = conn
        .query_row(
            "SELECT team_id, project_id, policy_version, session_id, goal, template_id,
                    loop_policy, combo_test_cmd, selected_feature_id,
                    role_bindings_json, required_roles_json, unresolved_roles_json,
                    max_review_rounds, budget_cap_usd, target_branch,
                    status, missing_providers_json, integration_proposal_json, pending_merge_json,
                    publish_receipt_json, legacy_merge_evidence_json, publish_send_gen,
                    planning_round, planning_completed, orchestrate_sub_round, orchestrate_sub_round_cap,
                    lead_step_pending, lead_trigger, pending_lead_tool_results_json,
                    approval_id, needs_resume, error, version, created_at_ms, updated_at_ms, finished_at_ms
             FROM team_runs WHERE team_id = ?1",
            [team_id],
            map_team_row,
        )
        .optional()?
        .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("team {team_id:?} not found")))??;

    let mut st = conn.prepare(
        "SELECT feature_id, ord, title, description, role, status, current_round, max_rounds,
                implementer_worker_id, reviewer_worker_id, active_execution_id, base_sha, commit_sha,
                diff_ref, diff_stat, test_log, latest_review_json, error, updated_at_ms
         FROM team_features WHERE team_id = ?1 ORDER BY ord ASC",
    )?;
    let rows = st.query_map([team_id], map_feature_row)?;
    let mut features = Vec::new();
    for row in rows {
        features.push(row??);
    }
    team.features = features;
    Ok(team)
}

fn load_worker_in(conn: &Connection, worker_id: &str) -> Result<TeamWorker, M1Error> {
    conn.query_row(
        "SELECT worker_id, team_id, feature_id, name, role, harness, model, effort,
                workspace_mode, worktree_path, branch_name, worktree_repo_path,
                worktree_base_sha, worktree_expected_head, status, current_round,
                active_graph_id, active_approval_id, superseded_by_rebind, stop_gen,
                report_json, created_at_ms, updated_at_ms
         FROM team_workers WHERE worker_id = ?1",
        [worker_id],
        map_worker_row,
    )
    .optional()?
    .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("worker {worker_id:?} not found")))?
}

fn load_execution_in(conn: &Connection, execution_id: &str) -> Result<TeamExecutionRecord, M1Error> {
    conn.query_row(
        "SELECT execution_id, team_id, worker_id, feature_id, phase, round, graph_id, approval_id,
                prompt_digest, steer_ids_json, status, result_commit_sha, result_tree_sha,
                result_json, created_at_ms, updated_at_ms
         FROM team_executions WHERE execution_id = ?1",
        [execution_id],
        map_execution_row,
    )
    .optional()?
    .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("execution {execution_id:?} not found")))?
}

fn map_team_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<TeamRun, M1Error>> {
    let bindings_raw: String = r.get(9)?;
    let required_raw: String = r.get(10)?;
    let unresolved_raw: String = r.get(11)?;
    let missing_raw: String = r.get(16)?;
    let proposal_raw: Option<String> = r.get(17)?;
    let merge_raw: Option<String> = r.get(18)?;
    let receipt_raw: Option<String> = r.get(19)?;
    let legacy_merge_raw: Option<String> = r.get(20)?;
    let pending_tool_results_raw: String = r.get(28)?;
    let role_bindings: BTreeMap<String, RoleRuntimeBinding> = match serde_json::from_str(&bindings_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    let required_roles: Vec<String> = match serde_json::from_str(&required_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    let unresolved_roles: Vec<UnresolvedRoleSlot> = match serde_json::from_str(&unresolved_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    let missing_providers: Vec<MissingProviderDetail> = match serde_json::from_str(&missing_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    let integration_proposal: Option<IntegrationProposal> =
        match proposal_raw.as_deref().map(serde_json::from_str).transpose() {
            Ok(v) => v,
            Err(e) => return Ok(Err(M1Error::from(e))),
        };
    let pending_merge: Option<PendingTeamMerge> =
        match merge_raw.as_deref().map(serde_json::from_str).transpose() {
            Ok(v) => v,
            Err(e) => return Ok(Err(M1Error::from(e))),
        };
    let publish_receipt: Option<PublishReceipt> =
        match receipt_raw.as_deref().map(serde_json::from_str).transpose() {
            Ok(v) => v,
            Err(e) => return Ok(Err(M1Error::from(e))),
        };
    let legacy_merge_evidence: Option<Value> =
        match legacy_merge_raw.as_deref().map(serde_json::from_str).transpose() {
            Ok(v) => v,
            Err(e) => return Ok(Err(M1Error::from(e))),
        };
    let pending_lead_tool_results: Vec<Value> = match serde_json::from_str(&pending_tool_results_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    // #15: Display copy of `combo_test_cmd` is ALWAYS scrubbed on read (use `raw_combo_test_cmd` for sandbox execution).
    let combo_test_cmd_display: Option<String> = r.get::<_, Option<String>>(7)?.map(|s| scrub(&s));
    let integration_proposal = integration_proposal.map(|mut p| {
        p.combo_test_cmd = p.combo_test_cmd.as_deref().map(scrub);
        p
    });
    Ok(Ok(TeamRun {
        team_id: r.get(0)?,
        project_id: r.get(1)?,
        policy_version: r.get::<_, i64>(2)?.max(0) as u64,
        session_id: r.get(3)?,
        goal: r.get(4)?,
        template_id: r.get(5)?,
        loop_policy: r.get(6)?,
        combo_test_cmd: combo_test_cmd_display,
        selected_feature_id: r.get(8)?,
        role_bindings,
        required_roles,
        unresolved_roles,
        features: Vec::new(),
        max_review_rounds: r.get::<_, i64>(12)?.max(1) as u32,
        budget_cap_usd: r.get(13)?,
        target_branch: r.get(14)?,
        status: TeamRunStatus::parse(&r.get::<_, String>(15)?),
        missing_providers,
        integration_proposal,
        pending_merge,
        publish_receipt,
        legacy_merge_evidence,
        publish_send_gen: r.get::<_, i64>(21)?.max(0) as u64,
        planning_round: r.get::<_, i64>(22)?.max(0) as u32,
        planning_completed: r.get::<_, i64>(23)? != 0,
        orchestrate_sub_round: r.get::<_, i64>(24)?.max(0) as u32,
        orchestrate_sub_round_cap: r.get::<_, i64>(25)?.max(1) as u32,
        lead_step_pending: r.get::<_, i64>(26)? != 0,
        lead_trigger: r.get(27)?,
        pending_lead_tool_results,
        approval_id: r.get(29)?,
        needs_resume: r.get::<_, i64>(30)? != 0,
        error: r.get(31)?,
        version: r.get::<_, i64>(32)?.max(0) as u64,
        created_at_ms: r.get::<_, i64>(33)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(34)?.max(0) as u64,
        finished_at_ms: r.get::<_, Option<i64>>(35)?.map(|v| v.max(0) as u64),
        list_summary_truncated: false,
    }))
}

fn map_feature_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<TeamFeature, M1Error>> {
    let review_raw: Option<String> = r.get(16)?;
    let latest_review: Option<ReviewReport> =
        match review_raw.as_deref().map(serde_json::from_str).transpose() {
            Ok(v) => v,
            Err(e) => return Ok(Err(M1Error::from(e))),
        };
    Ok(Ok(TeamFeature {
        feature_id: r.get(0)?,
        ord: r.get::<_, i64>(1)?.max(0) as u32,
        title: r.get(2)?,
        description: r.get(3)?,
        role: r.get(4)?,
        status: TeamFeatureStatus::parse(&r.get::<_, String>(5)?),
        current_round: r.get::<_, i64>(6)?.max(0) as u32,
        max_rounds: r.get::<_, i64>(7)?.max(1) as u32,
        implementer_worker_id: r.get(8)?,
        reviewer_worker_id: r.get(9)?,
        active_execution_id: r.get(10)?,
        base_sha: r.get(11)?,
        commit_sha: r.get(12)?,
        diff_ref: r.get(13)?,
        diff_stat: r.get(14)?,
        test_log: r.get(15)?,
        latest_review,
        error: r.get(17)?,
        updated_at_ms: r.get::<_, i64>(18)?.max(0) as u64,
    }))
}

fn map_worker_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<TeamWorker, M1Error>> {
    let report_raw: Option<String> = r.get(20)?;
    let report_json: Option<Value> = match report_raw.as_deref().map(serde_json::from_str).transpose() {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    Ok(Ok(TeamWorker {
        worker_id: r.get(0)?,
        team_id: r.get(1)?,
        feature_id: r.get(2)?,
        name: r.get(3)?,
        role: r.get(4)?,
        harness: r.get(5)?,
        model: r.get(6)?,
        effort: r.get(7)?,
        workspace_mode: WorkspaceMode::parse(&r.get::<_, String>(8)?),
        worktree_path: r.get(9)?,
        branch_name: r.get(10)?,
        worktree_repo_path: r.get(11)?,
        worktree_base_sha: r.get(12)?,
        worktree_expected_head: r.get(13)?,
        status: TeamWorkerStatus::parse(&r.get::<_, String>(14)?),
        current_round: r.get::<_, i64>(15)?.max(0) as u32,
        active_graph_id: r.get(16)?,
        active_approval_id: r.get(17)?,
        superseded_by_rebind: r.get::<_, i64>(18)? != 0,
        stop_gen: r.get::<_, i64>(19)?.max(0) as u64,
        report_json,
        created_at_ms: r.get::<_, i64>(21)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(22)?.max(0) as u64,
    }))
}

fn map_execution_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<TeamExecutionRecord, M1Error>> {
    let steer_raw: String = r.get(9)?;
    let res_raw: Option<String> = r.get(13)?;
    let steer_ids: Vec<i64> = match serde_json::from_str(&steer_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    let result_json: Option<Value> = match res_raw.as_deref().map(serde_json::from_str).transpose() {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    Ok(Ok(TeamExecutionRecord {
        execution_id: r.get(0)?,
        team_id: r.get(1)?,
        worker_id: r.get(2)?,
        feature_id: r.get(3)?,
        phase: r.get(4)?,
        round: r.get::<_, i64>(5)?.max(0) as u32,
        graph_id: r.get(6)?,
        approval_id: r.get(7)?,
        prompt_digest: r.get(8)?,
        steer_ids,
        status: r.get(10)?,
        result_commit_sha: r.get(11)?,
        result_tree_sha: r.get(12)?,
        result_json,
        created_at_ms: r.get::<_, i64>(14)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(15)?.max(0) as u64,
    }))
}

fn map_message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TeamWorkerMessage> {
    Ok(TeamWorkerMessage {
        id: r.get(0)?,
        worker_id: r.get(1)?,
        team_id: r.get(2)?,
        direction: r.get(3)?,
        sender: r.get(4)?,
        content: r.get(5)?,
        consumed: r.get::<_, i64>(6)? != 0,
        created_at_ms: r.get::<_, i64>(7)?.max(0) as u64,
    })
}

fn map_tool_call_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<TeamToolCallRecord, M1Error>> {
    let args_raw: String = r.get(5)?;
    let res_raw: Option<String> = r.get(6)?;
    let args_json: Value = match serde_json::from_str(&args_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    let result_json: Option<Value> = match res_raw.as_deref().map(serde_json::from_str).transpose() {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    Ok(Ok(TeamToolCallRecord {
        id: r.get(0)?,
        team_id: r.get(1)?,
        execution_id: r.get(2)?,
        call_seq: r.get(3)?,
        tool_name: r.get(4)?,
        args_json,
        result_json,
        status: r.get(7)?,
        created_at_ms: r.get::<_, i64>(8)?.max(0) as u64,
        completed_at_ms: r.get::<_, Option<i64>>(9)?.map(|v| v.max(0) as u64),
    }))
}

fn map_template_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<CollaborationTemplate, M1Error>> {
    let bindings_raw: String = r.get(5)?;
    let role_bindings: BTreeMap<String, RoleRuntimeBinding> = match serde_json::from_str(&bindings_raw) {
        Ok(v) => v,
        Err(e) => return Ok(Err(M1Error::from(e))),
    };
    Ok(Ok(CollaborationTemplate {
        template_id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        builtin: r.get::<_, i64>(4)? != 0,
        role_bindings,
        loop_policy: r.get(6)?,
        max_review_rounds: r.get::<_, i64>(7)?.max(1) as u32,
        created_at_ms: r.get::<_, i64>(8)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(9)?.max(0) as u64,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_branch_stored_in_two_spellings_belongs_to_nobody() {
        const BRANCH: &str = "refs/heads/wovra-team/x";
        let (old, now) = (r"\\?\C:\work\repo", r"C:\work\repo");
        for paths in [[old, now], [now, old]] {
            let tmp = tempfile::tempdir().unwrap();
            // Neither the teams nor their project matter here.
            let open = || {
                let store = TeamStore::open(tmp.path()).unwrap();
                store.db().execute_batch("PRAGMA foreign_keys = OFF").unwrap();
                store
            };
            let mut store = open();
            for (path, team) in paths.iter().zip(["t1", "t2"]) {
                let sql = "INSERT INTO team_owned_branches
                             (repo_path, branch_ref, project_id, team_id, worker_id, expected_sha, created_at_ms)
                           VALUES (?1, ?2, 'p', ?3, NULL, 'sha', 1)";
                store.db().execute(sql, [path, BRANCH, team]).unwrap();
            }
            let respell = |store: &TeamStore| {
                store.write(|tx| crate::v2_store::respell_dirs(tx, &DIR_COLUMNS, |_, _| true)).unwrap()
            };
            for _ in 0..2 {
                assert_eq!(respell(&store), [old]);
                for (path, team) in [(old, "t1"), (old, "t2"), (now, "t1"), (now, "t2")] {
                    for e in [
                        store.get_owned_branch(path, BRANCH).unwrap_err(),
                        store.register_owned_branch(path, BRANCH, "p", team, None, "new").unwrap_err(),
                        store.update_owned_branch_sha(path, BRANCH, team, "new").unwrap_err(),
                        store.delete_owned_branch(path, BRANCH, team).unwrap_err(),
                    ] {
                        assert!(e.message().contains("ERR_BRANCH_OWNERSHIP_CONFLICT"), "{e}");
                    }
                }
                for team in ["t1", "t2"] {
                    assert_eq!(store.list_owned_branches_for_team(team).unwrap()[0].expected_sha, "sha");
                }
                drop(store);
                store = open();
            }
            // Another branch of that repository is no conflict, and one entry is found by either.
            store.db().execute("DELETE FROM team_owned_branches WHERE repo_path = ?1", [now]).unwrap();
            let team = if paths[0] == old { "t1" } else { "t2" };
            store.register_owned_branch(now, BRANCH, "p", team, None, "new").unwrap();
            store.register_owned_branch(now, "refs/heads/other", "p", "t3", None, "sha").unwrap();
            assert_eq!(store.get_owned_branch(old, BRANCH).unwrap().unwrap().expected_sha, "new");
            assert_eq!(store.list_owned_branches_for_team(team).unwrap().len(), 1);
            assert_eq!(respell(&store), Vec::<String>::new());
            assert_eq!(store.get_owned_branch(old, BRANCH).unwrap().unwrap().repo_path, now);
            assert!(store.delete_owned_branch(old, BRANCH, team).unwrap());
        }
    }

    #[test]
    fn seeds_three_builtins_and_enforces_cascade_ownership_and_no_id_reuse() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TeamStore::open(tmp.path()).unwrap();

        let builtins = store.list_templates(None).unwrap();
        let ids: Vec<&str> = builtins.iter().map(|t| t.template_id.as_str()).collect();
        assert!(ids.contains(&"impl-and-review"));
        assert!(ids.contains(&"dual-model-compete"));
        assert!(ids.contains(&"parallel-fe-be"));
        assert_eq!(
            store.delete_template("impl-and-review", "proj-1").unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        let custom = store
            .save_template(SaveTemplateInput {
                template_id: Some("my-tpl".into()),
                project_id: "proj-1".into(),
                name: "My Custom".into(),
                description: "Custom workflow".into(),
                role_bindings: BTreeMap::from([(
                    "implementer".into(),
                    RoleRuntimeBinding {
                        alias: Some("neon".into()),
                        harness: "antigravity".into(),
                        model: "gemini-4-neon-high".into(),
                        effort: Some("high".into()),
                    },
                )]),
                loop_policy: "per_feature_review".into(),
                max_review_rounds: 3,
            })
            .unwrap();
        assert_eq!(custom.template_id, "my-tpl");
        // Cross-project read and delete are forbidden (#16).
        assert_eq!(
            store.get_template_for_project("my-tpl", "proj-2").unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
        assert_eq!(store.delete_template("my-tpl", "proj-2").unwrap_err().code(), ErrorCode::PolicyDenied);
        assert!(store.delete_template("my-tpl", "proj-1").unwrap());
        // ID cannot be reused after deletion.
        let reused = store
            .save_template(SaveTemplateInput {
                template_id: Some("my-tpl".into()),
                project_id: "proj-1".into(),
                name: "Reuse Attempt".into(),
                description: String::new(),
                role_bindings: custom.role_bindings.clone(),
                loop_policy: "per_feature_review".into(),
                max_review_rounds: 3,
            })
            .unwrap_err();
        assert!(reused.message().contains("ERR_ID_REUSED"), "{reused}");

        // Foreign-key cascade + CAS terminal guard test.
        let team = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 1,
                session_id: "main".into(),
                goal: "Build feature".into(),
                template_id: Some("impl-and-review".into()),
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: custom.role_bindings,
                required_roles: vec!["implementer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f1".into(),
                    title: "Feature 1".into(),
                    description: "Do f1".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Running,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        let (worker, created) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Neon".into(),
                    role: "implementer".into(),
                    harness: "antigravity".into(),
                    model: "gemini-4-neon-high".into(),
                    effort: Some("high".into()),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Running,
                },
            )
            .unwrap();
        assert!(created);
        let (same_worker, created_again) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Duplicate".into(),
                    role: "implementer".into(),
                    harness: "antigravity".into(),
                    model: "gemini-4-neon-high".into(),
                    effort: Some("high".into()),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Running,
                },
            )
            .unwrap();
        assert!(!created_again);
        assert_eq!(same_worker.worker_id, worker.worker_id);

        // Terminal team cannot be overwritten (#4).
        let cancelled = store
            .transition_team_status_cas(&team.team_id, None, &[], TeamRunStatus::Cancelled, Some("stop"))
            .unwrap();
        assert_eq!(cancelled.status, TeamRunStatus::Cancelled);
        let overwrite_err = store
            .transition_team_status_cas(&team.team_id, None, &[], TeamRunStatus::Running, None)
            .unwrap_err();
        assert!(overwrite_err.message().contains("ERR_TEAM_TERMINAL"), "{overwrite_err}");

        assert!(store.delete_team(&team.team_id).unwrap());
        assert!(store.list_workers(&team.team_id).unwrap().is_empty());
    }

    #[test]
    fn isolates_team_databases_per_role_binding() {
        let tmp = tempfile::tempdir().unwrap();
        let rep_a = tmp.path().join("a/replica.db");
        let rep_b = tmp.path().join("b/replica.db");
        let bind_a =
            RoleBinding { account: "acct-a", workspace: "ws-1", replica_path: &rep_a, remote_identity: None };
        let bind_b =
            RoleBinding { account: "acct-b", workspace: "ws-1", replica_path: &rep_b, remote_identity: None };
        let state_root = tmp.path().join("state");
        let store_a = TeamStore::open_bound(&state_root, &bind_a).unwrap();
        let store_b = TeamStore::open_bound(&state_root, &bind_b).unwrap();
        store_a
            .create_team(NewTeamRunInput {
                project_id: "proj-default".into(),
                policy_version: 1,
                session_id: "main".into(),
                goal: "Only in A".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::new(),
                required_roles: vec![],
                unresolved_roles: vec![],
                features: vec![],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Planning,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        assert_eq!(store_a.list_teams(None, None, 10).unwrap().len(), 1);
        assert_eq!(store_b.list_teams(None, None, 10).unwrap().len(), 0);
    }

    #[test]
    fn v1_to_v3_migration_backfills_active_graph_reconciling_and_invalidates_legacy_proposal() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join(FILE_NAME);
        {
            // Construct a genuine legacy v1 database with an active worker graph AND a legacy v1
            // integration_proposal missing policy_version/diff_object_sha256.
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                PRAGMA foreign_keys = ON;
                CREATE TABLE team_runs (
                    team_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    session_id TEXT NOT NULL,
                    goal TEXT NOT NULL,
                    template_id TEXT,
                    role_bindings_json TEXT NOT NULL,
                    max_review_rounds INTEGER NOT NULL DEFAULT 3,
                    budget_cap_usd REAL NOT NULL DEFAULT 20.0,
                    target_branch TEXT NOT NULL,
                    status TEXT NOT NULL,
                    missing_providers_json TEXT NOT NULL DEFAULT '[]',
                    integration_proposal_json TEXT,
                    approval_id TEXT,
                    error TEXT,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    finished_at_ms INTEGER
                );
                CREATE TABLE team_features (
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    feature_id TEXT NOT NULL,
                    ord INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'implementer',
                    status TEXT NOT NULL DEFAULT 'pending',
                    current_round INTEGER NOT NULL DEFAULT 0,
                    max_rounds INTEGER NOT NULL DEFAULT 3,
                    implementer_worker_id TEXT,
                    reviewer_worker_id TEXT,
                    base_sha TEXT,
                    commit_sha TEXT,
                    diff_ref TEXT,
                    diff_stat TEXT,
                    test_log TEXT,
                    latest_review_json TEXT,
                    error TEXT,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (team_id, feature_id)
                );
                CREATE TABLE team_workers (
                    worker_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    feature_id TEXT,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    harness TEXT NOT NULL,
                    model TEXT NOT NULL,
                    effort TEXT,
                    workspace_mode TEXT NOT NULL,
                    worktree_path TEXT,
                    branch_name TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    current_round INTEGER NOT NULL DEFAULT 0,
                    active_graph_id TEXT,
                    report_json TEXT,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_worker_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    worker_id TEXT NOT NULL REFERENCES team_workers(worker_id) ON DELETE CASCADE,
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    direction TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    content TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_tool_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    tool_name TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    result_json TEXT,
                    status TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    completed_at_ms INTEGER
                );
                CREATE TABLE team_templates (
                    template_id TEXT PRIMARY KEY,
                    project_id TEXT,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    builtin INTEGER NOT NULL DEFAULT 0,
                    role_bindings_json TEXT NOT NULL,
                    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review',
                    max_review_rounds INTEGER NOT NULL DEFAULT 3,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_used_ids (
                    kind TEXT NOT NULL,
                    id TEXT NOT NULL,
                    PRIMARY KEY (kind, id)
                ) WITHOUT ROWID;

                INSERT INTO team_runs VALUES (
                    'team-v1-active', 'proj-1', 1, 'sess-1', 'Active v1 run', NULL, '{}',
                    3, 20.0, 'main', 'running', '[]', NULL, NULL, NULL, 1, 1000, 1000, NULL
                );
                INSERT INTO team_features VALUES (
                    'team-v1-active', 'f1', 0, 'F1', 'Desc', 'implementer', 'implementing',
                    0, 3, 'wrk-v1-1', NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1000
                );
                INSERT INTO team_workers VALUES (
                    'wrk-v1-1', 'team-v1-active', 'f1', 'Neon', 'implementer', 'antigravity',
                    'gemini-4-neon-high', 'high', 'write_subset', NULL, NULL, 'running',
                    1, 'graph-v1-orphan', NULL, 1000, 1000
                );

                INSERT INTO team_runs VALUES (
                    'team-v1-legacy-prop', 'proj-1', 1, 'sess-1', 'Legacy proposal', NULL, '{}',
                    3, 20.0, 'main', 'awaiting_integration', '[]',
                    '{"target_branch":"main","candidate_branch":"b","candidate_sha":"aaa","expected_target_sha":"bbb","diff_stat":"1 file"}',
                    NULL, NULL, 1, 1000, 1000, NULL
                );
                PRAGMA user_version = 1;
                "#,
            )
            .unwrap();
        }

        // Open with v3 TeamStore -> must migrate safely without crashing!
        let store = TeamStore::open(tmp.path()).unwrap();

        // 1. Active v1 graph backfilled as `reconciling` and team frozen in `awaiting_user`!
        let active = store.get_team("team-v1-active").unwrap();
        assert_eq!(active.status, TeamRunStatus::AwaitingUser);
        assert!(active.error.as_deref().unwrap_or("").contains("ERR_MIGRATED_EXECUTION_RECONCILING"));
        let w = store.get_worker("wrk-v1-1").unwrap();
        assert!(w.active_graph_id.is_none());
        let exec = store.find_execution_by_graph_id("graph-v1-orphan").unwrap().unwrap();
        assert_eq!(exec.status, "reconciling");

        // 2. Legacy v1 proposal missing mandatory fields explicitly invalidated & team paused!
        let legacy = store.get_team("team-v1-legacy-prop").unwrap();
        assert!(legacy.integration_proposal.is_none());
        assert_eq!(legacy.status, TeamRunStatus::Paused);
        assert!(legacy.error.as_deref().unwrap_or("").contains("ERR_LEGACY_PROPOSAL_INVALIDATED"));
    }

    #[test]
    fn stale_settlement_after_discard_is_rejected_and_preserves_discarded_state() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TeamStore::open(tmp.path()).unwrap();
        let neon = RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let team = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 1,
                session_id: "sess-1".into(),
                goal: "Test stale settle".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::from([("implementer".into(), neon.clone())]),
                required_roles: vec!["implementer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f1".into(),
                    title: "F1".into(),
                    description: "Desc".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Running,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        let (worker, _) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Neon".into(),
                    role: "implementer".into(),
                    harness: neon.harness,
                    model: neon.model,
                    effort: neon.effort,
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap();
        // Worker reuse with mismatched effort MUST fail with ERR_WORKER_BINDING_MISMATCH (#6)!
        let mismatch = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Neon Low".into(),
                    role: "implementer".into(),
                    harness: "antigravity".into(),
                    model: "gemini-4-neon-high".into(),
                    effort: Some("low".into()),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap_err();
        assert!(mismatch.message().contains("ERR_WORKER_BINDING_MISMATCH"), "{mismatch}");

        let intent = store
            .begin_execution_intent(&NewExecutionIntentInput {
                team_id: team.team_id.clone(),
                expected_policy_version: 1,
                worker_id: worker.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "implement".into(),
                round: 1,
                graph_id: "g-1".into(),
                expected_stop_gen: 0,
                prompt_digest: "d1".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            })
            .unwrap();
        let (exec, _) = store.finalize_execution_intent(&intent.execution_id, 1, None, 0, false).unwrap();

        // Discard worker while execution is running (two-phase stop #2)!
        let (stopping_w, _, graphs, _) = store.begin_stop_worker_cas(&worker.worker_id, true).unwrap();
        assert_eq!(stopping_w.status, TeamWorkerStatus::Stopping);
        assert_eq!(graphs, vec!["g-1".to_owned()]);
        let (disc_w, _, _) = store
            .finish_discard_worker_cas(&worker.worker_id, stopping_w.stop_gen, &graphs, "dropped")
            .unwrap();
        assert_eq!(disc_w.status, TeamWorkerStatus::Discarded);

        // Late settlement from the stopped worker MUST be refused and MUST NOT revive worker/feature (#3)!
        let late = store
            .settle_execution_and_advance(
                &exec.execution_id,
                TeamWorkerStatus::Waiting,
                None,
                Some("deadbeef"),
                Some("cafebabe"),
                None,
                Some(FeatureAdvance {
                    feature_id: "f1",
                    status: TeamFeatureStatus::Passed,
                    current_round: Some(1),
                    base_sha: None,
                    commit_sha: Some("deadbeef"),
                    diff_ref: None,
                    diff_stat: None,
                    test_log: None,
                    latest_review: None,
                    error: None,
                }),
                None,
                None,
                None,
            )
            .unwrap_err();
        assert!(late.message().contains("ERR_EXECUTION_STALE"), "{late}");
        assert_eq!(store.get_worker(&worker.worker_id).unwrap().status, TeamWorkerStatus::Discarded);
        assert_eq!(store.get_team(&team.team_id).unwrap().features[0].status, TeamFeatureStatus::Cancelled);
    }

    #[test]
    fn v2_to_v4_migration_quarantines_legacy_pending_merge_and_backfills_awaiting_auth_roles() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join(FILE_NAME);
        {
            // Construct a genuine legacy v2 database with:
            // 1. A team holding a legacy v2 `pending_merge_json` missing `publish_auth_id`/`send_gen`/`publish_ref`
            // 2. A legacy `awaiting_auth` team with empty `required_roles_json`/`unresolved_roles_json`
            //    and a missing unknown reviewer in `missing_providers_json`
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                PRAGMA foreign_keys = ON;
                CREATE TABLE team_runs (
                    team_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    session_id TEXT NOT NULL,
                    goal TEXT NOT NULL,
                    template_id TEXT,
                    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review',
                    combo_test_cmd TEXT,
                    selected_feature_id TEXT,
                    role_bindings_json TEXT NOT NULL,
                    max_review_rounds INTEGER NOT NULL DEFAULT 3,
                    budget_cap_usd REAL NOT NULL DEFAULT 20.0,
                    target_branch TEXT NOT NULL,
                    status TEXT NOT NULL,
                    missing_providers_json TEXT NOT NULL DEFAULT '[]',
                    integration_proposal_json TEXT,
                    pending_merge_json TEXT,
                    approval_id TEXT,
                    needs_resume INTEGER NOT NULL DEFAULT 0,
                    error TEXT,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL,
                    finished_at_ms INTEGER
                );
                CREATE TABLE team_features (
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    feature_id TEXT NOT NULL,
                    ord INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'implementer',
                    status TEXT NOT NULL DEFAULT 'pending',
                    current_round INTEGER NOT NULL DEFAULT 0,
                    max_rounds INTEGER NOT NULL DEFAULT 3,
                    implementer_worker_id TEXT,
                    reviewer_worker_id TEXT,
                    active_execution_id TEXT,
                    base_sha TEXT,
                    commit_sha TEXT,
                    diff_ref TEXT,
                    diff_stat TEXT,
                    test_log TEXT,
                    latest_review_json TEXT,
                    error TEXT,
                    updated_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (team_id, feature_id)
                );
                CREATE TABLE team_workers (
                    worker_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    feature_id TEXT,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    harness TEXT NOT NULL,
                    model TEXT NOT NULL,
                    effort TEXT,
                    workspace_mode TEXT NOT NULL,
                    worktree_path TEXT,
                    branch_name TEXT,
                    worktree_repo_path TEXT,
                    worktree_base_sha TEXT,
                    worktree_expected_head TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    current_round INTEGER NOT NULL DEFAULT 0,
                    active_graph_id TEXT,
                    active_approval_id TEXT,
                    report_json TEXT,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_executions (
                    execution_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    worker_id TEXT NOT NULL REFERENCES team_workers(worker_id) ON DELETE CASCADE,
                    feature_id TEXT,
                    phase TEXT NOT NULL,
                    round INTEGER NOT NULL DEFAULT 0,
                    graph_id TEXT NOT NULL,
                    approval_id TEXT,
                    prompt_digest TEXT NOT NULL,
                    steer_ids_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL,
                    result_commit_sha TEXT,
                    result_tree_sha TEXT,
                    result_json TEXT,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_worker_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    worker_id TEXT NOT NULL REFERENCES team_workers(worker_id) ON DELETE CASCADE,
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    direction TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    content TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_tool_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    team_id TEXT NOT NULL REFERENCES team_runs(team_id) ON DELETE CASCADE,
                    tool_name TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    result_json TEXT,
                    status TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    completed_at_ms INTEGER
                );
                CREATE TABLE team_templates (
                    template_id TEXT PRIMARY KEY,
                    project_id TEXT,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    builtin INTEGER NOT NULL DEFAULT 0,
                    role_bindings_json TEXT NOT NULL,
                    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review',
                    max_review_rounds INTEGER NOT NULL DEFAULT 3,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_used_ids (
                    kind TEXT NOT NULL,
                    id TEXT NOT NULL,
                    PRIMARY KEY (kind, id)
                ) WITHOUT ROWID;

                INSERT INTO team_runs VALUES (
                    'team-v2-legacy-merge', 'proj-1', 1, 'sess-1', 'Legacy pending merge', NULL,
                    'per_feature_review', NULL, NULL, '{}', 3, 20.0, 'main', 'awaiting_integration',
                    '[]', NULL,
                    '{"target_branch":"main","expected_target_sha":"1111","candidate_sha":"2222","test_digest":"td","policy_version":1,"recorded_at_ms":1000}',
                    NULL, 0, NULL, 1, 1000, 1000, NULL
                );

                INSERT INTO team_runs VALUES (
                    'team-v2-awaiting-auth', 'proj-1', 1, 'sess-1', 'Legacy awaiting_auth', NULL,
                    'per_feature_review', NULL, NULL,
                    '{"implementer":{"alias":"neon","harness":"antigravity","model":"gemini-4-neon-high","effort":"high"}}',
                    3, 20.0, 'main', 'awaiting_auth',
                    '[{"role":"reviewer","alias":"mystery","harness":"unknown","model":"mystery","effort":null,"reason":"ERR_UNRESOLVED_MODEL_SLOT: unknown reviewer","required_action":"confirm"}]',
                    NULL, NULL, NULL, 0, 'waiting auth', 1, 1000, 1000, NULL
                );
                PRAGMA user_version = 2;
                "#,
            )
            .unwrap();
        }

        // Opening with v4 TeamStore MUST NOT crash daemon startup (#1)!
        let store = TeamStore::open(tmp.path()).unwrap();

        // 1. Legacy pending_merge quarantined into `legacy_merge_evidence`, team frozen in `awaiting_user`.
        let m = store.get_team("team-v2-legacy-merge").unwrap();
        assert_eq!(m.status, TeamRunStatus::AwaitingUser);
        assert!(m.pending_merge.is_none());
        assert!(m.legacy_merge_evidence.is_some());
        assert_eq!(m.legacy_merge_evidence.as_ref().unwrap()["candidate_sha"], "2222");
        assert!(m.error.as_deref().unwrap_or("").contains("ERR_MIGRATED_MERGE_RECONCILING"));
        // Also verify `resumable_teams()` loads cleanly without deserialization crash!
        let _ = store.resumable_teams().unwrap();

        // 2. Legacy `awaiting_auth` backfilled `required_roles` AND `unresolved_roles`!
        let a = store.get_team("team-v2-awaiting-auth").unwrap();
        assert_eq!(a.status, TeamRunStatus::AwaitingAuth);
        assert!(a.required_roles.contains(&"implementer".to_owned()));
        assert!(a.required_roles.contains(&"reviewer".to_owned()));
        assert_eq!(a.unresolved_roles.len(), 1);
        assert_eq!(a.unresolved_roles[0].role, "reviewer");
    }

    #[test]
    fn lead_tool_single_tx_replay_executes_side_effects_once_idempotently() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TeamStore::open(tmp.path()).unwrap();
        let neon = RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let team = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 1,
                session_id: "sess-1".into(),
                goal: "Idempotent Lead tool replay".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::from([("implementer".into(), neon.clone())]),
                required_roles: vec!["implementer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f1".into(),
                    title: "F1".into(),
                    description: "Desc".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Planning,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();

        let args = serde_json::json!({ "tool": "spawn_worker", "name": "Neon F1" });
        let input = NewTeamWorkerInput {
            team_id: team.team_id.clone(),
            feature_id: Some("f1".into()),
            name: "Neon F1".into(),
            role: "implementer".into(),
            harness: neon.harness,
            model: neon.model,
            effort: neon.effort,
            workspace_mode: WorkspaceMode::WriteSubset,
            worktree_path: None,
            branch_name: None,
            status: TeamWorkerStatus::Pending,
        };
        let (r1, w1, m1, cached1) = store
            .exec_tool_spawn_worker_tx(
                &team.team_id,
                Some(("exec-lead-1", 0)),
                Some(("f1", FeatureWorkerSlot::Implementer)),
                input.clone(),
                "INITIAL_BRIEF",
                &args,
            )
            .unwrap();
        assert!(!cached1);
        assert!(w1.is_some());
        assert!(m1.is_some());

        // Crash-replay with the EXACT same `(exec_id, call_seq)` -> returns cached result, ZERO duplicate worker/brief!
        let (r2, w2, m2, cached2) = store
            .exec_tool_spawn_worker_tx(
                &team.team_id,
                Some(("exec-lead-1", 0)),
                Some(("f1", FeatureWorkerSlot::Implementer)),
                input,
                "INITIAL_BRIEF",
                &args,
            )
            .unwrap();
        assert!(cached2);
        assert!(w2.is_none());
        assert!(m2.is_none());
        assert_eq!(r1, r2);
        let wid = r1["worker_id"].as_str().unwrap();
        assert_eq!(store.list_workers(&team.team_id).unwrap().len(), 1);
        assert_eq!(store.list_worker_messages(wid, None, 50).unwrap().len(), 1);

        // Same for `send_to_worker`!
        let sargs = serde_json::json!({ "tool": "send_to_worker", "worker_id": wid, "message": "ONCE" });
        let (sr1, sm1, sc1) = store
            .exec_tool_send_to_worker_tx(&team.team_id, Some(("exec-lead-1", 1)), wid, "ONCE", &sargs)
            .unwrap();
        assert!(!sc1 && sm1.is_some());
        let (sr2, sm2, sc2) = store
            .exec_tool_send_to_worker_tx(&team.team_id, Some(("exec-lead-1", 1)), wid, "ONCE", &sargs)
            .unwrap();
        assert!(sc2 && sm2.is_none());
        assert_eq!(sr1, sr2);
        assert_eq!(store.list_worker_messages(wid, None, 50).unwrap().len(), 2);
    }

    #[test]
    fn round4_store_invariants_intent_running_guard_and_atomic_reviewer_bounce() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TeamStore::open(tmp.path()).unwrap();
        let neon = RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let astra = RoleRuntimeBinding {
            alias: Some("astra".into()),
            harness: "codex".into(),
            model: "gpt-6.3-astra".into(),
            effort: Some("high".into()),
        };
        let team = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 1,
                session_id: "sess-1".into(),
                goal: "Round 4 store invariants".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::from([
                    ("implementer".into(), neon.clone()),
                    ("reviewer".into(), astra.clone()),
                ]),
                required_roles: vec!["implementer".into(), "reviewer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f1".into(),
                    title: "F1".into(),
                    description: "Desc".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Running,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        let (impl_w, _) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Neon".into(),
                    role: "implementer".into(),
                    harness: neon.harness,
                    model: neon.model,
                    effort: neon.effort,
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Waiting,
                },
            )
            .unwrap();
        let (rev_w, _) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Reviewer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Astra".into(),
                    role: "reviewer".into(),
                    harness: astra.harness,
                    model: astra.model,
                    effort: astra.effort,
                    workspace_mode: WorkspaceMode::ReadOnlySnapshot,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap();

        // #2: `mark_execution_running` MUST refuse unbound `intent` execution!
        // A review is claimed only for what waits for one.
        let version = store.get_team(&team.team_id).unwrap().version;
        store
            .update_feature_cas(
                &team.team_id,
                ExpectedTeam::Version(version),
                "f1",
                TeamFeatureStatus::Reviewing,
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
            )
            .unwrap();
        let intent = store
            .begin_execution_intent(&NewExecutionIntentInput {
                team_id: team.team_id.clone(),
                expected_policy_version: 1,
                worker_id: rev_w.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "review".into(),
                round: 1,
                graph_id: "g-rev-1".into(),
                expected_stop_gen: 0,
                prompt_digest: "d-rev".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            })
            .unwrap();
        let err = store.mark_execution_running(&intent.execution_id).unwrap_err();
        assert!(err.message().contains("ERR_EXECUTION_NOT_BOUND"), "{err}");

        // Finalize -> settle with atomic Reviewer bounce (#5)!
        store.register_team_graph("g-rev-1", &team.team_id).unwrap();
        let claim = || store.claim_review(&team.team_id, "f1").unwrap();
        assert!(matches!(claim(), ReviewClaim::Open(e) if e.execution_id == intent.execution_id));
        let (bound, _) = store.finalize_execution_intent(&intent.execution_id, 1, None, 0, false).unwrap();
        // It is the claimed review only if all of it belongs together. If not, it is neither settled
        // nor taken for none, but frozen.
        let is_claimed =
            || matches!(claim(), ReviewClaim::Claimed(w, e) if w.worker_id == rev_w.worker_id && *e == bound);
        assert!(is_claimed());
        let advance = |feature_id| {
            Some(FeatureAdvance {
                feature_id,
                status: TeamFeatureStatus::Passed,
                current_round: Some(1),
                base_sha: None,
                commit_sha: None,
                diff_ref: None,
                diff_stat: None,
                test_log: None,
                latest_review: None,
                error: None,
            })
        };
        let settle = |feature_id| {
            let (id, status) = (&bound.execution_id, TeamWorkerStatus::Waiting);
            store
                .settle_execution_and_advance(
                    id,
                    status,
                    None,
                    None,
                    None,
                    None,
                    advance(feature_id),
                    None,
                    None,
                    None,
                )
                .unwrap_err()
                .to_string()
        };
        let fail = || {
            let (id, status) = (&bound.execution_id, TeamWorkerStatus::Failed);
            store
                .fail_execution_and_advance(id, status, None, advance("f1"), None, None)
                .unwrap_err()
                .to_string()
        };
        assert!(settle("f2").contains("ERR_EXECUTION_OWNERSHIP_MISMATCH"));
        store
            .db()
            .execute_batch(
                "CREATE TEMP TABLE runs AS SELECT * FROM team_runs;
                 CREATE TEMP TABLE features AS SELECT * FROM team_features;
                 CREATE TEMP TABLE workers AS SELECT * FROM team_workers;
                 CREATE TEMP TABLE executions AS SELECT * FROM team_executions;
                 CREATE TEMP TABLE graphs AS SELECT * FROM team_graphs;",
            )
            .unwrap();
        for wrong in [
            "UPDATE team_executions SET feature_id = 'f2'",
            "UPDATE team_executions SET feature_id = NULL",
            "UPDATE team_executions SET phase = 'implement'",
            "UPDATE team_features SET active_execution_id = NULL",
            "UPDATE team_features SET active_execution_id = 'exec-other'",
            "UPDATE team_features SET reviewer_worker_id = implementer_worker_id",
            "UPDATE team_workers SET feature_id = 'f2' WHERE role = 'reviewer'",
            "UPDATE team_workers SET role = 'tester' WHERE role = 'reviewer'",
            "UPDATE team_workers SET active_graph_id = 'g-other' WHERE role = 'reviewer'",
            "UPDATE team_executions SET status = 'reconciling'",
            // Also if nothing points to it.
            "UPDATE team_executions SET status = 'reconciling';
             UPDATE team_features SET active_execution_id = NULL;
             UPDATE team_workers SET active_graph_id = NULL",
            "DELETE FROM team_graphs",
            "DELETE FROM team_executions",
        ] {
            store.db().execute_batch(wrong).unwrap();
            assert!(store.db().changes() > 0, "{wrong}");
            for refused in [settle("f1"), fail()] {
                assert!(refused.contains("ERR_EXECUTION_OWNERSHIP_MISMATCH"), "{wrong}: {refused}");
            }
            let ReviewClaim::Conflict(frozen) = claim() else { panic!("{wrong}") };
            assert_eq!(frozen.status, TeamRunStatus::AwaitingUser, "{wrong}");
            assert_eq!(frozen.features[0].status, TeamFeatureStatus::AwaitingUser, "{wrong}");
            let status = load_execution_in(&store.db(), &bound.execution_id).map(|e| e.status);
            assert_eq!(status.unwrap_or("reconciling".into()), "reconciling", "{wrong}");
            // Neither is another one started if it was not looked at before.
            store
                .db()
                .execute_batch(
                    "UPDATE team_runs SET status = 'running'; UPDATE team_features SET status = 'reviewing';
                     UPDATE team_workers SET status = 'running' WHERE worker_id IN
                       (SELECT reviewer_worker_id FROM team_features);",
                )
                .unwrap();
            let again = NewExecutionIntentInput {
                team_id: team.team_id.clone(),
                expected_policy_version: 1,
                worker_id: rev_w.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "review".into(),
                round: 1,
                graph_id: "g-rev-2".into(),
                expected_stop_gen: 0,
                prompt_digest: "d-rev".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            };
            if store.get_worker(&rev_w.worker_id).unwrap().role == "reviewer" {
                store.db().execute("UPDATE team_workers SET status = 'running'", []).unwrap();
                let refused = store.begin_execution_intent(&again).unwrap_err().to_string();
                assert!(refused.contains("ERR_EXECUTION_OWNERSHIP_MISMATCH"), "{wrong}: {refused}");
            }
            store
                .db()
                .execute_batch(
                    "PRAGMA foreign_keys = OFF;
                     REPLACE INTO team_runs SELECT * FROM runs;
                     REPLACE INTO team_workers SELECT * FROM workers;
                     REPLACE INTO team_features SELECT * FROM features;
                     REPLACE INTO team_executions SELECT * FROM executions;
                     REPLACE INTO team_graphs SELECT * FROM graphs;
                     PRAGMA foreign_keys = ON;",
                )
                .unwrap();
            assert!(is_claimed(), "{wrong}");
        }
        let (_, _, bounce_msg) = store
            .settle_execution_and_advance(
                &bound.execution_id,
                TeamWorkerStatus::Waiting,
                None,
                None,
                None,
                None,
                Some(FeatureAdvance {
                    feature_id: "f1",
                    status: TeamFeatureStatus::Fixing,
                    current_round: Some(1),
                    base_sha: None,
                    commit_sha: None,
                    diff_ref: None,
                    diff_stat: None,
                    test_log: None,
                    latest_review: None,
                    error: None,
                }),
                None,
                Some("reviewer_changes_requested:f1"),
                Some((&impl_w.worker_id, "ATOMIC_BOUNCE_FINDING")),
            )
            .unwrap();
        assert!(bounce_msg.is_some());
        let impl_msgs = store.list_worker_messages(&impl_w.worker_id, None, 50).unwrap();
        assert_eq!(impl_msgs.len(), 1);
        assert_eq!(impl_msgs[0].direction, "lead_to_worker");
        assert!(!impl_msgs[0].consumed);
        let bounce_calls: Vec<_> = store
            .list_tool_calls(&team.team_id)
            .unwrap()
            .into_iter()
            .filter(|c| c.execution_id.as_deref() == Some(bound.execution_id.as_str()))
            .collect();
        assert_eq!(bounce_calls.len(), 1);
        assert_eq!(bounce_calls[0].tool_name, "send_to_worker");
    }

    #[test]
    fn round5_store_stopping_blocks_writes_cancel_cas_preserves_pointers_and_claim_mutex() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TeamStore::open(tmp.path()).unwrap();
        let neon = RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let team = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 1,
                session_id: "sess-1".into(),
                goal: "Round 5 store invariants".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::from([("implementer".into(), neon.clone())]),
                required_roles: vec!["implementer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f1".into(),
                    title: "F1".into(),
                    description: "Desc".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Running,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        let (w1, _) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Neon 1".into(),
                    role: "implementer".into(),
                    harness: neon.harness.clone(),
                    model: neon.model.clone(),
                    effort: neon.effort.clone(),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap();

        // #3: `claim_approval_for_start_cas` single-winner mutual exclusion
        let ex1 = store
            .begin_execution_intent(&NewExecutionIntentInput {
                team_id: team.team_id.clone(),
                expected_policy_version: 1,
                worker_id: w1.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "implement".into(),
                round: 1,
                graph_id: "g-claim-1".into(),
                expected_stop_gen: 0,
                prompt_digest: "d1".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            })
            .unwrap();
        let _ = store.finalize_execution_intent(&ex1.execution_id, 1, Some("app-1"), 0, true).unwrap();
        let (claimed, t_claimed) =
            store.claim_approval_for_start_cas(&ex1.execution_id, "app-1", "g-claim-1", 1).unwrap();
        assert_eq!(claimed.status, "starting");
        assert_eq!(t_claimed.status, TeamRunStatus::Running);
        let second_claim =
            store.claim_approval_for_start_cas(&ex1.execution_id, "app-1", "g-claim-1", 1).unwrap_err();
        assert!(second_claim.message().contains("ERR_APPROVAL_ALREADY_CLAIMED"), "{second_claim}");

        // #2: `cancel_execution` on an already-`reconciling` execution MUST NOT wipe `active_graph_id` or `active_execution_id`!
        let _ = store.mark_execution_running(&ex1.execution_id).unwrap();
        let _ = store.begin_cancel_team_stop_cas(&team.team_id).unwrap();
        let _ =
            store.mark_team_stop_failed_reconciling(&team.team_id, None, "ERR_STOP_TIMEOUT: test").unwrap();
        store.cancel_execution(&ex1.execution_id).unwrap();
        let w1_after = store.get_worker(&w1.worker_id).unwrap();
        assert_eq!(w1_after.active_graph_id.as_deref(), Some("g-claim-1"));
        let f1_after = store.get_team(&team.team_id).unwrap().features.into_iter().next().unwrap();
        assert_eq!(f1_after.active_execution_id.as_deref(), Some(ex1.execution_id.as_str()));

        // #1: Team-wide `stopping` blocks concurrent worker creation and execution intent creation!
        let team2 = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 1,
                session_id: "sess-1".into(),
                goal: "Round 5 stopping fence".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::from([("implementer".into(), neon.clone())]),
                required_roles: vec!["implementer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f2".into(),
                    title: "F2".into(),
                    description: "Desc".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Running,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        let (t2_stopping, _, _) = store.begin_cancel_team_stop_cas(&team2.team_id).unwrap().unwrap();
        assert_eq!(t2_stopping.status, TeamRunStatus::Stopping);
        let cw_err = store
            .create_worker(NewTeamWorkerInput {
                team_id: team2.team_id.clone(),
                feature_id: Some("f2".into()),
                name: "Late Worker".into(),
                role: "implementer".into(),
                harness: neon.harness,
                model: neon.model,
                effort: neon.effort,
                workspace_mode: WorkspaceMode::WriteSubset,
                worktree_path: None,
                branch_name: None,
                status: TeamWorkerStatus::Pending,
            })
            .unwrap_err();
        assert!(cw_err.message().contains("ERR_TEAM_STOPPING"), "{cw_err}");
    }

    #[test]
    fn round6_store_invariants_stopping_guard_active_policy_gate_and_v5_superseded_migration() {
        let tmp = tempfile::tempdir().unwrap();
        let store = TeamStore::open(tmp.path()).unwrap();
        let neon = RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let team = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 2,
                session_id: "sess-1".into(),
                goal: "Round 6 store invariants".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::from([("implementer".into(), neon.clone())]),
                required_roles: vec!["implementer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f1".into(),
                    title: "F1".into(),
                    description: "Desc".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Running,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        let (w1, _) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                2,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Neon 1".into(),
                    role: "implementer".into(),
                    harness: neon.harness.clone(),
                    model: neon.model.clone(),
                    effort: neon.effort.clone(),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Running,
                },
            )
            .unwrap();

        // #5: `resume_paused_worker_cas` MUST refuse non-paused (running) worker!
        let res_err = store.resume_paused_worker_cas(&w1.worker_id).unwrap_err();
        assert!(res_err.message().contains("ERR_WORKER_NOT_PAUSED"), "{res_err}");

        // #5: `mark_execution_running` MUST refuse `pending_approval` without `claim_approval_for_start_cas`!
        let ex1 = store
            .begin_execution_intent(&NewExecutionIntentInput {
                team_id: team.team_id.clone(),
                expected_policy_version: 2,
                worker_id: w1.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "implement".into(),
                round: 1,
                graph_id: "g-r6-1".into(),
                expected_stop_gen: 0,
                prompt_digest: "d1".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            })
            .unwrap();
        let _ = store.finalize_execution_intent(&ex1.execution_id, 2, Some("app-r6"), 0, true).unwrap();
        let run_err = store.mark_execution_running(&ex1.execution_id).unwrap_err();
        assert!(run_err.message().contains("ERR_EXECUTION_NOT_BOUND"), "{run_err}");

        // #1 & #12: Team-wide `stopping` MUST reject single-worker pause/discard/bind WITHOUT bumping `team.version`!
        let (stopping_t, _, _) = store.begin_cancel_team_stop_cas(&team.team_id).unwrap().unwrap();
        let stop_ver = stopping_t.version;
        assert!(
            store
                .begin_stop_worker_cas(&w1.worker_id, false)
                .unwrap_err()
                .message()
                .contains("ERR_TEAM_STOPPING")
        );
        assert!(
            store
                .begin_stop_worker_cas(&w1.worker_id, true)
                .unwrap_err()
                .message()
                .contains("ERR_TEAM_STOPPING")
        );
        assert!(
            store
                .finish_pause_worker_cas(&w1.worker_id, 0, &[])
                .unwrap_err()
                .message()
                .contains("ERR_TEAM_STOPPING")
        );
        assert!(
            store
                .finish_discard_worker_cas(&w1.worker_id, 0, &[], "late")
                .unwrap_err()
                .message()
                .contains("ERR_TEAM_STOPPING")
        );
        assert!(
            store
                .bind_worker_worktree(
                    &w1.worker_id,
                    2,
                    &WorktreeOwnershipUpdate {
                        worktree_path: "/tmp/wt",
                        branch_name: "b",
                        repo_path: "/tmp/repo",
                        base_sha: "abc",
                        expected_head: "abc",
                    },
                )
                .unwrap_err()
                .message()
                .contains("ERR_TEAM_STOPPING")
        );
        assert_eq!(
            store.get_team(&team.team_id).unwrap().version,
            stop_ver,
            "single-worker ops during team-wide stopping MUST NEVER bump team.version!"
        );

        // #3: Stale policy_version & Paused state MUST reject spawn/intent/bind!
        let team_p = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 3,
                session_id: "sess-1".into(),
                goal: "Paused policy gate".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: BTreeMap::from([("implementer".into(), neon.clone())]),
                required_roles: vec!["implementer".into()],
                unresolved_roles: vec![],
                features: vec![NewTeamFeatureInput {
                    feature_id: "f2".into(),
                    title: "F2".into(),
                    description: "Desc".into(),
                    role: "implementer".into(),
                }],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Paused,
                missing_providers: vec![],
                approval_id: None,
            })
            .unwrap();
        let paused_spawn = store
            .spawn_or_get_feature_worker(
                &team_p.team_id,
                3,
                "f2",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team_p.team_id.clone(),
                    feature_id: Some("f2".into()),
                    name: "Late".into(),
                    role: "implementer".into(),
                    harness: neon.harness.clone(),
                    model: neon.model.clone(),
                    effort: neon.effort.clone(),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap_err();
        assert!(paused_spawn.message().contains("ERR_TEAM_STATE_CONFLICT"), "{paused_spawn}");

        // #11 (P2 #4): Real v5 DB migration backfills `superseded_by_rebind = 1` on cancelled mismatched
        // implementer with non-null `report_json`, and Reviewer bounce to `Fixing` clears the slot cleanly!
        let v5_dir = tempfile::tempdir().unwrap();
        let v5_db = v5_dir.path().join(FILE_NAME);
        {
            let conn = Connection::open(&v5_db).unwrap();
            conn.execute_batch(V5_REVIEWING).unwrap();
        }
        let upgraded = TeamStore::open(v5_dir.path()).unwrap();
        let old_w = upgraded.get_worker("wrk-v5-old-impl").unwrap();
        assert!(old_w.superseded_by_rebind, "v5->v7 migration MUST backfill superseded_by_rebind=1!");
        let (_, bounced_team, _) = upgraded
            .settle_execution_and_advance(
                "exec-v5-rev",
                TeamWorkerStatus::Waiting,
                None,
                None,
                None,
                None,
                Some(FeatureAdvance {
                    feature_id: "f1",
                    status: TeamFeatureStatus::Fixing,
                    current_round: Some(1),
                    base_sha: None,
                    commit_sha: None,
                    diff_ref: None,
                    diff_stat: None,
                    test_log: None,
                    latest_review: None,
                    error: None,
                }),
                None,
                Some("reviewer_changes_requested:f1"),
                None,
            )
            .unwrap();
        assert!(
            bounced_team.features[0].implementer_worker_id.is_none(),
            "bouncing v5-migrated feature to Fixing MUST clear superseded implementer_worker_id!"
        );
        let (new_w, created_new) = upgraded
            .spawn_or_get_feature_worker(
                "team-v5-rebind",
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: "team-v5-rebind".into(),
                    feature_id: Some("f1".into()),
                    name: "Astra Replacement".into(),
                    role: "implementer".into(),
                    harness: "codex".into(),
                    model: "gpt-6.3-astra".into(),
                    effort: Some("high".into()),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap();
        assert!(created_new && new_w.worker_id != "wrk-v5-old-impl");
    }

    #[test]
    fn round7_store_stop_gen_cas_reconciling_handles_team_graphs_and_v6_legacy_pending_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let store = TeamStore::open(dir.path()).unwrap();
        let neon = RoleRuntimeBinding {
            alias: Some("neon".into()),
            harness: "antigravity".into(),
            model: "gemini-4-neon-high".into(),
            effort: Some("high".into()),
        };
        let bindings = BTreeMap::from([("implementer".into(), neon.clone()), ("lead".into(), neon.clone())]);
        let team = store
            .create_team(NewTeamRunInput {
                project_id: "proj-1".into(),
                policy_version: 1,
                session_id: "sess-1".into(),
                goal: "round7 store test".into(),
                template_id: None,
                loop_policy: "per_feature_review".into(),
                combo_test_cmd: None,
                role_bindings: bindings.clone(),
                required_roles: vec!["implementer".into(), "lead".into()],
                unresolved_roles: vec![],
                max_review_rounds: 3,
                budget_cap_usd: 20.0,
                target_branch: "main".into(),
                status: TeamRunStatus::Running,
                missing_providers: vec![],
                approval_id: None,
                features: vec![NewTeamFeatureInput {
                    feature_id: "f1".into(),
                    title: "F1".into(),
                    description: "D1".into(),
                    role: "implementer".into(),
                }],
            })
            .unwrap();
        let (w, _) = store
            .spawn_or_get_feature_worker(
                &team.team_id,
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: team.team_id.clone(),
                    feature_id: Some("f1".into()),
                    name: "Neon F1".into(),
                    role: "implementer".into(),
                    harness: "antigravity".into(),
                    model: "gemini-4-neon-high".into(),
                    effort: Some("high".into()),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap();

        // #2 & #9: Persistent `team_graphs` registration!
        assert!(!store.is_team_graph("g-r7-1").unwrap());
        store.register_team_graph("g-r7-1", &team.team_id).unwrap();
        assert!(store.is_team_graph("g-r7-1").unwrap());
        assert!(store.all_known_graph_ids().unwrap().contains("g-r7-1"));

        let exec1 = store
            .begin_execution_intent(&NewExecutionIntentInput {
                team_id: team.team_id.clone(),
                expected_policy_version: 1,
                worker_id: w.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "implement".into(),
                round: 1,
                graph_id: "g-r7-1".into(),
                expected_stop_gen: 0,
                prompt_digest: "d1".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            })
            .unwrap();
        store.finalize_execution_intent(&exec1.execution_id, 1, None, 0, false).unwrap();
        store.mark_execution_running(&exec1.execution_id).unwrap();

        // #3: Reverse interleaving — single-worker stop begins (`stop_gen=1`), then policy freeze
        // supersedes (`stop_gen=2`), resumes, and launches `exec2`/`g-r7-2`. Stale `finish_discard_worker_cas`,
        // `finish_pause_worker_cas`, and `mark_stop_failed_reconciling` with `expected_stop_gen=1` MUST ALL FAIL!
        let (sw1, _, stopped1, _) = store.begin_stop_worker_cas(&w.worker_id, true).unwrap();
        assert_eq!(sw1.stop_gen, 1);
        let (st_pol, g_pol, _) = store.begin_policy_freeze_stop_cas(&team.team_id, 2).unwrap().unwrap();
        let paused_pol = store
            .finish_policy_freeze_cas(&team.team_id, st_pol.version, &g_pol, 2, "policy bumped")
            .unwrap()
            .unwrap();
        // Neither the same policy nor an older one that is noticed late stops it again.
        for known in [1, 2] {
            assert!(store.begin_policy_freeze_stop_cas(&team.team_id, known).unwrap().is_none());
        }
        assert_eq!(store.get_team(&team.team_id).unwrap().version, paused_pol.version);
        store
            .resume_after_preflight_cas(
                &team.team_id,
                paused_pol.version,
                2,
                &bindings,
                TeamRunStatus::Running,
                None,
            )
            .unwrap();
        store.register_team_graph("g-r7-2", &team.team_id).unwrap();

        // What was decided before the worker was stopped, or for another phase, is over, although the
        // worker is free again and the policy the same.
        let resumed = store.get_team(&team.team_id).unwrap();
        let stale = store.begin_execution_intent(&NewExecutionIntentInput {
            team_id: team.team_id.clone(),
            expected_policy_version: 2,
            worker_id: w.worker_id.clone(),
            feature_id: Some("f1".into()),
            phase: "implement".into(),
            round: 1,
            graph_id: "g-r7-stale".into(),
            expected_stop_gen: 1,
            prompt_digest: "d1".into(),
            steer_ids: vec![],
            expected_max_steer_id: 0,
        });
        assert!(stale.unwrap_err().message().contains("ERR_DISPATCH_SUPERSEDED"));
        let phase = resumed.features[0].status;
        let start = |feature, stop_gen| {
            let worker = Some((w.worker_id.as_str(), stop_gen));
            let expected = ExpectedTeam::Running { policy_version: 2, feature, worker };
            let next = TeamFeatureStatus::Implementing;
            store.update_feature_cas(
                &team.team_id,
                expected,
                "f1",
                next,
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
            )
        };
        for (feature, stop_gen) in [(phase, 1), (TeamFeatureStatus::Cancelled, 2)] {
            let e = start(feature, stop_gen).unwrap_err();
            assert!(e.message().contains("ERR_DISPATCH_SUPERSEDED"), "{e}");
        }
        assert_eq!(store.get_team(&team.team_id).unwrap(), resumed);
        start(phase, 2).unwrap();

        let exec2 = store
            .begin_execution_intent(&NewExecutionIntentInput {
                team_id: team.team_id.clone(),
                expected_policy_version: 2,
                worker_id: w.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "implement".into(),
                round: 1,
                graph_id: "g-r7-2".into(),
                expected_stop_gen: 2,
                prompt_digest: "d2".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            })
            .unwrap();
        store.finalize_execution_intent(&exec2.execution_id, 2, None, 0, false).unwrap();
        store.mark_execution_running(&exec2.execution_id).unwrap();

        let err_disc = store
            .finish_discard_worker_cas(&w.worker_id, sw1.stop_gen, &stopped1, "late discard")
            .unwrap_err();
        assert!(err_disc.message().contains("ERR_WORKER_STOP_SUPERSEDED"), "{err_disc}");
        let err_pause = store.finish_pause_worker_cas(&w.worker_id, sw1.stop_gen, &stopped1).unwrap_err();
        assert!(err_pause.message().contains("ERR_WORKER_STOP_SUPERSEDED"), "{err_pause}");
        let err_rec =
            store.mark_stop_failed_reconciling(&w.worker_id, Some(sw1.stop_gen), "late timeout").unwrap_err();
        assert!(err_rec.message().contains("ERR_WORKER_STOP_SUPERSEDED"), "{err_rec}");
        // Verify exec2 / g-r7-2 was completely untouched!
        assert_eq!(store.get_worker(&w.worker_id).unwrap().active_graph_id.as_deref(), Some("g-r7-2"));
        assert_eq!(store.find_execution_by_graph_id("g-r7-2").unwrap().unwrap().status, "running");

        // #4: `mark_execution_reconciling` MUST preserve `active_graph_id`, set worker `stopping`,
        // preserve `active_execution_id`, and `begin_cancel_team_stop_cas` MUST still collect `g-r7-2`!
        let frozen =
            store.mark_execution_reconciling(&exec2.execution_id, "ownership mismatch timeout").unwrap();
        assert_eq!(frozen.status, TeamRunStatus::AwaitingUser);
        let w_rec = store.get_worker(&w.worker_id).unwrap();
        assert_eq!(w_rec.status, TeamWorkerStatus::Stopping);
        assert_eq!(w_rec.active_graph_id.as_deref(), Some("g-r7-2"));
        assert_eq!(frozen.features[0].active_execution_id.as_deref(), Some(exec2.execution_id.as_str()));

        let (cancel_stopping, cancel_graphs, _) =
            store.begin_cancel_team_stop_cas(&team.team_id).unwrap().unwrap();
        assert!(
            cancel_graphs.contains(&"g-r7-2".to_owned()),
            "begin_cancel_team_stop_cas MUST include reconciling execution graph: {cancel_graphs:?}"
        );
        let cancelled = store
            .finish_cancel_team_cas(&team.team_id, cancel_stopping.version, &cancel_graphs, "cancelled")
            .unwrap();
        assert_eq!(cancelled.status, TeamRunStatus::Cancelled);
        assert_eq!(store.find_execution_by_graph_id("g-r7-2").unwrap().unwrap().status, "cancelled");

        // #7: Real v6 DB upgrade with legacy `team_role_pending_inputs` row (empty `target_harness`/`target_model`):
        // unchanged-binding `resume_after_preflight_cas` MUST detect it and require explicit `migrate`/`discard`!
        let v6_dir = tempfile::tempdir().unwrap();
        {
            let db_path = v6_dir.path().join("teams_v2.db");
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE team_runs (
                    team_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, policy_version INTEGER NOT NULL DEFAULT 1,
                    session_id TEXT NOT NULL, goal TEXT NOT NULL, template_id TEXT,
                    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review', combo_test_cmd TEXT,
                    selected_feature_id TEXT, role_bindings_json TEXT NOT NULL,
                    required_roles_json TEXT NOT NULL DEFAULT '[]', unresolved_roles_json TEXT NOT NULL DEFAULT '[]',
                    max_review_rounds INTEGER NOT NULL DEFAULT 3, budget_cap_usd REAL NOT NULL,
                    target_branch TEXT NOT NULL, status TEXT NOT NULL,
                    missing_providers_json TEXT NOT NULL DEFAULT '[]', integration_proposal_json TEXT,
                    pending_merge_json TEXT, publish_receipt_json TEXT, legacy_merge_evidence_json TEXT,
                    publish_send_gen INTEGER NOT NULL DEFAULT 0, planning_round INTEGER NOT NULL DEFAULT 1,
                    planning_completed INTEGER NOT NULL DEFAULT 1, orchestrate_sub_round INTEGER NOT NULL DEFAULT 0,
                    lead_step_pending INTEGER NOT NULL DEFAULT 0, lead_trigger TEXT,
                    pending_lead_tool_results_json TEXT NOT NULL DEFAULT '[]', approval_id TEXT,
                    needs_resume INTEGER NOT NULL DEFAULT 0, error TEXT, version INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, finished_at_ms INTEGER
                );
                CREATE TABLE team_features (
                    team_id TEXT NOT NULL, feature_id TEXT NOT NULL, ord INTEGER NOT NULL,
                    title TEXT NOT NULL, description TEXT NOT NULL, role TEXT NOT NULL,
                    status TEXT NOT NULL, current_round INTEGER NOT NULL DEFAULT 0,
                    max_rounds INTEGER NOT NULL DEFAULT 3, implementer_worker_id TEXT,
                    reviewer_worker_id TEXT, active_execution_id TEXT, base_sha TEXT,
                    commit_sha TEXT, diff_ref TEXT, diff_stat TEXT, test_log TEXT,
                    latest_review_json TEXT, error TEXT, created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL, PRIMARY KEY (team_id, feature_id)
                );
                CREATE TABLE team_workers (
                    worker_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, feature_id TEXT,
                    name TEXT NOT NULL, role TEXT NOT NULL, harness TEXT NOT NULL,
                    model TEXT NOT NULL, effort TEXT, workspace_mode TEXT NOT NULL,
                    worktree_path TEXT, branch_name TEXT, worktree_repo_path TEXT,
                    worktree_base_sha TEXT, worktree_expected_head TEXT, status TEXT NOT NULL,
                    current_round INTEGER NOT NULL DEFAULT 0, active_graph_id TEXT,
                    active_approval_id TEXT, report_json TEXT,
                    superseded_by_rebind INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_executions (
                    execution_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, worker_id TEXT NOT NULL,
                    feature_id TEXT, phase TEXT NOT NULL, round INTEGER NOT NULL,
                    graph_id TEXT NOT NULL, approval_id TEXT, prompt_digest TEXT NOT NULL,
                    steer_ids_json TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL,
                    result_commit_sha TEXT, result_tree_sha TEXT, result_json TEXT,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_worker_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, worker_id TEXT NOT NULL, team_id TEXT NOT NULL,
                    direction TEXT NOT NULL, sender TEXT NOT NULL, content TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_tool_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, team_id TEXT NOT NULL, execution_id TEXT,
                    call_seq INTEGER, tool_name TEXT NOT NULL, args_json TEXT NOT NULL,
                    result_json TEXT, status TEXT NOT NULL, created_at_ms INTEGER NOT NULL, completed_at_ms INTEGER
                );
                CREATE TABLE team_templates (
                    template_id TEXT PRIMARY KEY, project_id TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL, description TEXT NOT NULL, role_bindings_json TEXT NOT NULL,
                    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review',
                    max_review_rounds INTEGER NOT NULL DEFAULT 3, builtin INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_owned_branches (
                    repo_path TEXT NOT NULL, branch_ref TEXT NOT NULL, project_id TEXT NOT NULL,
                    team_id TEXT NOT NULL, worker_id TEXT, expected_sha TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL, PRIMARY KEY (repo_path, branch_ref)
                );
                CREATE TABLE team_used_ids (kind TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (kind, id)) WITHOUT ROWID;
                CREATE TABLE team_role_pending_inputs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, team_id TEXT NOT NULL, role TEXT NOT NULL,
                    feature_id TEXT, direction TEXT NOT NULL, sender TEXT NOT NULL,
                    content TEXT NOT NULL, created_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_publish_authorizations (
                    publish_auth_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, send_gen INTEGER NOT NULL,
                    publisher_id TEXT NOT NULL, project_id TEXT NOT NULL, repo_path TEXT NOT NULL,
                    target_branch TEXT NOT NULL, target_ref TEXT NOT NULL, publish_ref TEXT NOT NULL,
                    expected_target_sha TEXT NOT NULL, candidate_sha TEXT NOT NULL,
                    test_digest TEXT NOT NULL, diff_object_sha256 TEXT NOT NULL,
                    verification_trust TEXT NOT NULL, policy_version INTEGER NOT NULL,
                    binding_digest TEXT NOT NULL, expires_at_ms INTEGER NOT NULL,
                    consumed_at_ms INTEGER NOT NULL, state TEXT NOT NULL, finalized_at_ms INTEGER,
                    UNIQUE(team_id, send_gen)
                );
                INSERT INTO team_runs VALUES (
                    'team-v6-staged', 'proj-1', 1, 'sess-1', 'v6 staged pending input', NULL,
                    'per_feature_review', NULL, NULL,
                    '{"implementer":{"alias":"neon","harness":"antigravity","model":"gemini-4-neon-high","effort":"high"},"lead":{"alias":"neon","harness":"antigravity","model":"gemini-4-neon-high","effort":"high"}}',
                    '["implementer","lead"]', '[]', 3, 20.0, 'main', 'paused', '[]',
                    NULL, NULL, NULL, NULL, 0, 1, 1, 0, 0, NULL, '[]', NULL, 0, NULL, 2, 1000, 1000, NULL
                );
                INSERT INTO team_features VALUES (
                    'team-v6-staged', 'f1', 0, 'F1', 'D1', 'implementer', 'fixing', 1, 3,
                    NULL, NULL, NULL, '1111', 'aaaa', '1111..aaaa', 'stat', 'log', NULL, NULL, 1000, 1000
                );
                INSERT INTO team_role_pending_inputs (team_id, role, feature_id, direction, sender, content, created_at_ms)
                VALUES ('team-v6-staged', 'implementer', 'f1', 'user_steer', 'user', 'LEGACY_V6_STEER', 1000);
                PRAGMA user_version = 6;
                "#,
            )
            .unwrap();
        }
        let v6_upgraded = TeamStore::open(v6_dir.path()).unwrap();
        let v6_team = v6_upgraded.get_team("team-v6-staged").unwrap();
        // Unchanged-binding resume WITHOUT `pending_input_action` MUST fail!
        let err_legacy = v6_upgraded
            .resume_after_preflight_cas(
                "team-v6-staged",
                v6_team.version,
                1,
                &bindings,
                TeamRunStatus::Running,
                None,
            )
            .unwrap_err();
        assert!(
            err_legacy.message().contains("ERR_REBIND_PENDING_INPUTS_ACTION_REQUIRED"),
            "v6 upgraded legacy staged pending input MUST block unchanged-binding resume: {err_legacy}"
        );
        // With `PendingInputAction::Migrate`, target runtime is stamped so replacement worker drains it!
        v6_upgraded
            .resume_after_preflight_cas(
                "team-v6-staged",
                v6_team.version,
                1,
                &bindings,
                TeamRunStatus::Running,
                Some(PendingInputAction::Migrate),
            )
            .unwrap();
        let (rep_w, _) = v6_upgraded
            .spawn_or_get_feature_worker(
                "team-v6-staged",
                1,
                "f1",
                FeatureWorkerSlot::Implementer,
                NewTeamWorkerInput {
                    team_id: "team-v6-staged".into(),
                    feature_id: Some("f1".into()),
                    name: "Neon Rep".into(),
                    role: "implementer".into(),
                    harness: "antigravity".into(),
                    model: "gemini-4-neon-high".into(),
                    effort: Some("high".into()),
                    workspace_mode: WorkspaceMode::WriteSubset,
                    worktree_path: None,
                    branch_name: None,
                    status: TeamWorkerStatus::Pending,
                },
            )
            .unwrap();
        let (drained, _) = v6_upgraded.list_pending_worker_inputs(&rep_w.worker_id).unwrap();
        assert!(
            drained.iter().any(|m| m.content.contains("LEGACY_V6_STEER")),
            "migrated v6 staged input MUST be drained into replacement worker: {drained:?}"
        );
    }

    #[test]
    fn list_teams_filtered_supports_status_filter_and_stable_pagination_past_200() {
        let dir = tempfile::tempdir().unwrap();
        let store = TeamStore::open(dir.path()).unwrap();

        // Insert 205 teams into ONE single session (`sess-single`) where the oldest (index 0, 205th
        // newest) is `awaiting_integration`, plus 13 sibling sessions where the 13th sibling also
        // holds an `awaiting_integration` team, plus same-millisecond ties to verify deterministic
        // `(created_at_ms DESC, team_id ASC)` paging across boundaries.
        {
            let conn = store.db();
            let insert_row = |tid: &str, sess: &str, status: &str, ts: i64| {
                conn.execute(
                    "INSERT INTO team_runs (
                        team_id, project_id, policy_version, session_id, goal, template_id,
                        loop_policy, combo_test_cmd, selected_feature_id, role_bindings_json,
                        max_review_rounds, budget_cap_usd, target_branch, status,
                        missing_providers_json, integration_proposal_json, pending_merge_json,
                        approval_id, needs_resume, error, version, created_at_ms, updated_at_ms,
                        finished_at_ms
                    ) VALUES (
                        ?1, 'proj-1', 1, ?2, ?1, NULL,
                        'per_feature_review', NULL, NULL, '{}',
                        3, 20.0, 'main', ?3,
                        '[]', NULL, NULL,
                        NULL, 0, NULL, 1, ?4, ?4, NULL
                    )",
                    params![tid, sess, status, ts],
                )
                .unwrap();
            };

            // Oldest team in sess-single (#205 newest) is awaiting_integration
            insert_row("team-single-000", "sess-single", "awaiting_integration", 1000);
            for i in 1..205 {
                let tid = format!("team-single-{i:03}");
                // Give indices 100..105 identical timestamps to test deterministic tie-breaking across page boundary
                let ts = if (100..=105).contains(&i) { 5000 } else { 1000 + i as i64 * 10 };
                insert_row(&tid, "sess-single", "completed", ts);
            }
            for s in 1..=13 {
                let sess = format!("sess-sib-{s:02}");
                let tid = format!("team-sib-{s:02}");
                let st = if s == 13 { "awaiting_integration" } else { "completed" };
                insert_row(&tid, &sess, st, 500 - s as i64);
            }
        }

        // 1) Status filter MUST immediately surface BOTH the 205th team in `sess-single` AND
        // the 13th sibling session's `awaiting_integration` team!
        let (awaiting, awaiting_more) = store
            .list_teams_filtered(Some("proj-1"), None, Some(&[TeamRunStatus::AwaitingIntegration]), 0, 200)
            .unwrap();
        assert!(!awaiting_more);
        let awaiting_ids: Vec<&str> = awaiting.iter().map(|t| t.team_id.as_str()).collect();
        assert_eq!(awaiting_ids, vec!["team-single-000", "team-sib-13"]);

        // 2) Full offset pagination over `sess-single` MUST return all 205 rows with zero duplicates
        // or skips across the identical-timestamp boundary.
        let mut collected = Vec::new();
        let mut offset = 0usize;
        loop {
            let (page, has_more) =
                store.list_teams_filtered(Some("proj-1"), Some("sess-single"), None, offset, 100).unwrap();
            assert!(!page.is_empty());
            offset += page.len();
            collected.extend(page.into_iter().map(|t| t.team_id));
            if !has_more {
                break;
            }
        }
        assert_eq!(collected.len(), 205);
        let unique: HashSet<&str> = collected.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), 205, "pagination across >200 rows & ties must not duplicate or skip");
        assert_eq!(collected.last().map(String::as_str), Some("team-single-000"));

        // 3) Empty statuses filter returns empty cleanly.
        let (empty, empty_more) = store.list_teams_filtered(Some("proj-1"), None, Some(&[]), 0, 50).unwrap();
        assert!(empty.is_empty() && !empty_more);
    }

    #[test]
    fn list_teams_page_budgeted_respects_frame_limit_and_keyset_cursor_under_shrinking_set() {
        let dir = tempfile::tempdir().unwrap();
        let store = TeamStore::open(dir.path()).unwrap();

        // 1) Large-page byte budget test: 60 large completed teams (~75 KiB each -> >4.5 MiB total)
        // + 1 oldest `awaiting_integration` team. With `MAX_TEAM_LIST_RESPONSE_BYTES` (2 MiB < 4 MiB
        // `MAX_LOCAL_FRAME`), every page MUST stay strictly below 4 MiB and cursor-paging MUST reach
        // all 61 teams including the oldest `awaiting_integration` team!
        let big_goal = format!("12 features {}", "x".repeat(6000));
        let big_desc = "y".repeat(6000);
        {
            let conn = store.db();
            for i in 0..61 {
                let tid = format!("team-big-{i:03}");
                let status = if i == 0 { "awaiting_integration" } else { "completed" };
                let ts = 10_000 + i as i64 * 10;
                conn.execute(
                    "INSERT INTO team_runs (
                        team_id, project_id, policy_version, session_id, goal, template_id,
                        loop_policy, combo_test_cmd, selected_feature_id, role_bindings_json,
                        max_review_rounds, budget_cap_usd, target_branch, status,
                        missing_providers_json, integration_proposal_json, pending_merge_json,
                        approval_id, needs_resume, error, version, created_at_ms, updated_at_ms,
                        finished_at_ms
                    ) VALUES (
                        ?1, 'proj-big', 1, 'sess-big', ?2, NULL,
                        'per_feature_review', NULL, NULL, '{}',
                        3, 20.0, 'main', ?3,
                        '[]', NULL, NULL,
                        NULL, 0, NULL, 1, ?4, ?4, NULL
                    )",
                    params![tid, big_goal, status, ts],
                )
                .unwrap();
                for f in 0..12 {
                    conn.execute(
                        "INSERT INTO team_features (
                            team_id, feature_id, ord, title, description, role, status,
                            current_round, max_rounds, implementer_worker_id, reviewer_worker_id,
                            active_execution_id, base_sha, commit_sha, diff_ref, diff_stat,
                            test_log, latest_review_json, error, updated_at_ms
                        ) VALUES (
                            ?1, ?2, ?3, ?4, ?5, 'implementer', 'passed',
                            1, 3, NULL, NULL,
                            NULL, NULL, NULL, NULL, NULL,
                            NULL, NULL, NULL, ?6
                        )",
                        params![tid, format!("f-{f:02}"), f as i64, format!("Feature {f}"), big_desc, ts],
                    )
                    .unwrap();
                }
            }
        }

        let mut seen_big = Vec::new();
        let mut cursor: Option<TeamListCursor> = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            let page = store
                .list_teams_page_budgeted(
                    Some("proj-big"),
                    None,
                    None,
                    cursor.as_ref(),
                    0,
                    200,
                    MAX_TEAM_LIST_RESPONSE_BYTES,
                )
                .unwrap();
            let serialized = serde_json::to_vec(&page).unwrap();
            assert!(
                serialized.len() <= MAX_TEAM_LIST_RESPONSE_BYTES,
                "every v2.team.list page (including cursor) MUST stay <= 2 MiB budget, got {}",
                serialized.len()
            );
            assert!(!page.teams.is_empty());
            if pages == 1 {
                assert!(page.has_more, "61 x ~75 KiB teams MUST split across pages");
                assert_eq!(
                    page.next_offset,
                    Some(page.teams.len()),
                    "next_offset must advance by actual returned count, not requested limit"
                );
            }
            seen_big.extend(page.teams.into_iter().map(|t| t.team_id));
            if !page.has_more {
                assert!(page.next_cursor.is_none());
                break;
            }
            cursor = page.next_cursor;
            assert!(cursor.is_some());
        }
        assert!(pages >= 2, "must split into multiple frame-safe pages");
        assert_eq!(seen_big.len(), 61);
        assert_eq!(seen_big.last().map(String::as_str), Some("team-big-000"));

        // 2) Single oversized row with EMPTY features & >2 MiB non-feature top-level fields
        // (`combo_test_cmd` = 2.6 MiB ASCII + large `role_bindings`) MUST STILL compact strictly
        // <= 2 MiB (and <= tight 8 KiB budget), set `list_summary_truncated = true`, preserve
        // identity + approval_id + integration_proposal 5-tuple, and allow paging to the next row!
        let huge_cmd = "a".repeat(2_600_000);
        let huge_prop = IntegrationProposal {
            target_branch: "main".into(),
            candidate_branch: "wovra/team-huge-cmd/cand".into(),
            candidate_sha: "c".repeat(40),
            expected_target_sha: "d".repeat(40),
            policy_version: 7,
            diff_stat: "z".repeat(400_000),
            diff_total_bytes: 1234,
            diff_complete: true,
            diff_object_sha256: "e".repeat(64),
            combo_test_cmd: Some(huge_cmd.clone()),
            tests_run: true,
            tests_passed: true,
            test_digest: Some("f".repeat(64)),
            test_output: "w".repeat(400_000),
            feature_commits: Vec::new(),
            publish_ref: None,
            publish_auth_id: None,
            publisher_id: None,
            send_gen: None,
            approved_at_ms: None,
            merged_sha: None,
        };
        let huge_prop_json = serde_json::to_string(&huge_prop).unwrap();
        let mut huge_bindings = BTreeMap::new();
        for k in 0..400 {
            huge_bindings.insert(
                format!("role_{k:03}"),
                RoleRuntimeBinding {
                    alias: Some(format!("alias_{k:03}")),
                    harness: "codex".into(),
                    model: "m".repeat(1000),
                    effort: Some("high".into()),
                },
            );
        }
        let huge_bindings_json = serde_json::to_string(&huge_bindings).unwrap();
        {
            let conn = store.db();
            conn.execute(
                "INSERT INTO team_runs (
                    team_id, project_id, policy_version, session_id, goal, template_id,
                    loop_policy, combo_test_cmd, selected_feature_id, role_bindings_json,
                    max_review_rounds, budget_cap_usd, target_branch, status,
                    missing_providers_json, integration_proposal_json, pending_merge_json,
                    approval_id, needs_resume, error, version, created_at_ms, updated_at_ms,
                    finished_at_ms
                ) VALUES (
                    'team-huge-cmd', 'proj-huge', 7, 'sess-huge', 'Huge top-level row', NULL,
                    'per_feature_review', ?1, NULL, ?2,
                    3, 20.0, 'main', 'awaiting_integration',
                    '[]', ?3, NULL,
                    'ap-huge-1', 0, NULL, 9, 50000, 50000, NULL
                )",
                params![huge_cmd, huge_bindings_json, huge_prop_json],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO team_runs (
                    team_id, project_id, policy_version, session_id, goal, template_id,
                    loop_policy, combo_test_cmd, selected_feature_id, role_bindings_json,
                    max_review_rounds, budget_cap_usd, target_branch, status,
                    missing_providers_json, integration_proposal_json, pending_merge_json,
                    approval_id, needs_resume, error, version, created_at_ms, updated_at_ms,
                    finished_at_ms
                ) VALUES (
                    'team-after-huge', 'proj-huge', 7, 'sess-huge', 'Next awaiting team', NULL,
                    'per_feature_review', NULL, NULL, '{}',
                    3, 20.0, 'main', 'awaiting_integration',
                    '[]', NULL, NULL,
                    NULL, 0, NULL, 1, 40000, 40000, NULL
                )",
                [],
            )
            .unwrap();
        }

        // First assert at the real 2 MiB budget: final response (including cursor) <= 2 MiB!
        let p_huge_1 = store
            .list_teams_page_budgeted(
                Some("proj-huge"),
                None,
                None,
                None,
                0,
                200,
                MAX_TEAM_LIST_RESPONSE_BYTES,
            )
            .unwrap();
        assert_eq!(p_huge_1.teams.len(), 1);
        assert_eq!(p_huge_1.teams[0].team_id, "team-huge-cmd");
        assert!(p_huge_1.teams[0].list_summary_truncated);
        assert_eq!(p_huge_1.teams[0].approval_id.as_deref(), Some("ap-huge-1"));
        let kept_prop = p_huge_1.teams[0]
            .integration_proposal
            .as_ref()
            .expect("integration proposal 5-tuple must survive compaction");
        assert_eq!(kept_prop.candidate_sha, "c".repeat(40));
        assert_eq!(kept_prop.expected_target_sha, "d".repeat(40));
        assert_eq!(kept_prop.diff_object_sha256, "e".repeat(64));
        assert_eq!(kept_prop.test_digest.as_deref(), Some("f".repeat(64).as_str()));
        assert_eq!(kept_prop.policy_version, 7);
        assert!(p_huge_1.has_more);
        let p_huge_1_bytes = serde_json::to_vec(&p_huge_1).unwrap().len();
        assert!(
            p_huge_1_bytes <= MAX_TEAM_LIST_RESPONSE_BYTES,
            "full serialized page with huge non-feature fields MUST be <= 2 MiB, got {p_huge_1_bytes}"
        );
        // Cursor advances cleanly to the next awaiting team!
        let p_huge_2 = store
            .list_teams_page_budgeted(
                Some("proj-huge"),
                None,
                None,
                p_huge_1.next_cursor.as_ref(),
                0,
                200,
                MAX_TEAM_LIST_RESPONSE_BYTES,
            )
            .unwrap();
        assert_eq!(p_huge_2.teams.len(), 1);
        assert_eq!(p_huge_2.teams[0].team_id, "team-after-huge");
        assert!(!p_huge_2.teams[0].list_summary_truncated);
        assert!(!p_huge_2.has_more);

        // Also assert at an extreme 8 KiB budget that full response (including cursor) <= 8 KiB!
        let tiny_budget = 8 * 1024;
        let p_tiny_1 =
            store.list_teams_page_budgeted(Some("proj-huge"), None, None, None, 0, 200, tiny_budget).unwrap();
        let p_tiny_1_bytes = serde_json::to_vec(&p_tiny_1).unwrap().len();
        assert!(
            p_tiny_1_bytes <= tiny_budget,
            "full serialized response must stay <= tight budget: {p_tiny_1_bytes} <= {tiny_budget}"
        );
        assert_eq!(p_tiny_1.teams[0].team_id, "team-huge-cmd");
        assert!(p_tiny_1.teams[0].list_summary_truncated);
        assert!(p_tiny_1.has_more);
        let p_tiny_2 = store
            .list_teams_page_budgeted(
                Some("proj-huge"),
                None,
                None,
                p_tiny_1.next_cursor.as_ref(),
                0,
                200,
                tiny_budget,
            )
            .unwrap();
        assert_eq!(p_tiny_2.teams.len(), 1);
        assert_eq!(p_tiny_2.teams[0].team_id, "team-after-huge");

        // 3) Keyset cursor under shrinking non-terminal set (P2): 201 non-terminal teams where the
        // oldest (#201) is `awaiting_integration`. After reading page 1 (200 rows), team #1 becomes
        // `completed` (shrinking the filtered set to 200). Page 2 using `next_cursor` MUST still
        // return the unchanged 201st `awaiting_integration` team!
        {
            let conn = store.db();
            for i in 0..201 {
                let tid = format!("team-shrink-{i:03}");
                let status = if i == 0 { "awaiting_integration" } else { "running" };
                let ts = 20_000 + i as i64 * 10;
                conn.execute(
                    "INSERT INTO team_runs (
                        team_id, project_id, policy_version, session_id, goal, template_id,
                        loop_policy, combo_test_cmd, selected_feature_id, role_bindings_json,
                        max_review_rounds, budget_cap_usd, target_branch, status,
                        missing_providers_json, integration_proposal_json, pending_merge_json,
                        approval_id, needs_resume, error, version, created_at_ms, updated_at_ms,
                        finished_at_ms
                    ) VALUES (
                        ?1, 'proj-shrink', 1, 'sess-shrink', ?1, NULL,
                        'per_feature_review', NULL, NULL, '{}',
                        3, 20.0, 'main', ?2,
                        '[]', NULL, NULL,
                        NULL, 0, NULL, 1, ?3, ?3, NULL
                    )",
                    params![tid, status, ts],
                )
                .unwrap();
            }
        }
        let non_term = [TeamRunStatus::Running, TeamRunStatus::AwaitingIntegration];
        let shrink_p1 = store
            .list_teams_page_budgeted(
                Some("proj-shrink"),
                None,
                Some(&non_term),
                None,
                0,
                200,
                MAX_TEAM_LIST_RESPONSE_BYTES,
            )
            .unwrap();
        assert_eq!(shrink_p1.teams.len(), 200);
        assert!(shrink_p1.has_more);
        let c1 = shrink_p1.next_cursor.clone().expect("must emit keyset next_cursor");

        // Now complete the newest team (`team-shrink-200`) between page 1 and page 2!
        {
            let conn = store.db();
            conn.execute("UPDATE team_runs SET status = 'completed' WHERE team_id = 'team-shrink-200'", [])
                .unwrap();
        }
        // Keyset cursor still returns `team-shrink-000` (unlike OFFSET 200 which would return empty!)
        let shrink_p2 = store
            .list_teams_page_budgeted(
                Some("proj-shrink"),
                None,
                Some(&non_term),
                Some(&c1),
                0,
                200,
                MAX_TEAM_LIST_RESPONSE_BYTES,
            )
            .unwrap();
        assert_eq!(
            shrink_p2.teams.iter().map(|t| t.team_id.as_str()).collect::<Vec<_>>(),
            vec!["team-shrink-000"]
        );
        assert!(!shrink_p2.has_more);
    }

    /// A store of schema 5 with a team in the middle of a review with the graph `g-v5-rev`.
    const V5_REVIEWING: &str = r#"
                CREATE TABLE team_runs (
                    team_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, policy_version INTEGER NOT NULL,
                    session_id TEXT NOT NULL, goal TEXT NOT NULL, template_id TEXT,
                    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review', combo_test_cmd TEXT,
                    selected_feature_id TEXT, role_bindings_json TEXT NOT NULL,
                    required_roles_json TEXT NOT NULL DEFAULT '[]', unresolved_roles_json TEXT NOT NULL DEFAULT '[]',
                    max_review_rounds INTEGER NOT NULL DEFAULT 3, budget_cap_usd REAL NOT NULL DEFAULT 20.0,
                    target_branch TEXT NOT NULL, status TEXT NOT NULL,
                    missing_providers_json TEXT NOT NULL DEFAULT '[]', integration_proposal_json TEXT,
                    pending_merge_json TEXT, publish_receipt_json TEXT, legacy_merge_evidence_json TEXT,
                    publish_send_gen INTEGER NOT NULL DEFAULT 0, planning_round INTEGER NOT NULL DEFAULT 1,
                    planning_completed INTEGER NOT NULL DEFAULT 1, orchestrate_sub_round INTEGER NOT NULL DEFAULT 0,
                    lead_step_pending INTEGER NOT NULL DEFAULT 0, lead_trigger TEXT,
                    pending_lead_tool_results_json TEXT NOT NULL DEFAULT '[]', approval_id TEXT,
                    needs_resume INTEGER NOT NULL DEFAULT 0, error TEXT, version INTEGER NOT NULL DEFAULT 1,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, finished_at_ms INTEGER
                );
                CREATE TABLE team_features (
                    team_id TEXT NOT NULL, feature_id TEXT NOT NULL, ord INTEGER NOT NULL,
                    title TEXT NOT NULL, description TEXT NOT NULL, role TEXT NOT NULL,
                    status TEXT NOT NULL, current_round INTEGER NOT NULL DEFAULT 0,
                    max_rounds INTEGER NOT NULL DEFAULT 3, implementer_worker_id TEXT,
                    reviewer_worker_id TEXT, active_execution_id TEXT, base_sha TEXT,
                    commit_sha TEXT, diff_ref TEXT, diff_stat TEXT, test_log TEXT,
                    latest_review_json TEXT, error TEXT, created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL, PRIMARY KEY (team_id, feature_id)
                );
                CREATE TABLE team_workers (
                    worker_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, feature_id TEXT,
                    name TEXT NOT NULL, role TEXT NOT NULL, harness TEXT NOT NULL,
                    model TEXT NOT NULL, effort TEXT, workspace_mode TEXT NOT NULL,
                    worktree_path TEXT, branch_name TEXT, worktree_repo_path TEXT,
                    worktree_base_sha TEXT, worktree_expected_head TEXT, status TEXT NOT NULL,
                    current_round INTEGER NOT NULL DEFAULT 0, active_graph_id TEXT,
                    active_approval_id TEXT, report_json TEXT,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_executions (
                    execution_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, worker_id TEXT NOT NULL,
                    feature_id TEXT, phase TEXT NOT NULL, round INTEGER NOT NULL,
                    graph_id TEXT NOT NULL, approval_id TEXT, prompt_digest TEXT NOT NULL,
                    steer_ids_json TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL,
                    result_commit_sha TEXT, result_tree_sha TEXT, result_json TEXT,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_worker_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, worker_id TEXT NOT NULL, team_id TEXT NOT NULL,
                    direction TEXT NOT NULL, sender TEXT NOT NULL, content TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_tool_calls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, team_id TEXT NOT NULL, execution_id TEXT,
                    call_seq INTEGER, tool_name TEXT NOT NULL, args_json TEXT NOT NULL,
                    result_json TEXT, status TEXT NOT NULL, created_at_ms INTEGER NOT NULL, completed_at_ms INTEGER
                );
                CREATE TABLE team_templates (
                    template_id TEXT PRIMARY KEY, project_id TEXT NOT NULL DEFAULT '',
                    name TEXT NOT NULL, description TEXT NOT NULL, role_bindings_json TEXT NOT NULL,
                    loop_policy TEXT NOT NULL DEFAULT 'per_feature_review',
                    max_review_rounds INTEGER NOT NULL DEFAULT 3, builtin INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE team_owned_branches (
                    repo_path TEXT NOT NULL, branch_ref TEXT NOT NULL, project_id TEXT NOT NULL,
                    team_id TEXT NOT NULL, worker_id TEXT, expected_sha TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL, PRIMARY KEY (repo_path, branch_ref)
                );
                CREATE TABLE team_used_ids (kind TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (kind, id)) WITHOUT ROWID;

                INSERT INTO team_runs VALUES (
                    'team-v5-rebind', 'proj-1', 1, 'sess-1', 'v5 reviewing rebind', NULL,
                    'per_feature_review', NULL, NULL,
                    '{"implementer":{"alias":"astra","harness":"codex","model":"gpt-6.3-astra","effort":"high"},"reviewer":{"alias":"astra","harness":"codex","model":"gpt-6.3-astra","effort":"high"}}',
                    '["implementer","reviewer"]', '[]', 3, 20.0, 'main', 'running', '[]',
                    NULL, NULL, NULL, NULL, 0, 1, 1, 0, 0, NULL, '[]', NULL, 0, NULL, 3, 1000, 1000, NULL
                );
                INSERT INTO team_workers VALUES (
                    'wrk-v5-old-impl', 'team-v5-rebind', 'f1', 'Neon Old', 'implementer',
                    'antigravity', 'gemini-4-neon-high', 'high', 'write_subset', NULL, NULL, NULL, NULL, NULL,
                    'cancelled', 1, NULL, NULL, '{"summary":"r1 done","commit_sha":"aaaa"}', 1000, 1000
                );
                INSERT INTO team_workers VALUES (
                    'wrk-v5-rev', 'team-v5-rebind', 'f1', 'Astra Rev', 'reviewer',
                    'codex', 'gpt-6.3-astra', 'high', 'read_only_snapshot', NULL, NULL, NULL, NULL, NULL,
                    'running', 1, 'g-v5-rev', NULL, NULL, 1000, 1000
                );
                INSERT INTO team_features VALUES (
                    'team-v5-rebind', 'f1', 0, 'F1', 'Desc', 'implementer', 'reviewing', 0, 3,
                    'wrk-v5-old-impl', 'wrk-v5-rev', 'exec-v5-rev', '1111', 'aaaa', '1111..aaaa',
                    'stat', 'log', NULL, NULL, 1000, 1000
                );
                INSERT INTO team_executions VALUES (
                    'exec-v5-rev', 'team-v5-rebind', 'wrk-v5-rev', 'f1', 'review', 1,
                    'g-v5-rev', NULL, 'dig', '[]', 'running', NULL, NULL, NULL, 1000, 1000
                );
                PRAGMA user_version = 5;
                "#;

    #[test]
    fn an_old_graph_is_registered_only_if_it_is_of_one_team() {
        let open = |more: &str| {
            let dir = tempfile::tempdir().unwrap();
            let conn = Connection::open(dir.path().join(FILE_NAME)).unwrap();
            conn.execute_batch(V5_REVIEWING).unwrap();
            // Another team with a worker.
            conn.execute_batch(
                "CREATE TEMP TABLE r AS SELECT * FROM team_runs; UPDATE r SET team_id = 'team-b';
                 INSERT INTO team_runs SELECT * FROM r;
                 CREATE TEMP TABLE w AS SELECT * FROM team_workers WHERE role = 'reviewer';
                 UPDATE w SET team_id = 'team-b', worker_id = 'wrk-b', active_graph_id = NULL;
                 INSERT INTO team_workers SELECT * FROM w;
                 CREATE TEMP TABLE f AS SELECT * FROM team_features;
                 UPDATE f SET team_id = 'team-b', reviewer_worker_id = 'wrk-b', active_execution_id = NULL;
                 INSERT INTO team_features SELECT * FROM f;
                 CREATE TEMP TABLE e AS SELECT * FROM team_executions;
                 UPDATE e SET team_id = 'team-b', worker_id = 'wrk-b', execution_id = 'exec-b';",
            )
            .unwrap();
            conn.execute_batch(more).unwrap();
            drop(conn);
            let store = TeamStore::open(dir.path()).unwrap();
            (dir, store)
        };
        let owner = |store: &TeamStore| -> Option<String> {
            let sql = "SELECT team_id FROM team_graphs WHERE graph_id = 'g-v5-rev'";
            store.db().query_row(sql, [], |r| r.get(0)).optional().unwrap()
        };
        let status = |store: &TeamStore, id: &str| load_execution_in(&store.db(), id).unwrap().status;

        // It is of nobody else.
        let (_dir, store) = open("");
        assert_eq!(owner(&store).as_deref(), Some("team-v5-rebind"));
        let claim = store.claim_review("team-v5-rebind", "f1").unwrap();
        assert!(matches!(claim, ReviewClaim::Claimed(_, e) if e.execution_id == "exec-v5-rev"));
        assert_eq!(store.get_team("team-b").unwrap().status, TeamRunStatus::Running);

        let register = "CREATE TABLE team_graphs (graph_id TEXT PRIMARY KEY, team_id TEXT NOT NULL,
                                                  created_at_ms INTEGER NOT NULL);
                        INSERT INTO team_graphs VALUES ('g-v5-rev', 'team-b', 999);";
        let ended = "UPDATE team_runs SET status = 'cancelled' WHERE team_id = 'team-b';
                     UPDATE e SET status = 'cancelled';";
        let active = "UPDATE team_workers SET active_graph_id = 'g-v5-rev' WHERE worker_id = 'wrk-b';
                      UPDATE team_features SET active_execution_id = 'exec-b' WHERE team_id = 'team-b';";
        let mut cases = vec![(register.to_owned(), None)];
        for at in [999, 1001] {
            for (other, then) in [(ended, "cancelled"), (active, "reconciling")] {
                let more = format!(
                    "{other} UPDATE e SET created_at_ms = {at}; INSERT INTO team_executions SELECT * FROM e;"
                );
                cases.push((more, Some(then)));
            }
        }
        // The worker is of the other team.
        cases.push(("UPDATE team_executions SET worker_id = 'wrk-b'".into(), None));
        for (more, other) in cases {
            let (_dir, store) = open(&more);
            assert_eq!(owner(&store), None, "{more}");
            assert!(store.is_team_graph("g-v5-rev").unwrap(), "{more}");
            assert_eq!(status(&store, "exec-v5-rev"), "reconciling", "{more}");
            let team = store.get_team("team-v5-rebind").unwrap();
            assert_eq!(team.status, TeamRunStatus::AwaitingUser, "{more}");
            assert_eq!(team.features[0].status, TeamFeatureStatus::AwaitingUser, "{more}");
            if let Some(then) = other {
                assert_eq!(status(&store, "exec-b"), then, "{more}");
                let is = store.get_team("team-b").unwrap().status;
                let ended = then == "cancelled";
                assert_eq!(
                    is,
                    if ended { TeamRunStatus::Cancelled } else { TeamRunStatus::AwaitingUser },
                    "{more}"
                );
            }
            // Not even if it goes on.
            store
                .db()
                .execute_batch(
                    "UPDATE team_runs SET status = 'running'; UPDATE team_features SET status = 'reviewing';
                     UPDATE team_workers SET status = 'running';",
                )
                .unwrap();
            let claim = store.claim_review("team-v5-rebind", "f1").unwrap();
            assert!(matches!(claim, ReviewClaim::Conflict(_)), "{more}: {claim:?}");
        }
    }
}
