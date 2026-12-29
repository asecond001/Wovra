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
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use wovra_m1::{
    ErrorCode, M1Error, now_wall_ms,
    util::{ensure_private_dir, validate_id},
};

const FILE_NAME: &str = "teams_v2.db";
const SCHEMA_VERSION: i64 = 3;

pub const DEFAULT_MAX_REVIEW_ROUNDS: u32 = 3;
pub const HARD_MAX_REVIEW_ROUNDS: u32 = 5;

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
    publish_send_gen INTEGER NOT NULL DEFAULT 0,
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

-- IDs are never reused, even after deletion.
CREATE TABLE IF NOT EXISTS team_used_ids (
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    PRIMARY KEY (kind, id)
) WITHOUT ROWID;
"#;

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
pub enum TeamRunStatus {
    Planning,
    AwaitingAuth,
    AwaitingApproval,
    Running,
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
    pub approved_at_ms: Option<u64>,
    #[serde(default)]
    pub merged_sha: Option<String>,
}

/// Durably persisted single-publisher merge intent written BEFORE executing the atomic
/// `git update-ref --stdin` transaction (ADR-002 §1.6) so daemon crashes between Git publication
/// and SQLite finalization are reconciled deterministically without double publish or false completion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingTeamMerge {
    pub publish_auth_id: String,
    pub publisher_id: String,
    pub send_gen: u64,
    pub target_branch: String,
    pub target_ref: String,
    pub publish_ref: String,
    pub expected_target_sha: String,
    pub candidate_sha: String,
    pub test_digest: String,
    pub diff_object_sha256: String,
    pub policy_version: u64,
    pub recorded_at_ms: u64,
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
    pub approval_id: Option<String>,
    pub needs_resume: bool,
    pub error: Option<String>,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub finished_at_ms: Option<u64>,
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
    pub report_json: Option<Value>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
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
    pub worker_id: String,
    pub feature_id: Option<String>,
    pub phase: String,
    pub round: u32,
    pub graph_id: String,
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

pub struct TeamStore {
    conn: Mutex<Connection>,
}

fn has_column(tx: &Transaction<'_>, table: &str, column: &str) -> Result<bool, M1Error> {
    let n: i64 = tx.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        params![table, column],
        |r| r.get(0),
    )?;
    Ok(n > 0)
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
            ("team_runs", "publish_send_gen", "INTEGER NOT NULL DEFAULT 0"),
            ("team_runs", "needs_resume", "INTEGER NOT NULL DEFAULT 0"),
            ("team_features", "active_execution_id", "TEXT"),
            ("team_workers", "worktree_repo_path", "TEXT"),
            ("team_workers", "worktree_base_sha", "TEXT"),
            ("team_workers", "worktree_expected_head", "TEXT"),
            ("team_workers", "active_approval_id", "TEXT"),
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

        // Safe upgrade from legacy schema (v1 / v2 -> v3) (#1):
        // 1. Backfill any active_graph_id on workers that has no execution row into a `reconciling`
        //    execution and freeze the parent non-terminal team into `awaiting_user` so it can NEVER
        //    be silently recreated & double-billed.
        if version > 0 && version < SCHEMA_VERSION {
            let now = now_wall_ms() as i64;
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
                           error = 'ERR_MIGRATED_EXECUTION_RECONCILING: active v1 execution frozen for manual reconciliation',
                           updated_at_ms = ?3
                         WHERE team_id = ?1 AND feature_id = ?2 AND status NOT IN ('passed','cancelled','failed')",
                        params![tid, fid_s, now],
                    )?;
                }
                tx.execute(
                    "UPDATE team_runs SET status = 'awaiting_user', approval_id = NULL, needs_resume = 0,
                       error = 'ERR_MIGRATED_EXECUTION_RECONCILING: active v1 execution frozen for manual reconciliation',
                       version = version + 1, updated_at_ms = ?2
                     WHERE team_id = ?1 AND status NOT IN ('completed','failed','cancelled')",
                    params![tid, now],
                )?;
            }

            // 2. Explicitly invalidate any legacy integration_proposal_json missing new mandatory
            //    fields (e.g. policy_version/diff_object_sha256/diff_complete) so reads never crash
            //    on deserialization and legacy unverified proposals can never be approved!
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
        }

        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
    }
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
        let store = Self { conn: Mutex::new(conn) };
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

    pub fn list_teams(
        &self,
        project_id: Option<&str>,
        session_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TeamRun>, M1Error> {
        let conn = self.db();
        let limit = limit.clamp(1, 200) as i64;
        let ids: Vec<String> = match (project_id, session_id) {
            (Some(pid), Some(sid)) => {
                let mut st = conn.prepare(
                    "SELECT team_id FROM team_runs WHERE project_id = ?1 AND session_id = ?2
                     ORDER BY created_at_ms DESC LIMIT ?3",
                )?;
                let rows = st.query_map(params![pid, sid, limit], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            }
            (Some(pid), None) => {
                let mut st = conn.prepare(
                    "SELECT team_id FROM team_runs WHERE project_id = ?1
                     ORDER BY created_at_ms DESC LIMIT ?2",
                )?;
                let rows = st.query_map(params![pid, limit], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            }
            (None, Some(sid)) => {
                let mut st = conn.prepare(
                    "SELECT team_id FROM team_runs WHERE session_id = ?1
                     ORDER BY created_at_ms DESC LIMIT ?2",
                )?;
                let rows = st.query_map(params![sid, limit], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            }
            (None, None) => {
                let mut st =
                    conn.prepare("SELECT team_id FROM team_runs ORDER BY created_at_ms DESC LIMIT ?1")?;
                let rows = st.query_map([limit], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            }
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_team_in(&conn, &id)?);
        }
        Ok(out)
    }

    /// Teams needing orchestration, approval reconciliation, or pending merge reconciliation on startup.
    pub fn resumable_teams(&self) -> Result<Vec<TeamRun>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT team_id FROM team_runs
             WHERE status IN ('planning', 'running', 'awaiting_approval')
                OR pending_merge_json IS NOT NULL
                OR needs_resume = 1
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

    /// Replaces planned features and updates `loop_policy` while team is still in `planning` (CAS).
    pub fn replace_features_cas(
        &self,
        team_id: &str,
        expected_version: u64,
        features: &[NewTeamFeatureInput],
        loop_policy: &str,
        max_rounds: u32,
    ) -> Result<TeamRun, M1Error> {
        validate_loop_policy(loop_policy)?;
        let now = now_wall_ms() as i64;
        self.write(|tx| {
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
            load_team_in(tx, team_id)
        })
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
    /// project's current `policy_version`, optionally updating resolved role bindings (#7, #9).
    pub fn resume_after_preflight_cas(
        &self,
        team_id: &str,
        expected_version: u64,
        new_policy_version: u64,
        updated_bindings: &BTreeMap<String, RoleRuntimeBinding>,
        next_status: TeamRunStatus,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let bindings_json = serde_json::to_string(updated_bindings)?;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingAuth, TeamRunStatus::Paused],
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

    pub fn set_integration_proposal_cas(
        &self,
        team_id: &str,
        expected_version: Option<u64>,
        proposal: &IntegrationProposal,
        status: TeamRunStatus,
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
            require_cas_and_non_terminal(&cur, expected_version, &[])?;
            tx.execute(
                "UPDATE team_runs
                 SET integration_proposal_json = ?2, status = ?3, error = NULL, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?4,
                     finished_at_ms = COALESCE(?5, finished_at_ms)
                 WHERE team_id = ?1",
                params![team_id, json_str, status.as_str(), now, finished],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Freezes a single-publisher `PendingTeamMerge` intent with unique `publish_auth_id`,
    /// monotonic `send_gen`, and independent `publish_ref` BEFORE mutating Git (ADR-002 §1.6).
    #[allow(clippy::too_many_arguments)]
    pub fn begin_pending_merge(
        &self,
        team_id: &str,
        expected_version: u64,
        expected_policy_version: u64,
        publisher_id: &str,
        target_branch: &str,
        target_ref: &str,
        expected_target_sha: &str,
        candidate_sha: &str,
        test_digest: &str,
        diff_object_sha256: &str,
    ) -> Result<(TeamRun, PendingTeamMerge), M1Error> {
        let now = now_wall_ms();
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingIntegration],
            )?;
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
            let publish_auth_id = next_unique_id(tx, "publish_auth", "pub")?;
            let publish_ref = format!("refs/heads/wovra/{team_id}-g{send_gen}");
            if publish_ref == target_ref {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_PUBLISH_REF_COLLISION: publish_ref must be distinct from target_ref",
                ));
            }
            let intent = PendingTeamMerge {
                publish_auth_id,
                publisher_id: publisher_id.to_owned(),
                send_gen,
                target_branch: target_branch.to_owned(),
                target_ref: target_ref.to_owned(),
                publish_ref,
                expected_target_sha: expected_target_sha.to_owned(),
                candidate_sha: candidate_sha.to_owned(),
                test_digest: test_digest.to_owned(),
                diff_object_sha256: diff_object_sha256.to_owned(),
                policy_version: expected_policy_version,
                recorded_at_ms: now,
            };
            let intent_json = serde_json::to_string(&intent)?;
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

    /// Conditionally finalizes a persisted merge intent into `completed` ONLY if the team is still
    /// in `awaiting_integration` with the exact matching `(publish_auth_id, send_gen)` (#12).
    pub fn finalize_pending_merge(
        &self,
        team_id: &str,
        expected_publish_auth_id: &str,
        expected_send_gen: u64,
        proposal: &IntegrationProposal,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let mut clean = proposal.clone();
        clean.diff_stat = scrub(&clean.diff_stat);
        clean.test_output = scrub(&clean.test_output);
        clean.combo_test_cmd = clean.combo_test_cmd.as_deref().map(scrub);
        let prop_json = serde_json::to_string(&clean)?;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(&cur, None, &[TeamRunStatus::AwaitingIntegration])?;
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
            tx.execute(
                "UPDATE team_runs
                 SET integration_proposal_json = ?2, pending_merge_json = NULL,
                     status = 'completed', error = NULL, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?3, finished_at_ms = ?3
                 WHERE team_id = ?1 AND status = 'awaiting_integration'",
                params![team_id, prop_json, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Freezes a team with an ambiguous post-crash Git/index state into `awaiting_user` so it
    /// NEVER falsely marks `completed` or silently re-publishes (#12).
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

    #[allow(clippy::too_many_arguments)]
    pub fn update_feature_cas(
        &self,
        team_id: &str,
        expected_version: Option<u64>,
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
            require_cas_and_non_terminal(&cur, expected_version, &[])?;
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
        self.write(|tx| insert_worker_in(tx, &input, now))
    }

    /// Atomically returns the existing worker bound to `(team_id, feature_id, slot)` OR creates one
    /// AND binds it onto `team_features` in the SAME `IMMEDIATE` transaction.
    /// Enforces strict slot/role/workspace_mode consistency AND verifies ALL 5 binding fields
    /// `(role, harness, model, effort, workspace_mode)` on reuse (#1, #6).
    pub fn spawn_or_get_feature_worker(
        &self,
        team_id: &str,
        feature_id: &str,
        slot: FeatureWorkerSlot,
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
            require_cas_and_non_terminal(&cur, None, &[])?;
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
                    active_graph_id, active_approval_id, report_json, created_at_ms, updated_at_ms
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
        owner: &WorktreeOwnershipUpdate<'_>,
    ) -> Result<TeamWorker, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_worker_in(tx, worker_id)?;
            if cur.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("worker {worker_id:?} is already in terminal status {:?}", cur.status),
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

    /// Atomically pauses or resumes ANY worker (Lead or non-Lead) while keeping `team_executions`,
    /// `team_workers`, and `team_runs` consistent (#3):
    /// - Pausing cancels any open execution for this worker, restores unstarted steers, and if the
    ///   worker is `lead` OR owned the team's pending `awaiting_approval`, transitions the team to
    ///   `paused` (clearing `approval_id`) so it is never stranded in `awaiting_approval`.
    /// - Resuming returns the worker to `waiting` and, if the team was `paused`, transitions it
    ///   back to `planning` / `running` with `needs_resume = 1`.
    pub fn pause_or_resume_worker_cas(
        &self,
        worker_id: &str,
        resume: bool,
    ) -> Result<(TeamWorker, TeamRun, Vec<String>), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            if worker.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_WORKER_TERMINAL: cannot pause/resume worker in status {:?}", worker.status),
                ));
            }
            let team = load_team_in(tx, &worker.team_id)?;
            if team.status.is_terminal() {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("ERR_TEAM_TERMINAL: team is in terminal status {:?}", team.status),
                ));
            }
            if !resume {
                let mut graphs_to_stop = Vec::new();
                let mut st = tx.prepare(
                    "SELECT execution_id, graph_id, approval_id, steer_ids_json
                     FROM team_executions
                     WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'running')",
                )?;
                let open_rows: Vec<(String, String, Option<String>, String)> = st
                    .query_map([worker_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<_, _>>()?;
                drop(st);

                let mut owned_team_approval = false;
                for (eid, gid, aid, steers_raw) in open_rows {
                    if team.approval_id.is_some() && team.approval_id == aid {
                        owned_team_approval = true;
                    }
                    graphs_to_stop.push(gid);
                    tx.execute(
                        "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2 WHERE execution_id = ?1",
                        params![eid, now],
                    )?;
                    if let Ok(sids) = serde_json::from_str::<Vec<i64>>(&steers_raw) {
                        for sid in sids {
                            tx.execute(
                                "UPDATE team_worker_messages SET consumed = 0
                                 WHERE id = ?1 AND worker_id = ?2 AND direction = 'user_steer'",
                                params![sid, worker_id],
                            )?;
                        }
                    }
                }
                if let Some(gid) = worker.active_graph_id.as_deref()
                    && !graphs_to_stop.iter().any(|g| g == gid)
                {
                    graphs_to_stop.push(gid.to_owned());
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
                if let Some(fid) = worker.feature_id.as_deref() {
                    tx.execute(
                        "UPDATE team_features SET active_execution_id = NULL, updated_at_ms = ?3
                         WHERE team_id = ?1 AND feature_id = ?2",
                        params![team.team_id, fid, now],
                    )?;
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
                Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?, graphs_to_stop))
            } else {
                tx.execute(
                    "UPDATE team_workers SET status = 'waiting', updated_at_ms = ?2 WHERE worker_id = ?1",
                    params![worker_id, now],
                )?;
                if team.status == TeamRunStatus::Paused {
                    let planning_done: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM team_tool_calls
                         WHERE team_id = ?1 AND tool_name = 'create_team_plan' AND status = 'completed')",
                        [&team.team_id],
                        |r| r.get(0),
                    )?;
                    let next_st = if planning_done { "running" } else { "planning" };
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
                Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?, Vec::new()))
            }
        })
    }

    /// Atomically freezes dispatch, discards a worker, marks open executions cancelled, cancels its
    /// feature, invalidates any existing `integration_proposal`, and returns the `graph_id`s to stop (#3, #4).
    pub fn discard_worker_and_invalidate_proposal(
        &self,
        worker_id: &str,
        reason: &str,
    ) -> Result<(TeamWorker, TeamRun, bool, Vec<String>), M1Error> {
        let now = now_wall_ms() as i64;
        let scrubbed_reason = scrub(reason);
        self.write(|tx| {
            let worker = load_worker_in(tx, worker_id)?;
            let team = load_team_in(tx, &worker.team_id)?;
            if team.status == TeamRunStatus::Completed {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "cannot discard worker of an already completed team",
                ));
            }
            if team.pending_merge.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "cannot discard worker while a merge is in progress",
                ));
            }
            let mut graphs_to_stop: Vec<String> = {
                let mut st = tx.prepare(
                    "SELECT graph_id FROM team_executions
                     WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'running')",
                )?;
                let rows = st.query_map([worker_id], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            let owned_team_approval: bool = team.approval_id.as_deref().is_some_and(|aid| {
                worker.active_approval_id.as_deref() == Some(aid)
                    || tx
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM team_executions WHERE worker_id = ?1 AND approval_id = ?2)",
                            params![worker_id, aid],
                            |r| r.get::<_, bool>(0),
                        )
                        .unwrap_or(false)
            });
            if let Some(gid) = worker.active_graph_id.as_deref()
                && !graphs_to_stop.iter().any(|g| g == gid)
            {
                graphs_to_stop.push(gid.to_owned());
            }
            tx.execute(
                "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2
                 WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'running')",
                params![worker_id, now],
            )?;
            tx.execute(
                "UPDATE team_workers SET
                   status = 'discarded', active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![worker_id, now],
            )?;
            if let Some(fid) = worker.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features
                     SET status = 'cancelled', active_execution_id = NULL, error = ?3, updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2",
                    params![team.team_id, fid, scrubbed_reason, now],
                )?;
            }
            let had_proposal = team.integration_proposal.is_some();
            if had_proposal {
                let next_status = if team.status == TeamRunStatus::AwaitingIntegration {
                    "paused"
                } else {
                    team.status.as_str()
                };
                tx.execute(
                    "UPDATE team_runs
                     SET integration_proposal_json = NULL, approval_id = NULL, status = ?2,
                         error = 'ERR_PROPOSAL_INVALIDATED: candidate invalidated because a worker was discarded',
                         needs_resume = 0, version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![team.team_id, next_status, now],
                )?;
            } else if team.status == TeamRunStatus::AwaitingApproval && owned_team_approval {
                tx.execute(
                    "UPDATE team_runs
                     SET approval_id = NULL, status = 'running', needs_resume = 1,
                         version = version + 1, updated_at_ms = ?2
                     WHERE team_id = ?1",
                    params![team.team_id, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                    params![team.team_id, now],
                )?;
            }
            Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?, had_proposal, graphs_to_stop))
        })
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
            require_cas_and_non_terminal(&cur, None, &[])?;
            let worker = load_worker_in(tx, &input.worker_id)?;
            if worker.status.is_terminal() || worker.status == TeamWorkerStatus::Paused {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "worker {:?} is {:?} and cannot start a new execution",
                        worker.worker_id, worker.status
                    ),
                ));
            }
            let actual_max_steer: i64 = tx.query_row(
                "SELECT COALESCE(MAX(id), 0) FROM team_worker_messages
                 WHERE worker_id = ?1 AND direction = 'user_steer' AND consumed = 0",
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
        approval_id: Option<&str>,
        expected_max_steer_id: i64,
        team_status_if_approval: bool,
    ) -> Result<(TeamExecutionRecord, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        let exec_status = if approval_id.is_some() { "pending_approval" } else { "running" };
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            if exec.status != "intent" {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_NOT_INTENT: execution {execution_id:?} is {:?}", exec.status),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal() || worker.status == TeamWorkerStatus::Paused {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("worker {:?} became {:?} before dispatch finalized", worker.worker_id, worker.status),
                ));
            }
            let actual_max_steer: i64 = tx.query_row(
                "SELECT COALESCE(MAX(id), 0) FROM team_worker_messages
                 WHERE worker_id = ?1 AND direction = 'user_steer' AND consumed = 0",
                [&exec.worker_id],
                |r| r.get(0),
            )?;
            if actual_max_steer > expected_max_steer_id {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_STEER_ARRIVED_DURING_BIND: new user steer #{actual_max_steer} arrived after snapshot #{expected_max_steer_id}"
                    ),
                ));
            }
            tx.execute(
                "UPDATE team_executions
                 SET status = ?2, approval_id = ?3, updated_at_ms = ?4
                 WHERE execution_id = ?1 AND status = 'intent'",
                params![execution_id, exec_status, approval_id, now],
            )?;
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
                     WHERE id = ?1 AND worker_id = ?2 AND direction = 'user_steer'",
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

    pub fn active_execution_for_worker(
        &self,
        worker_id: &str,
    ) -> Result<Option<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let id: Option<String> = conn
            .query_row(
                "SELECT execution_id FROM team_executions
                 WHERE worker_id = ?1 AND status IN ('intent', 'pending_approval', 'running')
                 ORDER BY created_at_ms DESC LIMIT 1",
                [worker_id],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|eid| load_execution_in(&conn, &eid)).transpose()
    }

    pub fn list_open_executions(&self, team_id: &str) -> Result<Vec<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT execution_id FROM team_executions
             WHERE team_id = ?1 AND status IN ('intent', 'pending_approval', 'running')
             ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = st.query_map([team_id], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(load_execution_in(&conn, &id)?);
        }
        Ok(out)
    }

    pub fn mark_execution_running(&self, execution_id: &str) -> Result<TeamExecutionRecord, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            tx.execute(
                "UPDATE team_executions SET status = 'running', updated_at_ms = ?2
                 WHERE execution_id = ?1 AND status IN ('intent', 'pending_approval', 'running')",
                params![execution_id, now],
            )?;
            load_execution_in(tx, execution_id)
        })
    }

    pub fn cancel_execution(&self, execution_id: &str) -> Result<(), M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            tx.execute(
                "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2
                 WHERE execution_id = ?1 AND status IN ('intent', 'pending_approval', 'running')",
                params![execution_id, now],
            )?;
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
            // Restore any steers bound to this cancelled unstarted execution so the next run picks them up!
            for sid in &exec.steer_ids {
                tx.execute(
                    "UPDATE team_worker_messages SET consumed = 0
                     WHERE id = ?1 AND worker_id = ?2 AND direction = 'user_steer'",
                    params![sid, exec.worker_id],
                )?;
            }
            Ok(())
        })
    }

    /// Marks an execution as `reconciling` and transitions the team to `awaiting_user` so an
    /// unknown/missing graph state NEVER triggers blind graph recreation or double billing.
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
                "UPDATE team_workers SET active_graph_id = NULL, active_approval_id = NULL,
                 status = CASE WHEN status IN ('discarded','cancelled','completed','failed') THEN status ELSE 'waiting' END,
                 updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![exec.worker_id, now],
            )?;
            if let Some(fid) = exec.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET status = 'awaiting_user', active_execution_id = NULL, error = ?3, updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2 AND status != 'cancelled'",
                    params![exec.team_id, fid, scrubbed, now],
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
            let exec = load_execution_in(tx, execution_id)?;
            if !matches!(exec.status.as_str(), "intent" | "pending_approval" | "running") {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_STALE: execution {execution_id:?} is already {:?}", exec.status),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal()
                || worker.status == TeamWorkerStatus::Paused
                || worker.active_graph_id.as_deref() != Some(exec.graph_id.as_str())
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_STALE: worker {:?} changed before failing execution {execution_id:?} settled",
                        worker.worker_id
                    ),
                ));
            }
            if let Some(fid) = exec.feature_id.as_deref()
                && let Some(feat) = cur.features.iter().find(|f| f.feature_id == fid)
                && (feat.status == TeamFeatureStatus::Cancelled
                    || feat.active_execution_id.as_deref() != Some(execution_id))
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_STALE: feature {fid:?} no longer owns execution {execution_id:?}"),
                ));
            }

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
                // Restore steers on auth suspension so they are delivered once auth recovers!
                for sid in &exec.steer_ids {
                    tx.execute(
                        "UPDATE team_worker_messages SET consumed = 0
                         WHERE id = ?1 AND worker_id = ?2 AND direction = 'user_steer'",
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

    /// Atomically settles a completed execution with strict conditional ownership guards (#1, #3):
    /// refuses late writebacks if the execution was already cancelled/settled, the worker was
    /// discarded/paused, or the feature no longer owns `execution_id`!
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
    ) -> Result<(TeamWorker, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        let report_str = report_json
            .map(|v| {
                let mut cloned = v.clone();
                scrub_value(&mut cloned, SCRUB_KEEP_KEYS);
                serde_json::to_string(&cloned)
            })
            .transpose()?;
        self.write(|tx| {
            let exec = load_execution_in(tx, execution_id)?;
            if !matches!(exec.status.as_str(), "pending_approval" | "running") {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!("ERR_EXECUTION_STALE: execution {execution_id:?} is in status {:?}", exec.status),
                ));
            }
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
            let worker = load_worker_in(tx, &exec.worker_id)?;
            if worker.status.is_terminal()
                || worker.status == TeamWorkerStatus::Paused
                || worker.active_graph_id.as_deref() != Some(exec.graph_id.as_str())
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_STALE: worker {:?} is {:?} (active_graph={:?}), refusing late settlement for {}",
                        worker.worker_id, worker.status, worker.active_graph_id, exec.graph_id
                    ),
                ));
            }
            if let Some(fid) = exec.feature_id.as_deref()
                && let Some(feat) = cur.features.iter().find(|f| f.feature_id == fid)
                && (feat.status == TeamFeatureStatus::Cancelled
                    || feat.active_execution_id.as_deref() != Some(execution_id))
            {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    format!(
                        "ERR_EXECUTION_STALE: feature {fid:?} is {:?} (active_exec={:?}), refusing late settlement",
                        feat.status, feat.active_execution_id
                    ),
                ));
            }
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
            }
            if let Some((st, err)) = next_team_status {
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

    /// Peeks unconsumed `user_steer` messages WITHOUT marking them consumed, returning the
    /// messages together with the max steer sequence ID for CAS verification on bind (#4).
    pub fn list_pending_steers(&self, worker_id: &str) -> Result<(Vec<TeamWorkerMessage>, i64), M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
             FROM team_worker_messages
             WHERE worker_id = ?1 AND direction = 'user_steer' AND consumed = 0
             ORDER BY id ASC",
        )?;
        let msgs: Vec<TeamWorkerMessage> =
            st.query_map([worker_id], map_message_row)?.collect::<Result<_, _>>()?;
        let max_id = msgs.last().map_or(0, |m| m.id);
        Ok((msgs, max_id))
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

    #[cfg(test)]
    pub fn delete_team(&self, team_id: &str) -> Result<bool, M1Error> {
        self.write(|tx| {
            mark_id_used(tx, "team", team_id)?;
            let n = tx.execute("DELETE FROM team_runs WHERE team_id = ?1", [team_id])?;
            Ok(n > 0)
        })
    }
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

fn load_team_in(conn: &Connection, team_id: &str) -> Result<TeamRun, M1Error> {
    let mut team = conn
        .query_row(
            "SELECT team_id, project_id, policy_version, session_id, goal, template_id,
                    loop_policy, combo_test_cmd, selected_feature_id,
                    role_bindings_json, required_roles_json, unresolved_roles_json,
                    max_review_rounds, budget_cap_usd, target_branch,
                    status, missing_providers_json, integration_proposal_json, pending_merge_json,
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
                active_graph_id, active_approval_id, report_json, created_at_ms, updated_at_ms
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
        approval_id: r.get(19)?,
        needs_resume: r.get::<_, i64>(20)? != 0,
        error: r.get(21)?,
        version: r.get::<_, i64>(22)?.max(0) as u64,
        created_at_ms: r.get::<_, i64>(23)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(24)?.max(0) as u64,
        finished_at_ms: r.get::<_, Option<i64>>(25)?.map(|v| v.max(0) as u64),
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
    let report_raw: Option<String> = r.get(18)?;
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
        report_json,
        created_at_ms: r.get::<_, i64>(19)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(20)?.max(0) as u64,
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
                worker_id: worker.worker_id.clone(),
                feature_id: Some("f1".into()),
                phase: "implement".into(),
                round: 1,
                graph_id: "g-1".into(),
                prompt_digest: "d1".into(),
                steer_ids: vec![],
                expected_max_steer_id: 0,
            })
            .unwrap();
        let (exec, _) = store.finalize_execution_intent(&intent.execution_id, None, 0, false).unwrap();

        // Discard worker while execution is running!
        let (disc_w, _, _, graphs) =
            store.discard_worker_and_invalidate_proposal(&worker.worker_id, "dropped").unwrap();
        assert_eq!(disc_w.status, TeamWorkerStatus::Discarded);
        assert_eq!(graphs, vec!["g-1".to_owned()]);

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
            )
            .unwrap_err();
        assert!(late.message().contains("ERR_EXECUTION_STALE"), "{late}");
        assert_eq!(store.get_worker(&worker.worker_id).unwrap().status, TeamWorkerStatus::Discarded);
        assert_eq!(store.get_team(&team.team_id).unwrap().features[0].status, TeamFeatureStatus::Cancelled);
    }
}
