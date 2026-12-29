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
const SCHEMA_VERSION: i64 = 2;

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
    pub approved_at_ms: Option<u64>,
    #[serde(default)]
    pub merged_sha: Option<String>,
}

/// Durably persisted merge intent written BEFORE executing `git update-ref` (ADR-002 §1.6)
/// so daemon crashes between Git publication and SQLite finalization are reconciled automatically.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingTeamMerge {
    pub target_branch: String,
    pub target_ref: String,
    pub expected_target_sha: String,
    pub candidate_sha: String,
    pub test_digest: String,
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
pub struct NewExecutionInput {
    pub team_id: String,
    pub worker_id: String,
    pub feature_id: Option<String>,
    pub phase: String,
    pub round: u32,
    pub graph_id: String,
    pub approval_id: Option<String>,
    pub prompt_digest: String,
    pub steer_ids: Vec<i64>,
    pub team_status_if_approval: bool,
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
            ("team_runs", "pending_merge_json", "TEXT"),
            ("team_runs", "needs_resume", "INTEGER NOT NULL DEFAULT 0"),
            ("team_features", "active_execution_id", "TEXT"),
            ("team_workers", "worktree_repo_path", "TEXT"),
            ("team_workers", "worktree_base_sha", "TEXT"),
            ("team_workers", "worktree_expected_head", "TEXT"),
            ("team_workers", "active_approval_id", "TEXT"),
        ] {
            if !has_column(&tx, table, column)? {
                tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"))?;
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
        let missing_json = serde_json::to_string(&input.missing_providers)?;
        let goal = scrub(input.goal.trim());
        self.write(|tx| {
            let team_id = next_unique_id(tx, "team", "team")?;
            tx.execute(
                "INSERT INTO team_runs
                 (team_id, project_id, policy_version, session_id, goal, template_id, loop_policy,
                  combo_test_cmd, role_bindings_json, max_review_rounds, budget_cap_usd, target_branch,
                  status, missing_providers_json, approval_id, needs_resume, version, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 0, 1, ?16, ?16)",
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
    /// project's current `policy_version`.
    pub fn resume_after_preflight_cas(
        &self,
        team_id: &str,
        expected_version: u64,
        new_policy_version: u64,
        next_status: TeamRunStatus,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingAuth, TeamRunStatus::Paused],
            )?;
            tx.execute(
                "UPDATE team_runs
                 SET status = ?2, policy_version = ?3, missing_providers_json = '[]',
                     approval_id = NULL, error = NULL, needs_resume = 1,
                     version = version + 1, updated_at_ms = ?4
                 WHERE team_id = ?1",
                params![team_id, next_status.as_str(), new_policy_version as i64, now],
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
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingUser, TeamRunStatus::Running],
            )?;
            if !cur.features.iter().any(|f| f.feature_id == winner_feature_id) {
                return Err(M1Error::new(
                    ErrorCode::NotFound,
                    format!("feature {winner_feature_id:?} not found in team {team_id:?}"),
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

    /// Persists the merge intent BEFORE executing `git update-ref` (ADR-002 §1.6).
    pub fn begin_pending_merge(
        &self,
        team_id: &str,
        expected_version: u64,
        intent: &PendingTeamMerge,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let intent_json = serde_json::to_string(intent)?;
        self.write(|tx| {
            let cur = load_team_in(tx, team_id)?;
            require_cas_and_non_terminal(
                &cur,
                Some(expected_version),
                &[TeamRunStatus::AwaitingIntegration],
            )?;
            if cur.pending_merge.is_some() {
                return Err(M1Error::new(
                    ErrorCode::VersionConflict,
                    "ERR_MERGE_IN_PROGRESS: another merge is already recorded for this team",
                ));
            }
            tx.execute(
                "UPDATE team_runs
                 SET pending_merge_json = ?2, version = version + 1, updated_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, intent_json, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Finalizes a persisted merge intent into `completed` after Git CAS succeeded.
    pub fn finalize_pending_merge(
        &self,
        team_id: &str,
        proposal: &IntegrationProposal,
    ) -> Result<TeamRun, M1Error> {
        let now = now_wall_ms() as i64;
        let mut clean = proposal.clone();
        clean.diff_stat = scrub(&clean.diff_stat);
        clean.test_output = scrub(&clean.test_output);
        let prop_json = serde_json::to_string(&clean)?;
        self.write(|tx| {
            tx.execute(
                "UPDATE team_runs
                 SET integration_proposal_json = ?2, pending_merge_json = NULL,
                     status = 'completed', error = NULL, needs_resume = 0,
                     version = version + 1, updated_at_ms = ?3, finished_at_ms = ?3
                 WHERE team_id = ?1",
                params![team_id, prop_json, now],
            )?;
            load_team_in(tx, team_id)
        })
    }

    /// Clears a failed/unapplied merge intent without marking the team completed.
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

    /// Atomically returns the existing worker bound to `(team_id, feature_id, is_reviewer)` OR
    /// creates one AND binds it onto `team_features` in the SAME `IMMEDIATE` transaction.
    /// Prevents duplicate Reviewer/Implementer workers across approval waits and daemon restarts.
    pub fn spawn_or_get_feature_worker(
        &self,
        team_id: &str,
        feature_id: &str,
        is_reviewer: bool,
        input: NewTeamWorkerInput,
    ) -> Result<(TeamWorker, bool), M1Error> {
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
            let existing_id = if is_reviewer {
                feat.reviewer_worker_id.as_deref()
            } else {
                feat.implementer_worker_id.as_deref()
            };
            if let Some(wid) = existing_id {
                return Ok((load_worker_in(tx, wid)?, false));
            }
            let created = insert_worker_in(tx, &input, now)?;
            let col = if is_reviewer { "reviewer_worker_id" } else { "implementer_worker_id" };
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

    /// Atomically discards a worker, marks its open execution cancelled, cancels its feature,
    /// AND invalidates any existing `integration_proposal` on the team so stale candidates can
    /// never be approved after a worker was discarded.
    pub fn discard_worker_and_invalidate_proposal(
        &self,
        worker_id: &str,
        reason: &str,
    ) -> Result<(TeamWorker, TeamRun, bool), M1Error> {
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
            tx.execute(
                "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2
                 WHERE worker_id = ?1 AND status IN ('pending_approval', 'running')",
                params![worker_id, now],
            )?;
            tx.execute(
                "UPDATE team_workers SET
                   status = 'discarded', worktree_path = NULL, branch_name = NULL,
                   worktree_repo_path = NULL, worktree_base_sha = NULL, worktree_expected_head = NULL,
                   active_graph_id = NULL, active_approval_id = NULL, updated_at_ms = ?2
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
                     SET integration_proposal_json = NULL, status = ?2,
                         error = 'ERR_PROPOSAL_INVALIDATED: candidate invalidated because a worker was discarded',
                         needs_resume = 0, version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![team.team_id, next_status, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                    params![team.team_id, now],
                )?;
            }
            Ok((load_worker_in(tx, worker_id)?, load_team_in(tx, &team.team_id)?, had_proposal))
        })
    }

    // ------------------------------------------------------------------ Executions (No Double Billing)

    /// Atomically creates a `team_executions` row, binds `active_graph_id` & `active_approval_id`
    /// onto `team_workers` and `team_features`, marks ONLY `input.steer_ids` as `consumed = 1`,
    /// and (when `approval_id` is set) transitions `team_runs` to `awaiting_approval` BEFORE any
    /// event is published.
    pub fn bind_execution_and_consume_steers(
        &self,
        input: &NewExecutionInput,
    ) -> Result<(TeamExecutionRecord, TeamRun), M1Error> {
        let now = now_wall_ms() as i64;
        let steer_ids_json = serde_json::to_string(&input.steer_ids)?;
        let exec_status = if input.approval_id.is_some() { "pending_approval" } else { "running" };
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
            let execution_id = next_unique_id(tx, "execution", "exec")?;
            tx.execute(
                "INSERT INTO team_executions
                 (execution_id, team_id, worker_id, feature_id, phase, round, graph_id, approval_id,
                  prompt_digest, steer_ids_json, status, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                params![
                    execution_id,
                    input.team_id,
                    input.worker_id,
                    input.feature_id,
                    input.phase,
                    input.round as i64,
                    input.graph_id,
                    input.approval_id,
                    input.prompt_digest,
                    steer_ids_json,
                    exec_status,
                    now,
                ],
            )?;
            tx.execute(
                "UPDATE team_workers
                 SET status = 'running', current_round = ?2, active_graph_id = ?3,
                     active_approval_id = ?4, updated_at_ms = ?5
                 WHERE worker_id = ?1",
                params![input.worker_id, input.round as i64, input.graph_id, input.approval_id, now],
            )?;
            if let Some(fid) = input.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET active_execution_id = ?3, updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2",
                    params![input.team_id, fid, execution_id, now],
                )?;
            }
            for sid in &input.steer_ids {
                tx.execute(
                    "UPDATE team_worker_messages SET consumed = 1
                     WHERE id = ?1 AND worker_id = ?2 AND direction = 'user_steer'",
                    params![sid, input.worker_id],
                )?;
            }
            if input.team_status_if_approval
                && let Some(aid) = input.approval_id.as_deref()
            {
                tx.execute(
                    "UPDATE team_runs
                     SET status = 'awaiting_approval', approval_id = ?2, needs_resume = 1,
                         version = version + 1, updated_at_ms = ?3
                     WHERE team_id = ?1",
                    params![input.team_id, aid, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE team_runs SET version = version + 1, updated_at_ms = ?2 WHERE team_id = ?1",
                    params![input.team_id, now],
                )?;
            }
            let exec = load_execution_in(tx, &execution_id)?;
            let team = load_team_in(tx, &input.team_id)?;
            Ok((exec, team))
        })
    }

    pub fn active_execution_for_worker(
        &self,
        worker_id: &str,
    ) -> Result<Option<TeamExecutionRecord>, M1Error> {
        let conn = self.db();
        let id: Option<String> = conn
            .query_row(
                "SELECT execution_id FROM team_executions
                 WHERE worker_id = ?1 AND status IN ('pending_approval', 'running')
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
             WHERE team_id = ?1 AND status IN ('pending_approval', 'running')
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
                "UPDATE team_executions SET status = 'running', updated_at_ms = ?2 WHERE execution_id = ?1",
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
                "UPDATE team_executions SET status = 'cancelled', updated_at_ms = ?2 WHERE execution_id = ?1",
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
                "UPDATE team_workers SET active_graph_id = NULL, active_approval_id = NULL, status = 'waiting', updated_at_ms = ?2
                 WHERE worker_id = ?1",
                params![exec.worker_id, now],
            )?;
            if let Some(fid) = exec.feature_id.as_deref() {
                tx.execute(
                    "UPDATE team_features SET status = 'awaiting_user', active_execution_id = NULL, error = ?3, updated_at_ms = ?4
                     WHERE team_id = ?1 AND feature_id = ?2",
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

    /// Atomically settles a completed execution: records result commit/tree/report (scrubbed),
    /// clears `active_graph_id`/`active_approval_id`, updates `worktree_expected_head`, updates
    /// feature state, and advances team version — all in ONE transaction!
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
            let cur = load_team_in(tx, &exec.team_id)?;
            require_cas_and_non_terminal(&cur, None, &[])?;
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

    /// Peeks unconsumed `user_steer` messages WITHOUT marking them consumed.
    /// Marking consumed happens atomically inside [`Self::bind_execution_and_consume_steers`].
    pub fn list_pending_steers(&self, worker_id: &str) -> Result<Vec<TeamWorkerMessage>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT id, worker_id, team_id, direction, sender, content, consumed, created_at_ms
             FROM team_worker_messages
             WHERE worker_id = ?1 AND direction = 'user_steer' AND consumed = 0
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
            tx.execute(
                "INSERT INTO team_tool_calls
                 (team_id, tool_name, args_json, result_json, status, created_at_ms, completed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![team_id, tool_name, args_str, res_str, status, now, completed],
            )?;
            let id = tx.last_insert_rowid();
            tx.query_row(
                "SELECT id, team_id, tool_name, args_json, result_json, status, created_at_ms, completed_at_ms
                 FROM team_tool_calls WHERE id = ?1",
                [id],
                map_tool_call_row,
            )?
        })
    }

    pub fn list_tool_calls(&self, team_id: &str) -> Result<Vec<TeamToolCallRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT id, team_id, tool_name, args_json, result_json, status, created_at_ms, completed_at_ms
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
                    role_bindings_json, max_review_rounds, budget_cap_usd, target_branch,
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
    let missing_raw: String = r.get(14)?;
    let proposal_raw: Option<String> = r.get(15)?;
    let merge_raw: Option<String> = r.get(16)?;
    let role_bindings: BTreeMap<String, RoleRuntimeBinding> = match serde_json::from_str(&bindings_raw) {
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
    Ok(Ok(TeamRun {
        team_id: r.get(0)?,
        project_id: r.get(1)?,
        policy_version: r.get::<_, i64>(2)?.max(0) as u64,
        session_id: r.get(3)?,
        goal: r.get(4)?,
        template_id: r.get(5)?,
        loop_policy: r.get(6)?,
        combo_test_cmd: r.get(7)?,
        selected_feature_id: r.get(8)?,
        role_bindings,
        features: Vec::new(),
        max_review_rounds: r.get::<_, i64>(10)?.max(1) as u32,
        budget_cap_usd: r.get(11)?,
        target_branch: r.get(12)?,
        status: TeamRunStatus::parse(&r.get::<_, String>(13)?),
        missing_providers,
        integration_proposal,
        pending_merge,
        approval_id: r.get(17)?,
        needs_resume: r.get::<_, i64>(18)? != 0,
        error: r.get(19)?,
        version: r.get::<_, i64>(20)?.max(0) as u64,
        created_at_ms: r.get::<_, i64>(21)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(22)?.max(0) as u64,
        finished_at_ms: r.get::<_, Option<i64>>(23)?.map(|v| v.max(0) as u64),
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
    let args_raw: String = r.get(3)?;
    let res_raw: Option<String> = r.get(4)?;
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
        tool_name: r.get(2)?,
        args_json,
        result_json,
        status: r.get(5)?,
        created_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
        completed_at_ms: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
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
                false,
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
                false,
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
}
