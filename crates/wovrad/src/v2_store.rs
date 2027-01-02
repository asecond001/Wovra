//! SQLite-backed `v2` workbench persistence (`workbench_v2.db`), one database per
//! `(account, workspace)` binding of the daemon:
//! - `ProjectRegistry`: multi-project repo bindings, sensitivity tiers, and runtime defaults
//! - Multi-`Session` / `Thread` records (lifting the legacy single `"main"` session constraint)
//! - `SessionSwitchEvent` & `HandoffContextPacket` persistence for mid-session hot-switching
//! - `ModelAliasRegistry` for user-editable short aliases (`neon`, `astra`, `opus`, etc.)
//!
//! Every change reads what it depends on inside its own `IMMEDIATE` transaction. Projects and
//! sessions carry versions; a decision made on an older version is refused as a conflict.

use crate::{redaction::scrub, role::RoleBinding};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, MutexGuard, mpsc},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wovra_m1::{
    ErrorCode, M1Error,
    util::{
        canonical_path, ensure_private_dir, is_respelled, normalize_windows_drive_path, path_spellings,
        sha256_hex, validate_id,
    },
};
use wovra_proxy::{SubscriptionMode, WorkspaceSensitivity};

pub(crate) const FILE_NAME: &str = "workbench_v2.db";
const SCHEMA_VERSION: i64 = 8;

const TEAM_WORKTREES_TABLE: &str = "
CREATE TABLE IF NOT EXISTS v2_team_worktrees (
    worktree_path TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES v2_projects(project_id) ON DELETE CASCADE,
    team_id TEXT NOT NULL DEFAULT '',
    worker_id TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_v2_team_worktrees_project ON v2_team_worktrees(project_id);
";

const HANDOFF_TABLE: &str = "
CREATE TABLE IF NOT EXISTS v2_handoff_packets (
    handoff_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES v2_projects(project_id) ON DELETE CASCADE,
    from_harness TEXT NOT NULL,
    from_model TEXT,
    to_harness TEXT NOT NULL,
    to_model TEXT,
    digest TEXT NOT NULL,
    packet_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    turn_id TEXT,
    consumed_at_ms INTEGER,
    -- The runtime of the session this was made for, and what it was made from.
    runtime_version INTEGER NOT NULL DEFAULT 0,
    work_dir TEXT,
    memory_revision INTEGER
);
CREATE INDEX IF NOT EXISTS idx_v2_handoffs_session ON v2_handoff_packets(session_id, state);
";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS v2_projects (
    project_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    repo_path TEXT NOT NULL UNIQUE,
    git_root TEXT,
    default_branch TEXT,
    repo_identity TEXT,
    sensitivity TEXT NOT NULL DEFAULT 'standard',
    subscription_mode TEXT NOT NULL DEFAULT 'smooth_attended',
    default_harness TEXT NOT NULL DEFAULT 'antigravity',
    default_model TEXT,
    default_effort TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    collapsed INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    policy_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS v2_sessions (
    session_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES v2_projects(project_id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    harness TEXT NOT NULL DEFAULT 'antigravity',
    model TEXT,
    effort TEXT,
    branch_name TEXT,
    worktree_path TEXT,
    status TEXT NOT NULL DEFAULT 'idle',
    imported_from TEXT,
    external_session_id TEXT,
    archived INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    last_turn_at_ms INTEGER,
    version INTEGER NOT NULL DEFAULT 1,
    runtime_version INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_v2_sessions_project_updated
    ON v2_sessions(project_id, archived, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS v2_session_switches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
    from_harness TEXT NOT NULL,
    from_model TEXT,
    from_effort TEXT,
    to_harness TEXT NOT NULL,
    to_model TEXT,
    to_effort TEXT,
    switch_kind TEXT NOT NULL,
    fresh_session_required INTEGER NOT NULL DEFAULT 0,
    handoff_id TEXT,
    changed_files_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_v2_switches_session
    ON v2_session_switches(session_id, id DESC);

-- One row per message handed to the local engine, in the order it was sent.
CREATE TABLE IF NOT EXISTS v2_session_turns (
    ord INTEGER PRIMARY KEY AUTOINCREMENT,
    turn_id TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
    prompt TEXT NOT NULL,
    status TEXT NOT NULL,
    harness TEXT,
    model TEXT,
    effort TEXT,
    runtime_version INTEGER,
    handoff_id TEXT,
    resume_decision TEXT,
    graph_id TEXT,
    summary TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    cancel_requested INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_v2_turns_session ON v2_session_turns(session_id, ord);
CREATE INDEX IF NOT EXISTS idx_v2_turns_graph ON v2_session_turns(graph_id);

-- One decision of the user about one task of a sensitive project.
CREATE TABLE IF NOT EXISTS v2_approvals (
    approval_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES v2_projects(project_id) ON DELETE CASCADE,
    session_id TEXT REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
    turn_id TEXT REFERENCES v2_session_turns(turn_id) ON DELETE CASCADE,
    graph_id TEXT,
    title TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    harness TEXT NOT NULL,
    model TEXT NOT NULL,
    effort TEXT,
    budget_usd REAL NOT NULL,
    state TEXT NOT NULL,
    attempt_id TEXT,
    created_at_ms INTEGER NOT NULL,
    decided_at_ms INTEGER,
    -- All of what is approved, and where it may work.
    body TEXT NOT NULL DEFAULT '',
    work_dir TEXT NOT NULL DEFAULT '',
    allowed_paths TEXT NOT NULL DEFAULT '[]',
    -- Team origin binding (NULL for non-team tasks so team reconciliation never touches non-team graphs).
    team_id TEXT,
    team_execution_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_v2_approvals_state ON v2_approvals(state, project_id);
CREATE INDEX IF NOT EXISTS idx_v2_approvals_turn ON v2_approvals(turn_id);
CREATE INDEX IF NOT EXISTS idx_v2_approvals_graph ON v2_approvals(graph_id);

-- Which account a model list an engine left on disk was written for, where that is proven.
CREATE TABLE IF NOT EXISTS v2_model_list_owner (
    harness TEXT NOT NULL,
    list_identity TEXT NOT NULL,
    written_ms INTEGER NOT NULL,
    account TEXT NOT NULL,
    PRIMARY KEY (harness, account)
);

-- The part of a conversation that no longer fits a handoff, condensed as it scrolls out.
CREATE TABLE IF NOT EXISTS v2_session_history (
    session_id TEXT PRIMARY KEY REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
    through_ord INTEGER NOT NULL,
    blocks INTEGER NOT NULL,
    summary TEXT NOT NULL
);

-- Names are never given out twice: a new session must not meet the timeline of a deleted one.
CREATE TABLE IF NOT EXISTS v2_used_session_ids (
    session_id TEXT PRIMARY KEY
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS v2_model_aliases (
    alias TEXT PRIMARY KEY,
    harness TEXT NOT NULL,
    model_id TEXT NOT NULL,
    effort TEXT,
    description TEXT NOT NULL DEFAULT '',
    builtin INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);
"#;

pub const VALID_HARNESSES: &[&str] = &["antigravity", "codex", "claude", "acp"];
pub const VALID_EFFORTS: &[&str] = &["none", "low", "medium", "high", "xhigh", "max"];
pub const VALID_SESSION_STATUSES: &[&str] = &["idle", "running", "waiting_approval", "error"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectRecord {
    pub project_id: String,
    pub name: String,
    pub repo_path: String,
    pub git_root: Option<String>,
    pub default_branch: Option<String>,
    pub repo_identity: Option<String>,
    pub sensitivity: WorkspaceSensitivity,
    pub subscription_mode: SubscriptionMode,
    pub default_harness: String,
    pub default_model: Option<String>,
    pub default_effort: Option<String>,
    pub sort_order: i64,
    pub collapsed: bool,
    pub archived: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    /// Grows with every change. A decision based on an older one can be refused.
    pub version: u64,
    /// Grows with every change of what agents of this project may do: its security level, its
    /// subscription mode, or archiving it. Tunnels and approvals are bound to it.
    pub policy_version: u64,
}

impl ProjectRecord {
    /// Whether agents of this project may only use the brokered API, task by task.
    pub fn is_strict(&self) -> bool {
        is_strict(self.sensitivity, self.subscription_mode)
    }
}

fn is_strict(sensitivity: WorkspaceSensitivity, mode: SubscriptionMode) -> bool {
    sensitivity == WorkspaceSensitivity::HighSensitivity || mode == SubscriptionMode::StrictPerTask
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: String,
    pub project_id: String,
    pub title: String,
    pub harness: String,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub branch_name: Option<String>,
    pub worktree_path: Option<String>,
    pub status: String,
    pub imported_from: Option<String>,
    pub external_session_id: Option<String>,
    pub archived: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub last_turn_at_ms: Option<u64>,
    /// Grows with every change.
    pub version: u64,
    /// Grows with every change of engine, model or effort. 0: never chosen for this session.
    pub runtime_version: u64,
}

impl SessionRecord {
    /// Where this session works: its own worktree, else the project itself.
    pub fn work_dir(&self, project: &ProjectRecord) -> PathBuf {
        PathBuf::from(self.worktree_path.as_ref().unwrap_or(&project.repo_path))
    }
}

/// Whether a handoff has reached the engine it was made for.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HandoffState {
    /// Waits for the next message.
    Pending,
    /// Part of a turn that is running.
    Delivering,
    /// The engine finished a turn that began with it.
    Consumed,
    /// Replaced by a later handoff before any engine got it.
    Superseded,
}

impl HandoffState {
    fn parse(s: &str) -> Self {
        match s {
            "delivering" => Self::Delivering,
            "consumed" => Self::Consumed,
            "superseded" => Self::Superseded,
            _ => Self::Pending,
        }
    }
}

/// A message on its way through the local engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurnRecord {
    /// Order in which messages were queued.
    pub ord: u64,
    /// The command that sent the message.
    pub turn_id: String,
    pub session_id: String,
    pub prompt: String,
    /// `staging` until the message is known to be in the conversation, then `queued`,
    /// `awaiting_approval`, `running`, `completed`, `failed` or `cancelled`.
    pub status: String,
    /// What it runs with, fixed when it is queued.
    pub harness: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub runtime_version: Option<u64>,
    pub handoff_id: Option<String>,
    /// Why the engine continues or starts a new session of its own.
    pub resume_decision: Option<String>,
    pub graph_id: Option<String>,
    /// The engine's answer, or why there is none.
    pub summary: String,
    pub created_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    /// The user does not want it any more, whatever it is doing.
    pub cancel_requested: bool,
    /// Attachments bound to this turn (populated by `list_turns`).
    #[serde(default)]
    pub attachments: Vec<crate::attachments::V2Attachment>,
}

impl TurnRecord {
    pub fn is_open(&self) -> bool {
        matches!(self.status.as_str(), "queued" | "awaiting_approval" | "running")
    }
}

/// The user's decision about one task of a sensitive project.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub project_id: String,
    pub session_id: Option<String>,
    /// The message this is about. `None` for a worker task.
    pub turn_id: Option<String>,
    pub graph_id: Option<String>,
    pub title: String,
    /// The policy of the project this is valid under.
    pub policy_version: u64,
    pub harness: String,
    pub model: String,
    pub effort: Option<String>,
    pub budget_usd: f64,
    /// `pending`, `approved`, `used`, `rejected` or `invalidated`.
    pub state: String,
    /// The one attempt that used it.
    pub attempt_id: Option<String>,
    pub created_at_ms: u64,
    pub decided_at_ms: Option<u64>,
    /// `title` is not all of it; [`V2Store::approval_body`] is, with this many characters.
    pub abridged: bool,
    pub body_chars: u64,
    pub work_dir: String,
    pub allowed_paths: Vec<String>,
    /// How far the imported part of the conversation went when this was asked. An engine is told
    /// that part, too, so this is valid for no other.
    pub import_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_execution_id: Option<String>,
}

/// What an approval is asked for.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalRequest<'a> {
    pub project_id: &'a str,
    pub graph_id: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub work_dir: &'a str,
    pub allowed_paths: &'a [String],
    pub harness: &'a str,
    pub model: &'a str,
    pub effort: Option<&'a str>,
    pub budget_usd: f64,
}

/// What the user saw when they decided. All of it has to be true still.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecision {
    pub approval_id: String,
    pub approve: bool,
    pub policy_version: u64,
    pub model: String,
    pub budget_usd: f64,
}

/// What comes next in a session.
#[derive(Debug, Clone)]
pub enum NextTurn {
    /// Nothing is waiting, or something is already running or waiting for the user.
    Idle,
    /// This message now waits for the user's approval.
    AwaitingApproval(Box<TurnRecord>, Box<ApprovalRecord>),
    Launch(Box<TurnLaunch>),
}

/// Budget of a task when nobody names another one.
pub const DEFAULT_TASK_BUDGET_USD: f64 = 20.0;
pub const MAX_TASK_BUDGET_USD: f64 = 100.0;

/// Everything a turn starts with, read in one transaction.
#[derive(Debug, Clone)]
pub struct TurnLaunch {
    pub turn: TurnRecord,
    /// The session with the engine, model and effort this very message was queued for.
    pub session: SessionRecord,
    pub project: ProjectRecord,
    /// The one-time handoff this turn delivers.
    pub handoff: Option<PendingHandoff>,
    /// The turn before this one that an engine finished, to tell whether a boundary was crossed.
    pub previous: Option<TurnRecord>,
}

/// A handoff no engine has taken over yet.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingHandoff {
    pub handoff_id: String,
    pub body: Value,
    pub from_harness: String,
    pub from_model: Option<String>,
    pub to_harness: String,
    pub to_model: Option<String>,
    pub runtime_version: u64,
    pub made_from: HandoffBasis,
}

/// What a handoff depends on besides the conversation. If it changes, the handoff is outdated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandoffBasis {
    pub work_dir: String,
    pub memory_revision: Option<u64>,
}

/// A handoff ready to be stored.
#[derive(Debug, Clone, Copy)]
pub struct NewHandoff<'a> {
    pub id: &'a str,
    pub digest: &'a str,
    pub body: &'a Value,
    pub from_harness: &'a str,
    pub from_model: Option<&'a str>,
    pub made_from: &'a HandoffBasis,
}

/// Condensed older part of a session's confirmed messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HistorySummary {
    /// Last block that is part of it.
    pub through_ord: u64,
    pub blocks: u64,
    pub summary: String,
}

/// A field of a partial update: left alone, cleared or set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PatchField<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<T> PatchField<T> {
    fn apply(self, to: &mut Option<T>) {
        match self {
            Self::Missing => {}
            Self::Null => *to = None,
            Self::Value(v) => *to = Some(v),
        }
    }
}

/// With `#[serde(default)]`, a field that is absent never gets here and stays `Missing`.
impl<'de, T: Deserialize<'de>> Deserialize<'de> for PatchField<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Option::deserialize(d)?.map_or(Self::Null, Self::Value))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSwitchRecord {
    pub id: i64,
    pub session_id: String,
    pub from_harness: String,
    pub from_model: Option<String>,
    pub from_effort: Option<String>,
    pub to_harness: String,
    pub to_model: Option<String>,
    pub to_effort: Option<String>,
    /// `"model_change"` (same harness) or `"harness_handoff"` (cross-harness fresh session + packet).
    pub switch_kind: String,
    pub fresh_session_required: bool,
    pub handoff_id: Option<String>,
    pub changed_files_count: usize,
    pub summary: String,
    pub created_at_ms: u64,
    /// State of the handoff, if there is one.
    pub handoff_state: Option<HandoffState>,
}

/// One change of engine, model or effort, decided on `source`.
#[derive(Debug, Clone)]
pub struct RuntimeSwitch<'a> {
    /// The session as it was when the switch and its handoff were prepared.
    pub source: &'a SessionRecord,
    pub to_harness: &'a str,
    pub to_model: Option<&'a str>,
    pub to_effort: Option<&'a str>,
    pub switch_kind: &'a str,
    pub fresh_session_required: bool,
    pub handoff: Option<NewHandoff<'a>>,
    pub changed_files_count: usize,
    pub summary: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelAliasRecord {
    pub alias: String,
    pub harness: String,
    pub model_id: String,
    pub effort: Option<String>,
    pub description: String,
    pub builtin: bool,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitWorkspaceSnapshot {
    pub is_git_repo: bool,
    pub git_root: Option<String>,
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    /// True when the repo is initialized with no commits yet (distinguishes from HEAD read failure).
    #[serde(default)]
    pub unborn_head: bool,
    pub repo_identity: Option<String>,
    /// True iff Git status inspection succeeded cleanly.
    #[serde(default)]
    pub status_ok: bool,
    /// Explicit error detail when `status_ok == false` (never silently dropped to empty arrays).
    #[serde(default)]
    pub status_error: Option<String>,
    /// Cryptographic fingerprint of HEAD + index + working-tree status/diff for snapshot drift checks.
    #[serde(default)]
    pub status_digest: Option<String>,
    pub status_short: Vec<String>,
    pub diff_stat: String,
    pub changed_files: Vec<String>,
    /// Untracked file paths (up to 200 entries; full count reported in `total_untracked_count`).
    #[serde(default)]
    pub untracked_files: Vec<String>,
    /// Total entries reported by `git status --porcelain=v1 -uall` before response truncation.
    #[serde(default)]
    pub total_changed_count: usize,
    /// Total untracked files reported before response truncation.
    #[serde(default)]
    pub total_untracked_count: usize,
    /// True when `status_short` or `untracked_files` was capped at 200 entries.
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct NewProjectInput {
    pub name: Option<String>,
    pub repo_path: PathBuf,
    pub sensitivity: WorkspaceSensitivity,
    pub subscription_mode: Option<SubscriptionMode>,
    pub default_harness: Option<String>,
    pub default_model: Option<String>,
    pub default_effort: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateProjectInput {
    pub name: Option<String>,
    pub sensitivity: Option<WorkspaceSensitivity>,
    pub subscription_mode: Option<SubscriptionMode>,
    pub default_harness: Option<String>,
    pub default_model: PatchField<String>,
    pub default_effort: PatchField<String>,
    /// Refuse the change if the project is no longer at this version.
    pub expected_version: Option<u64>,
    pub sort_order: Option<i64>,
    pub collapsed: Option<bool>,
    pub archived: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct NewSessionInput {
    pub session_id: Option<String>,
    pub project_id: String,
    pub title: Option<String>,
    pub harness: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    pub branch_name: Option<String>,
    pub imported_from: Option<String>,
    pub external_session_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpdateSessionInput {
    pub title: Option<String>,
    pub status: Option<String>,
    pub branch_name: PatchField<String>,
    pub worktree_path: PatchField<String>,
    /// Refuse the change if the session is no longer at this version.
    pub expected_version: Option<u64>,
    pub archived: Option<bool>,
    pub touch_turn: bool,
}

/// Alias, engine, model, effort and description of what every database starts with.
pub(crate) const DEFAULT_ALIASES: &[(&str, &str, &str, Option<&str>, &str)] = &[
    ("neon", "antigravity", "gemini-4-neon-high", Some("high"), "Google Antigravity Gemini Neon (High)"),
    (
        "neon-xhigh",
        "antigravity",
        "gemini-4-neon-xhigh",
        Some("xhigh"),
        "Google Antigravity Gemini Neon (XHigh)",
    ),
    ("helium", "antigravity", "gemini-helium-high", Some("high"), "Google Antigravity Gemini Helium (High)"),
    (
        "carbon",
        "antigravity",
        "gemini-4-carbon-high",
        Some("high"),
        "Google Antigravity Gemini Carbon (High)",
    ),
    (
        "hydrogen",
        "antigravity",
        "gemini-4-hydrogen-high",
        Some("high"),
        "Google Antigravity Gemini Hydrogen (High)",
    ),
    (
        "orchestrator",
        "antigravity",
        "gemini-pro-orchestrator-neon",
        Some("high"),
        "Google Antigravity Orchestrator (Neon)",
    ),
    ("astra", "codex", "gpt-6.3-astra", Some("high"), "Codex GPT-6.3-Astra"),
    ("codex", "codex", "gpt-5.4", Some("high"), "Codex GPT-5.4"),
    ("opus", "claude", "claude-opus-4-1", Some("high"), "Claude Code Opus"),
    ("sonnet", "claude", "claude-sonnet-4-5", Some("medium"), "Claude Code Sonnet"),
];

/// The first conversation of a new database.
const DEFAULT_TITLE: &str = "主对话";

pub struct V2Store {
    conn: Mutex<Connection>,
    data_dir: PathBuf,
}

/// Another change came first. The caller may read again and repeat its own.
pub fn is_conflict(e: &M1Error) -> bool {
    e.code() == ErrorCode::VersionConflict && e.message().starts_with(CONFLICT)
}

const CONFLICT: &str = "ERR_V2_CONFLICT";

fn conflict(what: impl std::fmt::Display) -> M1Error {
    M1Error::new(
        ErrorCode::VersionConflict,
        format!("{CONFLICT}: {what} was changed meanwhile; read it again and retry"),
    )
}

pub(crate) fn has_column(tx: &Transaction<'_>, table: &str, column: &str) -> Result<bool, M1Error> {
    let n: i64 = tx.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        params![table, column],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// A column with a directory. If the directory is part of what a row is found by, `key` says so
/// and names the rest of that.
pub(crate) struct DirColumn {
    pub table: &'static str,
    pub column: &'static str,
    pub key: Option<&'static [&'static str]>,
}

const DIR_COLUMNS: [DirColumn; 5] = [
    DirColumn { table: "v2_projects", column: "repo_path", key: Some(&[]) },
    DirColumn { table: "v2_team_worktrees", column: "worktree_path", key: Some(&[]) },
    DirColumn { table: "v2_sessions", column: "worktree_path", key: None },
    DirColumn { table: "v2_approvals", column: "work_dir", key: None },
    DirColumn { table: "v2_handoff_packets", column: "work_dir", key: None },
];

/// Earlier versions stored directories on Windows as `\\?\C:\…`. Each becomes what
/// [`canonical_path`] says now, in all `columns` or in none. It stays if `same` cannot prove that
/// both are one directory, or if there is a row for the other spelling already: which of both
/// owns the directory is not decided by who is found first. Returns those that stay.
pub(crate) fn respell_dirs(
    tx: &Transaction<'_>,
    columns: &[DirColumn],
    same: impl Fn(&Path, &Path) -> bool,
) -> Result<Vec<String>, M1Error> {
    let mut found = BTreeSet::new();
    for DirColumn { table, column, .. } in columns {
        let sql = format!(r"SELECT DISTINCT {column} FROM {table} WHERE {column} GLOB '\\[?]\[A-Za-z]:\*'");
        for old in tx.prepare(&sql)?.query_map([], |r| r.get::<_, String>(0))? {
            found.insert(old?);
        }
    }
    let mut left = vec![];
    for old in found {
        let now = normalize_windows_drive_path(Path::new(&old));
        if now == Path::new(&old) {
            // It has no other spelling.
            continue;
        }
        let both = [now.display().to_string(), old];
        let mut taken = false;
        for DirColumn { table, column, key } in columns {
            let Some(key) = key else { continue };
            let rest: String = key.iter().map(|k| format!(" AND a.{k} = b.{k}")).collect();
            let sql = format!(
                "SELECT EXISTS (SELECT 1 FROM {table} a JOIN {table} b
                   ON a.{column} = ?1 AND b.{column} = ?2{rest})"
            );
            taken |= tx.query_row(&sql, params![both[0], both[1]], |r| r.get::<_, bool>(0))?;
        }
        if taken || !same(Path::new(&both[1]), &now) {
            let [_, old] = both;
            left.push(old);
            continue;
        }
        for DirColumn { table, column, .. } in columns {
            tx.execute(
                &format!("UPDATE {table} SET {column} = ?1 WHERE {column} = ?2"),
                params![both[0], both[1]],
            )?;
        }
    }
    Ok(left)
}

/// What the user approved for a directory of which it is not certain that it is still the one
/// they were shown. They are asked again.
fn ask_again_about(tx: &Transaction<'_>, dirs: &[String]) -> Result<(), M1Error> {
    for dir in dirs {
        tx.execute(
            "UPDATE v2_sessions SET status = 'idle' WHERE status = 'waiting_approval' AND session_id IN
               (SELECT session_id FROM v2_approvals WHERE work_dir = ?1 AND state = 'pending')",
            [dir],
        )?;
        tx.execute(
            "UPDATE v2_session_turns SET status = 'queued' WHERE status = 'awaiting_approval' AND turn_id IN
               (SELECT turn_id FROM v2_approvals WHERE work_dir = ?1 AND state = 'pending')",
            [dir],
        )?;
        tx.execute(
            "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
             WHERE work_dir = ?1 AND state IN ('pending', 'approved')",
            params![dir, now_wall_ms() as i64],
        )?;
    }
    Ok(())
}

/// Creates the schema or brings that of the first builds up to date, in one transaction.
fn migrate(conn: &mut Connection) -> Result<(), M1Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(M1Error::new(
            ErrorCode::SchemaUnsupported,
            format!("{FILE_NAME} has schema {version}, expected {SCHEMA_VERSION}"),
        ));
    }
    if version < 4 {
        // Whoever was signed in first used to count as the owner of a list. That proves nothing.
        tx.execute_batch("DROP TABLE IF EXISTS v2_model_list_owner;")?;
        tx.execute_batch(SCHEMA_SQL)?;
        for (table, column, ty) in [
            ("v2_projects", "version", "INTEGER NOT NULL DEFAULT 1"),
            ("v2_sessions", "version", "INTEGER NOT NULL DEFAULT 1"),
            ("v2_sessions", "runtime_version", "INTEGER NOT NULL DEFAULT 0"),
            ("v2_projects", "policy_version", "INTEGER NOT NULL DEFAULT 1"),
            ("v2_session_turns", "cancel_requested", "INTEGER NOT NULL DEFAULT 0"),
            ("v2_approvals", "body", "TEXT NOT NULL DEFAULT ''"),
            ("v2_approvals", "work_dir", "TEXT NOT NULL DEFAULT ''"),
            ("v2_approvals", "allowed_paths", "TEXT NOT NULL DEFAULT '[]'"),
        ] {
            if !has_column(&tx, table, column)? {
                tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"))?;
            }
        }
        // Names seen anywhere stay taken, also those of sessions deleted before.
        tx.execute_batch(
            "INSERT OR IGNORE INTO v2_used_session_ids SELECT session_id FROM v2_sessions;
             INSERT OR IGNORE INTO v2_used_session_ids SELECT session_id FROM v2_session_switches;
             DELETE FROM v2_session_switches WHERE session_id NOT IN (SELECT session_id FROM v2_sessions);
             UPDATE v2_sessions SET runtime_version =
               (SELECT COUNT(*) FROM v2_session_switches w WHERE w.session_id = v2_sessions.session_id)
             WHERE runtime_version = 0;",
        )?;
        let old_packets = has_column(&tx, "v2_handoff_packets", "handoff_id")?;
        if old_packets && !has_column(&tx, "v2_handoff_packets", "state")? {
            // Packets outlived their sessions. Those go; the others wait for their next turn,
            // the latest of each session only.
            tx.execute_batch(
                "INSERT OR IGNORE INTO v2_used_session_ids SELECT session_id FROM v2_handoff_packets;
                 ALTER TABLE v2_handoff_packets RENAME TO v2_handoff_packets_old;",
            )?;
            tx.execute_batch(HANDOFF_TABLE)?;
            tx.execute_batch(
                "INSERT INTO v2_handoff_packets
                   (handoff_id, session_id, project_id, from_harness, from_model, to_harness, to_model,
                    digest, packet_json, created_at_ms, state)
                 SELECT o.handoff_id, o.session_id, s.project_id, o.from_harness, o.from_model,
                        o.to_harness, o.to_model, o.digest, o.packet_json, o.created_at_ms,
                        CASE WHEN o.handoff_id =
                          (SELECT w.handoff_id FROM v2_session_switches w
                           WHERE w.session_id = o.session_id ORDER BY w.id DESC LIMIT 1)
                        THEN 'pending' ELSE 'superseded' END
                 FROM v2_handoff_packets_old o JOIN v2_sessions s ON s.session_id = o.session_id;
                 DROP TABLE v2_handoff_packets_old;",
            )?;
        } else {
            tx.execute_batch(HANDOFF_TABLE)?;
            for (column, ty) in [
                ("runtime_version", "INTEGER NOT NULL DEFAULT 0"),
                ("work_dir", "TEXT"),
                ("memory_revision", "INTEGER"),
            ] {
                if !has_column(&tx, "v2_handoff_packets", column)? {
                    tx.execute_batch(&format!("ALTER TABLE v2_handoff_packets ADD COLUMN {column} {ty}"))?;
                }
            }
        }
        // Waiting handoffs were made for what their session runs with, and queued messages had
        // no runtime of their own yet. Condensed history may have skipped what had not arrived;
        // it is read again from the start.
        tx.execute_batch(
            "UPDATE v2_handoff_packets SET runtime_version =
               (SELECT runtime_version FROM v2_sessions s WHERE s.session_id = v2_handoff_packets.session_id)
             WHERE runtime_version = 0 AND state IN ('pending', 'delivering');
             UPDATE v2_session_turns SET
               (harness, model, effort, runtime_version) =
               (SELECT harness, model, effort, runtime_version FROM v2_sessions s
                WHERE s.session_id = v2_session_turns.session_id)
             WHERE status = 'queued' AND runtime_version IS NULL;
             -- Questions that did not say everything are asked again.
             UPDATE v2_approvals SET state = 'invalidated'
             WHERE state IN ('pending', 'approved') AND body = '';
             UPDATE v2_session_turns SET status = 'queued'
             WHERE status = 'awaiting_approval' AND turn_id NOT IN
               (SELECT turn_id FROM v2_approvals WHERE state = 'pending' AND turn_id IS NOT NULL);
             DELETE FROM v2_session_history;",
        )?;
    }
    if version < SCHEMA_VERSION {
        tx.execute_batch(TEAM_WORKTREES_TABLE)?;
        for (table, column, ty) in [
            ("v2_team_worktrees", "team_id", "TEXT NOT NULL DEFAULT ''"),
            ("v2_team_worktrees", "worker_id", "TEXT NOT NULL DEFAULT ''"),
            ("v2_approvals", "team_id", "TEXT"),
            ("v2_approvals", "team_execution_id", "TEXT"),
        ] {
            if !has_column(&tx, table, column)? {
                tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ty}"))?;
            }
        }
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_v2_team_worktrees_owner ON v2_team_worktrees(project_id, team_id, worker_id);
             CREATE INDEX IF NOT EXISTS idx_v2_approvals_team ON v2_approvals(team_id, state);",
        )?;
        tx.execute_batch(crate::attachments::ATTACHMENTS_SCHEMA_SQL)?;
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
    }
    crate::import_rpc::ensure_schema(&tx)?;
    let uncertain = respell_dirs(&tx, &DIR_COLUMNS, is_respelled)?;
    ask_again_about(&tx, &uncertain)?;
    tx.commit()?;
    Ok(())
}

impl V2Store {
    /// Opens the database of one `(account, workspace)` binding, whose role is already claimed.
    pub fn open_bound(
        state_root: &Path,
        binding: &RoleBinding<'_>,
        workspace_dir: Option<&Path>,
    ) -> Result<Self, M1Error> {
        let root = ensure_private_dir(state_root)?;
        Self::open(&crate::shared_sessions::prepare(&root, binding)?, workspace_dir)
    }

    /// Whether the projects and conversations are certainly none, or what `open` creates for the
    /// workspace `dir` and nobody has changed since.
    pub(crate) fn is_untouched(conn: &Connection, dir: &Path) -> Result<bool, M1Error> {
        let p = default_project(dir);
        Ok(conn.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM main.v2_session_turns)
                AND NOT EXISTS (SELECT 1 FROM main.v2_session_switches)
                AND NOT EXISTS (SELECT 1 FROM main.v2_session_history)
                AND NOT EXISTS (SELECT 1 FROM main.v2_handoff_packets)
                AND NOT EXISTS (SELECT 1 FROM main.v2_approvals)
                AND NOT EXISTS (SELECT 1 FROM main.v2_imported_turns)
                AND NOT EXISTS (SELECT 1 FROM main.v2_imported_blocks)
                AND NOT EXISTS (SELECT 1 FROM main.v2_imported_history)
                AND NOT EXISTS (SELECT 1 FROM main.v2_team_worktrees)
                AND NOT EXISTS (SELECT 1 FROM main.v2_attachments)
                AND (SELECT COUNT(*) FROM main.v2_projects) = (SELECT COUNT(*) FROM main.v2_sessions)
                AND (SELECT COUNT(*) FROM main.v2_projects) <= 1
                AND NOT EXISTS (SELECT 1 FROM main.v2_projects WHERE NOT (
                      project_id = ?1 AND name = ?2 AND repo_path = ?3 AND sensitivity = ?4
                      AND subscription_mode = ?5 AND default_harness = ?6 AND default_model IS ?7
                      AND default_effort IS ?8 AND sort_order = 0 AND collapsed = 0 AND archived = 0
                      AND updated_at_ms = created_at_ms AND version = 1 AND policy_version = 1))
                AND NOT EXISTS (SELECT 1 FROM main.v2_sessions WHERE NOT (
                      session_id = 'main' AND project_id = ?1 AND title = ?9 AND harness = ?6
                      AND model IS ?7 AND effort IS ?8 AND worktree_path IS NULL AND status = 'idle'
                      AND imported_from IS NULL AND external_session_id IS NULL
                      AND import_idempotency_key IS NULL AND import_revision = 0 AND archived = 0
                      AND updated_at_ms = created_at_ms AND last_turn_at_ms IS NULL
                      AND version = 1 AND runtime_version = 0
                      AND branch_name IS (SELECT default_branch FROM main.v2_projects)))",
            params![
                p.project_id,
                p.name,
                p.repo_path,
                sensitivity_to_str(p.sensitivity),
                sub_mode_to_str(p.subscription_mode),
                p.harness,
                p.model,
                p.effort,
                DEFAULT_TITLE,
            ],
            |r| r.get(0),
        )?)
    }

    /// Opens the database in `dir`, which belongs to one binding alone.
    pub fn open(dir: &Path, default_workspace_dir: Option<&Path>) -> Result<Self, M1Error> {
        fs::create_dir_all(dir)?;
        let db_path = dir.join(FILE_NAME);
        let mut conn = Connection::open(&db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
        }
        conn.busy_timeout(Duration::from_secs(5))?;
        // Deleted conversations are overwritten, not only unlinked.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;",
        )?;
        migrate(&mut conn)?;
        conn.execute_batch(crate::onboarding::SCHEMA_SQL)?;
        crate::attachments::cleanup_orphan_staging_on_startup(dir);

        let store = Self { conn: Mutex::new(conn), data_dir: dir.to_path_buf() };
        store.seed_default_aliases()?;
        if let Some(ws_dir) = default_workspace_dir {
            store.ensure_default_project_and_session(ws_dir)?;
        }
        Ok(store)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub(crate) fn db(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` in one `IMMEDIATE` transaction: what it reads cannot change before it writes.
    pub(crate) fn write<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, M1Error>,
    ) -> Result<T, M1Error> {
        let mut conn = self.db();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    fn seed_default_aliases(&self) -> Result<(), M1Error> {
        let now = now_wall_ms();
        let conn = self.db();
        for (alias, harness, model_id, effort, desc) in DEFAULT_ALIASES {
            conn.execute(
                "INSERT OR IGNORE INTO v2_model_aliases
                 (alias, harness, model_id, effort, description, builtin, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
                params![alias, harness, model_id, effort, desc, now as i64],
            )?;
        }
        Ok(())
    }

    fn ensure_default_project_and_session(&self, ws_dir: &Path) -> Result<(), M1Error> {
        let canon = canonical_path(ws_dir).unwrap_or_else(|_| ws_dir.to_path_buf());
        let snap = inspect_git_summary(&canon);
        let project = default_project(&canon);
        self.write(|tx| {
            let count: i64 = tx.query_row("SELECT COUNT(*) FROM v2_projects", [], |r| r.get(0))?;
            if count > 0 {
                return Ok(());
            }
            // `main` keeps the timelines of earlier versions attached, unless the user deleted it.
            let id = if session_id_used(tx, "main")? { new_session_id() } else { "main".to_owned() };
            insert_project(tx, &project, &snap, &id, DEFAULT_TITLE)
        })
    }

    // ------------------------------------------------------------------ Projects

    pub fn list_projects(&self, include_archived: bool) -> Result<Vec<ProjectRecord>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {PROJECT_COLUMNS} FROM v2_projects WHERE ?1 OR archived = 0
             ORDER BY sort_order ASC, updated_at_ms DESC"
        ))?;
        let rows = stmt.query_map([include_archived], map_project_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn get_project(&self, project_id: &str) -> Result<ProjectRecord, M1Error> {
        project_in(&self.db(), project_id)
    }

    pub fn add_project(&self, input: NewProjectInput) -> Result<ProjectRecord, M1Error> {
        if !input.repo_path.is_dir() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("project directory does not exist: {}", input.repo_path.display()),
            ));
        }
        let canon = canonical_path(&input.repo_path)?;
        let repo_path_str = canon.display().to_string();
        let harness = input.default_harness.unwrap_or_else(|| "antigravity".to_owned());
        validate_harness(&harness)?;
        if let Some(ref eff) = input.default_effort {
            validate_effort(eff)?;
        }
        let subscription_mode =
            enforce_sensitivity_subscription_mode(input.sensitivity, input.subscription_mode)?;
        let name = input
            .name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| dir_name(&canon, "Project"));
        let snap = inspect_git_summary(&canon);
        let default_model = input.default_model.or_else(|| default_model_for_harness(&harness));
        let default_effort = input.default_effort.or_else(|| Some("high".to_owned()));
        self.write(|tx| {
            // A directory is one project, however often it is added.
            if let Some(id) = project_id_at(tx, &canon)? {
                tx.execute(
                    "UPDATE v2_projects SET archived = 0, updated_at_ms = ?2, version = version + 1
                     WHERE project_id = ?1",
                    params![id, now_wall_ms() as i64],
                )?;
                return project_in(tx, &id);
            }
            let project_id = format!("proj-{}", &sha256_hex(repo_path_str.as_bytes())[..12]);
            let project = ProjectSeed {
                project_id: project_id.clone(),
                name,
                repo_path: repo_path_str,
                sensitivity: input.sensitivity,
                subscription_mode,
                harness,
                model: default_model,
                effort: default_effort,
            };
            // The project and its first conversation appear together or not at all.
            insert_project(tx, &project, &snap, &new_session_id(), "新对话")?;
            project_in(tx, &project_id)
        })
    }

    pub fn update_project(
        &self,
        project_id: &str,
        patch: UpdateProjectInput,
    ) -> Result<ProjectRecord, M1Error> {
        self.write(|tx| {
            let mut cur = project_in(tx, project_id)?;
            let policy = |p: &ProjectRecord| (p.sensitivity, p.subscription_mode, p.archived);
            let (policy_before, was_strict) = (policy(&cur), cur.is_strict());
            if patch.expected_version.is_some_and(|v| v != cur.version) {
                return Err(conflict(format!("project {project_id:?}")));
            }
            if let Some(name) = patch.name {
                let trimmed = name.trim();
                if trimmed.is_empty() || trimmed.len() > 200 {
                    return Err(invalid("project name must be 1..=200 chars"));
                }
                cur.name = trimmed.to_owned();
            }
            if let Some(sens) = patch.sensitivity {
                cur.sensitivity = sens;
            }
            // Neither the stored nor the requested mode may weaken a sensitive project.
            cur.subscription_mode = match (cur.sensitivity, patch.subscription_mode) {
                (WorkspaceSensitivity::HighSensitivity, None) => SubscriptionMode::StrictPerTask,
                (_, None) => cur.subscription_mode,
                (sens, asked) => enforce_sensitivity_subscription_mode(sens, asked)?,
            };
            if let Some(h) = patch.default_harness {
                validate_harness(&h)?;
                cur.default_harness = h;
            }
            patch.default_model.apply(&mut cur.default_model);
            cur.default_model = cur.default_model.filter(|m| !m.trim().is_empty());
            if let PatchField::Value(e) = &patch.default_effort {
                validate_effort(e)?;
            }
            patch.default_effort.apply(&mut cur.default_effort);
            cur.sort_order = patch.sort_order.unwrap_or(cur.sort_order);
            cur.collapsed = patch.collapsed.unwrap_or(cur.collapsed);
            cur.archived = patch.archived.unwrap_or(cur.archived);
            tx.execute(
                "UPDATE v2_projects
                 SET name = ?2, sensitivity = ?3, subscription_mode = ?4,
                     default_harness = ?5, default_model = ?6, default_effort = ?7,
                     sort_order = ?8, collapsed = ?9, archived = ?10, updated_at_ms = ?11,
                     version = version + 1, policy_version = policy_version + ?12
                 WHERE project_id = ?1",
                params![
                    project_id,
                    cur.name,
                    sensitivity_to_str(cur.sensitivity),
                    sub_mode_to_str(cur.subscription_mode),
                    cur.default_harness,
                    cur.default_model,
                    cur.default_effort,
                    cur.sort_order,
                    i64::from(cur.collapsed),
                    i64::from(cur.archived),
                    now_wall_ms() as i64,
                    i64::from(policy(&cur) != policy_before),
                ],
            )?;
            if policy(&cur) != policy_before {
                // Nobody has agreed to anything under the new policy yet.
                tx.execute(
                    "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
                     WHERE project_id = ?1 AND state IN ('pending', 'approved')",
                    params![project_id, now_wall_ms() as i64],
                )?;
                // What was sent while every task had to be approved must not run by itself once
                // that is over. The user sends it again if they still want it. Under another
                // strict policy they are only asked again.
                let ended = if cur.archived {
                    Some("ERR_PROJECT_ARCHIVED: 项目已归档，这条消息没有执行")
                } else if was_strict && !cur.is_strict() {
                    Some(
                        "ERR_POLICY_CHANGED: 项目已切回标准模式，这条消息没有执行；仍然需要的话请确认后重新发送",
                    )
                } else {
                    None
                };
                match ended {
                    Some(why) => tx.execute(
                        "UPDATE v2_session_turns SET status = 'cancelled', cancel_requested = 1,
                            finished_at_ms = ?2, summary = ?3
                         WHERE status IN ('staging', 'queued', 'awaiting_approval')
                           AND session_id IN (SELECT session_id FROM v2_sessions WHERE project_id = ?1)",
                        params![project_id, now_wall_ms() as i64, why],
                    )?,
                    None => tx.execute(
                        "UPDATE v2_session_turns SET status = 'queued' WHERE status = 'awaiting_approval'
                           AND session_id IN (SELECT session_id FROM v2_sessions WHERE project_id = ?1)",
                        [project_id],
                    )?,
                };
                tx.execute(
                    "UPDATE v2_sessions SET status = 'idle' WHERE project_id = ?1 AND status = 'waiting_approval'",
                    [project_id],
                )?;
            }
            project_in(tx, project_id)
        })
    }

    /// Whether `patch` would leave the project to the brokered API alone, which it is not now.
    pub fn would_become_strict(&self, project_id: &str, patch: &UpdateProjectInput) -> Result<bool, M1Error> {
        let cur = self.get_project(project_id)?;
        if patch.expected_version.is_some_and(|v| v != cur.version) {
            return Err(conflict(format!("project {project_id:?}")));
        }
        let after = is_strict(
            patch.sensitivity.unwrap_or(cur.sensitivity),
            patch.subscription_mode.unwrap_or(cur.subscription_mode),
        );
        Ok(after && !cur.is_strict())
    }

    /// The policy a project has now. `None` if there is no such project any more, or it is
    /// archived.
    pub fn policy_version(&self, project_id: &str) -> Result<Option<u64>, M1Error> {
        let v: Option<i64> = self
            .db()
            .query_row(
                "SELECT policy_version FROM v2_projects WHERE project_id = ?1 AND archived = 0",
                [project_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.map(|v| v.max(0) as u64))
    }

    /// The projects in use that work in `path`: it is their directory, the worktree of one of
    /// their sessions, or an isolated team worker worktree.
    fn projects_at(&self, path: &Path) -> Result<Vec<ProjectRecord>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {PROJECT_COLUMNS} FROM v2_projects WHERE archived = 0 AND (repo_path IN (?1, ?2) OR project_id IN
               (SELECT project_id FROM v2_sessions WHERE worktree_path IN (?1, ?2)) OR project_id IN
               (SELECT project_id FROM v2_team_worktrees WHERE worktree_path IN (?1, ?2)))"
        ))?;
        let rows = stmt.query_map(path_spellings(path), map_project_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Refuses a directory that is that of several projects, because earlier versions spelled it
    /// in another way.
    pub fn check_one_project(&self, dir: &Path) -> Result<(), M1Error> {
        let n: i64 = self.db().query_row(
            "SELECT COUNT(*) FROM v2_projects WHERE repo_path IN (?1, ?2)",
            path_spellings(dir),
            |r| r.get(0),
        )?;
        if n > 1 { Err(shared_directory(dir)) } else { Ok(()) }
    }

    /// Registers an isolated git worktree strictly owned by `(project_id, team_id, worker_id)`.
    /// Refuses ownership conflicts instead of blindly overwriting via `INSERT OR REPLACE` (#13).
    pub fn register_team_worktree(
        &self,
        project_id: &str,
        team_id: &str,
        worker_id: &str,
        worktree_path: &Path,
    ) -> Result<(), M1Error> {
        let canon = canonical_path(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
        let path_str = canon.display().to_string();
        let now = now_wall_ms() as i64;
        self.write(|tx| {
            let _ = project_in(tx, project_id)?;
            let owners = worktree_owners(tx, &canon)?;
            if let Some([ep, et, ew]) = owners.iter().find(|o| **o != [project_id, team_id, worker_id]) {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "ERR_WORKTREE_OWNERSHIP_CONFLICT: worktree {} is owned by ({ep}, {et}, {ew}), not ({project_id}, {team_id}, {worker_id})",
                        canon.display()
                    ),
                ));
            }
            if !owners.is_empty() {
                return Ok(());
            }
            tx.execute(
                "INSERT INTO v2_team_worktrees (worktree_path, project_id, team_id, worker_id, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![path_str, project_id, team_id, worker_id, now],
            )?;
            Ok(())
        })
    }

    /// Returns true iff `worktree_path` is registered under the exact `(project_id, team_id, worker_id)`,
    /// and in no other spelling for anybody else.
    pub fn verify_team_worktree_owner(
        &self,
        project_id: &str,
        team_id: &str,
        worker_id: &str,
        worktree_path: &Path,
    ) -> Result<bool, M1Error> {
        let canon = canonical_path(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
        let owners = worktree_owners(&self.db(), &canon)?;
        Ok(!owners.is_empty() && owners.iter().all(|o| *o == [project_id, team_id, worker_id]))
    }

    /// Returns true iff `worktree_path` belongs to any team worker registration in `v2_team_worktrees`.
    pub fn is_team_worktree(&self, worktree_path: &Path) -> Result<bool, M1Error> {
        let canon = canonical_path(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
        Ok(!worktree_owners(&self.db(), &canon)?.is_empty())
    }

    /// Returns true iff `session_id` currently has an active/pending turn or is in a running/waiting_approval state.
    pub fn has_active_turn_for_session(&self, session_id: &str) -> Result<bool, M1Error> {
        let conn = self.db();
        let active_session: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM v2_sessions
                    WHERE session_id = ?1 AND status IN ('running', 'waiting_approval')
                 )",
                params![session_id],
                |r| r.get(0),
            )
            .map_err(M1Error::from)?;
        if active_session {
            return Ok(true);
        }
        let active_turn: bool = conn
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM v2_session_turns
                    WHERE session_id = ?1 AND status IN ('queued', 'awaiting_approval', 'running')
                 )",
                params![session_id],
                |r| r.get(0),
            )
            .map_err(M1Error::from)?;
        Ok(active_turn)
    }

    /// Lists distinct `(project_id, team_id)` pairs that still have rows in `v2_team_worktrees`
    /// so startup recovery can reclaim cleaned unbound worktrees of terminal teams (Round-8 #7).
    pub fn list_all_team_worktree_owners(&self) -> Result<Vec<(String, String)>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT DISTINCT project_id, team_id FROM v2_team_worktrees
             WHERE team_id <> ''",
        )?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(M1Error::from)
    }

    /// Lists all `(worker_id, worktree_path)` registrations owned by `(project_id, team_id)` so
    /// cancel/cleanup can reclaim unbound worktrees left after a failed bind rollback (Round-8 #7).
    pub fn list_team_worktrees(
        &self,
        project_id: &str,
        team_id: &str,
    ) -> Result<Vec<(String, String)>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT worker_id, worktree_path FROM v2_team_worktrees
             WHERE project_id = ?1 AND team_id = ?2
             ORDER BY created_at_ms ASC",
        )?;
        let rows = st.query_map(params![project_id, team_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(M1Error::from)
    }

    /// Unregisters an isolated team worktree ONLY if it belongs to `(project_id, team_id, worker_id)`
    /// alone, however its path is spelled.
    pub fn unregister_team_worktree(
        &self,
        project_id: &str,
        team_id: &str,
        worker_id: &str,
        worktree_path: &Path,
    ) -> Result<bool, M1Error> {
        let canon = canonical_path(worktree_path).unwrap_or_else(|_| worktree_path.to_path_buf());
        self.write(|tx| {
            if worktree_owners(tx, &canon)?.iter().any(|o| *o != [project_id, team_id, worker_id]) {
                return Ok(false);
            }
            let [now, old] = path_spellings(&canon);
            let n =
                tx.execute("DELETE FROM v2_team_worktrees WHERE worktree_path IN (?1, ?2)", [now, old])?;
            Ok(n > 0)
        })
    }

    /// The one project at `path`. Only for finding out whose a new task is; afterwards the task
    /// says so itself. Refused if several share the directory.
    pub fn project_at(&self, path: &Path) -> Result<Option<ProjectRecord>, M1Error> {
        let mut found = self.projects_at(path)?;
        if found.len() > 1 {
            return Err(shared_directory(path));
        }
        Ok(found.pop())
    }

    /// The project `project_id`, if its tasks may work in `path`. Refused if that directory is not
    /// of this project, or of another one as well: each could have a different security level, and
    /// a task for one would show the files to what only the other one allows.
    pub fn project_for(&self, project_id: &str, path: &Path) -> Result<ProjectRecord, M1Error> {
        let refuse = |why: String| Err(M1Error::new(ErrorCode::PolicyDenied, why));
        let project = match self.get_project(project_id) {
            Err(e) if e.code() == ErrorCode::NotFound => {
                return refuse(format!(
                    "ERR_PROJECT_UNKNOWN: project {project_id:?} does not exist any more"
                ));
            }
            other => other?,
        };
        if project.archived {
            return refuse(format!("ERR_PROJECT_ARCHIVED: project {project_id:?} is archived"));
        }
        let at = self.projects_at(path)?;
        if !at.iter().any(|p| p.project_id == project_id) {
            return refuse(format!(
                "ERR_PROJECT_MISMATCH: {} does not belong to project {project_id:?}",
                path.display()
            ));
        }
        if at.len() > 1 {
            return Err(shared_directory(path));
        }
        Ok(project)
    }

    /// Removes a project with its sessions and everything that hangs on them.
    pub fn remove_project(&self, project_id: &str) -> Result<bool, M1Error> {
        let conn = self.db();
        let deleted = conn.execute("DELETE FROM v2_projects WHERE project_id = ?1", params![project_id])?;
        Ok(deleted > 0)
    }

    // ------------------------------------------------------------------ Sessions

    /// Without the archived ones, those of archived projects are left out as well.
    pub fn list_sessions(
        &self,
        project_id: Option<&str>,
        include_archived: bool,
    ) -> Result<Vec<SessionRecord>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SESSION_COLUMNS} FROM v2_sessions
             WHERE (?1 IS NULL OR project_id = ?1) AND (?2 OR (archived = 0 AND project_id IN
               (SELECT project_id FROM v2_projects WHERE archived = 0)))
             ORDER BY updated_at_ms DESC"
        ))?;
        let rows = stmt.query_map(params![project_id, include_archived], map_session_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Projects after an ID, in the order of the IDs, in `max` bytes, and where to go on.
    pub fn projects_page(
        &self,
        include_archived: bool,
        after: Option<&str>,
        max: usize,
    ) -> Result<(Vec<ProjectRecord>, Option<String>), M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {PROJECT_COLUMNS} FROM v2_projects
             WHERE (?1 OR archived = 0) AND (?2 IS NULL OR project_id > ?2) ORDER BY project_id"
        ))?;
        let rows = stmt.query_map(params![include_archived, after], map_project_row)?;
        page_of(rows, max, |p| &p.project_id)
    }

    /// The same of sessions, of all or only of some.
    pub fn sessions_page(
        &self,
        project_id: Option<&str>,
        include_archived: bool,
        only: Option<&[String]>,
        after: Option<&str>,
        max: usize,
    ) -> Result<(Vec<SessionRecord>, Option<String>), M1Error> {
        let only = only.map(serde_json::to_string).transpose()?;
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SESSION_COLUMNS} FROM v2_sessions
             WHERE (?1 IS NULL OR project_id = ?1) AND (?2 OR (archived = 0 AND project_id IN
               (SELECT project_id FROM v2_projects WHERE archived = 0)))
               AND (?3 IS NULL OR session_id IN (SELECT value FROM json_each(?3)))
               AND (?4 IS NULL OR session_id > ?4)
             ORDER BY session_id"
        ))?;
        let rows = stmt.query_map(params![project_id, include_archived, only, after], map_session_row)?;
        page_of(rows, max, |s| &s.session_id)
    }

    pub fn get_session(&self, session_id: &str) -> Result<SessionRecord, M1Error> {
        session_in(&self.db(), session_id)
    }

    pub fn find_session(&self, session_id: &str) -> Result<Option<SessionRecord>, M1Error> {
        match self.get_session(session_id) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.code() == ErrorCode::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Whether a session of this name existed and was deleted.
    pub fn was_deleted(&self, session_id: &str) -> Result<bool, M1Error> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM v2_used_session_ids WHERE session_id = ?1)
                AND NOT EXISTS (SELECT 1 FROM v2_sessions WHERE session_id = ?1)",
            [session_id],
            |r| r.get(0),
        )?)
    }

    /// A session together with its project, both as of one moment.
    pub fn session_and_project(&self, session_id: &str) -> Result<(SessionRecord, ProjectRecord), M1Error> {
        let mut conn = self.db();
        let tx = conn.transaction()?;
        let session = session_in(&tx, session_id)?;
        let project = project_in(&tx, &session.project_id)?;
        Ok((session, project))
    }

    pub fn create_session(&self, input: NewSessionInput) -> Result<SessionRecord, M1Error> {
        let session_id = match input.session_id {
            Some(id) => {
                validate_id("session_id", &id)?;
                id
            }
            None => new_session_id(),
        };
        let title = input
            .title
            .map(|s| scrub(s.trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "新对话".to_owned());
        self.write(|tx| {
            let project = project_in(tx, &input.project_id)?;
            let harness = input.harness.unwrap_or_else(|| project.default_harness.clone());
            validate_harness(&harness)?;
            let model = input.model.filter(|s| !s.trim().is_empty()).or_else(|| {
                if harness == project.default_harness {
                    project.default_model.clone()
                } else {
                    default_model_for_harness(&harness)
                }
            });
            let effort =
                input.effort.filter(|s| !s.trim().is_empty()).or_else(|| project.default_effort.clone());
            if let Some(e) = &effort {
                validate_effort(e)?;
            }
            claim_session_id(tx, &session_id)?;
            tx.execute(
                "INSERT INTO v2_sessions (
                    session_id, project_id, title, harness, model, effort, branch_name,
                    status, imported_from, external_session_id, archived, created_at_ms, updated_at_ms,
                    runtime_version
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'idle', ?8, ?9, 0, ?10, ?10, 1)",
                params![
                    session_id,
                    project.project_id,
                    title,
                    harness,
                    model,
                    effort,
                    input.branch_name.or(project.default_branch),
                    input.imported_from,
                    input.external_session_id,
                    now_wall_ms() as i64,
                ],
            )?;
            session_in(tx, &session_id)
        })
    }

    pub fn update_session(
        &self,
        session_id: &str,
        patch: UpdateSessionInput,
    ) -> Result<SessionRecord, M1Error> {
        // Looked at before the transaction: Git must not run while the database is locked.
        let worktree = match &patch.worktree_path {
            PatchField::Value(p) => {
                let path = canonical_path(p)
                    .map_err(|e| invalid(format!("worktree {p:?} cannot be opened: {e}")))?;
                Some((path.clone(), git_common_dir(&path)))
            }
            _ => None,
        };
        self.write(|tx| {
            let mut cur = session_in(tx, session_id)?;
            if patch.expected_version.is_some_and(|v| v != cur.version) {
                return Err(conflict(format!("session {session_id:?}")));
            }
            let worked_in = cur.worktree_path.clone();
            if let Some(title) = patch.title {
                let trimmed = title.trim();
                if trimmed.is_empty() || trimmed.len() > 240 {
                    return Err(invalid("session title must be 1..=240 chars"));
                }
                cur.title = trimmed.to_owned();
            }
            if let Some(status) = patch.status {
                if !VALID_SESSION_STATUSES.contains(&status.as_str()) {
                    return Err(invalid(format!("invalid session status {status:?}")));
                }
                cur.status = status;
            }
            patch.branch_name.apply(&mut cur.branch_name);
            match worktree {
                Some((path, common)) => {
                    let project = project_in(tx, &cur.project_id)?;
                    if common.is_none() || common != git_common_dir(Path::new(&project.repo_path)) {
                        return Err(invalid(format!(
                            "{} is not a worktree of project {:?}",
                            path.display(),
                            project.project_id
                        )));
                    }
                    cur.worktree_path = Some(path.display().to_string());
                }
                None => patch.worktree_path.apply(&mut cur.worktree_path),
            }
            cur.archived = patch.archived.unwrap_or(cur.archived);
            let now = now_wall_ms();
            if cur.worktree_path != worked_in {
                // The user was shown another directory. They are asked again about this one.
                let asked = tx.execute(
                    "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
                     WHERE session_id = ?1 AND (state = 'pending' OR state = 'approved' AND graph_id IS NULL)",
                    params![session_id, now as i64],
                )?;
                tx.execute(
                    "UPDATE v2_session_turns SET status = 'queued'
                     WHERE session_id = ?1 AND status = 'awaiting_approval'",
                    [session_id],
                )?;
                if asked > 0 && cur.status == "waiting_approval" {
                    cur.status = "idle".into();
                }
            }
            let last_turn = if patch.touch_turn { Some(now) } else { cur.last_turn_at_ms };
            tx.execute(
                "UPDATE v2_sessions
                 SET title = ?2, status = ?3, branch_name = ?4, worktree_path = ?5,
                     archived = ?6, updated_at_ms = ?7, last_turn_at_ms = ?8, version = version + 1
                 WHERE session_id = ?1",
                params![
                    session_id,
                    cur.title,
                    cur.status,
                    cur.branch_name,
                    cur.worktree_path,
                    i64::from(cur.archived),
                    now as i64,
                    last_turn.map(|v| v as i64),
                ],
            )?;
            session_in(tx, session_id)
        })
    }

    pub fn delete_session(&self, session_id: &str) -> Result<bool, M1Error> {
        let conn = self.db();
        let deleted = conn.execute("DELETE FROM v2_sessions WHERE session_id = ?1", params![session_id])?;
        Ok(deleted > 0)
    }

    /// Atomically deletes a session only if it has not been concurrently modified, bound to a
    /// worktree, or used for a turn (used for ownership-safe compensating rollback).
    pub fn delete_session_if_unmodified(
        &self,
        session_id: &str,
        expected_version: u64,
    ) -> Result<bool, M1Error> {
        let conn = self.db();
        let deleted = conn.execute(
            "DELETE FROM v2_sessions
              WHERE session_id = ?1
                AND version = ?2
                AND worktree_path IS NULL
                AND last_turn_at_ms IS NULL",
            params![session_id, expected_version as i64],
        )?;
        Ok(deleted > 0)
    }

    /// Changes what a session runs with and records the event. The handoff, if any, replaces
    /// every earlier one that no engine has got yet.
    ///
    /// Refused as a conflict if the session no longer runs with what `switch.source` says:
    /// the handoff would then describe another change than the one that is made.
    pub fn record_runtime_switch(
        &self,
        switch: &RuntimeSwitch<'_>,
    ) -> Result<(SessionRecord, SessionSwitchRecord), M1Error> {
        validate_harness(switch.to_harness)?;
        if let Some(e) = switch.to_effort {
            validate_effort(e)?;
        }
        let session_id = switch.source.session_id.as_str();
        self.write(|tx| {
            let cur = session_in(tx, session_id)?;
            let runtime = |s: &SessionRecord| {
                (
                    s.runtime_version,
                    s.harness.clone(),
                    s.model.clone(),
                    s.effort.clone(),
                    s.worktree_path.clone(),
                )
            };
            if runtime(&cur) != runtime(switch.source) {
                return Err(conflict(format!("the runtime of session {session_id:?}")));
            }
            let now = now_wall_ms();
            // A message queued before this switch still goes to the engine it was meant for, and
            // that engine still needs its own handoff.
            tx.execute(
                "UPDATE v2_handoff_packets SET state = 'superseded'
                 WHERE session_id = ?1 AND state = 'pending' AND NOT EXISTS (
                   SELECT 1 FROM v2_session_turns t WHERE t.session_id = ?1
                     AND t.runtime_version = v2_handoff_packets.runtime_version
                     AND t.status IN ('staging', 'queued', 'awaiting_approval'))",
                [session_id],
            )?;
            if let Some(h) = &switch.handoff {
                insert_handoff(
                    tx,
                    h,
                    &HandoffPlace {
                        session: &cur,
                        to_harness: switch.to_harness,
                        to_model: switch.to_model,
                        runtime_version: cur.runtime_version + 1,
                        state: "pending",
                        turn_id: None,
                    },
                )?;
            }
            tx.execute(
                "UPDATE v2_sessions
                 SET harness = ?2, model = ?3, effort = ?4, updated_at_ms = ?5,
                     version = version + 1, runtime_version = runtime_version + 1
                 WHERE session_id = ?1",
                params![session_id, switch.to_harness, switch.to_model, switch.to_effort, now as i64],
            )?;
            tx.execute(
                "INSERT INTO v2_session_switches (
                    session_id, from_harness, from_model, from_effort,
                    to_harness, to_model, to_effort, switch_kind,
                    fresh_session_required, handoff_id, changed_files_count, summary, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    session_id,
                    cur.harness,
                    cur.model,
                    cur.effort,
                    switch.to_harness,
                    switch.to_model,
                    switch.to_effort,
                    switch.switch_kind,
                    i64::from(switch.fresh_session_required),
                    switch.handoff.map(|h| h.id),
                    switch.changed_files_count as i64,
                    switch.summary,
                    now as i64,
                ],
            )?;
            let id = tx.last_insert_rowid();
            let record = tx.query_row(&format!("{SWITCH_QUERY} WHERE w.id = ?1"), [id], map_switch_row)?;
            Ok((session_in(tx, session_id)?, record))
        })
    }

    // ------------------------------------------------------------------ Turns

    /// Notes a message that is about to be recorded in the conversation, for the engine, model
    /// and effort the session has now. It does not run until [`V2Store::activate_turn`].
    /// Repeating a command that is past this point changes nothing. One that is still being
    /// noted gets the runtime of now, so do not call this for one the conversation has already.
    pub fn stage_turn(&self, session_id: &str, turn_id: &str, prompt: &str) -> Result<TurnRecord, M1Error> {
        self.write(|tx| {
            let s = session_in(tx, session_id)?;
            tx.execute(
                "INSERT INTO v2_session_turns
                   (turn_id, session_id, prompt, status, harness, model, effort, runtime_version, created_at_ms)
                 VALUES (?1, ?2, ?3, 'staging', ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(turn_id) DO UPDATE SET harness = excluded.harness, model = excluded.model,
                   effort = excluded.effort, runtime_version = excluded.runtime_version,
                   created_at_ms = excluded.created_at_ms
                 WHERE v2_session_turns.status = 'staging' AND v2_session_turns.session_id = excluded.session_id
                   AND v2_session_turns.prompt = excluded.prompt",
                params![
                    turn_id,
                    session_id,
                    prompt,
                    s.harness,
                    s.model,
                    s.effort,
                    s.runtime_version as i64,
                    now_wall_ms() as i64
                ],
            )?;
            let turn = turn_in(tx, turn_id)?;
            if turn.session_id != session_id || turn.prompt != prompt {
                return Err(invalid(format!("command {turn_id:?} was already used for another message")));
            }
            Ok(turn)
        })
    }

    /// The message is in the conversation: it may run now, after those that were already there.
    pub fn activate_turn(&self, turn_id: &str) -> Result<TurnRecord, M1Error> {
        self.write(|tx| {
            tx.execute(
                "UPDATE v2_session_turns SET status = 'queued',
                    ord = (SELECT MAX(ord) + 1 FROM v2_session_turns)
                 WHERE turn_id = ?1 AND status = 'staging'",
                [turn_id],
            )?;
            turn_in(tx, turn_id)
        })
    }

    /// Forgets a message that did not get into the conversation.
    pub fn drop_staged_turn(&self, turn_id: &str) -> Result<bool, M1Error> {
        let n = self
            .db()
            .execute("DELETE FROM v2_session_turns WHERE turn_id = ?1 AND status = 'staging'", [turn_id])?;
        Ok(n > 0)
    }

    pub fn staged_turns(&self) -> Result<Vec<TurnRecord>, M1Error> {
        self.turns_where("status = 'staging'")
    }

    /// Starts the next queued message of a session with what it was queued for, and hands it
    /// the handoff made for exactly that. In a sensitive project it starts only with the user's
    /// valid approval; without one it waits, and so does everything behind it.
    pub fn begin_next_turn(&self, session_id: &str) -> Result<NextTurn, M1Error> {
        self.write(|tx| {
            let next: Option<TurnRecord> = tx
                .query_row(
                    &format!(
                        "SELECT {TURN_COLUMNS} FROM v2_session_turns
                         WHERE session_id = ?1 AND status = 'queued' AND NOT EXISTS (
                           SELECT 1 FROM v2_session_turns
                           WHERE session_id = ?1 AND status IN ('running', 'awaiting_approval'))
                         ORDER BY ord LIMIT 1"
                    ),
                    [session_id],
                    map_turn_row,
                )
                .optional()?;
            let Some(turn) = next else { return Ok(NextTurn::Idle) };
            let turn_id = turn.turn_id.as_str();
            let mut session = session_in(tx, session_id)?;
            let project = project_in(tx, &session.project_id)?;
            session.harness = turn.harness.clone().unwrap_or(session.harness);
            session.model = turn.model.clone();
            session.effort = turn.effort.clone();
            session.runtime_version = turn.runtime_version.unwrap_or(session.runtime_version);

            // Without a model there is nothing to approve; the start refuses it with the reason.
            if let Some(model) = session.model.as_deref().filter(|_| project.is_strict()) {
                let approved: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM v2_approvals WHERE turn_id = ?1 AND state = 'approved'
                       AND policy_version = ?2 AND harness = ?3 AND model = ?4 AND work_dir = ?5
                       AND import_revision = ?6)",
                    params![
                        turn_id,
                        project.policy_version as i64,
                        session.harness,
                        model,
                        session.work_dir(&project).display().to_string(),
                        crate::import_rpc::revision_in(tx, session_id)? as i64
                    ],
                    |r| r.get(0),
                )?;
                if !approved {
                    let title: String = turn.prompt.trim().chars().take(200).collect();
                    let dir = session.work_dir(&project);
                    // If that cannot be told, the message fails before anybody is asked.
                    let allowed = allowed_paths(&dir).unwrap_or_default();
                    let approval = ask_approval(
                        tx,
                        &Ask {
                            project: &project,
                            session_id: Some(session_id),
                            turn_id: Some(turn_id),
                            graph_id: None,
                            team_id: None,
                            team_execution_id: None,
                            title: &title,
                            body: turn.prompt.trim(),
                            work_dir: &dir.display().to_string(),
                            allowed_paths: &allowed,
                            harness: &session.harness,
                            model,
                            effort: session.effort.as_deref(),
                            budget_usd: DEFAULT_TASK_BUDGET_USD,
                        },
                    )?;
                    tx.execute(
                        "UPDATE v2_session_turns SET status = 'awaiting_approval' WHERE turn_id = ?1",
                        [turn_id],
                    )?;
                    tx.execute(
                        "UPDATE v2_sessions SET status = 'waiting_approval' WHERE session_id = ?1",
                        [session_id],
                    )?;
                    return Ok(NextTurn::AwaitingApproval(
                        Box::new(turn_in(tx, turn_id)?),
                        Box::new(approval),
                    ));
                }
            }

            // Handoffs of runtimes this session has left behind will never be asked for again.
            tx.execute(
                "UPDATE v2_handoff_packets SET state = 'superseded'
                 WHERE session_id = ?1 AND state = 'pending' AND runtime_version < ?2",
                params![session_id, session.runtime_version as i64],
            )?;
            let handoff = tx
                .query_row(
                    &format!(
                        "SELECT {HANDOFF_COLUMNS} FROM v2_handoff_packets
                         WHERE session_id = ?1 AND state = 'pending' AND runtime_version = ?2
                           AND to_harness = ?3 AND to_model IS ?4
                         ORDER BY created_at_ms DESC, rowid DESC LIMIT 1"
                    ),
                    params![session_id, session.runtime_version as i64, session.harness, session.model],
                    map_handoff_row,
                )
                .optional()?;
            if let Some(h) = &handoff {
                tx.execute(
                    "UPDATE v2_handoff_packets SET state = 'delivering', turn_id = ?2 WHERE handoff_id = ?1",
                    params![h.handoff_id, turn_id],
                )?;
            }
            let previous = tx
                .query_row(
                    &format!(
                        "SELECT {TURN_COLUMNS} FROM v2_session_turns
                         WHERE session_id = ?1 AND ord < ?2 AND status = 'completed' ORDER BY ord DESC LIMIT 1"
                    ),
                    params![session_id, turn.ord as i64],
                    map_turn_row,
                )
                .optional()?;
            tx.execute(
                "UPDATE v2_session_turns SET status = 'running', handoff_id = ?2 WHERE turn_id = ?1",
                params![turn_id, handoff.as_ref().map(|h| &h.handoff_id)],
            )?;
            tx.execute("UPDATE v2_sessions SET status = 'running' WHERE session_id = ?1", [session_id])?;
            Ok(NextTurn::Launch(Box::new(TurnLaunch {
                turn: turn_in(tx, turn_id)?,
                session,
                project,
                handoff,
                previous,
            })))
        })
    }

    /// Notes which graph runs a turn, before that graph is started. `false` if the turn was
    /// cancelled or deleted meanwhile, or has a graph already: then this one must not start.
    pub fn bind_turn_graph(
        &self,
        turn_id: &str,
        graph_id: &str,
        resume_decision: &str,
    ) -> Result<bool, M1Error> {
        self.write(|tx| {
            let bound = tx.execute(
                "UPDATE v2_session_turns SET graph_id = ?2, resume_decision = ?3
                 WHERE turn_id = ?1 AND status = 'running' AND cancel_requested = 0 AND graph_id IS NULL",
                params![turn_id, graph_id, resume_decision],
            )?;
            if bound == 1 {
                tx.execute(
                    "UPDATE v2_approvals SET graph_id = ?2 WHERE turn_id = ?1 AND state = 'approved'",
                    params![turn_id, graph_id],
                )?;
            }
            Ok(bound == 1)
        })
    }

    /// Ends a running turn. Its handoff counts as used only if `engine_confirmed`: the engine
    /// took the whole prompt and finished. Otherwise it waits for the next message again,
    /// unless a later switch has replaced it.
    pub fn finish_turn(
        &self,
        turn_id: &str,
        status: &str,
        engine_confirmed: bool,
        summary: &str,
    ) -> Result<TurnRecord, M1Error> {
        self.write(|tx| {
            let turn = turn_in(tx, turn_id)?;
            if !matches!(turn.status.as_str(), "running" | "awaiting_approval") {
                return Ok(turn);
            }
            // What the user stopped did not fail.
            let status = if turn.cancel_requested && status == "failed" { "cancelled" } else { status };
            let now = now_wall_ms() as i64;
            tx.execute(
                "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
                 WHERE turn_id = ?1 AND state IN ('pending', 'approved')",
                params![turn_id, now],
            )?;
            tx.execute(
                "UPDATE v2_session_turns SET status = ?2, summary = ?3, finished_at_ms = ?4 WHERE turn_id = ?1",
                params![turn_id, status, summary, now],
            )?;
            if engine_confirmed {
                tx.execute(
                    "UPDATE v2_handoff_packets SET state = 'consumed', consumed_at_ms = ?2
                     WHERE turn_id = ?1 AND state = 'delivering'",
                    params![turn_id, now],
                )?;
            } else {
                tx.execute(
                    "UPDATE v2_handoff_packets SET turn_id = NULL, state =
                       CASE WHEN runtime_version < (SELECT runtime_version FROM v2_sessions s
                                                    WHERE s.session_id = v2_handoff_packets.session_id)
                             AND NOT EXISTS (SELECT 1 FROM v2_session_turns t
                                             WHERE t.session_id = v2_handoff_packets.session_id
                                               AND t.runtime_version = v2_handoff_packets.runtime_version
                                               AND t.status IN ('staging', 'queued', 'awaiting_approval'))
                       THEN 'superseded' ELSE 'pending' END
                     WHERE turn_id = ?1 AND state = 'delivering'",
                    [turn_id],
                )?;
            }
            tx.execute(
                "UPDATE v2_sessions SET status = ?2, last_turn_at_ms = ?3, updated_at_ms = ?3
                 WHERE session_id = ?1",
                params![turn.session_id, if status == "failed" { "error" } else { "idle" }, now],
            )?;
            turn_in(tx, turn_id)
        })
    }

    /// Has the user asked again about a turn whose engine has not started, if more of the
    /// conversation was imported after they approved it. `None` if that is not so.
    pub fn ask_again_after_import(&self, turn_id: &str) -> Result<Option<TurnRecord>, M1Error> {
        self.write(|tx| {
            let n = tx.execute(
                "UPDATE v2_session_turns SET status = 'queued', handoff_id = NULL
                 WHERE turn_id = ?1 AND status = 'running' AND graph_id IS NULL AND cancel_requested = 0
                   AND EXISTS (SELECT 1 FROM v2_approvals a JOIN v2_sessions s ON s.session_id = a.session_id
                               WHERE a.turn_id = ?1 AND a.state = 'approved'
                                 AND a.import_revision <> s.import_revision)",
                [turn_id],
            )?;
            if n == 0 {
                return Ok(None);
            }
            tx.execute(
                "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
                 WHERE turn_id = ?1 AND state IN ('pending', 'approved')",
                params![turn_id, now_wall_ms() as i64],
            )?;
            tx.execute(
                "UPDATE v2_handoff_packets SET turn_id = NULL, state = 'pending'
                 WHERE turn_id = ?1 AND state = 'delivering'",
                [turn_id],
            )?;
            let turn = turn_in(tx, turn_id)?;
            tx.execute("UPDATE v2_sessions SET status = 'idle' WHERE session_id = ?1", [&turn.session_id])?;
            Ok(Some(turn))
        })
    }

    /// Notes that the user does not want a turn any more. One that has not started ends here;
    /// one that is starting or running keeps the wish until it has ended, also over a restart.
    /// `None` if it is over already or unknown.
    pub fn request_cancel(&self, turn_id: &str) -> Result<Option<TurnRecord>, M1Error> {
        self.write(|tx| {
            let now = now_wall_ms() as i64;
            let n = tx.execute(
                "UPDATE v2_session_turns SET cancel_requested = 1,
                    finished_at_ms = CASE WHEN status = 'running' THEN NULL ELSE ?2 END,
                    status = CASE WHEN status = 'running' THEN 'running' ELSE 'cancelled' END
                 WHERE turn_id = ?1 AND status IN ('staging', 'queued', 'awaiting_approval', 'running')",
                params![turn_id, now],
            )?;
            if n == 0 {
                return Ok(None);
            }
            let turn = turn_in(tx, turn_id)?;
            if turn.status == "cancelled" {
                let asked = tx.execute(
                    "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
                     WHERE turn_id = ?1 AND state IN ('pending', 'approved')",
                    params![turn_id, now],
                )?;
                if asked > 0 {
                    tx.execute(
                        "UPDATE v2_sessions SET status = 'idle'
                         WHERE session_id = ?1 AND status = 'waiting_approval'",
                        [&turn.session_id],
                    )?;
                }
            }
            Ok(Some(turn))
        })
    }

    // ------------------------------------------------------------------ Approvals

    /// Asks the user about a worker task of a sensitive project.
    pub fn request_approval(&self, r: &ApprovalRequest<'_>) -> Result<ApprovalRecord, M1Error> {
        self.request_approval_with_team(r, None, None)
    }

    /// Asks the user about a multi-agent team worker task, explicitly tagging `(team_id, team_execution_id)`
    /// at insert time so startup reconciliation strictly isolates team approvals from non-team graphs (#3).
    pub fn request_team_approval(
        &self,
        r: &ApprovalRequest<'_>,
        team_id: &str,
        team_execution_id: &str,
    ) -> Result<ApprovalRecord, M1Error> {
        self.request_approval_with_team(r, Some(team_id), Some(team_execution_id))
    }

    fn request_approval_with_team(
        &self,
        r: &ApprovalRequest<'_>,
        team_id: Option<&str>,
        team_execution_id: Option<&str>,
    ) -> Result<ApprovalRecord, M1Error> {
        self.write(|tx| {
            let project = project_in(tx, r.project_id)?;
            ask_approval(
                tx,
                &Ask {
                    project: &project,
                    session_id: None,
                    turn_id: None,
                    graph_id: Some(r.graph_id),
                    team_id,
                    team_execution_id,
                    title: r.title,
                    body: r.body,
                    work_dir: r.work_dir,
                    allowed_paths: r.allowed_paths,
                    harness: r.harness,
                    model: r.model,
                    effort: r.effort,
                    budget_usd: r.budget_usd,
                },
            )
        })
    }

    /// Oldest first: the order in which the user is asked. Of the waiting ones the first 200, of
    /// all the latest 200.
    pub fn list_approvals(
        &self,
        project_id: Option<&str>,
        pending_only: bool,
    ) -> Result<Vec<ApprovalRecord>, M1Error> {
        let conn = self.db();
        let order = if pending_only { "ASC" } else { "DESC" };
        let mut stmt = conn.prepare(&format!(
            "SELECT {APPROVAL_COLUMNS} FROM v2_approvals
             WHERE (?1 IS NULL OR project_id = ?1) AND (?2 = 0 OR state = 'pending')
             ORDER BY created_at_ms {order}, rowid {order} LIMIT 200"
        ))?;
        let rows = stmt.query_map(params![project_id, pending_only], map_approval_row)?;
        let mut found: Vec<ApprovalRecord> = rows.collect::<Result<_, _>>()?;
        if !pending_only {
            found.reverse();
        }
        Ok(found)
    }

    /// An approval with the whole text it is about.
    pub fn approval_body(&self, approval_id: &str) -> Result<(ApprovalRecord, String), M1Error> {
        let conn = self.db();
        let approval = approval_in(&conn, approval_id)?;
        let body =
            conn.query_row("SELECT body FROM v2_approvals WHERE approval_id = ?1", [approval_id], |r| {
                r.get(0)
            })?;
        Ok((approval, body))
    }

    /// The latest approval of a message, whatever became of it.
    pub fn approval_of_turn(&self, turn_id: &str) -> Result<Option<ApprovalRecord>, M1Error> {
        let conn = self.db();
        conn.query_row(
            &format!(
                "SELECT {APPROVAL_COLUMNS} FROM v2_approvals WHERE turn_id = ?1
                 ORDER BY created_at_ms DESC, rowid DESC LIMIT 1"
            ),
            [turn_id],
            map_approval_row,
        )
        .optional()
        .map_err(M1Error::from)
    }

    /// The latest approval of a graph, whatever became of it.
    pub fn approval_of_graph(&self, graph_id: &str) -> Result<Option<ApprovalRecord>, M1Error> {
        let conn = self.db();
        conn.query_row(
            &format!(
                "SELECT {APPROVAL_COLUMNS} FROM v2_approvals WHERE graph_id = ?1
                 ORDER BY created_at_ms DESC, rowid DESC LIMIT 1"
            ),
            [graph_id],
            map_approval_row,
        )
        .optional()
        .map_err(M1Error::from)
    }

    /// Nobody needs to decide about a graph any more that will not run.
    pub fn drop_graph_approval(&self, graph_id: &str) -> Result<bool, M1Error> {
        let n = self.db().execute(
            "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
             WHERE graph_id = ?1 AND state IN ('pending', 'approved')",
            params![graph_id, now_wall_ms() as i64],
        )?;
        Ok(n > 0)
    }

    /// Lists ONLY currently open team-origin graph approvals (`team_id IS NOT NULL`) so team startup
    /// reconciliation cleans up orphan team approvals without EVER touching ordinary non-team graphs (#3).
    pub fn list_open_team_approvals(&self) -> Result<Vec<ApprovalRecord>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(&format!(
            "SELECT {APPROVAL_COLUMNS} FROM v2_approvals
             WHERE team_id IS NOT NULL AND graph_id IS NOT NULL AND state IN ('pending', 'approved')
             ORDER BY created_at_ms ASC"
        ))?;
        let rows = st.query_map([], map_approval_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Returns ALL distinct `graph_id`s ever linked to a team approval (`team_id IS NOT NULL`),
    /// used on startup to isolate team graphs from generic `M1Engine::resume_accepted_graphs` (#2).
    pub fn list_all_team_approval_graph_ids(&self) -> Result<std::collections::HashSet<String>, M1Error> {
        let conn = self.db();
        let mut st = conn.prepare(
            "SELECT DISTINCT graph_id FROM v2_approvals
             WHERE team_id IS NOT NULL AND graph_id IS NOT NULL",
        )?;
        let mut out = std::collections::HashSet::new();
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            out.insert(row?);
        }
        Ok(out)
    }

    /// Returns `true` iff `graph_id` has a persisted team-origin approval (`team_id IS NOT NULL`) (#2, #9).
    pub fn is_team_approval_graph(&self, graph_id: &str) -> Result<bool, M1Error> {
        let conn = self.db();
        let owned: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM v2_approvals WHERE graph_id = ?1 AND team_id IS NOT NULL)",
            [graph_id],
            |r| r.get(0),
        )?;
        Ok(owned)
    }

    /// Invalidates a specific approval by `approval_id` if still `pending` or `approved` (#4).
    pub fn drop_approval_by_id(&self, approval_id: &str) -> Result<bool, M1Error> {
        let n = self.db().execute(
            "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
             WHERE approval_id = ?1 AND state IN ('pending', 'approved')",
            params![approval_id, now_wall_ms() as i64],
        )?;
        Ok(n > 0)
    }

    /// Conditionally invalidates a specific approval ONLY if its current state is still `pending`
    /// (Round-10 #1). NEVER touches an already `approved`, `rejected`, `used`, or `invalidated` row!
    pub fn drop_pending_approval_by_id(&self, approval_id: &str) -> Result<bool, M1Error> {
        let n = self.db().execute(
            "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
             WHERE approval_id = ?1 AND state = 'pending'",
            params![approval_id, now_wall_ms() as i64],
        )?;
        Ok(n > 0)
    }

    /// Stores what the user decided, if everything they saw is still so. A message that was
    /// waiting for it is queued again or ends.
    pub fn decide_approval(&self, d: &ApprovalDecision) -> Result<ApprovalRecord, M1Error> {
        self.write(|tx| {
            let a = approval_in(tx, &d.approval_id)?;
            let project = project_in(tx, &a.project_id)?;
            let gone = |why: &str| {
                Err(M1Error::new(ErrorCode::VersionConflict, format!("ERR_APPROVAL_OUTDATED: {why}")))
            };
            if a.state != "pending" {
                return gone(&format!("this request is {} already", a.state));
            }
            if d.policy_version != a.policy_version || d.model != a.model || d.budget_usd != a.budget_usd {
                return gone("it asks for something else than what was shown");
            }
            if d.approve && (project.policy_version != a.policy_version || !project.is_strict()) {
                return gone("the security level of the project was changed");
            }
            if let Some(session) = a.session_id.as_deref().filter(|_| d.approve)
                && crate::import_rpc::revision_in(tx, session)? != a.import_revision
            {
                return gone("more of the conversation was imported since");
            }
            let now = now_wall_ms() as i64;
            tx.execute(
                "UPDATE v2_approvals SET state = ?2, decided_at_ms = ?3 WHERE approval_id = ?1",
                params![a.approval_id, if d.approve { "approved" } else { "rejected" }, now],
            )?;
            if let Some(turn) = &a.turn_id {
                if d.approve {
                    tx.execute(
                        "UPDATE v2_session_turns SET status = 'queued'
                         WHERE turn_id = ?1 AND status = 'awaiting_approval'",
                        [turn],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE v2_session_turns SET status = 'cancelled', finished_at_ms = ?2,
                            summary = 'ERR_APPROVAL_REJECTED: 你没有批准这条消息，引擎未启动'
                         WHERE turn_id = ?1 AND status = 'awaiting_approval'",
                        params![turn, now],
                    )?;
                }
                tx.execute(
                    "UPDATE v2_sessions SET status = 'idle' WHERE session_id = ?1 AND status = 'waiting_approval'",
                    [&a.session_id],
                )?;
            }
            approval_in(tx, &a.approval_id)
        })
    }

    /// Spends the approval of a task on one attempt. Refused unless the user approved exactly
    /// this engine, model, and team ownership (`team_id`) for it, under the policy the project has at this moment.
    pub fn use_approval(
        &self,
        project_id: &str,
        graph_id: &str,
        harness: &str,
        model: &str,
        attempt_id: &str,
        expected_team_id: Option<&str>,
    ) -> Result<ApprovalRecord, M1Error> {
        self.write(|tx| {
            let project = project_in(tx, project_id)?;
            let id: Option<String> = tx
                .query_row(
                    "SELECT approval_id FROM v2_approvals WHERE graph_id = ?1 AND project_id = ?2
                       AND state = 'approved' AND policy_version = ?3 AND harness = ?4 AND model = ?5
                       AND ((?6 IS NULL AND team_id IS NULL) OR team_id = ?6)",
                    params![
                        graph_id,
                        project_id,
                        project.policy_version as i64,
                        harness,
                        model,
                        expected_team_id,
                    ],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(id) = id else {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_STRICT_APPROVAL_REQUIRED: this task has no valid approval of the user",
                ));
            };
            tx.execute(
                "UPDATE v2_approvals SET state = 'used', attempt_id = ?2 WHERE approval_id = ?1",
                params![id, attempt_id],
            )?;
            approval_in(tx, &id)
        })
    }

    // ------------------------------------------------------------------ Reading turns

    pub fn find_turn(&self, turn_id: &str) -> Result<Option<TurnRecord>, M1Error> {
        let conn = self.db();
        conn.query_row(
            &format!("SELECT {TURN_COLUMNS} FROM v2_session_turns WHERE turn_id = ?1"),
            [turn_id],
            map_turn_row,
        )
        .optional()
        .map_err(M1Error::from)
    }

    /// Turns of a session before `before`, or the latest ones, oldest first. What is not known
    /// to be in the conversation is left out.
    pub fn list_turns(
        &self,
        session_id: &str,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<TurnRecord>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {TURN_COLUMNS} FROM v2_session_turns
             WHERE session_id = ?1 AND status <> 'staging' AND ord < ?2 ORDER BY ord DESC LIMIT ?3"
        ))?;
        let before = before.and_then(|b| i64::try_from(b).ok()).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![session_id, before, limit.clamp(1, 2000) as i64], map_turn_row)?;
        let mut out: Vec<TurnRecord> = rows.collect::<Result<_, _>>()?;
        out.reverse();
        if !out.is_empty() {
            let turn_ids: Vec<String> = out.iter().map(|t| t.turn_id.clone()).collect();
            let mut by_turn = crate::attachments::list_attachments_for_turns(&conn, session_id, &turn_ids)?;
            for t in &mut out {
                if let Some(atts) = by_turn.remove(&t.turn_id) {
                    t.attachments = atts;
                }
            }
        }
        Ok(out)
    }

    fn turns_where(&self, condition: &str) -> Result<Vec<TurnRecord>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {TURN_COLUMNS} FROM v2_session_turns WHERE {condition} ORDER BY ord"
        ))?;
        let rows = stmt.query_map([], map_turn_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Waiting and running turns of one session, oldest first, also those not yet recorded.
    pub fn unfinished_turns_of(&self, session_id: &str) -> Result<Vec<TurnRecord>, M1Error> {
        let mut all = self.staged_turns()?;
        all.extend(self.unfinished_turns()?);
        all.retain(|t| t.session_id == session_id);
        Ok(all)
    }

    /// Turns that were waiting or running when the daemon stopped.
    pub fn unfinished_turns(&self) -> Result<Vec<TurnRecord>, M1Error> {
        self.turns_where("status IN ('queued', 'awaiting_approval', 'running')")
    }

    /// The latest handoff of a session that no engine has finished a turn with.
    pub fn open_handoff(&self, session_id: &str) -> Result<Option<PendingHandoff>, M1Error> {
        let conn = self.db();
        conn.query_row(
            &format!(
                "SELECT {HANDOFF_COLUMNS} FROM v2_handoff_packets
                 WHERE session_id = ?1 AND state IN ('pending', 'delivering')
                 ORDER BY runtime_version DESC, created_at_ms DESC, rowid DESC LIMIT 1"
            ),
            [session_id],
            map_handoff_row,
        )
        .optional()
        .map_err(M1Error::from)
    }

    /// All handoffs that wait for a message, with their sessions.
    pub fn waiting_handoffs(&self) -> Result<Vec<(String, PendingHandoff)>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "SELECT {HANDOFF_COLUMNS}, session_id FROM v2_handoff_packets WHERE state = 'pending'"
        ))?;
        let rows = stmt.query_map([], |r| Ok((r.get(9)?, map_handoff_row(r)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Puts a newly built handoff in the place of `old`, whatever that is waiting for. `false`
    /// if `old` has been taken over or replaced meanwhile.
    pub fn replace_handoff(&self, old: &str, new: &NewHandoff<'_>) -> Result<bool, M1Error> {
        self.write(|tx| {
            type Place = (String, String, Option<String>, String, Option<String>, i64);
            let place: Option<Place> = tx
                .query_row(
                    "SELECT session_id, to_harness, to_model, state, turn_id, runtime_version
                     FROM v2_handoff_packets WHERE handoff_id = ?1 AND state IN ('pending', 'delivering')",
                    [old],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .optional()?;
            let Some((session, to_harness, to_model, state, turn_id, runtime_version)) = place else {
                return Ok(false);
            };
            if old == new.id {
                return Ok(true);
            }
            let session = session_in(tx, &session)?;
            tx.execute(
                "UPDATE v2_handoff_packets SET state = 'superseded', turn_id = NULL WHERE handoff_id = ?1",
                [old],
            )?;
            insert_handoff(
                tx,
                new,
                &HandoffPlace {
                    session: &session,
                    to_harness: &to_harness,
                    to_model: to_model.as_deref(),
                    runtime_version: runtime_version.max(0) as u64,
                    state: &state,
                    turn_id: turn_id.as_deref(),
                },
            )?;
            tx.execute(
                "UPDATE v2_session_switches SET handoff_id = ?2 WHERE handoff_id = ?1",
                params![old, new.id],
            )?;
            if let Some(turn) = turn_id {
                tx.execute(
                    "UPDATE v2_session_turns SET handoff_id = ?2 WHERE turn_id = ?1",
                    params![turn, new.id],
                )?;
            }
            Ok(true)
        })
    }

    // ------------------------------------------------------------------ Model lists

    /// Whom a model list was written for, if that was proven once.
    pub fn model_list_account(
        &self,
        harness: &str,
        list_identity: &str,
        written_ms: u64,
    ) -> Result<Option<String>, M1Error> {
        self.db()
            .query_row(
                "SELECT account FROM v2_model_list_owner
                 WHERE harness = ?1 AND list_identity = ?2 AND written_ms = ?3",
                params![harness, list_identity, written_ms as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(M1Error::from)
    }

    /// Remembers whose list this is. Call it only if that is proven.
    pub fn set_model_list_account(
        &self,
        harness: &str,
        list_identity: &str,
        written_ms: u64,
        account: &str,
    ) -> Result<(), M1Error> {
        self.db().execute(
            "INSERT INTO v2_model_list_owner (harness, list_identity, written_ms, account)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(harness, account) DO UPDATE SET list_identity = excluded.list_identity,
               written_ms = excluded.written_ms",
            params![harness, list_identity, written_ms as i64, account],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------ Handoff states

    pub fn has_pending_handoff(&self, session_id: &str) -> Result<bool, M1Error> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM v2_handoff_packets WHERE session_id = ?1 AND state = 'pending')",
            [session_id],
            |r| r.get(0),
        )?)
    }

    pub fn handoff_state(&self, handoff_id: &str) -> Result<Option<HandoffState>, M1Error> {
        let conn = self.db();
        let state: Option<String> = conn
            .query_row("SELECT state FROM v2_handoff_packets WHERE handoff_id = ?1", [handoff_id], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(state.map(|s| HandoffState::parse(&s)))
    }

    // ------------------------------------------------------------------ Condensed history

    pub fn history(&self, session_id: &str) -> Result<HistorySummary, M1Error> {
        let conn = self.db();
        let found = conn
            .query_row(
                "SELECT through_ord, blocks, summary FROM v2_session_history WHERE session_id = ?1",
                [session_id],
                |r| {
                    Ok(HistorySummary {
                        through_ord: r.get::<_, i64>(0)?.max(0) as u64,
                        blocks: r.get::<_, i64>(1)?.max(0) as u64,
                        summary: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(found.unwrap_or_default())
    }

    /// Keeps a longer summary only: a slower writer never takes back what a faster one added.
    pub fn save_history(&self, session_id: &str, h: &HistorySummary) -> Result<(), M1Error> {
        self.db().execute(
            "INSERT INTO v2_session_history (session_id, through_ord, blocks, summary) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(session_id) DO UPDATE SET through_ord = excluded.through_ord,
               blocks = excluded.blocks, summary = excluded.summary
             WHERE excluded.through_ord > v2_session_history.through_ord",
            params![session_id, h.through_ord as i64, h.blocks as i64, h.summary],
        )?;
        Ok(())
    }

    // ------------------------------------------------------------------ Switches and handoffs

    /// Switches of a session before `before`, or the latest ones, oldest first.
    pub fn list_session_switches(
        &self,
        session_id: &str,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<SessionSwitchRecord>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(&format!(
            "{SWITCH_QUERY} WHERE w.session_id = ?1 AND w.id < ?2 ORDER BY w.id DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(
            params![session_id, before.unwrap_or(i64::MAX), limit.clamp(1, 200) as i64],
            map_switch_row,
        )?;
        let mut out: Vec<SessionSwitchRecord> = rows.collect::<Result<_, _>>()?;
        out.reverse();
        Ok(out)
    }

    pub fn get_handoff_packet(&self, handoff_id: &str) -> Result<Value, M1Error> {
        let conn = self.db();
        let raw: String = conn
            .query_row(
                "SELECT packet_json FROM v2_handoff_packets WHERE handoff_id = ?1",
                params![handoff_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                M1Error::new(ErrorCode::NotFound, format!("handoff packet {handoff_id:?} not found"))
            })?;
        Ok(serde_json::from_str(&raw)?)
    }

    // ------------------------------------------------------------------ Model Aliases

    pub fn list_aliases(&self) -> Result<Vec<ModelAliasRecord>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT alias, harness, model_id, effort, description, builtin, updated_at_ms
             FROM v2_model_aliases ORDER BY alias ASC",
        )?;
        let rows = stmt.query_map([], map_alias_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_alias(&self, alias: &str) -> Result<Option<ModelAliasRecord>, M1Error> {
        let norm = normalize_alias(alias)?;
        let conn = self.db();
        conn.query_row(
            "SELECT alias, harness, model_id, effort, description, builtin, updated_at_ms
             FROM v2_model_aliases WHERE alias = ?1",
            params![norm],
            map_alias_row,
        )
        .optional()
        .map_err(M1Error::from)
    }

    pub fn set_alias(
        &self,
        alias: &str,
        harness: &str,
        model_id: &str,
        effort: Option<&str>,
        description: Option<&str>,
    ) -> Result<ModelAliasRecord, M1Error> {
        let norm = normalize_alias(alias)?;
        validate_harness(harness)?;
        let model_id = model_id.trim();
        if model_id.is_empty() || model_id.len() > 160 {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "model_id must be 1..=160 chars"));
        }
        if let Some(e) = effort {
            validate_effort(e)?;
        }
        let now = now_wall_ms();
        let desc = description.unwrap_or("").trim().to_owned();
        let conn = self.db();
        conn.execute(
            "INSERT INTO v2_model_aliases (alias, harness, model_id, effort, description, builtin, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)
             ON CONFLICT(alias) DO UPDATE SET
               harness = excluded.harness,
               model_id = excluded.model_id,
               effort = excluded.effort,
               description = CASE WHEN excluded.description = '' THEN v2_model_aliases.description ELSE excluded.description END,
               updated_at_ms = excluded.updated_at_ms",
            params![norm, harness, model_id, effort, desc, now as i64],
        )?;
        drop(conn);
        self.get_alias(&norm)?.ok_or_else(|| M1Error::new(ErrorCode::Internal, "alias vanished after upsert"))
    }

    pub fn delete_alias(&self, alias: &str) -> Result<bool, M1Error> {
        let norm = normalize_alias(alias)?;
        let conn = self.db();
        let deleted = conn.execute("DELETE FROM v2_model_aliases WHERE alias = ?1", params![norm])?;
        Ok(deleted > 0)
    }
}

// ------------------------------------------------------------------ Rows

const PROJECT_COLUMNS: &str = "project_id, name, repo_path, git_root, default_branch, repo_identity,
    sensitivity, subscription_mode, default_harness, default_model, default_effort,
    sort_order, collapsed, archived, created_at_ms, updated_at_ms, version, policy_version";

/// The first rows that fit `max` bytes, but one at least, and the ID of the last if there are more.
fn page_of<T: Serialize>(
    rows: impl Iterator<Item = rusqlite::Result<T>>,
    max: usize,
    id: impl Fn(&T) -> &String,
) -> Result<(Vec<T>, Option<String>), M1Error> {
    let (mut out, mut size): (Vec<T>, usize) = (vec![], 0);
    for row in rows {
        let row = row?;
        size += serde_json::to_string(&row)?.len() + 1;
        if size > max && !out.is_empty() {
            let last = out.last().map(|l| id(l).clone());
            return Ok((out, last));
        }
        out.push(row);
    }
    Ok((out, None))
}

const SESSION_COLUMNS: &str = "session_id, project_id, title, harness, model, effort, branch_name,
    worktree_path, status, imported_from, external_session_id, archived,
    created_at_ms, updated_at_ms, last_turn_at_ms, version, runtime_version";

const TURN_COLUMNS: &str = "turn_id, session_id, prompt, status, harness, model, effort, runtime_version,
    handoff_id, resume_decision, graph_id, summary, created_at_ms, finished_at_ms, ord, cancel_requested";

const APPROVAL_COLUMNS: &str = "approval_id, project_id, session_id, turn_id, graph_id, title,
    policy_version, harness, model, effort, budget_usd, state, attempt_id, created_at_ms, decided_at_ms,
     title <> body, length(body), work_dir, allowed_paths, import_revision, team_id, team_execution_id";

const HANDOFF_COLUMNS: &str = "handoff_id, packet_json, from_harness, from_model, to_harness, to_model,
    runtime_version, work_dir, memory_revision";

const SWITCH_QUERY: &str = "SELECT w.id, w.session_id, w.from_harness, w.from_model, w.from_effort,
    w.to_harness, w.to_model, w.to_effort, w.switch_kind, w.fresh_session_required, w.handoff_id,
    w.changed_files_count, w.summary, w.created_at_ms, h.state
  FROM v2_session_switches w LEFT JOIN v2_handoff_packets h ON h.handoff_id = w.handoff_id";

fn shared_directory(path: &Path) -> M1Error {
    M1Error::new(
        ErrorCode::PolicyDenied,
        format!(
            "ERR_PROJECT_AMBIGUOUS: {} is used by several projects, so it is not certain which security level \
             applies; let only one of them work there",
            path.display()
        ),
    )
}

/// The project whose directory `dir` is, however that was spelled when it was stored.
pub(crate) fn project_id_at(tx: &Transaction<'_>, dir: &Path) -> Result<Option<String>, M1Error> {
    let mut found = tx.prepare("SELECT project_id FROM v2_projects WHERE repo_path IN (?1, ?2)")?;
    let mut ids = found.query_map(path_spellings(dir), |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
    if ids.len() > 1 { Err(shared_directory(dir)) } else { Ok(ids.pop()) }
}

/// Whose a worktree is: `(project, team, worker)`, for each spelling of its path.
fn worktree_owners(conn: &Connection, path: &Path) -> Result<Vec<[String; 3]>, M1Error> {
    let mut found = conn.prepare(
        "SELECT project_id, team_id, worker_id FROM v2_team_worktrees WHERE worktree_path IN (?1, ?2)",
    )?;
    let owners = found.query_map(path_spellings(path), |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?]))?;
    Ok(owners.collect::<Result<_, _>>()?)
}

/// What a project lets agents change: its own policy file, else everything in it.
pub fn allowed_paths(dir: &Path) -> Result<Vec<String>, M1Error> {
    let file = dir.join(".wovra/m3-policy.json");
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![".".into()]),
        Err(e) => return Err(e.into()),
    };
    // A policy that cannot be understood is not the same as none.
    let broken = || {
        M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_PROJECT_POLICY_INVALID: .wovra/m3-policy.json is not valid",
        )
    };
    let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| broken())?;
    match v.get("allowed_paths") {
        None => Ok(vec![".".into()]),
        Some(p) => serde_json::from_value(p.clone()).map_err(|_| broken()),
    }
}

fn invalid(why: impl Into<String>) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, why.into())
}

pub(crate) fn project_in(conn: &Connection, project_id: &str) -> Result<ProjectRecord, M1Error> {
    conn.query_row(
        &format!("SELECT {PROJECT_COLUMNS} FROM v2_projects WHERE project_id = ?1"),
        [project_id],
        map_project_row,
    )
    .optional()?
    .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("project {project_id:?} not found")))
}

fn session_in(conn: &Connection, session_id: &str) -> Result<SessionRecord, M1Error> {
    conn.query_row(
        &format!("SELECT {SESSION_COLUMNS} FROM v2_sessions WHERE session_id = ?1"),
        [session_id],
        map_session_row,
    )
    .optional()?
    .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("session {session_id:?} not found")))
}

fn turn_in(conn: &Connection, turn_id: &str) -> Result<TurnRecord, M1Error> {
    conn.query_row(
        &format!("SELECT {TURN_COLUMNS} FROM v2_session_turns WHERE turn_id = ?1"),
        [turn_id],
        map_turn_row,
    )
    .optional()?
    .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("turn {turn_id:?} not found")))
}

fn session_id_used(tx: &Transaction<'_>, id: &str) -> Result<bool, M1Error> {
    Ok(tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM v2_used_session_ids WHERE session_id = ?1)",
        [id],
        |r| r.get(0),
    )?)
}

/// Takes a session name for good. Deleting the session does not give it back.
pub(crate) fn claim_session_id(tx: &Transaction<'_>, id: &str) -> Result<(), M1Error> {
    if tx.execute("INSERT OR IGNORE INTO v2_used_session_ids (session_id) VALUES (?1)", [id])? == 1 {
        return Ok(());
    }
    Err(invalid(format!("ERR_SESSION_ID_USED: session ID {id:?} is or was already in use")))
}

pub(crate) fn new_session_id() -> String {
    let random = wovra_net::pki::random_bytes(8)
        .unwrap_or_else(|_| format!("{:?}", std::time::Instant::now()).into_bytes());
    format!("sess-{}-{}", now_wall_ms(), &sha256_hex(&random)[..16])
}

pub(crate) fn dir_name(dir: &Path, fallback: &str) -> String {
    dir.file_name().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).unwrap_or(fallback).to_owned()
}

pub(crate) struct ProjectSeed {
    pub project_id: String,
    pub name: String,
    pub repo_path: String,
    pub sensitivity: WorkspaceSensitivity,
    pub subscription_mode: SubscriptionMode,
    pub harness: String,
    pub model: Option<String>,
    pub effort: Option<String>,
}

/// What `open` creates for a workspace.
fn default_project(canon: &Path) -> ProjectSeed {
    ProjectSeed {
        project_id: "proj-default".to_owned(),
        name: dir_name(canon, "Default Workspace"),
        repo_path: canon.display().to_string(),
        sensitivity: WorkspaceSensitivity::Standard,
        subscription_mode: SubscriptionMode::SmoothAttended,
        harness: "antigravity".to_owned(),
        model: Some("gemini-4-neon-high".to_owned()),
        effort: Some("high".to_owned()),
    }
}

/// A project never exists without a conversation, so both are written here.
pub(crate) fn insert_project(
    tx: &Transaction<'_>,
    p: &ProjectSeed,
    git: &GitWorkspaceSnapshot,
    session_id: &str,
    title: &str,
) -> Result<(), M1Error> {
    let now = now_wall_ms() as i64;
    tx.execute(
        "INSERT INTO v2_projects (
            project_id, name, repo_path, git_root, default_branch, repo_identity,
            sensitivity, subscription_mode, default_harness, default_model, default_effort,
            sort_order, collapsed, archived, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
            (SELECT COALESCE(MAX(sort_order), -1) + 1 FROM v2_projects), 0, 0, ?12, ?12)",
        params![
            p.project_id,
            p.name,
            p.repo_path,
            git.git_root,
            git.branch,
            git.repo_identity,
            sensitivity_to_str(p.sensitivity),
            sub_mode_to_str(p.subscription_mode),
            p.harness,
            p.model,
            p.effort,
            now,
        ],
    )?;
    claim_session_id(tx, session_id)?;
    // `main` belonged to the Home before there were projects and stays there until the user
    // picks an engine for it. Every other session has one from the start.
    let runtime_version = i64::from(session_id != "main");
    tx.execute(
        "INSERT INTO v2_sessions (
            session_id, project_id, title, harness, model, effort, branch_name,
            status, archived, created_at_ms, updated_at_ms, runtime_version
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'idle', 0, ?8, ?8, ?9)",
        params![
            session_id,
            p.project_id,
            title,
            p.harness,
            p.model,
            p.effort,
            git.branch,
            now,
            runtime_version
        ],
    )?;
    Ok(())
}

// ------------------------------------------------------------------ Helpers

pub fn validate_harness(harness: &str) -> Result<(), M1Error> {
    if VALID_HARNESSES.contains(&harness) {
        Ok(())
    } else {
        Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("unknown harness {harness:?}; expected one of {}", VALID_HARNESSES.join(", ")),
        ))
    }
}

pub fn validate_effort(effort: &str) -> Result<(), M1Error> {
    if VALID_EFFORTS.contains(&effort) {
        Ok(())
    } else {
        Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("unknown effort {effort:?}; expected one of {}", VALID_EFFORTS.join(", ")),
        ))
    }
}

pub fn normalize_alias(raw: &str) -> Result<String, M1Error> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty()
        || norm.len() > 64
        || !norm
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(M1Error::new(ErrorCode::InvalidArgument, format!("invalid alias {raw:?}")));
    }
    Ok(norm)
}

pub fn enforce_sensitivity_subscription_mode(
    sensitivity: WorkspaceSensitivity,
    requested: Option<SubscriptionMode>,
) -> Result<SubscriptionMode, M1Error> {
    match (sensitivity, requested) {
        (WorkspaceSensitivity::HighSensitivity, Some(SubscriptionMode::SmoothAttended)) => Err(M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_HIGH_SENSITIVITY_SUBSCRIPTION_BANNED: HighSensitivity projects forbid smooth_attended subscription mode and require BrokeredStrict / strict_per_task",
        )),
        (WorkspaceSensitivity::HighSensitivity, _) => Ok(SubscriptionMode::StrictPerTask),
        (WorkspaceSensitivity::Standard, Some(mode)) => Ok(mode),
        (WorkspaceSensitivity::Standard, None) => Ok(SubscriptionMode::SmoothAttended),
    }
}

pub fn default_model_for_harness(harness: &str) -> Option<String> {
    match harness {
        "antigravity" => Some("gemini-4-neon-high".to_owned()),
        "codex" => Some("gpt-5.4".to_owned()),
        "claude" => Some("claude-sonnet-4-5".to_owned()),
        _ => None,
    }
}

/// The directory all worktrees of a repository share, if `dir` is in one.
pub(crate) fn git_common_dir(dir: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(dir)
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    canonical_path(String::from_utf8(out.stdout).ok()?.trim_end()).ok()
}

/// Resource bounds for bounded streaming Git inspection (P1 #2).
#[derive(Debug, Clone, Copy)]
pub struct GitInspectBudget {
    pub timeout: Duration,
    pub status_max_bytes: usize,
    pub diff_max_bytes: usize,
}

impl Default for GitInspectBudget {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            status_max_bytes: 4 * 1024 * 1024,
            diff_max_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Debug)]
enum GitStreamError {
    Spawn(String),
    Io(String),
    Exit(String),
    TimedOut(Duration),
    ByteLimit { limit: usize },
}

impl GitStreamError {
    fn is_limit_or_timeout(&self) -> bool {
        matches!(self, Self::TimedOut(_) | Self::ByteLimit { .. })
    }

    fn describe(&self, label: &str) -> String {
        match self {
            Self::Spawn(e) => format!("{label} spawn failed: {e}"),
            Self::Io(e) => format!("{label} pipe read error: {e}"),
            Self::Exit(e) => e.clone(),
            Self::TimedOut(d) => format!("{label} timed out after {}ms", d.as_millis()),
            Self::ByteLimit { limit } => {
                format!("{label} exceeded streaming byte limit ({limit} bytes)")
            }
        }
    }
}

fn hex_of_sha256(hasher: Sha256) -> String {
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

enum StreamChunkMsg {
    Chunk(Vec<u8>),
    Eof,
    ReadErr(String),
}

/// Kills the entire process group created via `crate::cli::own_group` (including any descendants
/// that inherited pipes even if the direct leader already exited) and reaps `child`.
fn kill_stream_group(child: &mut Child, pgid: u32) {
    // Windows has no such groups.
    #[cfg(not(unix))]
    let _ = pgid;
    #[cfg(unix)]
    if let Some(pid) = rustix::process::Pid::from_raw(pgid as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
    crate::cli::kill_group(child);
}

/// Runs `program` in `dir` inside its own process group (`crate::cli::own_group`) with a strict
/// wall-clock deadline and stdout byte cap, streaming chunks into `on_chunk` without unbounded
/// buffering or unbounded thread joins. Kills the entire process group on timeout, byte overflow,
/// read error, or lingering descendants holding stdout/stderr pipes open.
fn run_command_streamed(
    program: &str,
    dir: &Path,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<(), GitStreamError> {
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child =
        crate::cli::own_group(&mut cmd).spawn().map_err(|e| GitStreamError::Spawn(e.to_string()))?;
    let pgid = child.id();

    let (mut stdout, mut stderr) = match (child.stdout.take(), child.stderr.take()) {
        (Some(o), Some(e)) => (o, e),
        _ => {
            kill_stream_group(&mut child, pgid);
            return Err(GitStreamError::Spawn("missing stdout/stderr pipe".into()));
        }
    };

    let (stderr_tx, stderr_rx) = mpsc::sync_channel::<Result<String, String>>(1);
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut scratch = [0u8; 4096];
        let result = loop {
            match stderr.read(&mut scratch) {
                Ok(0) => break Ok(String::from_utf8_lossy(&buf).trim().to_owned()),
                Ok(n) => {
                    if buf.len() < 16 * 1024 {
                        let take = (16 * 1024 - buf.len()).min(n);
                        buf.extend_from_slice(&scratch[..take]);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => break Err(e.to_string()),
            }
        };
        let _ = stderr_tx.send(result);
    });

    let (stdout_tx, stdout_rx) = mpsc::sync_channel::<StreamChunkMsg>(4);
    thread::spawn(move || {
        let mut scratch = [0u8; 8192];
        loop {
            match stdout.read(&mut scratch) {
                Ok(0) => {
                    let _ = stdout_tx.send(StreamChunkMsg::Eof);
                    break;
                }
                Ok(n) => {
                    if stdout_tx.send(StreamChunkMsg::Chunk(scratch[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = stdout_tx.send(StreamChunkMsg::ReadErr(e.to_string()));
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let mut total_bytes: usize = 0;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            drop(stdout_rx);
            drop(stderr_rx);
            kill_stream_group(&mut child, pgid);
            return Err(GitStreamError::TimedOut(timeout));
        }
        match stdout_rx.recv_timeout(remaining) {
            Ok(StreamChunkMsg::Chunk(chunk)) => {
                total_bytes = total_bytes.saturating_add(chunk.len());
                if total_bytes > max_bytes {
                    drop(stdout_rx);
                    drop(stderr_rx);
                    kill_stream_group(&mut child, pgid);
                    return Err(GitStreamError::ByteLimit { limit: max_bytes });
                }
                on_chunk(&chunk);
            }
            Ok(StreamChunkMsg::Eof) => break,
            Ok(StreamChunkMsg::ReadErr(err)) => {
                drop(stdout_rx);
                drop(stderr_rx);
                kill_stream_group(&mut child, pgid);
                return Err(GitStreamError::Io(format!("stdout read error: {err}")));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                drop(stdout_rx);
                drop(stderr_rx);
                kill_stream_group(&mut child, pgid);
                return Err(GitStreamError::TimedOut(timeout));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                drop(stderr_rx);
                kill_stream_group(&mut child, pgid);
                return Err(GitStreamError::Io("stdout reader terminated before EOF".into()));
            }
        }
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(stderr_rx);
                    kill_stream_group(&mut child, pgid);
                    return Err(GitStreamError::TimedOut(timeout));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                drop(stderr_rx);
                kill_stream_group(&mut child, pgid);
                return Err(GitStreamError::Spawn(e.to_string()));
            }
        }
    };

    // Wait for stderr EOF within the same wall-clock deadline; if a descendant kept stderr open
    // after the direct child exited, kill the entire process group and fail with TimedOut.
    let stderr_text = match stderr_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(text)) => text,
        Ok(Err(err)) => {
            kill_stream_group(&mut child, pgid);
            return Err(GitStreamError::Io(format!("stderr read error: {err}")));
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            drop(stderr_rx);
            kill_stream_group(&mut child, pgid);
            return Err(GitStreamError::TimedOut(timeout));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            kill_stream_group(&mut child, pgid);
            return Err(GitStreamError::Io("stderr reader terminated before EOF".into()));
        }
    };

    if !status.success() {
        return Err(GitStreamError::Exit(if stderr_text.is_empty() {
            format!("{program} {} exited with {status}", args.join(" "))
        } else {
            stderr_text
        }));
    }
    Ok(())
}

fn run_git_small_str(
    dir: &Path,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String, GitStreamError> {
    let mut buf = Vec::new();
    run_command_streamed("git", dir, args, timeout, max_bytes, |chunk| buf.extend_from_slice(chunk))?;
    Ok(String::from_utf8_lossy(&buf).trim_end().to_owned())
}

/// Lightweight HEAD-only lookup (2s timeout, zero status/diff reads) for turn resume boundary checks.
pub fn inspect_git_head(dir: &Path) -> Option<String> {
    run_git_small_str(dir, &["rev-parse", "--verify", "HEAD"], Duration::from_secs(2), 4096)
        .ok()
        .filter(|s| !s.is_empty())
}

/// Lightweight Git summary (branch, HEAD, bounded status lines, bounded diff_stat) without
/// streaming full working-tree/staged diffs. Suitable for project seeding and handoff packets.
pub fn inspect_git_summary(dir: &Path) -> GitWorkspaceSnapshot {
    inspect_git_snapshot_inner(dir, GitInspectBudget::default(), false)
}

/// Full live Git workspace snapshot with bounded streaming status + diff SHA-256 `status_digest`
/// for before/after Diff drift verification (`v2.project.git_status`).
pub fn inspect_git_snapshot(dir: &Path) -> GitWorkspaceSnapshot {
    inspect_git_snapshot_inner(dir, GitInspectBudget::default(), true)
}

/// Parameterized entry point allowing explicit timeout/byte-budget testing.
#[cfg(test)]
fn inspect_git_snapshot_with_budget(dir: &Path, budget: GitInspectBudget) -> GitWorkspaceSnapshot {
    inspect_git_snapshot_inner(dir, budget, true)
}

fn inspect_git_snapshot_inner(
    dir: &Path,
    budget: GitInspectBudget,
    include_diff_digest: bool,
) -> GitWorkspaceSnapshot {
    const STATUS_LIMIT: usize = 200;
    let small_timeout = budget.timeout.min(Duration::from_secs(3));

    let git_root = match run_git_small_str(dir, &["rev-parse", "--show-toplevel"], small_timeout, 16 * 1024) {
        Ok(root) if !root.is_empty() => root,
        Ok(_) => {
            return GitWorkspaceSnapshot {
                is_git_repo: false,
                git_root: None,
                branch: None,
                head_sha: None,
                unborn_head: false,
                repo_identity: None,
                status_ok: true,
                status_error: None,
                status_digest: None,
                status_short: Vec::new(),
                diff_stat: String::new(),
                changed_files: Vec::new(),
                untracked_files: Vec::new(),
                total_changed_count: 0,
                total_untracked_count: 0,
                truncated: false,
            };
        }
        Err(err) => {
            let desc = err.describe("git rev-parse");
            let not_repo = desc.to_ascii_lowercase().contains("not a git repository");
            return GitWorkspaceSnapshot {
                is_git_repo: false,
                git_root: None,
                branch: None,
                head_sha: None,
                unborn_head: false,
                repo_identity: None,
                status_ok: not_repo,
                status_error: if not_repo { None } else { Some(desc) },
                status_digest: None,
                status_short: Vec::new(),
                diff_stat: String::new(),
                changed_files: Vec::new(),
                untracked_files: Vec::new(),
                total_changed_count: 0,
                total_untracked_count: 0,
                truncated: err.is_limit_or_timeout(),
            };
        }
    };

    let mut errors: Vec<String> = Vec::new();
    let mut truncated = false;

    // Only treat HEAD as confirmed unborn when `git rev-parse --verify HEAD` exited cleanly with
    // "Needed a single revision" (never on timeout, byte limit, spawn, or pipe IO error!).
    let (head_sha, unborn_head, branch) =
        match run_git_small_str(dir, &["rev-parse", "--verify", "HEAD"], small_timeout, 4096) {
            Ok(sha) if !sha.is_empty() => {
                let b = run_git_small_str(dir, &["rev-parse", "--abbrev-ref", "HEAD"], small_timeout, 4096)
                    .ok()
                    .filter(|s| !s.is_empty());
                (Some(sha), false, b)
            }
            Ok(_) => {
                errors.push("HEAD: git rev-parse --verify HEAD returned empty output".into());
                (None, false, None)
            }
            Err(head_err) => {
                let looks_unborn = matches!(
                    &head_err,
                    GitStreamError::Exit(msg)
                        if msg.to_ascii_lowercase().contains("needed a single revision")
                );
                if looks_unborn
                    && let Ok(sym) =
                        run_git_small_str(dir, &["symbolic-ref", "--short", "HEAD"], small_timeout, 4096)
                    && !sym.is_empty()
                {
                    (None, true, Some(sym))
                } else {
                    if head_err.is_limit_or_timeout() {
                        truncated = true;
                    }
                    errors.push(format!("HEAD: {}", head_err.describe("git rev-parse HEAD")));
                    (None, false, None)
                }
            }
        };

    let remote = run_git_small_str(dir, &["config", "--get", "remote.origin.url"], small_timeout, 4096)
        .ok()
        .filter(|s| !s.is_empty());
    let repo_identity = Some(
        remote
            .map(|r| format!("git:{}", &sha256_hex(r.as_bytes())[..16]))
            .unwrap_or_else(|| format!("local:{}", &sha256_hex(git_root.as_bytes())[..16])),
    );

    // Stream `git status --porcelain=v1 -uall`: hash all bytes incrementally while keeping only
    // the first 200 status/untracked lines in RAM and counting exact totals.
    let mut status_hasher = Sha256::new();
    let mut status_short: Vec<String> = Vec::new();
    let mut changed_files: Vec<String> = Vec::new();
    let mut untracked_files: Vec<String> = Vec::new();
    let mut total_changed_count: usize = 0;
    let mut total_untracked_count: usize = 0;
    let mut pending_line: Vec<u8> = Vec::new();
    let mut status_line_truncated = false;

    let mut consume_line = |raw_line: &[u8]| {
        let trimmed_end = String::from_utf8_lossy(raw_line).trim_end().to_owned();
        if trimmed_end.is_empty() {
            return;
        }
        total_changed_count += 1;
        if status_short.len() < STATUS_LIMIT {
            if let Some(p) = trimmed_end.get(3..).map(str::trim).filter(|p| !p.is_empty()) {
                changed_files.push(p.to_owned());
            }
            status_short.push(trimmed_end.clone());
        }
        if trimmed_end.starts_with("?? ") {
            total_untracked_count += 1;
            if untracked_files.len() < STATUS_LIMIT
                && let Some(p) = trimmed_end.get(3..).map(str::trim).filter(|p| !p.is_empty())
            {
                untracked_files.push(p.to_owned());
            }
        }
    };

    let status_res = run_command_streamed(
        "git",
        dir,
        &["status", "--porcelain=v1", "-uall"],
        budget.timeout,
        budget.status_max_bytes,
        |chunk| {
            status_hasher.update(chunk);
            for &b in chunk {
                if b == b'\n' {
                    consume_line(&pending_line);
                    pending_line.clear();
                } else if pending_line.len() < 4096 {
                    pending_line.push(b);
                } else {
                    status_line_truncated = true;
                }
            }
        },
    );
    match status_res {
        Ok(()) => {
            if !pending_line.is_empty() {
                consume_line(&pending_line);
            }
            if status_line_truncated {
                truncated = true;
                errors.push("git status: one or more status lines exceeded 4096-byte line limit".into());
            }
            if total_changed_count > STATUS_LIMIT || total_untracked_count > STATUS_LIMIT {
                truncated = true;
            }
        }
        Err(err) => {
            if err.is_limit_or_timeout() {
                truncated = true;
            }
            errors.push(format!("git status: {}", err.describe("git status")));
        }
    }
    let status_stream_hex = hex_of_sha256(status_hasher);

    let diff_stat = match run_git_small_str(dir, &["diff", "--stat"], small_timeout, 64 * 1024) {
        Ok(s) => s,
        Err(err) => {
            if err.is_limit_or_timeout() {
                truncated = true;
            }
            errors.push(format!("git diff --stat: {}", err.describe("git diff --stat")));
            String::new()
        }
    };

    let status_digest = if include_diff_digest && errors.is_empty() {
        let mut combined_hasher = Sha256::new();
        combined_hasher
            .update(head_sha.as_deref().unwrap_or(if unborn_head { "UNBORN" } else { "NONE" }).as_bytes());
        combined_hasher.update([0]);
        combined_hasher.update(status_stream_hex.as_bytes());
        combined_hasher.update([0]);

        let mut unstaged_hasher = Sha256::new();
        match run_command_streamed(
            "git",
            dir,
            &["diff", "--no-ext-diff"],
            budget.timeout,
            budget.diff_max_bytes,
            |chunk| unstaged_hasher.update(chunk),
        ) {
            Ok(()) => combined_hasher.update(hex_of_sha256(unstaged_hasher).as_bytes()),
            Err(err) => {
                if err.is_limit_or_timeout() {
                    truncated = true;
                }
                errors.push(err.describe("git diff fingerprint"));
            }
        }

        combined_hasher.update([0]);
        let mut staged_hasher = Sha256::new();
        match run_command_streamed(
            "git",
            dir,
            &["diff", "--staged", "--no-ext-diff"],
            budget.timeout,
            budget.diff_max_bytes,
            |chunk| staged_hasher.update(chunk),
        ) {
            Ok(()) => combined_hasher.update(hex_of_sha256(staged_hasher).as_bytes()),
            Err(err) => {
                if err.is_limit_or_timeout() {
                    truncated = true;
                }
                errors.push(err.describe("git diff --staged fingerprint"));
            }
        }

        if errors.is_empty() { Some(hex_of_sha256(combined_hasher)) } else { None }
    } else {
        None
    };

    let status_ok = errors.is_empty();
    let status_error = if status_ok { None } else { Some(errors.join("; ")) };

    GitWorkspaceSnapshot {
        is_git_repo: true,
        git_root: Some(git_root),
        branch,
        head_sha,
        unborn_head,
        repo_identity,
        status_ok,
        status_error,
        status_digest,
        status_short,
        diff_stat,
        changed_files,
        untracked_files,
        total_changed_count,
        total_untracked_count,
        truncated,
    }
}

fn sensitivity_to_str(s: WorkspaceSensitivity) -> &'static str {
    match s {
        WorkspaceSensitivity::Standard => "standard",
        WorkspaceSensitivity::HighSensitivity => "high_sensitivity",
    }
}

fn str_to_sensitivity(s: &str) -> WorkspaceSensitivity {
    if s == "high_sensitivity" {
        WorkspaceSensitivity::HighSensitivity
    } else {
        WorkspaceSensitivity::Standard
    }
}

fn sub_mode_to_str(m: SubscriptionMode) -> &'static str {
    match m {
        SubscriptionMode::SmoothAttended => "smooth_attended",
        SubscriptionMode::StrictPerTask => "strict_per_task",
    }
}

fn str_to_sub_mode(s: &str) -> SubscriptionMode {
    if s == "strict_per_task" { SubscriptionMode::StrictPerTask } else { SubscriptionMode::SmoothAttended }
}

fn map_project_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectRecord> {
    let sens = str_to_sensitivity(&r.get::<_, String>(6)?);
    let sub_mode = if sens == WorkspaceSensitivity::HighSensitivity {
        SubscriptionMode::StrictPerTask
    } else {
        str_to_sub_mode(&r.get::<_, String>(7)?)
    };
    Ok(ProjectRecord {
        project_id: r.get(0)?,
        name: r.get(1)?,
        repo_path: r.get(2)?,
        git_root: r.get(3)?,
        default_branch: r.get(4)?,
        repo_identity: r.get(5)?,
        sensitivity: sens,
        subscription_mode: sub_mode,
        default_harness: r.get(8)?,
        default_model: r.get(9)?,
        default_effort: r.get(10)?,
        sort_order: r.get(11)?,
        collapsed: r.get::<_, i64>(12)? != 0,
        archived: r.get::<_, i64>(13)? != 0,
        created_at_ms: r.get::<_, i64>(14)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(15)?.max(0) as u64,
        version: r.get::<_, i64>(16)?.max(0) as u64,
        policy_version: r.get::<_, i64>(17)?.max(0) as u64,
    })
}

fn map_turn_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TurnRecord> {
    Ok(TurnRecord {
        turn_id: r.get(0)?,
        session_id: r.get(1)?,
        prompt: r.get(2)?,
        status: r.get(3)?,
        harness: r.get(4)?,
        model: r.get(5)?,
        effort: r.get(6)?,
        runtime_version: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
        handoff_id: r.get(8)?,
        resume_decision: r.get(9)?,
        graph_id: r.get(10)?,
        summary: r.get(11)?,
        created_at_ms: r.get::<_, i64>(12)?.max(0) as u64,
        finished_at_ms: r.get::<_, Option<i64>>(13)?.map(|v| v.max(0) as u64),
        ord: r.get::<_, i64>(14)?.max(0) as u64,
        cancel_requested: r.get::<_, i64>(15)? != 0,
        attachments: Vec::new(),
    })
}

fn map_approval_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRecord> {
    Ok(ApprovalRecord {
        approval_id: r.get(0)?,
        project_id: r.get(1)?,
        session_id: r.get(2)?,
        turn_id: r.get(3)?,
        graph_id: r.get(4)?,
        title: r.get(5)?,
        policy_version: r.get::<_, i64>(6)?.max(0) as u64,
        harness: r.get(7)?,
        model: r.get(8)?,
        effort: r.get(9)?,
        budget_usd: r.get(10)?,
        state: r.get(11)?,
        attempt_id: r.get(12)?,
        created_at_ms: r.get::<_, i64>(13)?.max(0) as u64,
        decided_at_ms: r.get::<_, Option<i64>>(14)?.map(|v| v.max(0) as u64),
        abridged: r.get(15)?,
        body_chars: r.get::<_, i64>(16)?.max(0) as u64,
        work_dir: r.get(17)?,
        allowed_paths: serde_json::from_str(&r.get::<_, String>(18)?).unwrap_or_default(),
        import_revision: r.get::<_, i64>(19)?.max(0) as u64,
        team_id: r.get(20)?,
        team_execution_id: r.get(21)?,
    })
}

fn map_handoff_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PendingHandoff> {
    let body: String = r.get(1)?;
    Ok(PendingHandoff {
        handoff_id: r.get(0)?,
        // A body that cannot be read has no text, and the turn says so.
        body: serde_json::from_str(&body).unwrap_or_default(),
        from_harness: r.get(2)?,
        from_model: r.get(3)?,
        to_harness: r.get(4)?,
        to_model: r.get(5)?,
        runtime_version: r.get::<_, i64>(6)?.max(0) as u64,
        made_from: HandoffBasis {
            work_dir: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
            memory_revision: r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u64),
        },
    })
}

fn approval_in(conn: &Connection, id: &str) -> Result<ApprovalRecord, M1Error> {
    conn.query_row(
        &format!("SELECT {APPROVAL_COLUMNS} FROM v2_approvals WHERE approval_id = ?1"),
        [id],
        map_approval_row,
    )
    .optional()?
    .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("approval {id:?} not found")))
}

struct HandoffPlace<'a> {
    session: &'a SessionRecord,
    to_harness: &'a str,
    to_model: Option<&'a str>,
    runtime_version: u64,
    state: &'a str,
    turn_id: Option<&'a str>,
}

fn insert_handoff(tx: &Transaction<'_>, h: &NewHandoff<'_>, at: &HandoffPlace<'_>) -> Result<(), M1Error> {
    tx.execute(
        "INSERT INTO v2_handoff_packets (
            handoff_id, session_id, project_id, from_harness, from_model, to_harness, to_model,
            digest, packet_json, created_at_ms, state, turn_id, runtime_version, work_dir, memory_revision
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            h.id,
            at.session.session_id,
            at.session.project_id,
            h.from_harness,
            h.from_model,
            at.to_harness,
            at.to_model,
            h.digest,
            serde_json::to_string(h.body)?,
            now_wall_ms() as i64,
            at.state,
            at.turn_id,
            at.runtime_version as i64,
            h.made_from.work_dir,
            h.made_from.memory_revision.map(|v| v as i64),
        ],
    )?;
    Ok(())
}

struct Ask<'a> {
    project: &'a ProjectRecord,
    session_id: Option<&'a str>,
    turn_id: Option<&'a str>,
    graph_id: Option<&'a str>,
    team_id: Option<&'a str>,
    team_execution_id: Option<&'a str>,
    title: &'a str,
    body: &'a str,
    work_dir: &'a str,
    allowed_paths: &'a [String],
    harness: &'a str,
    model: &'a str,
    effort: Option<&'a str>,
    budget_usd: f64,
}

/// Asks the user, in place of any earlier question about the same task.
fn ask_approval(tx: &Transaction<'_>, a: &Ask<'_>) -> Result<ApprovalRecord, M1Error> {
    if !(a.budget_usd > 0.0 && a.budget_usd <= MAX_TASK_BUDGET_USD) {
        return Err(invalid(format!("budget_usd must be above 0 and at most {MAX_TASK_BUDGET_USD}")));
    }
    let now = now_wall_ms() as i64;
    tx.execute(
        "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?3
         WHERE state IN ('pending', 'approved') AND (turn_id = ?1 OR graph_id = ?2)",
        params![a.turn_id, a.graph_id, now],
    )?;
    let random = wovra_net::pki::random_bytes(12)
        .map_err(|e| M1Error::new(ErrorCode::Internal, format!("random numbers: {e}")))?;
    let id = format!("ok-{}", wovra_protocol::hex(&random));
    tx.execute(
        "INSERT INTO v2_approvals (approval_id, project_id, session_id, turn_id, graph_id, title,
           policy_version, harness, model, effort, budget_usd, state, created_at_ms,
           body, work_dir, allowed_paths, team_id, team_execution_id, import_revision)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'pending', ?12, ?13, ?14, ?15, ?16, ?17,
           COALESCE((SELECT import_revision FROM v2_sessions WHERE session_id = ?3), 0))",
        params![
            id,
            a.project.project_id,
            a.session_id,
            a.turn_id,
            a.graph_id,
            a.title,
            a.project.policy_version as i64,
            a.harness,
            a.model,
            a.effort,
            a.budget_usd,
            now,
            a.body,
            a.work_dir,
            serde_json::to_string(a.allowed_paths)?,
            a.team_id,
            a.team_execution_id,
        ],
    )?;
    approval_in(tx, &id)
}

fn map_switch_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSwitchRecord> {
    Ok(SessionSwitchRecord {
        id: r.get(0)?,
        session_id: r.get(1)?,
        from_harness: r.get(2)?,
        from_model: r.get(3)?,
        from_effort: r.get(4)?,
        to_harness: r.get(5)?,
        to_model: r.get(6)?,
        to_effort: r.get(7)?,
        switch_kind: r.get(8)?,
        fresh_session_required: r.get::<_, i64>(9)? != 0,
        handoff_id: r.get(10)?,
        changed_files_count: r.get::<_, i64>(11)?.max(0) as usize,
        summary: r.get(12)?,
        created_at_ms: r.get::<_, i64>(13)?.max(0) as u64,
        handoff_state: r.get::<_, Option<String>>(14)?.map(|s| HandoffState::parse(&s)),
    })
}

fn map_session_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        session_id: r.get(0)?,
        project_id: r.get(1)?,
        title: r.get(2)?,
        harness: r.get(3)?,
        model: r.get(4)?,
        effort: r.get(5)?,
        branch_name: r.get(6)?,
        worktree_path: r.get(7)?,
        status: r.get(8)?,
        imported_from: r.get(9)?,
        external_session_id: r.get(10)?,
        archived: r.get::<_, i64>(11)? != 0,
        created_at_ms: r.get::<_, i64>(12)?.max(0) as u64,
        updated_at_ms: r.get::<_, i64>(13)?.max(0) as u64,
        last_turn_at_ms: r.get::<_, Option<i64>>(14)?.map(|v| v.max(0) as u64),
        version: r.get::<_, i64>(15)?.max(0) as u64,
        runtime_version: r.get::<_, i64>(16)?.max(0) as u64,
    })
}

fn map_alias_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ModelAliasRecord> {
    Ok(ModelAliasRecord {
        alias: r.get(0)?,
        harness: r.get(1)?,
        model_id: r.get(2)?,
        effort: r.get(3)?,
        description: r.get(4)?,
        builtin: r.get::<_, i64>(5)? != 0,
        updated_at_ms: r.get::<_, i64>(6)?.max(0) as u64,
    })
}

pub fn now_wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::role::{DaemonRoleMode, RoleGuard};
    use serde_json::json;

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(ok.status.success(), "{args:?}: {}", String::from_utf8_lossy(&ok.stderr));
    }

    fn private(dir: &Path) {
        fs::create_dir(dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    }

    /// Puts what earlier versions stored on Windows in `store`: its project and worktree at `path`.
    fn stored_as(store: &V2Store, path: &str) {
        let db = store.db();
        db.execute("UPDATE v2_projects SET repo_path = ?1", [path]).unwrap();
        db.execute("UPDATE v2_sessions SET worktree_path = ?1", [path]).unwrap();
        db.execute("UPDATE v2_approvals SET work_dir = ?1", [path]).unwrap();
    }

    fn respell(store: &V2Store, same: bool) -> Vec<String> {
        store.write(|tx| respell_dirs(tx, &DIR_COLUMNS, |_, _| same)).unwrap()
    }

    #[test]
    fn directories_of_earlier_versions_are_spelled_as_those_of_now() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = repo(&tmp.path().join("p"));
        let store = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        let old = r"\\?\C:\work\repo";
        for (stored, same, now, left) in [
            (old, true, r"C:\work\repo", false),
            // Nobody can say whether that is the same directory.
            (old, false, old, true),
            // Windows would take it for `foo`.
            (r"\\?\C:\work\foo.", true, r"\\?\C:\work\foo.", false),
            (r"\\?\UNC\server\share", true, r"\\?\UNC\server\share", false),
            (r"C:\work\repo", true, r"C:\work\repo", false),
            ("/work/repo", true, "/work/repo", false),
        ] {
            stored_as(&store, stored);
            assert_eq!(respell(&store, same), if left { vec![stored] } else { vec![] });
            let (session, project) = store.session_and_project("main").unwrap();
            assert_eq!((project.repo_path.as_str(), session.worktree_path.as_deref()), (now, Some(now)));
            // It is found by either, whatever became of it.
            for path in path_spellings(Path::new(stored)) {
                assert_eq!(store.project_at(Path::new(&path)).unwrap().unwrap().project_id, "proj-default");
            }
        }
    }

    #[test]
    fn an_approval_is_not_carried_over_to_a_directory_that_may_be_another() {
        for (same, approve) in [(true, false), (true, true), (false, false), (false, true)] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = repo(&tmp.path().join("p"));
            let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
            let strict = UpdateProjectInput {
                sensitivity: Some(WorkspaceSensitivity::HighSensitivity),
                ..Default::default()
            };
            s.update_project("proj-default", strict).unwrap();
            queue(&s, "main", "t1", "do it");
            let NextTurn::AwaitingApproval(_, a) = s.begin_next_turn("main").unwrap() else { panic!() };
            if approve {
                let yes = ApprovalDecision {
                    approval_id: a.approval_id.clone(),
                    approve: true,
                    policy_version: a.policy_version,
                    model: a.model.clone(),
                    budget_usd: a.budget_usd,
                };
                s.decide_approval(&yes).unwrap();
            }
            stored_as(&s, r"\\?\C:\work\repo");
            let state = |s: &V2Store| s.approval_body(&a.approval_id).unwrap().0;
            if same {
                assert_eq!(respell(&s, true), Vec::<String>::new());
                assert_eq!(state(&s).work_dir, r"C:\work\repo");
                assert_eq!(state(&s).state, if approve { "approved" } else { "pending" });
            } else {
                // No such directory exists here, so a restart cannot prove anything.
                drop(s);
                let s = V2Store::open(tmp.path(), None).unwrap();
                assert_eq!(state(&s).work_dir, r"\\?\C:\work\repo");
                assert_eq!(state(&s).state, "invalidated");
                assert_eq!(s.get_session("main").unwrap().status, "idle");
                let NextTurn::AwaitingApproval(t, b) = s.begin_next_turn("main").unwrap() else { panic!() };
                assert!(t.turn_id == "t1" && b.approval_id != a.approval_id, "asked again");
            }
        }
    }

    #[test]
    fn worktrees_stored_in_two_spellings_belong_to_nobody() {
        let (old, now) = (r"\\?\C:\work\tree", r"C:\work\tree");
        for paths in [[old, now], [now, old]] {
            let tmp = tempfile::tempdir().unwrap();
            let mut store = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
            for (path, worker) in paths.iter().zip(["w1", "w2"]) {
                let sql = "INSERT INTO v2_team_worktrees (worktree_path, project_id, team_id, worker_id, created_at_ms)
                           VALUES (?1, 'proj-default', 't', ?2, 1)";
                store.db().execute(sql, [path, worker]).unwrap();
            }
            for _ in 0..2 {
                assert_eq!(respell(&store, true), [old]);
                for path in [old, now].map(Path::new) {
                    for worker in ["w1", "w2"] {
                        let p = "proj-default";
                        assert!(!store.verify_team_worktree_owner(p, "t", worker, path).unwrap());
                        assert!(!store.unregister_team_worktree(p, "t", worker, path).unwrap());
                        let e = store.register_team_worktree(p, "t", worker, path).unwrap_err();
                        assert!(e.message().contains("ERR_WORKTREE_OWNERSHIP_CONFLICT"), "{e}");
                    }
                }
                assert_eq!(store.list_team_worktrees("proj-default", "t").unwrap().len(), 2);
                drop(store);
                store = V2Store::open(tmp.path(), None).unwrap();
            }
            // One alone is found by either spelling, and registered once.
            store.db().execute("DELETE FROM v2_team_worktrees WHERE worktree_path = ?1", [now]).unwrap();
            let worker = if paths[0] == old { "w1" } else { "w2" };
            assert!(store.verify_team_worktree_owner("proj-default", "t", worker, Path::new(now)).unwrap());
            store.register_team_worktree("proj-default", "t", worker, Path::new(now)).unwrap();
            assert_eq!(store.list_team_worktrees("proj-default", "t").unwrap().len(), 1);
            assert!(store.unregister_team_worktree("proj-default", "t", worker, Path::new(now)).unwrap());
        }
    }

    fn repo(at: &Path) -> PathBuf {
        fs::create_dir_all(at).unwrap();
        git(at, &["init", "-q", "-b", "main"]);
        fs::write(at.join("a.txt"), "a\n").unwrap();
        git(at, &["add", "."]);
        git(at, &["commit", "-q", "-m", "one"]);
        canonical_path(at).unwrap()
    }

    fn new_project(path: &Path) -> NewProjectInput {
        NewProjectInput {
            name: None,
            repo_path: path.to_owned(),
            sensitivity: WorkspaceSensitivity::Standard,
            subscription_mode: None,
            default_harness: None,
            default_model: None,
            default_effort: None,
        }
    }

    fn new_session(project: &str, id: Option<&str>) -> NewSessionInput {
        NewSessionInput {
            session_id: id.map(str::to_owned),
            project_id: project.into(),
            title: None,
            harness: None,
            model: None,
            effort: None,
            branch_name: None,
            imported_from: None,
            external_session_id: None,
        }
    }

    fn switch<'a>(
        source: &'a SessionRecord,
        harness: &'a str,
        handoff: Option<(&'a str, &'a Value)>,
    ) -> RuntimeSwitch<'a> {
        static BASIS: HandoffBasis = HandoffBasis { work_dir: String::new(), memory_revision: None };
        RuntimeSwitch {
            source,
            to_harness: harness,
            to_model: Some("m"),
            to_effort: Some("low"),
            switch_kind: "harness_handoff",
            fresh_session_required: true,
            handoff: handoff.map(|(id, body)| NewHandoff {
                id,
                digest: "d",
                body,
                from_harness: &source.harness,
                from_model: source.model.as_deref(),
                made_from: &BASIS,
            }),
            changed_files_count: 0,
            summary: "s",
        }
    }

    fn queue(s: &V2Store, session: &str, id: &str, text: &str) -> TurnRecord {
        s.stage_turn(session, id, text).unwrap();
        s.activate_turn(id).unwrap()
    }

    fn launch(s: &V2Store, session: &str) -> TurnLaunch {
        match s.begin_next_turn(session).unwrap() {
            NextTurn::Launch(l) => *l,
            other => panic!("{other:?}"),
        }
    }

    fn is_idle(s: &V2Store, session: &str) -> bool {
        matches!(s.begin_next_turn(session).unwrap(), NextTurn::Idle)
    }

    fn count(s: &V2Store, table: &str) -> i64 {
        s.db().query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap()
    }

    /// Everything a database says, to look for what should not be there.
    fn dump(s: &V2Store) -> String {
        let projects = s.list_projects(true).unwrap();
        let sessions = s.list_sessions(None, true).unwrap();
        let switches: Vec<_> = sessions
            .iter()
            .flat_map(|x| s.list_session_switches(&x.session_id, None, 200).unwrap())
            .collect();
        let turns: Vec<_> =
            sessions.iter().flat_map(|x| s.list_turns(&x.session_id, None, 200).unwrap()).collect();
        let packets: Vec<_> = switches
            .iter()
            .filter_map(|w| w.handoff_id.as_deref())
            .map(|id| s.get_handoff_packet(id).unwrap())
            .collect();
        json!([projects, sessions, switches, turns, packets]).to_string()
    }

    #[test]
    fn bindings_under_one_state_root_share_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("state");
        private(&root);
        let bindings = [("alice", "w1"), ("alice", "w2"), ("bob", "w1"), ("Alice", "w1")];
        let mut stores = Vec::new();
        for (i, (account, workspace)) in bindings.iter().enumerate() {
            let db = tmp.path().join(format!("replica-{i}.db"));
            let binding = RoleBinding { account, workspace, replica_path: &db, remote_identity: None };
            RoleGuard::claim(&root, &binding, Some(DaemonRoleMode::EmbeddedHome)).unwrap().keep().unwrap();
            let dir = repo(&tmp.path().join(format!("marker-{i}")));
            let s = V2Store::open_bound(&root, &binding, Some(&dir)).unwrap();
            // Each binding gets its own default project, whoever came first.
            let p = s.get_project("proj-default").unwrap();
            assert_eq!(p.repo_path, dir.display().to_string());
            let sess = s.create_session(new_session("proj-default", Some("sess-same"))).unwrap();
            let body = json!({ "text": format!("marker-{i}") });
            s.record_runtime_switch(&switch(&sess, "codex", Some(("hf-same", &body)))).unwrap();
            queue(&s, "sess-same", "cmd-same", &format!("marker-{i}"));
            stores.push(s);
        }
        for (i, s) in stores.iter().enumerate() {
            let all = dump(s);
            assert_eq!(s.list_projects(true).unwrap().len(), 1);
            for other in 0..bindings.len() {
                assert_eq!(all.contains(&format!("marker-{other}")), other == i, "{i} sees {other}: {all}");
            }
        }
        // Deleting in one changes nothing in another.
        stores[0].remove_project("proj-default").unwrap();
        assert!(stores[0].get_handoff_packet("hf-same").is_err());
        assert!(stores[1].get_handoff_packet("hf-same").is_ok());
        assert!(!root.join(FILE_NAME).exists());
    }

    /// The database the first builds shared, as they wrote it.
    fn legacy(root: &Path, project_dir: &Path) {
        let c = Connection::open(root.join(FILE_NAME)).unwrap();
        c.execute_batch(
            "CREATE TABLE v2_projects (project_id TEXT PRIMARY KEY, name TEXT NOT NULL, repo_path TEXT NOT NULL UNIQUE,
               git_root TEXT, default_branch TEXT, repo_identity TEXT, sensitivity TEXT NOT NULL,
               subscription_mode TEXT NOT NULL, default_harness TEXT NOT NULL, default_model TEXT,
               default_effort TEXT, sort_order INTEGER NOT NULL DEFAULT 0, collapsed INTEGER NOT NULL DEFAULT 0,
               archived INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
             CREATE TABLE v2_sessions (session_id TEXT PRIMARY KEY,
               project_id TEXT NOT NULL REFERENCES v2_projects(project_id) ON DELETE CASCADE, title TEXT NOT NULL,
               harness TEXT NOT NULL, model TEXT, effort TEXT, branch_name TEXT, worktree_path TEXT,
               status TEXT NOT NULL DEFAULT 'idle', imported_from TEXT, external_session_id TEXT,
               archived INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
               last_turn_at_ms INTEGER);
             CREATE TABLE v2_session_switches (id INTEGER PRIMARY KEY AUTOINCREMENT,
               session_id TEXT NOT NULL REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
               from_harness TEXT, from_model TEXT, from_effort TEXT, to_harness TEXT NOT NULL, to_model TEXT,
               to_effort TEXT, switch_kind TEXT NOT NULL, fresh_session_required INTEGER NOT NULL DEFAULT 0,
               handoff_id TEXT, changed_files_count INTEGER NOT NULL DEFAULT 0, summary TEXT NOT NULL,
               created_at_ms INTEGER NOT NULL);
             CREATE TABLE v2_handoff_packets (handoff_id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
               project_id TEXT NOT NULL, from_harness TEXT NOT NULL, from_model TEXT, to_harness TEXT NOT NULL,
               to_model TEXT, digest TEXT NOT NULL, packet_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL);
             INSERT INTO v2_sessions SELECT 'x','x','x','x',0,0,0,0,'x',0,0,0,0,0,0 WHERE 0;",
        )
        .unwrap();
        c.execute(
            "INSERT INTO v2_projects VALUES ('proj-default','P',?1,NULL,NULL,NULL,'standard','smooth_attended',
               'codex','m','low',0,0,0,1,1)",
            [project_dir.display().to_string()],
        )
        .unwrap();
        c.execute_batch(
            "INSERT INTO v2_sessions VALUES ('main','proj-default','T','codex','m','low',NULL,NULL,'idle',NULL,NULL,0,1,1,NULL);
             INSERT INTO v2_session_switches VALUES (1,'main','claude','m','low','antigravity','m','low','harness_handoff',1,'hf-1',0,'a',1);
             INSERT INTO v2_session_switches VALUES (2,'main','antigravity','m','low','codex','m','low','harness_handoff',1,'hf-2',0,'b',2);
             INSERT INTO v2_handoff_packets VALUES ('hf-1','main','proj-default','claude','m','antigravity','m','d','{\"n\":1}',1);
             INSERT INTO v2_handoff_packets VALUES ('hf-2','main','proj-default','antigravity','m','codex','m','d','{\"n\":2}',2);
             INSERT INTO v2_handoff_packets VALUES ('hf-orphan','sess-gone','proj-default','a','m','codex','m','d','{\"secret\":1}',1);",
        )
        .unwrap();
    }

    #[test]
    fn the_shared_database_is_brought_up_to_date_when_it_is_taken_over() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = repo(&tmp.path().join("p"));
        let db = tmp.path().join("replica.db");
        let alice =
            RoleBinding { account: "alice", workspace: "w1", replica_path: &db, remote_identity: None };
        let root = tmp.path().join("one");
        private(&root);
        legacy(&root, &dir);
        crate::shared_sessions::adopt(&root, &alice, Some(&dir)).unwrap();
        let s = V2Store::open_bound(&root, &alice, Some(&dir)).unwrap();
        assert_eq!(s.get_project("proj-default").unwrap().name, "P");
        assert_eq!(s.get_session("main").unwrap().runtime_version, 2, "an engine had been chosen");
        assert_eq!(s.handoff_state("hf-1").unwrap(), Some(HandoffState::Superseded));
        assert_eq!(s.handoff_state("hf-2").unwrap(), Some(HandoffState::Pending));
        assert!(s.get_handoff_packet("hf-orphan").is_err());
        let e = s.create_session(new_session("proj-default", Some("sess-gone"))).unwrap_err();
        assert!(e.message().contains("ERR_SESSION_ID_USED"));
    }

    #[test]
    fn a_change_never_undoes_a_concurrent_one() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        // Two connections, as two processes would have.
        let t = V2Store::open(tmp.path(), None).unwrap();
        std::thread::scope(|scope| {
            for store in [&s, &t] {
                scope.spawn(move || {
                    for i in 0..40 {
                        let patch = UpdateProjectInput { sort_order: Some(i), ..Default::default() };
                        store.update_project("proj-default", patch).unwrap();
                    }
                });
            }
            scope.spawn(|| {
                let patch = UpdateProjectInput {
                    sensitivity: Some(WorkspaceSensitivity::HighSensitivity),
                    ..Default::default()
                };
                s.update_project("proj-default", patch).unwrap();
            });
        });
        let p = s.get_project("proj-default").unwrap();
        assert_eq!(p.sensitivity, WorkspaceSensitivity::HighSensitivity);
        assert_eq!((p.subscription_mode, p.version), (SubscriptionMode::StrictPerTask, 82));
        // A sensitive project cannot be talked into the attended mode by any later patch.
        let attended = |sensitivity| UpdateProjectInput {
            subscription_mode: Some(SubscriptionMode::SmoothAttended),
            sensitivity,
            ..Default::default()
        };
        assert!(s.update_project("proj-default", attended(None)).is_err());
        s.update_project("proj-default", attended(Some(WorkspaceSensitivity::Standard))).unwrap();

        let stale = UpdateProjectInput { expected_version: Some(1), ..Default::default() };
        assert!(is_conflict(&s.update_project("proj-default", stale).unwrap_err()));
        let stale = UpdateSessionInput { expected_version: Some(99), ..Default::default() };
        assert!(is_conflict(&s.update_session("main", stale).unwrap_err()));
    }

    #[test]
    fn concurrent_switches_form_one_chain_whose_handoffs_name_their_real_source() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        let conflicts = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for n in 0..6 {
                let (s, conflicts) = (&s, &conflicts);
                scope.spawn(move || {
                    let to = ["codex", "claude", "antigravity"][n % 3];
                    loop {
                        let source = s.get_session("main").unwrap();
                        std::thread::sleep(Duration::from_millis(2));
                        let body = json!({ "from": source.harness, "version": source.runtime_version });
                        let id = format!("hf-{n}");
                        match s.record_runtime_switch(&switch(&source, to, Some((&id, &body)))) {
                            Ok(_) => return,
                            Err(e) if is_conflict(&e) => {
                                conflicts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            }
                            Err(e) => panic!("{e}"),
                        }
                    }
                });
            }
        });
        let all = s.list_session_switches("main", None, 50).unwrap();
        assert_eq!(all.len(), 6);
        assert!(conflicts.load(std::sync::atomic::Ordering::SeqCst) > 0, "the race was a race");
        let mut before = "antigravity".to_owned();
        for (i, w) in all.iter().enumerate() {
            assert_eq!(w.from_harness, before);
            let packet = s.get_handoff_packet(w.handoff_id.as_deref().unwrap()).unwrap();
            assert_eq!(packet, json!({ "from": before, "version": i }));
            before.clone_from(&w.to_harness);
            let state = if i == 5 { HandoffState::Pending } else { HandoffState::Superseded };
            assert_eq!(w.handoff_state, Some(state));
        }
        assert_eq!(s.get_session("main").unwrap().harness, before);
    }

    #[test]
    fn deleting_takes_everything_along_and_names_are_never_given_out_again() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        let q = s.add_project(new_project(&repo(&tmp.path().join("q")))).unwrap();
        let body = json!({ "text": "old talk" });
        for (project, id) in [("proj-default", "sess-1"), (q.project_id.as_str(), "sess-2")] {
            let x = s.create_session(new_session(project, Some(id))).unwrap();
            s.record_runtime_switch(&switch(&x, "codex", Some((&format!("hf-{id}"), &body)))).unwrap();
            queue(&s, id, &format!("cmd-{id}"), "p");
            s.save_history(id, &HistorySummary { through_ord: 1, blocks: 1, summary: "x".into() }).unwrap();
        }
        assert!(s.delete_session("sess-1").unwrap());
        assert!(s.remove_project(&q.project_id).unwrap());
        for id in ["hf-sess-1", "hf-sess-2"] {
            assert_eq!(s.get_handoff_packet(id).unwrap_err().code(), ErrorCode::NotFound);
        }
        for table in ["v2_handoff_packets", "v2_session_switches", "v2_session_turns", "v2_session_history"] {
            assert_eq!(count(&s, table), 0, "{table}");
        }
        for id in ["sess-1", "sess-2", "main"] {
            let e = s.create_session(new_session("proj-default", Some(id))).unwrap_err();
            assert!(e.message().contains("ERR_SESSION_ID_USED"), "{id}: {e}");
        }
        // Also not after everything is gone and the workspace is set up anew.
        assert!(s.remove_project("proj-default").unwrap());
        drop(s);
        let s = V2Store::open(tmp.path(), Some(&tmp.path().join("p"))).unwrap();
        assert!(s.find_session("main").unwrap().is_none());
        assert_eq!(s.list_sessions(Some("proj-default"), true).unwrap().len(), 1);
    }

    #[test]
    fn a_project_appears_with_its_first_conversation_or_not_at_all() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        s.db().execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON v2_sessions BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        ).unwrap();
        let dir = repo(&tmp.path().join("q"));
        assert!(s.add_project(new_project(&dir)).is_err());
        assert_eq!(s.list_projects(true).unwrap().len(), 1);
        s.db().execute_batch("DROP TRIGGER refuse").unwrap();
        let p = s.add_project(new_project(&dir)).unwrap();
        assert_eq!(s.list_sessions(Some(&p.project_id), false).unwrap().len(), 1);
        // Adding it again brings back the same one, with what it has.
        s.update_project(&p.project_id, UpdateProjectInput { archived: Some(true), ..Default::default() })
            .unwrap();
        let again = s.add_project(new_project(&dir)).unwrap();
        assert_eq!((again.project_id, again.archived), (p.project_id.clone(), false));
        assert_eq!(s.list_sessions(Some(&p.project_id), false).unwrap().len(), 1);
    }

    #[derive(Deserialize)]
    struct Patch {
        #[serde(default)]
        field: PatchField<String>,
    }

    #[test]
    fn left_out_cleared_and_set_are_three_things() {
        let field = |raw: &str| serde_json::from_str::<Patch>(raw).unwrap().field;
        assert_eq!(field("{}"), PatchField::Missing);
        assert_eq!(field(r#"{"field":null}"#), PatchField::Null);
        assert_eq!(field(r#"{"field":"x"}"#), PatchField::Value("x".into()));

        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        let patch = |raw: &str| UpdateProjectInput { default_effort: field(raw), ..Default::default() };
        let effort = |raw: &str| s.update_project("proj-default", patch(raw)).unwrap().default_effort;
        assert_eq!(effort(r#"{"field":"low"}"#).as_deref(), Some("low"));
        assert_eq!(effort("{}").as_deref(), Some("low"));
        assert_eq!(effort(r#"{"field":null}"#), None);
        assert_eq!(effort("{}"), None);
        let branch = |raw: &str| {
            let patch = UpdateSessionInput { branch_name: field(raw), ..Default::default() };
            s.update_session("main", patch).unwrap().branch_name
        };
        assert_eq!(branch("{}").as_deref(), Some("main"));
        assert_eq!(branch(r#"{"field":null}"#), None);
    }

    #[test]
    fn a_session_works_only_in_a_worktree_of_its_project() {
        let tmp = tempfile::tempdir().unwrap();
        let (p, q) = (repo(&tmp.path().join("p")), repo(&tmp.path().join("q")));
        let tree = tmp.path().join("tree");
        git(&p, &["worktree", "add", "-q", "-b", "side", &tree.display().to_string()]);
        let s = V2Store::open(&tmp.path().join("db"), Some(&p)).unwrap();
        let bind = |dir: &Path| {
            let patch = UpdateSessionInput {
                worktree_path: PatchField::Value(dir.display().to_string()),
                ..Default::default()
            };
            s.update_session("main", patch)
        };
        assert!(bind(&q).is_err() && bind(&tmp.path().join("none")).is_err());
        let x = bind(&tree).unwrap();
        let project = s.get_project("proj-default").unwrap();
        assert_eq!(x.work_dir(&project), canonical_path(&tree).unwrap());
        // Egress decisions find the project from either directory.
        for dir in [&p, &canonical_path(&tree).unwrap()] {
            assert_eq!(s.project_at(dir).unwrap().unwrap().project_id, "proj-default");
        }
        assert!(s.project_at(&q).unwrap().is_none());
    }

    #[test]
    fn a_handoff_is_used_once_and_only_by_a_turn_the_engine_finished() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        let body = json!({ "rendered_prompt": "ctx" });
        let main = s.get_session("main").unwrap();
        s.record_runtime_switch(&switch(&main, "codex", Some(("hf-1", &body)))).unwrap();
        for id in ["t1", "t2", "t3"] {
            queue(&s, "main", id, "p");
        }
        queue(&s, "main", "t1", "p");
        assert!(s.stage_turn("main", "t1", "other").is_err());

        let l = launch(&s, "main");
        assert_eq!((l.turn.turn_id.as_str(), l.handoff.unwrap().body), ("t1", body.clone()));
        assert_eq!(l.turn.harness.as_deref(), Some("codex"));
        assert_eq!(s.handoff_state("hf-1").unwrap(), Some(HandoffState::Delivering));
        assert!(is_idle(&s, "main"), "one at a time");
        // The engine failed before it had read everything: the next message carries it.
        s.finish_turn("t1", "failed", false, "x").unwrap();
        let l = launch(&s, "main");
        assert_eq!((l.turn.turn_id.as_str(), l.handoff.is_some()), ("t2", true));
        s.finish_turn("t2", "completed", true, "done").unwrap();
        assert_eq!(s.handoff_state("hf-1").unwrap(), Some(HandoffState::Consumed));
        let l = launch(&s, "main");
        assert!(l.handoff.is_none());
        assert_eq!(l.previous.unwrap().turn_id, "t2");
        s.finish_turn("t3", "failed", false, "x").unwrap();
        assert!(s.request_cancel("t3").unwrap().is_none() && s.unfinished_turns().unwrap().is_empty());
    }

    #[test]
    fn a_message_goes_to_the_runtime_it_was_sent_for_with_the_handoff_made_for_that() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        let to = |harness: &'static str, model: &'static str, id: &str| {
            let cur = s.get_session("main").unwrap();
            let body = json!({ "rendered_prompt": id });
            let w = RuntimeSwitch { to_model: Some(model), ..switch(&cur, harness, Some((id, &body))) };
            s.record_runtime_switch(&w).unwrap();
        };
        let state = |id: &str| s.handoff_state(id).unwrap().unwrap();
        // A message for each of three runtimes in a row, before any of them has started.
        to("codex", "m1", "hf-1");
        queue(&s, "main", "t1", "p");
        to("codex", "m2", "hf-2");
        queue(&s, "main", "t2", "p");
        to("claude", "m3", "hf-3");
        to("antigravity", "m4", "hf-4");
        queue(&s, "main", "t4", "p");
        // Nobody waits for the third, so it is not kept.
        assert_eq!(state("hf-3"), HandoffState::Superseded);
        for (turn, harness, model, handoff) in [
            ("t1", "codex", "m1", "hf-1"),
            ("t2", "codex", "m2", "hf-2"),
            ("t4", "antigravity", "m4", "hf-4"),
        ] {
            let l = launch(&s, "main");
            assert_eq!(l.turn.turn_id, turn);
            for (h, m) in
                [(&l.turn.harness, &l.turn.model), (&Some(l.session.harness.clone()), &l.session.model)]
            {
                assert_eq!((h.as_deref(), m.as_deref()), (Some(harness), Some(model)));
            }
            assert_eq!(l.handoff.unwrap().handoff_id, handoff);
            s.finish_turn(turn, "completed", true, "done").unwrap();
            assert_eq!(state(handoff), HandoffState::Consumed);
        }

        // Switched while the engine works that got the earlier handoff, and fails.
        to("codex", "m5", "hf-5");
        queue(&s, "main", "t5", "p");
        assert_eq!(launch(&s, "main").handoff.unwrap().handoff_id, "hf-5");
        to("codex", "m6", "hf-6");
        s.finish_turn("t5", "failed", false, "x").unwrap();
        assert_eq!((state("hf-5"), state("hf-6")), (HandoffState::Superseded, HandoffState::Pending));
        // One written again takes the place of the old one everywhere.
        let (body, basis) = (json!({}), HandoffBasis { work_dir: "/w".into(), memory_revision: Some(3) });
        let new = NewHandoff {
            id: "hf-7",
            digest: "d",
            body: &body,
            from_harness: "codex",
            from_model: None,
            made_from: &basis,
        };
        assert!(s.replace_handoff("hf-6", &new).unwrap() && !s.replace_handoff("hf-6", &new).unwrap());
        assert_eq!((state("hf-6"), state("hf-7")), (HandoffState::Superseded, HandoffState::Pending));
        let last = s.list_session_switches("main", None, 1).unwrap().pop().unwrap();
        assert_eq!(last.handoff_id.as_deref(), Some("hf-7"));
        queue(&s, "main", "t7", "p");
        let got = launch(&s, "main").handoff.unwrap();
        assert_eq!((got.handoff_id.as_str(), got.made_from), ("hf-7", basis));
    }

    #[test]
    fn a_noted_message_runs_only_once_it_is_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        s.stage_turn("main", "t1", "p").unwrap();
        assert!(is_idle(&s, "main") && s.list_turns("main", None, 9).unwrap().is_empty());
        queue(&s, "main", "t2", "p");
        // Sent again after a failure: now it counts, in the order it really happened.
        queue(&s, "main", "t1", "p");
        let order: Vec<_> = s.list_turns("main", None, 9).unwrap().into_iter().map(|t| t.turn_id).collect();
        assert_eq!(order, ["t2", "t1"]);
        s.stage_turn("main", "t3", "p").unwrap();
        assert!(s.drop_staged_turn("t3").unwrap() && !s.drop_staged_turn("t1").unwrap());
        queue(&s, "main", "t4", "p");
    }

    #[test]
    fn turns_are_paged_back_without_repeating_or_skipping_any() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        for i in 0..51 {
            queue(&s, "main", &format!("t{i}"), "p");
        }
        let latest = s.list_turns("main", None, 50).unwrap();
        assert_eq!((latest.len(), latest[0].turn_id.as_str()), (50, "t1"));
        let older = s.list_turns("main", Some(latest[0].ord), 50).unwrap();
        assert_eq!(older.iter().map(|t| t.turn_id.as_str()).collect::<Vec<_>>(), ["t0"]);
        assert!(s.list_turns("main", Some(older[0].ord), 50).unwrap().is_empty());
    }

    #[test]
    fn a_graph_is_bound_only_to_a_turn_that_is_still_wanted() {
        let tmp = tempfile::tempdir().unwrap();
        let s = V2Store::open(tmp.path(), Some(&repo(&tmp.path().join("p")))).unwrap();
        for id in ["t1", "t2"] {
            queue(&s, "main", id, "p");
        }
        assert_eq!(launch(&s, "main").turn.turn_id, "t1");
        // Stopped while the engine is being prepared: there is no graph to stop yet.
        let t = s.request_cancel("t1").unwrap().unwrap();
        assert_eq!((t.status.as_str(), t.cancel_requested), ("running", true));
        assert!(!s.bind_turn_graph("t1", "g1", "{}").unwrap());
        assert_eq!(s.finish_turn("t1", "failed", false, "x").unwrap().status, "cancelled");
        assert_eq!(launch(&s, "main").turn.turn_id, "t2");
        assert!(s.bind_turn_graph("t2", "g2", "{}").unwrap());
        assert!(!s.bind_turn_graph("t2", "g3", "{}").unwrap(), "one graph per turn");
        s.delete_session("main").unwrap();
        assert!(!s.bind_turn_graph("t2", "g4", "{}").unwrap());
    }

    #[test]
    fn a_message_of_a_sensitive_project_waits_for_one_valid_approval() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = repo(&tmp.path().join("p"));
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        let set = |sensitivity| {
            let patch = UpdateProjectInput { sensitivity: Some(sensitivity), ..Default::default() };
            s.update_project("proj-default", patch).unwrap()
        };
        set(WorkspaceSensitivity::HighSensitivity);
        for id in ["t1", "t2"] {
            queue(&s, "main", id, "do it");
        }
        let ask = |s: &V2Store| match s.begin_next_turn("main").unwrap() {
            NextTurn::AwaitingApproval(t, a) => (*t, *a),
            other => panic!("{other:?}"),
        };
        let (t, a) = ask(&s);
        assert_eq!((t.status.as_str(), a.turn_id.as_deref()), ("awaiting_approval", Some("t1")));
        assert_eq!((a.title.as_str(), a.model.as_str()), ("do it", "gemini-4-neon-high"));
        assert_eq!(s.get_session("main").unwrap().status, "waiting_approval");
        // A restart changes nothing about that, and the next message does not overtake.
        drop(s);
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        assert!(is_idle(&s, "main"));
        assert_eq!(s.list_approvals(Some("proj-default"), true).unwrap(), std::slice::from_ref(&a));
        let decision = |a: &ApprovalRecord, approve| ApprovalDecision {
            approval_id: a.approval_id.clone(),
            approve,
            policy_version: a.policy_version,
            model: a.model.clone(),
            budget_usd: a.budget_usd,
        };
        // What the user saw has to be what is approved.
        let mut other = decision(&a, true);
        other.budget_usd = 1.0;
        assert!(s.decide_approval(&other).is_err());
        assert_eq!(s.decide_approval(&decision(&a, true)).unwrap().state, "approved");
        assert!(s.decide_approval(&decision(&a, false)).is_err(), "decided once");
        let l = launch(&s, "main");
        assert_eq!(l.turn.turn_id, "t1");
        assert!(s.bind_turn_graph("t1", "g1", "{}").unwrap());
        let used = s.use_approval("proj-default", "g1", &a.harness, &a.model, "at1", None).unwrap();
        assert_eq!((used.state.as_str(), used.attempt_id.as_deref()), ("used", Some("at1")));
        assert!(s.use_approval("proj-default", "g1", &a.harness, &a.model, "at2", None).is_err());

        // Round-8 #1: SQL approval consumption enforces exact `team_id` match!
        let ta = s
            .request_team_approval(
                &ApprovalRequest {
                    project_id: "proj-default",
                    graph_id: "g-team-sql",
                    title: "team sql check",
                    body: "prompt",
                    work_dir: &a.work_dir,
                    allowed_paths: &[".".into()],
                    harness: &a.harness,
                    model: &a.model,
                    effort: None,
                    budget_usd: 10.0,
                },
                "team-real",
                "exec-real",
            )
            .unwrap();
        s.decide_approval(&decision(&ta, true)).unwrap();
        assert!(
            s.use_approval(
                "proj-default",
                "g-team-sql",
                &a.harness,
                &a.model,
                "at-wrong-team",
                Some("team-other")
            )
            .is_err(),
            "mismatched team_id MUST NOT consume team approval"
        );
        assert!(
            s.use_approval("proj-default", "g-team-sql", &a.harness, &a.model, "at-no-team", None).is_err(),
            "non-team graph MUST NOT consume team approval"
        );
        let team_used = s
            .use_approval(
                "proj-default",
                "g-team-sql",
                &a.harness,
                &a.model,
                "at-right-team",
                Some("team-real"),
            )
            .unwrap();
        assert_eq!(team_used.state, "used");
        s.finish_turn("t1", "completed", true, "done").unwrap();

        // Refusing ends the message; the engine never starts.
        let (_, a) = ask(&s);
        s.decide_approval(&decision(&a, false)).unwrap();
        let t = s.find_turn("t2").unwrap().unwrap();
        assert_eq!(t.status, "cancelled");
        assert!(t.summary.contains("ERR_APPROVAL_REJECTED") && is_idle(&s, "main"));

        // A change of policy takes the question back, and approvals given but not used.
        queue(&s, "main", "t3", "again");
        let (_, a) = ask(&s);
        s.decide_approval(&decision(&a, true)).unwrap();
        let patch = UpdateProjectInput {
            sensitivity: Some(WorkspaceSensitivity::Standard),
            subscription_mode: Some(SubscriptionMode::StrictPerTask),
            ..Default::default()
        };
        s.update_project("proj-default", patch).unwrap();
        let (_, b) = ask(&s);
        assert!(b.approval_id != a.approval_id && b.policy_version > a.policy_version);
        let patch = UpdateProjectInput {
            subscription_mode: Some(SubscriptionMode::SmoothAttended),
            ..Default::default()
        };
        s.update_project("proj-default", patch).unwrap();
        assert!(s.decide_approval(&decision(&b, true)).is_err());
        // It was sent to be asked about. Now nobody would be asked, so it does not run by itself.
        assert!(is_idle(&s, "main"));
        let t = s.find_turn("t3").unwrap().unwrap();
        assert!(t.status == "cancelled" && t.summary.contains("ERR_POLICY_CHANGED"), "{t:?}");
        assert!(s.list_approvals(None, true).unwrap().is_empty());
        queue(&s, "main", "t4", "again, please");
        assert_eq!(launch(&s, "main").turn.turn_id, "t4");
    }

    #[test]
    fn questions_come_in_the_order_they_were_asked_and_say_everything() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = repo(&tmp.path().join("p"));
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        let long = format!("{}THE END", "x".repeat(300));
        for (graph, body) in [("g1", "t"), ("g2", long.as_str()), ("g3", "t")] {
            s.request_approval(&ApprovalRequest {
                project_id: "proj-default",
                graph_id: graph,
                title: "t",
                body,
                work_dir: "/work",
                allowed_paths: &["src".into(), "docs".into()],
                harness: "codex",
                model: "gpt-5.4",
                effort: None,
                budget_usd: 1.0,
            })
            .unwrap();
        }
        for pending_only in [true, false] {
            let all = s.list_approvals(None, pending_only).unwrap();
            let graphs: Vec<_> = all.iter().filter_map(|a| a.graph_id.as_deref()).collect();
            assert_eq!(graphs, ["g1", "g2", "g3"]);
            assert_eq!(all.iter().map(|a| a.abridged).collect::<Vec<_>>(), [false, true, false]);
            assert_eq!((all[1].body_chars, all[1].work_dir.as_str()), (307, "/work"));
            assert_eq!(all[1].allowed_paths, ["src", "docs"]);
            assert_eq!(s.approval_body(&all[1].approval_id).unwrap(), (all[1].clone(), long.clone()));
        }
    }

    #[test]
    fn sessions_of_an_archived_project_are_not_offered() {
        let tmp = tempfile::tempdir().unwrap();
        let (dir, other) = (repo(&tmp.path().join("p")), repo(&tmp.path().join("q")));
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        let p = s.add_project(new_project(&other)).unwrap();
        let of = |project: Option<&str>, all| s.list_sessions(project, all).unwrap().len();
        assert_eq!((of(None, false), of(Some(&p.project_id), false)), (2, 1));
        let archive = |archived| {
            let patch = UpdateProjectInput { archived: Some(archived), ..Default::default() };
            s.update_project(&p.project_id, patch).unwrap();
        };
        archive(true);
        assert_eq!((of(None, false), of(Some(&p.project_id), false), of(None, true)), (1, 0, 2));
        archive(false);
        assert_eq!(of(None, false), 2);
    }

    #[test]
    fn a_question_is_asked_again_when_its_directory_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = repo(&tmp.path().join("p"));
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        let strict = UpdateProjectInput {
            sensitivity: Some(WorkspaceSensitivity::HighSensitivity),
            ..Default::default()
        };
        s.update_project("proj-default", strict).unwrap();
        queue(&s, "main", "t1", "do it");
        let NextTurn::AwaitingApproval(_, a) = s.begin_next_turn("main").unwrap() else { panic!() };
        assert_eq!(a.work_dir, dir.display().to_string());
        let tree = tmp.path().join("tree");
        git(&dir, &["worktree", "add", "-q", "-b", "side", tree.to_str().unwrap()]);
        let moved = UpdateSessionInput {
            worktree_path: PatchField::Value(tree.display().to_string()),
            ..Default::default()
        };
        assert_eq!(s.update_session("main", moved).unwrap().status, "idle");
        let NextTurn::AwaitingApproval(t, b) = s.begin_next_turn("main").unwrap() else { panic!() };
        assert_eq!(
            (t.turn_id.as_str(), b.work_dir),
            ("t1", canonical_path(tree).unwrap().display().to_string())
        );
        assert_eq!(s.approval_body(&a.approval_id).unwrap().0.state, "invalidated");
    }

    #[test]
    fn a_database_of_the_version_before_is_brought_up_to_date() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = repo(&tmp.path().join("p"));
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        let body = json!({});
        let main = s.get_session("main").unwrap();
        s.record_runtime_switch(&switch(&main, "codex", Some(("hf-1", &body)))).unwrap();
        queue(&s, "main", "t1", "p");
        s.db()
            .execute_batch(
                "ALTER TABLE v2_projects DROP COLUMN policy_version;
                 ALTER TABLE v2_session_turns DROP COLUMN cancel_requested;
                 ALTER TABLE v2_handoff_packets DROP COLUMN runtime_version;
                 ALTER TABLE v2_handoff_packets DROP COLUMN work_dir;
                 ALTER TABLE v2_handoff_packets DROP COLUMN memory_revision;
                 DROP INDEX idx_v2_sessions_import;
                 ALTER TABLE v2_sessions DROP COLUMN import_idempotency_key;
                 ALTER TABLE v2_sessions DROP COLUMN import_revision;
                 DROP TABLE v2_imported_turns;
                 DROP TABLE v2_imported_blocks;
                 DROP TABLE v2_imported_history;
                 DROP TABLE v2_approvals;
                 DROP TABLE v2_model_list_owner;
                 UPDATE v2_session_turns SET harness = NULL, model = NULL, effort = NULL, runtime_version = NULL;
                 INSERT INTO v2_session_history VALUES ('main', 9, 9, 'with a hole');
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        drop(s);
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        assert_eq!(s.history("main").unwrap(), HistorySummary::default());
        let l = launch(&s, "main");
        assert_eq!((l.turn.harness.as_deref(), l.turn.runtime_version), (Some("codex"), Some(1)));
        assert_eq!(l.handoff.unwrap().handoff_id, "hf-1");
        assert_eq!(s.import_revision("main").unwrap(), 0);
        assert!(crate::handoff::imported_history(&s, "main").unwrap().latest.is_empty());
    }

    #[test]
    fn git_snapshot_reports_unborn_truncation_drift_and_errors_honestly() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Missing directory -> status_ok=false with explicit status_error (never clean!)
        let missing = inspect_git_snapshot(&tmp.path().join("does-not-exist"));
        assert!(!missing.status_ok);
        assert!(missing.status_error.is_some());

        // 2. Unborn repo (git init, zero commits) -> is_git_repo=true, unborn_head=true, status_ok=true
        let unborn_dir = tmp.path().join("unborn");
        fs::create_dir_all(&unborn_dir).unwrap();
        git(&unborn_dir, &["init", "-q", "-b", "main"]);
        let unborn = inspect_git_snapshot(&unborn_dir);
        assert!(unborn.is_git_repo);
        assert!(unborn.unborn_head);
        assert_eq!(unborn.head_sha, None);
        assert!(unborn.status_ok);
        assert!(unborn.status_digest.is_some());

        // 3. Committed repo: status_digest changes when staging/editing without moving HEAD
        let dir = repo(&tmp.path().join("tracked"));
        let base = inspect_git_snapshot(&dir);
        assert!(base.status_ok && !base.unborn_head && base.head_sha.is_some());
        fs::write(dir.join("README.md"), "edited-1\n").unwrap();
        let after_edit = inspect_git_snapshot(&dir);
        assert_eq!(after_edit.head_sha, base.head_sha);
        assert_ne!(after_edit.status_digest, base.status_digest);
        git(&dir, &["add", "README.md"]);
        let after_stage = inspect_git_snapshot(&dir);
        assert_eq!(after_stage.head_sha, base.head_sha);
        assert_ne!(after_stage.status_digest, after_edit.status_digest);

        // 4. >200 untracked files -> truncated=true with exact total_untracked_count=215
        for i in 0..215 {
            fs::write(dir.join(format!("u_{i:03}.txt")), "x").unwrap();
        }
        let many = inspect_git_snapshot(&dir);
        assert!(many.status_ok);
        assert!(many.truncated);
        assert_eq!(many.total_untracked_count, 215);
        assert_eq!(many.untracked_files.len(), 200);
        assert!(many.total_changed_count >= 215);

        // 5. Lightweight HEAD & summary queries skip full diff hashing
        assert_eq!(inspect_git_head(&dir), base.head_sha);
        let summary = inspect_git_summary(&dir);
        assert!(summary.is_git_repo && summary.status_ok && summary.status_digest.is_none());

        // 6. Byte-budget overflow on diff and status terminates child and returns truncated + error
        fs::write(dir.join("README.md"), "x".repeat(4096)).unwrap();
        let diff_over = inspect_git_snapshot_with_budget(
            &dir,
            GitInspectBudget {
                timeout: Duration::from_secs(5),
                status_max_bytes: 4 * 1024 * 1024,
                diff_max_bytes: 128,
            },
        );
        assert!(diff_over.truncated);
        assert!(!diff_over.status_ok);
        assert!(diff_over.status_digest.is_none());
        assert!(diff_over.status_error.as_deref().unwrap_or("").contains("byte limit"));

        let status_over = inspect_git_snapshot_with_budget(
            &dir,
            GitInspectBudget {
                timeout: Duration::from_secs(5),
                status_max_bytes: 64,
                diff_max_bytes: 1024 * 1024,
            },
        );
        assert!(status_over.truncated);
        assert!(!status_over.status_ok);
        assert!(status_over.status_error.as_deref().unwrap_or("").contains("byte limit"));

        // 7. Streaming timeout, process-group descendant cleanup (stdout & stderr), and byte-limit cleanup
        #[cfg(unix)]
        let wait_dead = |pid_file: &Path| {
            let raw = fs::read_to_string(pid_file).unwrap_or_default();
            let pid_num: i32 = raw.trim().parse().expect("descendant pid written");
            let pid = rustix::process::Pid::from_raw(pid_num).expect("valid pid");
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if rustix::process::test_kill_process(pid).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
            panic!("descendant pid {pid_num} was not killed by process-group cleanup");
        };

        // 7a. Descendant inherits and holds stdout pipe open -> times out & kills whole process group
        let pid_a = tmp.path().join("desc_stdout.pid");
        let script_a = format!("sleep 30 & echo $! > {}; wait", pid_a.display());
        let started = Instant::now();
        let timed_a =
            run_command_streamed("sh", &dir, &["-c", &script_a], Duration::from_millis(120), 1024, |_| {});
        assert!(matches!(timed_a, Err(GitStreamError::TimedOut(_))));
        assert!(started.elapsed() < Duration::from_secs(2));
        #[cfg(unix)]
        wait_dead(&pid_a);

        // 7b. Parent exits 0 immediately while ONLY a descendant still holds stderr open ->
        // deadline kills the surviving process group and returns TimedOut with zero orphans!
        let pid_b = tmp.path().join("desc_stderr.pid");
        let script_b = format!("sleep 30 >/dev/null & echo $! > {}; exit 0", pid_b.display());
        let started = Instant::now();
        let timed_b =
            run_command_streamed("sh", &dir, &["-c", &script_b], Duration::from_millis(120), 1024, |_| {});
        assert!(matches!(timed_b, Err(GitStreamError::TimedOut(_))));
        assert!(started.elapsed() < Duration::from_secs(2));
        #[cfg(unix)]
        wait_dead(&pid_b);

        // 7c. Output exceeds byte limit with a background descendant -> ByteLimit + kills whole group
        let pid_c = tmp.path().join("desc_limit.pid");
        let script_c =
            format!("sleep 30 & echo $! > {}; head -c 16384 /dev/zero | tr '\\0' a; wait", pid_c.display());
        let started = Instant::now();
        let lim_c = run_command_streamed("sh", &dir, &["-c", &script_c], Duration::from_secs(2), 128, |_| {});
        assert!(matches!(lim_c, Err(GitStreamError::ByteLimit { limit: 128 })));
        assert!(started.elapsed() < Duration::from_secs(2));
        #[cfg(unix)]
        wait_dead(&pid_c);

        // 8. Modified git submodule (gitlink change) is reported as a tracked change with total_changed_count=1
        // and total_untracked_count=0 so the frontend never mislabels it as clean or untracked-only.
        let sub_origin = repo(&tmp.path().join("sub-origin"));
        let parent = repo(&tmp.path().join("parent-with-sub"));
        git(
            &parent,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub_origin.to_str().unwrap(),
                "libs/sub",
            ],
        );
        git(&parent, &["commit", "-q", "-m", "add submodule"]);
        let clean_parent = inspect_git_snapshot(&parent);
        assert!(
            clean_parent.status_ok
                && clean_parent.total_changed_count == 0
                && clean_parent.total_untracked_count == 0
        );
        let sub_checkout = parent.join("libs/sub");
        fs::write(sub_checkout.join("README.md"), "submodule bump\n").unwrap();
        git(&sub_checkout, &["add", "README.md"]);
        git(&sub_checkout, &["commit", "-q", "-m", "bump sub"]);
        let dirty_sub = inspect_git_snapshot(&parent);
        assert!(dirty_sub.status_ok);
        assert_eq!(dirty_sub.total_changed_count, 1);
        assert_eq!(dirty_sub.total_untracked_count, 0);
        assert!(dirty_sub.status_short.iter().any(|l| l.contains("libs/sub")));
    }

    #[test]
    fn team_worktree_registration_forbids_ownership_overwrite_and_scoped_unregister() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = repo(&tmp.path().join("p"));
        let wt = tmp.path().join("wt-1");
        fs::create_dir_all(&wt).unwrap();
        let s = V2Store::open(tmp.path(), Some(&dir)).unwrap();
        s.register_team_worktree("proj-default", "team-1", "wrk-1", &wt).unwrap();
        // Idempotent re-register by same owner succeeds:
        s.register_team_worktree("proj-default", "team-1", "wrk-1", &wt).unwrap();
        assert!(s.verify_team_worktree_owner("proj-default", "team-1", "wrk-1", &wt).unwrap());
        // Different worker or team MUST be rejected instead of `INSERT OR REPLACE` overwriting (#13)!
        let conflict = s.register_team_worktree("proj-default", "team-1", "wrk-2", &wt).unwrap_err();
        assert!(conflict.message().contains("ERR_WORKTREE_OWNERSHIP_CONFLICT"), "{conflict}");
        // Scoped unregister by wrong owner MUST NOT delete the row!
        assert!(!s.unregister_team_worktree("proj-default", "team-1", "wrk-2", &wt).unwrap());
        assert!(s.verify_team_worktree_owner("proj-default", "team-1", "wrk-1", &wt).unwrap());
        // Scoped unregister by real owner deletes cleanly:
        assert!(s.unregister_team_worktree("proj-default", "team-1", "wrk-1", &wt).unwrap());
        assert!(!s.verify_team_worktree_owner("proj-default", "team-1", "wrk-1", &wt).unwrap());
    }
}
