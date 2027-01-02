//! The engine: one workspace's durable state, opened under an exclusive lock.

use crate::{
    adapter::{
        AdapterInfo, AdapterSet, AdapterSettings, AgentEngineKind, AttachmentRef, NormalizedUsageSummary,
        PersistedSessionRecord, PersistedSessionRegistry,
    },
    binding::{self, Binding},
    buddy::{self, Buddy, Persona, WORKER_PERSONA},
    codex::{AdapterCapabilities, CodexConfig, EngineSpec},
    config::{LayoutConfig, PluginManifest, ThemeConfig, ThemeLoadResult},
    error::{ErrorCode, M1Error, Result, fail},
    git_iso::{BranchState, MANAGED_PREFIX, MAX_DIFF_BYTES, RepoIdentity, SourceRepo},
    graph::{
        self, EffectivePolicy, GraphOwner, GraphStatus, NodeStatus, TaskGraph, TaskGraphPlan, TaskNode,
        TaskNodeSpec,
    },
    isolation::CommandOutput,
    memory::{self, AuditEvent, MemoryDeletion, MemoryEntry, MemoryProposal, MemoryScope, NewProposal},
    sandbox::{PROJECT_CONFIG_DIR, WorkspaceGuard, parse_patterns},
    scheduler::{AttemptControl, Coordinator},
    session::{self, AuthenticatedSession, MemoryCaller, Right, UserSession},
    store,
    terminal::{self, CommandLine},
    util::{clip, ensure_private_dir, lock_exclusive, now_wall_ms, random_hex, sha256_hex, validate_id},
    workdir::{self, WorkRoot, WorkdirKind},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::AtomicBool},
    time::Duration,
};

const SCHEMA_VERSION: i64 = 4;
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TITLE: usize = 600;
const MAX_PROMPT: usize = 64 * 1024;
/// Largest graph budget any persona or plan can ask for.
const MAX_GRAPH_BUDGET: u64 = 1_000_000;
const MAX_PROJECT_CONFIG: u64 = 64 * 1024;

const CONFIG_SCHEMA: &str = "
CREATE TABLE m1_buddy (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE m1_persona (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE m1_config (key TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
";

/// Repositories of projects besides the bound workspace, each as it was at first use.
const PROJECT_REPO_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS m1_project_repo (
  root TEXT PRIMARY KEY, repo TEXT NOT NULL, bound_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
";

fn project_repo(conn: &Connection, root: &str) -> Result<Option<RepoIdentity>> {
    let body: Option<String> = conn
        .query_row("SELECT repo FROM m1_project_repo WHERE root = ?1", [root], |r| r.get(0))
        .optional()?;
    Ok(body.map(|b| serde_json::from_str(&b)).transpose()?)
}

#[derive(Debug, Clone, Copy)]
pub struct RunLimits {
    pub engine_timeout: Duration,
    pub verify_timeout: Duration,
    /// Larger diffs are not served to the end and therefore cannot be approved.
    pub max_diff_bytes: u64,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            engine_timeout: Duration::from_secs(30 * 60),
            verify_timeout: Duration::from_secs(10 * 60),
            max_diff_bytes: MAX_DIFF_BYTES,
        }
    }
}

/// What one engine is bound to for its whole lifetime.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Private directory shared by all workspaces of this installation; holds the device ID.
    pub state_root: PathBuf,
    pub account_id: String,
    pub workspace_id: String,
    /// The replica database this workspace belongs to. Part of the storage key.
    pub replica_path: PathBuf,
    /// Project directory for the terminal and user tasks. `None` disables both.
    pub workspace_dir: Option<PathBuf>,
    /// The user confirmed that this workspace now means `workspace_dir`, although it was bound
    /// to another directory or repository before.
    pub rebind: bool,
    pub codex: CodexConfig,
    pub limits: RunLimits,
}

pub(crate) struct InFlightM1Op {
    graph_id: String,
    status: &'static str,
    detail: String,
}

#[derive(Default)]
struct DrainGate {
    draining: bool,
    next_seq: u64,
    in_flight: HashMap<u64, InFlightM1Op>,
}

/// RAII guard registering an in-flight M1 integration/merge operation atomically under the
/// same `drain_gate` lock checked by `draining_for_update` (P0-2).
pub(crate) struct InFlightM1Guard<'a> {
    engine: &'a M1Engine,
    seq: u64,
}

impl Drop for InFlightM1Guard<'_> {
    fn drop(&mut self) {
        self.engine.drain_gate.lock().unwrap_or_else(PoisonError::into_inner).in_flight.remove(&self.seq);
    }
}

pub type StageHook = Arc<dyn Fn(&str) + Send + Sync>;

pub struct M1Engine {
    config: EngineConfig,
    store_dir: PathBuf,
    device_id: String,
    /// Random name of this run of the engine.
    pub(crate) instance: String,
    conn: Mutex<Connection>,
    /// Opened once; every access to the project directory starts from this handle.
    workspace: Option<WorkspaceGuard>,
    binding: Mutex<Binding>,
    pub(crate) work: WorkRoot,
    pub(crate) adapters: AdapterSet,
    pub(crate) limits: RunLimits,
    /// Host-owned registry of trusted prior session records for authoritative `session/resume` checks.
    pub(crate) session_registry: PersistedSessionRegistry,
    /// Normalized & accumulated ACP usage summary keyed by `attempt_id` (P1 #6).
    pub(crate) attempt_usage: Mutex<HashMap<String, NormalizedUsageSummary>>,
    /// Honest ADR-002 §2.4 stop-line exit proof keyed by `attempt_id` (P0 #3).
    pub(crate) attempt_exit_proof: Mutex<HashMap<String, crate::process::ProcessExitProof>>,
    /// Attempts whose agent finished its turn, whatever became of the result afterwards.
    pub(crate) completed_turns: Mutex<HashSet<String>>,
    /// Graphs being accepted or coordinated.
    pub(crate) coordinators: Mutex<HashMap<String, Coordinator>>,
    pub(crate) controls: Mutex<HashMap<String, Arc<AttemptControl>>>,
    pub(crate) repo_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    pub(crate) repo_setup: Mutex<()>,
    pub(crate) shutting_down: AtomicBool,
    /// Single mutex serializing `draining_for_update` with in-flight M1 integration/merge RAII guards.
    drain_gate: Mutex<DrainGate>,
    /// Test-only deterministic pause hook inside `integrate_graph` stages (`compose`, `before_merge_intent`).
    integrate_stage_hook: Mutex<Option<StageHook>>,
    /// Held until the engine is dropped; the operating system releases it after a crash.
    _lock: File,
}

/// Active M1 graph/operation that blocks an in-app update installation until settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActiveUpdateBlocker {
    pub kind: &'static str,
    pub id: String,
    pub status: String,
    pub detail: String,
}

/// A task as entered by the user. Everything else is decided by the server.
#[derive(Debug, Clone, Default)]
pub struct NewTask {
    pub title: String,
    pub prompt: String,
    pub allowed_paths: Vec<String>,
    /// `None` uses the engine's own default model.
    pub model: Option<String>,
    /// Reasoning effort. `None` uses the engine's own default.
    pub effort: Option<String>,
    pub buddy_id: Option<String>,
    pub target_branch: Option<String>,
    pub verify_cmd: Option<String>,
    pub combo_test_cmd: Option<String>,
    /// Whose task this is, for a host with projects.
    pub owner: Option<GraphOwner>,
    /// Read-only files or images attached to this task.
    pub attachments: Vec<AttachmentRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginView {
    #[serde(flatten)]
    pub manifest: PluginManifest,
    pub trust: &'static str,
    pub authorized_projects: Vec<String>,
}

impl M1Engine {
    /// Locks the workspace, opens its store, then settles whatever a crash left behind.
    /// Agents other than Codex are configured by the environment.
    pub fn open(config: EngineConfig) -> Result<Self> {
        Self::open_with(config, AdapterSettings::from_env())
    }

    /// Like [`M1Engine::open`], with the other agents configured by the caller.
    pub fn open_with(config: EngineConfig, settings: AdapterSettings) -> Result<Self> {
        validate_id("workspace", &config.workspace_id)?;
        validate_id("account", &config.account_id)?;
        let root = ensure_private_dir(&config.state_root)?;
        let device_id = device_id(&root)?;
        let store_dir = ensure_private_dir(&root.join(storage_key(&config, &root)?))?;
        let lock =
            File::options().create(true).truncate(false).write(true).open(store_dir.join("engine.lock"))?;
        if !lock_exclusive(&lock)? {
            return fail(ErrorCode::StateLocked, "another daemon already serves this workspace");
        }
        let workspace = config
            .workspace_dir
            .as_ref()
            .map(|d| {
                WorkspaceGuard::read_only(d).map_err(|e| {
                    M1Error::new(
                        ErrorCode::WorkspaceNotConfigured,
                        format!("{}: {}", d.display(), e.message()),
                    )
                })
            })
            .transpose()?;

        let mut conn = open_database(&store_dir.join("m1.db"))?;
        let binding = binding::open(
            &mut conn,
            &config.account_id,
            &config.workspace_id,
            workspace.as_ref(),
            config.rebind,
        )?;
        let session_registry = PersistedSessionRegistry::new();
        for (sid, rec) in store::load_all_resume_sessions(&conn)? {
            if rec.ephemeral_home_path.is_dir() {
                session_registry.insert(sid, rec);
            } else {
                let _ = store::delete_resume_session(&conn, &sid);
            }
        }
        // P0 #3: Reload durably persisted unresolved `Indeterminate` stops BEFORE recovery runs
        // so restart recovery NEVER silently clears them or unblocks retry/reclaim!
        let mut initial_exit_proofs = HashMap::new();
        for (aid, rec) in store::load_all_pending_stops(&conn)? {
            initial_exit_proofs
                .insert(aid, crate::process::ProcessExitProof::Indeterminate { reason: rec.reason });
        }
        let engine = Self {
            work: WorkRoot::open(&store_dir)?,
            adapters: AdapterSet::new(config.codex.clone(), settings),
            limits: config.limits,
            session_registry,
            attempt_usage: Mutex::default(),
            attempt_exit_proof: Mutex::new(initial_exit_proofs),
            completed_turns: Mutex::default(),
            config,
            workspace,
            binding: Mutex::new(binding),
            store_dir,
            device_id,
            instance: random_hex(&conn)?,
            conn: Mutex::new(conn),
            coordinators: Mutex::default(),
            controls: Mutex::default(),
            repo_locks: Mutex::default(),
            repo_setup: Mutex::default(),
            shutting_down: AtomicBool::new(false),
            drain_gate: Mutex::default(),
            integrate_stage_hook: Mutex::default(),
            _lock: lock,
        };
        engine.seed_defaults()?;
        engine.recover_attempts()?;
        engine.recover_merges()?;
        WorkRoot::schedule_orphans(&engine.db())?;
        engine.clean_up(true)?;
        memory::retry_scrub(&engine.db())?;
        Ok(engine)
    }

    pub(crate) fn db(&self) -> MutexGuard<'_, Connection> {
        // A panic cannot leave a half-applied change: every write is a transaction.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn engine_config(&self) -> &EngineConfig {
        &self.config
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Host-owned registry of trusted persisted sessions checked before any `session/resume`.
    pub fn session_registry(&self) -> &PersistedSessionRegistry {
        &self.session_registry
    }

    /// Durably persists a trusted prior session resume record into SQLite (`m1_resume_sessions`)
    /// and the in-memory registry ONLY if `record.ephemeral_home_path` currently exists on disk.
    pub fn persist_resumable_session(&self, session_id: &str, record: PersistedSessionRecord) -> Result<()> {
        if session_id.trim().is_empty() || record.boundary_key.session_id != session_id {
            return fail(
                ErrorCode::InvalidArgument,
                "session_id must be non-empty and match boundary_key.session_id",
            );
        }
        if !record.ephemeral_home_path.is_dir() {
            return fail(
                ErrorCode::PolicyDenied,
                "cannot persist resumable session whose $HOME directory does not exist on disk",
            );
        }
        store::put_resume_session(&self.db(), session_id, &record)?;
        self.session_registry.insert(session_id.to_owned(), record);
        Ok(())
    }

    /// Removes a prior session record from BOTH durable SQLite storage and the in-memory registry.
    pub fn delete_resumable_session(&self, session_id: &str) -> Result<()> {
        store::delete_resume_session(&self.db(), session_id)?;
        self.session_registry.remove(session_id);
        Ok(())
    }

    /// Returns the normalized & accumulated ACP usage summary recorded for a specific
    /// `attempt_id` (P1 #6).
    pub fn attempt_usage(&self, attempt_id: &str) -> Option<NormalizedUsageSummary> {
        self.attempt_usage.lock().unwrap_or_else(PoisonError::into_inner).get(attempt_id).cloned()
    }

    /// Returns the honest ADR-002 §2.4 stop-line exit proof recorded for a specific `attempt_id`.
    pub fn attempt_exit_proof(&self, attempt_id: &str) -> Option<crate::process::ProcessExitProof> {
        self.attempt_exit_proof.lock().unwrap_or_else(PoisonError::into_inner).get(attempt_id).cloned()
    }

    /// Whether the agent of this attempt took its whole prompt and finished its turn. Known for
    /// attempts of this run of the engine; a later failing check does not change it.
    pub fn attempt_turn_completed(&self, attempt_id: &str) -> bool {
        self.completed_turns.lock().unwrap_or_else(PoisonError::into_inner).contains(attempt_id)
    }

    /// Explicit operator resolution for an unresolved `m1_pending_stop` record after verifying
    /// isolation and confirming zero live processes for `attempt_id` (P0 #3).
    pub fn resolve_pending_stop_isolated(&self, attempt_id: &str) -> Result<()> {
        self.stop_leftover(attempt_id)?;
        store::delete_pending_stop(&self.db(), attempt_id)?;
        self.attempt_exit_proof
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(attempt_id.to_owned(), crate::process::ProcessExitProof::Stopped);
        Ok(())
    }

    /// Returns the most recent normalized & accumulated ACP usage summary recorded for
    /// `(graph_id, node_id)` by resolving the node's current `attempt_id`.
    pub fn last_node_usage(&self, graph_id: &str, node_id: &str) -> Option<NormalizedUsageSummary> {
        let g = self.get_graph(graph_id).ok()?;
        let aid = g.node(node_id).ok()?.attempt_id.as_deref()?;
        self.attempt_usage(aid)
    }

    /// Returns the most recent honest ADR-002 §2.4 stop-line exit proof recorded for
    /// `(graph_id, node_id)` by resolving the node's current `attempt_id`.
    pub fn last_node_exit_proof(
        &self,
        graph_id: &str,
        node_id: &str,
    ) -> Option<crate::process::ProcessExitProof> {
        let g = self.get_graph(graph_id).ok()?;
        let aid = g.node(node_id).ok()?.attempt_id.as_deref()?;
        self.attempt_exit_proof(aid)
    }

    pub(crate) fn reclaim(&self, workdir: &str) -> Result<()> {
        self.work.reclaim(|| self.db(), workdir)
    }

    /// Removes directories whose stored job is due. A failed removal is recorded and tried
    /// again later; only a failing database is an error.
    pub(crate) fn clean_up(&self, retry_all: bool) -> Result<()> {
        let due = WorkRoot::due(&self.db(), now_wall_ms(), retry_all)?;
        due.iter().try_for_each(|id| self.reclaim(id))
    }

    /// Periodic work: physical erasure a reader blocked and directories waiting for removal.
    pub fn maintain(&self) -> Result<()> {
        self.retry_pending_scrub()?;
        self.clean_up(false)
    }

    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub fn local_device_id(&self) -> &str {
        &self.device_id
    }

    pub fn account_id(&self) -> &str {
        &self.config.account_id
    }

    pub fn workspace_id(&self) -> &str {
        &self.config.workspace_id
    }

    pub fn replica_path(&self) -> &Path {
        &self.config.replica_path
    }

    pub fn workspace_dir(&self) -> Option<&Path> {
        self.workspace.as_ref().map(WorkspaceGuard::root)
    }

    pub fn set_draining_for_update(&self, draining: bool) {
        self.drain_gate.lock().unwrap_or_else(PoisonError::into_inner).draining = draining;
    }

    pub fn is_draining_for_update(&self) -> bool {
        self.drain_gate.lock().unwrap_or_else(PoisonError::into_inner).draining
    }

    /// Atomically checks `!draining_for_update` and registers an in-flight M1 integration/merge
    /// operation under the SAME `drain_gate` mutex (P0-2). Dropped automatically when the
    /// operation exits (success, error, or unwind).
    pub(crate) fn begin_in_flight_integration(
        &self,
        graph_id: &str,
        approve: bool,
    ) -> Result<InFlightM1Guard<'_>> {
        let mut gate = self.drain_gate.lock().unwrap_or_else(PoisonError::into_inner);
        if gate.draining {
            return fail(
                ErrorCode::InvalidArgument,
                "ERR_DAEMON_DRAINING_FOR_UPDATE: daemon is paused for pending update installation",
            );
        }
        gate.next_seq = gate.next_seq.wrapping_add(1);
        let seq = gate.next_seq;
        gate.in_flight.insert(
            seq,
            InFlightM1Op {
                graph_id: graph_id.to_owned(),
                status: if approve { "merging" } else { "verifying" },
                detail: format!("{graph_id} ({})", if approve { "merging" } else { "verifying" }),
            },
        );
        Ok(InFlightM1Guard { engine: self, seq })
    }

    /// Test-only hook invoked at `compose` and `before_merge_intent` inside `integrate_graph`.
    pub fn set_integrate_stage_hook_for_test(&self, hook: Option<StageHook>) {
        *self.integrate_stage_hook.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    pub(crate) fn fire_integrate_stage_hook(&self, stage: &str) {
        let hook = self.integrate_stage_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(h) = hook {
            h(stage);
        }
    }

    /// Waits for any in-flight DB/coordinator/drain-gate critical section that started before
    /// `draining_for_update` was set to finish before preflight/shutdown re-scans active work.
    ///
    /// Lock-order invariant: `drain_gate` is strictly a leaf lock (callers holding `db()` may
    /// call `check_not_draining()` -> `drain_gate`). Therefore each mutex is acquired and
    /// released in its own disjoint scope — NEVER hold `drain_gate` while waiting on
    /// `coordinators` or `db()`, eliminating any ABBA deadlock.
    pub fn sync_draining_critical_section(&self) {
        {
            let _gate = self.drain_gate.lock().unwrap_or_else(PoisonError::into_inner);
        }
        {
            let _coord = self.coordinators.lock().unwrap_or_else(PoisonError::into_inner);
        }
        {
            let _db = self.db();
        }
    }

    /// Test-only helper: holds the `m1.db` mutex while invoking `on_locked` (so callers can
    /// deterministically reproduce concurrent `db()` + `check_not_draining()` vs
    /// `daemon.update.preflight` / `sync_draining_critical_section` interleavings).
    pub fn with_db_lock_for_test<F, R>(&self, on_locked: F) -> R
    where
        F: FnOnce(&M1Engine) -> R,
    {
        let _guard = self.db();
        on_locked(self)
    }

    /// Test-only helper exposing `check_not_draining()` for concurrent lock-order tests.
    pub fn check_not_draining_for_test(&self) -> Result<()> {
        self.check_not_draining()
    }

    pub(crate) fn check_not_draining(&self) -> Result<()> {
        if self.is_draining_for_update() {
            return fail(
                ErrorCode::InvalidArgument,
                "ERR_DAEMON_DRAINING_FOR_UPDATE: daemon is paused for pending update installation",
            );
        }
        Ok(())
    }

    /// Scans ALL task graphs in SQLite (never truncated by overview/list pagination) plus
    /// live coordinator, merge-ledger, and in-flight RAII integration/merge state to report
    /// every active M1 operation (`running`, `verifying`, `merging`) that must settle before
    /// an in-app update restarts the daemon.
    pub fn active_update_blockers(&self) -> Result<Vec<ActiveUpdateBlocker>> {
        let in_flight_ops: HashMap<String, (&'static str, String)> = {
            let gate = self.drain_gate.lock().unwrap_or_else(PoisonError::into_inner);
            let mut map: HashMap<String, (&'static str, String)> = HashMap::new();
            for op in gate.in_flight.values() {
                map.entry(op.graph_id.clone())
                    .and_modify(|(st, det)| {
                        if op.status == "merging" {
                            *st = "merging";
                            *det = op.detail.clone();
                        }
                    })
                    .or_insert_with(|| (op.status, op.detail.clone()));
            }
            map
        };
        let active_coords: HashSet<String> =
            self.coordinators.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect();
        let conn = self.db();
        let mut pending_merge_stmt =
            conn.prepare("SELECT DISTINCT graph_id FROM m1_merge_ledger WHERE status = 'pending'")?;
        let pending_merges: HashSet<String> = pending_merge_stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut all_ids_stmt =
            conn.prepare("SELECT id FROM m1_graph ORDER BY created_at_ms DESC, id DESC")?;
        let all_ids: Vec<String> =
            all_ids_stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<std::result::Result<_, _>>()?;

        let mut blockers = Vec::new();
        let mut seen = HashSet::new();
        for id in all_ids {
            let g = store::load(&conn, &id)?;
            let in_flight = in_flight_ops.get(&g.id);
            let is_merging = g.status == GraphStatus::Merging
                || pending_merges.contains(&g.id)
                || in_flight.is_some_and(|(st, _)| *st == "merging");
            let is_verifying = g
                .integration
                .as_ref()
                .is_some_and(|r| r.running_in.as_deref() == Some(self.instance.as_str()))
                || in_flight.is_some_and(|(st, _)| *st == "verifying");
            let has_active_node =
                g.nodes.iter().any(|n| matches!(n.status, NodeStatus::Running | NodeStatus::Queued));
            let is_running =
                g.status == GraphStatus::Running || active_coords.contains(&g.id) || has_active_node;
            let status = if is_merging {
                "merging"
            } else if is_verifying {
                "verifying"
            } else if is_running {
                "running"
            } else {
                continue;
            };
            let detail = if g.title.trim().is_empty() { g.id.clone() } else { g.title.clone() };
            seen.insert(g.id.clone());
            blockers.push(ActiveUpdateBlocker {
                kind: "m1_graph",
                id: g.id,
                status: status.to_owned(),
                detail,
            });
        }
        // Include any in-flight RAII entry whose graph row was not yet seen above.
        for (gid, (st, detail)) in in_flight_ops {
            if seen.insert(gid.clone()) {
                blockers.push(ActiveUpdateBlocker {
                    kind: "m1_graph",
                    id: gid,
                    status: st.to_owned(),
                    detail,
                });
            }
        }
        Ok(blockers)
    }

    fn binding(&self) -> MutexGuard<'_, Binding> {
        self.binding.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The repository this workspace is bound to, if its directory is one.
    pub fn repo_identity(&self) -> Option<String> {
        self.binding().repo.as_ref().map(RepoIdentity::id)
    }

    /// Like [`M1Engine::repo_identity`], but first records a repository created meanwhile.
    fn current_repo(&self, workspace: &WorkspaceGuard) -> Result<Option<RepoIdentity>> {
        workspace.verify_root()?;
        let mut binding = self.binding();
        binding.complete(&self.db(), workspace)?;
        Ok(binding.repo.clone())
    }

    /// The repository everything in this workspace has to run on.
    fn bound_repo(&self, workspace: &WorkspaceGuard) -> Result<RepoIdentity> {
        self.current_repo(workspace)?
            .ok_or_else(|| M1Error::new(ErrorCode::Git, "the workspace directory is not a Git repository"))
    }

    pub(crate) fn binding_id(&self) -> i64 {
        self.binding().id
    }

    pub(crate) fn is_bound(&self, g: &TaskGraph) -> bool {
        g.binding_id == self.binding_id()
    }

    /// Opens a graph's repository, provided the graph belongs to the workspace as it is bound
    /// now and the repository is still the one it was created on. Claiming, testing, approving
    /// and publishing all start here.
    pub(crate) fn source(&self, g: &TaskGraph) -> Result<SourceRepo> {
        binding::require(&self.db(), g)?;
        let path = Path::new(&g.repo_path);
        match self.workspace.as_ref().filter(|w| w.root() == path) {
            Some(w) => w.verify_root()?,
            None if project_repo(&self.db(), &g.repo_path)?.is_some() => {
                WorkspaceGuard::read_only(path)?;
            }
            None => self.require_demo_repo(&g.id, path)?,
        }
        SourceRepo::open_bound(path, &g.repo)
    }

    /// Outside the workspace, only the demo repository registered for this very graph is used.
    fn require_demo_repo(&self, graph_id: &str, path: &Path) -> Result<()> {
        if self
            .work
            .registered(&self.db(), WorkdirKind::DemoRepo, graph_id)?
            .is_some_and(|dir| dir.path == path)
        {
            return Ok(());
        }
        fail(
            ErrorCode::WorkspaceBindingMismatch,
            format!("{} is not the repository this workspace is bound to", path.display()),
        )
    }

    /// The configured project directory. There is no fallback to the daemon's own directory.
    fn require_workspace(&self) -> Result<&WorkspaceGuard> {
        self.workspace.as_ref().ok_or_else(|| {
            M1Error::new(
                ErrorCode::WorkspaceNotConfigured,
                "this daemon was started without a workspace directory",
            )
        })
    }

    pub fn codex_capabilities(&self) -> AdapterCapabilities {
        self.adapters.codex.capabilities()
    }

    /// All agents this engine can hand a node to, available or not.
    pub fn adapters(&self) -> Vec<AdapterInfo> {
        self.adapters.infos()
    }

    fn seed_defaults(&self) -> Result<()> {
        let mut conn = self.db();
        let tx = conn.transaction()?;
        let seeded: bool = tx.query_row("SELECT EXISTS (SELECT 1 FROM m1_persona)", [], |r| r.get(0))?;
        if !seeded {
            for p in buddy::default_personas() {
                tx.execute(
                    "INSERT INTO m1_persona VALUES (?1, ?2)",
                    params![p.id, serde_json::to_string(&p)?],
                )?;
            }
            for b in buddy::default_buddies(&self.device_id) {
                tx.execute(
                    "INSERT INTO m1_buddy VALUES (?1, ?2)",
                    params![b.id, serde_json::to_string(&b)?],
                )?;
                session::seed_grant(&tx, Right::DeviceHoldsBuddy, &self.device_id, &b.id)?;
                session::seed_grant(&tx, Right::BuddyReadsProject, &b.id, &self.config.workspace_id)?;
            }
            for p in PluginManifest::builtins() {
                session::seed_grant(&tx, Right::PluginShowsProject, &p.id, &self.config.workspace_id)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    // --------------------------------------------------------- buddies and policy

    fn stored<T: serde::de::DeserializeOwned>(&self, table: &str) -> Result<Vec<T>> {
        let conn = self.db();
        let mut st = conn.prepare(&format!("SELECT body FROM {table} ORDER BY id"))?;
        let bodies =
            st.query_map([], |r| r.get::<_, String>(0))?.collect::<std::result::Result<Vec<_>, _>>()?;
        bodies.iter().map(|b| Ok(serde_json::from_str(b)?)).collect()
    }

    pub fn list_buddies(&self) -> Result<Vec<Buddy>> {
        self.stored("m1_buddy")
    }

    pub fn list_personas(&self) -> Result<Vec<Persona>> {
        self.stored("m1_persona")
    }

    pub(crate) fn persona(&self, id: &str) -> Result<Persona> {
        self.list_personas()?
            .into_iter()
            .find(|p| p.id == id)
            .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("persona {id:?}")))
    }

    pub fn grant(&self, by: &UserSession, right: Right, subject: &str, object: &str) -> Result<()> {
        let mut conn = self.db();
        let tx = conn.transaction()?;
        session::grant(&tx, by, right, subject, object)?;
        memory::audit(&tx, "user", "policy_grant", &format!("{subject}->{object}"), true, "granted")?;
        Ok(tx.commit()?)
    }

    pub fn revoke(&self, by: &UserSession, right: Right, subject: &str, object: &str) -> Result<bool> {
        let mut conn = self.db();
        let tx = conn.transaction()?;
        let removed = session::revoke(&tx, by, right, subject, object)?;
        memory::audit(&tx, "user", "policy_revoke", &format!("{subject}->{object}"), true, "revoked")?;
        tx.commit()?;
        Ok(removed)
    }

    pub fn has_right(&self, right: Right, subject: &str, object: &str) -> Result<bool> {
        session::has_right(&self.db(), right, subject, object)
    }

    // -------------------------------------------------------------------- memory

    fn caller(&self, session: &AuthenticatedSession) -> MemoryCaller {
        MemoryCaller::new(session, &self.device_id)
    }

    pub fn propose_memory(&self, session: &AuthenticatedSession, new: NewProposal) -> Result<MemoryProposal> {
        let mut conn = self.db();
        memory::retry_scrub(&conn)?;
        memory::propose(&mut conn, &self.caller(session), new)
    }

    pub fn approve_proposal(
        &self,
        session: &AuthenticatedSession,
        proposal_id: &str,
        expected_version: u64,
        expected_digest: &str,
        memory_id: Option<&str>,
    ) -> Result<(MemoryEntry, MemoryProposal)> {
        let mut conn = self.db();
        let memory_id = match memory_id {
            Some(id) => id.to_owned(),
            None => format!("mem-{}", random_hex(&conn)?),
        };
        memory::approve(
            &mut conn,
            &self.caller(session),
            proposal_id,
            expected_version,
            expected_digest,
            &memory_id,
        )
    }

    pub fn reject_proposal(
        &self,
        session: &AuthenticatedSession,
        id: &str,
        expected_version: u64,
    ) -> Result<MemoryProposal> {
        memory::reject(&mut self.db(), &self.caller(session), id, expected_version)
    }

    pub fn get_proposal(&self, session: &AuthenticatedSession, id: &str) -> Result<MemoryProposal> {
        memory::get_proposal(&self.db(), &self.caller(session), id)
    }

    pub fn get_memory(&self, session: &AuthenticatedSession, id: &str) -> Result<MemoryEntry> {
        memory::get(&self.db(), &self.caller(session), id)
    }

    pub fn query_memory(
        &self,
        session: &AuthenticatedSession,
        scope: &MemoryScope,
        model: Option<&str>,
        keyword: Option<&str>,
    ) -> Result<Vec<MemoryEntry>> {
        let conn = self.db();
        memory::retry_scrub(&conn)?;
        memory::query(&conn, &self.caller(session), scope, model, keyword)
    }

    /// Changes whenever memories, proposals or grants do. Read it before the data; see
    /// [`memory::revision`].
    pub fn memory_revision(&self) -> Result<u64> {
        memory::revision(&self.db())
    }

    pub fn list_memories(&self, session: &AuthenticatedSession, limit: usize) -> Result<Vec<MemoryEntry>> {
        let conn = self.db();
        memory::retry_scrub(&conn)?;
        memory::list_for_user(&conn, &self.caller(session), limit)
    }

    /// Live memories, newest first. `before` is the last entry of the previous page.
    pub(crate) fn page_memories(
        &self,
        session: &AuthenticatedSession,
        before: Option<&(u64, String)>,
        limit: usize,
        scope: Option<&MemoryScope>,
    ) -> Result<Vec<MemoryEntry>> {
        let conn = self.db();
        memory::retry_scrub(&conn)?;
        memory::page(&conn, &self.caller(session), before, limit, scope)
    }

    pub fn pending_proposal_count(&self, session: &AuthenticatedSession) -> Result<u64> {
        session.require_user()?;
        memory::pending_proposals(&self.db(), &self.caller(session))
    }

    pub fn list_proposals(
        &self,
        session: &AuthenticatedSession,
        limit: usize,
    ) -> Result<Vec<MemoryProposal>> {
        memory::list_proposals(&self.db(), &self.caller(session), limit)
    }

    pub fn delete_memory(&self, session: &AuthenticatedSession, id: &str) -> Result<MemoryDeletion> {
        memory::delete(&mut self.db(), &self.caller(session), id)
    }

    /// Finishes physical erasure that a reader blocked. Returns the generation still waiting.
    pub fn retry_pending_scrub(&self) -> Result<Option<u64>> {
        memory::retry_scrub(&self.db())
    }

    pub fn audit_log(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        memory::audit_log(&self.db(), limit)
    }

    // ------------------------------------------------------- theme, layout, plugins

    fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .db()
            .query_row("SELECT body FROM m1_config WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    fn save_setting(&self, key: &str, body: &str) -> Result<()> {
        self.db().execute(
            "INSERT INTO m1_config VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET body = excluded.body",
            params![key, body],
        )?;
        Ok(())
    }

    pub fn get_theme(&self) -> Result<ThemeConfig> {
        Ok(self
            .setting("theme")?
            .map_or_else(ThemeConfig::default_dark, |s| ThemeConfig::load_with_fallback(&s).theme))
    }

    pub fn set_theme_json(&self, json_str: &str) -> Result<ThemeLoadResult> {
        let res = ThemeConfig::load_with_fallback(json_str);
        self.save_setting("theme", &serde_json::to_string(&res.theme)?)?;
        Ok(res)
    }

    pub fn get_layout(&self) -> Result<LayoutConfig> {
        Ok(self
            .setting("layout")?
            .map_or_else(LayoutConfig::buddy_chat, |s| LayoutConfig::load_or_safe_mode(&s).0))
    }

    /// Refuses an invalid layout and keeps the saved one; only loading falls back.
    pub fn set_layout(&self, layout: &LayoutConfig) -> Result<LayoutConfig> {
        layout.validate()?;
        self.save_setting("layout", &serde_json::to_string(layout)?)?;
        Ok(layout.clone())
    }

    pub fn list_plugins(&self) -> Result<Vec<PluginView>> {
        let conn = self.db();
        PluginManifest::builtins()
            .into_iter()
            .map(|manifest| {
                manifest.validate()?;
                let authorized_projects = session::objects(&conn, Right::PluginShowsProject, &manifest.id)?;
                Ok(PluginView { manifest, trust: "builtin", authorized_projects })
            })
            .collect()
    }

    pub fn install_plugin(&self, manifest: &PluginManifest) -> Result<()> {
        let checked = manifest.check_install();
        let reason = checked.as_ref().map_or_else(|e| e.code().as_str(), |()| "builtin");
        memory::audit(&self.db(), "user", "plugin_install", &manifest.id, checked.is_ok(), reason)?;
        checked
    }

    // -------------------------------------------------------------------- graphs

    pub fn get_graph(&self, graph_id: &str) -> Result<TaskGraph> {
        store::load(&self.db(), graph_id)
    }

    pub fn recent_graphs(&self, limit: usize) -> Result<Vec<TaskGraph>> {
        let conn = self.db();
        store::recent_ids(&conn, limit)?.iter().map(|id| store::load(&conn, id)).collect()
    }

    /// Graphs by creation, newest first. `before` is the last one of the previous page.
    pub(crate) fn page_graphs(
        &self,
        before: Option<&(u64, String)>,
        limit: usize,
        pending_only: bool,
    ) -> Result<Vec<TaskGraph>> {
        let conn = self.db();
        store::page_ids(&conn, before, limit, pending_only)?.iter().map(|id| store::load(&conn, id)).collect()
    }

    /// How many graphs wait for a decision of the user.
    pub fn pending_graph_count(&self) -> Result<u64> {
        store::attention_count(&self.db())
    }

    /// Log of the latest attempt of a node; empty until that attempt has ended.
    pub fn node_log(&self, graph_id: &str, node_id: &str) -> Result<String> {
        let conn = self.db();
        let g = store::load(&conn, graph_id)?;
        let Some(attempt) = &g.node(node_id)?.attempt_id else { return Ok(String::new()) };
        Ok(store::artifact(&conn, graph_id, attempt)?.map_or(String::new(), |a| a.log))
    }

    /// Exports a completed node's candidate commit as a raw byte-lossless Git bundle at `dest`.
    /// Returns `Ok(None)` when the node produced no file changes; otherwise returns
    /// `Ok(Some((baseline_commit, candidate_commit, tree_sha)))`.
    pub fn export_node_bundle(
        &self,
        graph_id: &str,
        node_id: &str,
        dest: &Path,
    ) -> Result<Option<(String, String, String)>> {
        let g = self.get_graph(graph_id)?;
        let node = g.node(node_id)?;
        let (Some(baseline), Some(candidate)) = (&node.baseline_commit, &node.candidate_commit) else {
            return Ok(None);
        };
        let repo = self.graph_repo(&g)?;
        let tree_sha = repo.tree_of(candidate)?;
        repo.write_bundle(baseline, candidate, dest)?;
        Ok(Some((baseline.clone(), candidate.clone(), tree_sha)))
    }

    /// Reads the project's `.wovra/verify.json` `combo_test_cmd` using the same fail-closed
    /// configuration check as M1 task graphs.
    pub fn project_combo_test_cmd(&self, project_dir: &Path) -> Result<Option<String>> {
        let guard = WorkspaceGuard::read_only(project_dir)?;
        Ok(project_checks(&guard)?.combo_test_cmd)
    }

    /// Executes a candidate combo test command inside `wovra-m1`'s deny-by-default sandbox
    /// (`Isolated`), returning the captured exit code, stdout, and stderr.
    pub fn run_isolated_combo_test(&self, work_dir: &Path, command: &str) -> Result<CommandOutput> {
        let dir = self.work.create(&self.db(), WorkdirKind::Integration, "team-combo")?;
        let running = self.enlist(&dir.id);
        let result = (|| {
            let scratch = dir.path.join("scratch");
            let denied = dir.path.join("denied");
            crate::util::create_private_dir(&scratch)?;
            crate::util::create_private_dir(&denied)?;
            let isolated = crate::isolation::Isolated {
                work: work_dir,
                scratch: &scratch,
                denied: &denied,
                tag: &dir.id,
                limits: crate::supervisor::Limits::new(
                    self.limits.verify_timeout,
                    crate::codex::MAX_LOG_BYTES,
                    crate::codex::MAX_LOG_BYTES,
                ),
                cancel: running.cancel(),
            };
            isolated.run(command, &mut |child| self.register(&dir.id, child, None))
        })();
        self.confirm_ended(&dir.id)?;
        if !matches!(&result, Err(e) if e.code() == ErrorCode::ProcessUnconfirmed) {
            self.reclaim(&dir.id)?;
        }
        result
    }

    /// `(status, candidate)` of each merge operation of a graph, oldest first.
    pub fn merge_history(&self, graph_id: &str) -> Result<Vec<(String, String)>> {
        store::merge_history(&self.db(), graph_id)
    }

    /// Validates a plan, freezes its base and target, and stores it with reserved budget.
    ///
    /// A target branch that exists supplies the base, but the result is always published on
    /// the graph's own new branch.
    ///
    /// `repo_path` must be the repository the workspace is bound to.
    pub fn create_graph(&self, plan: TaskGraphPlan) -> Result<TaskGraph> {
        self.check_not_draining()?;
        let workspace = self.require_workspace()?;
        workspace.verify_root()?;
        if fs::canonicalize(&plan.repo_path).ok().as_deref() != Some(workspace.root()) {
            return fail(
                ErrorCode::WorkspaceBindingMismatch,
                format!("{:?} is not the directory this workspace is bound to", clip(&plan.repo_path, 200)),
            );
        }
        let source = SourceRepo::open_bound(workspace.root(), &self.bound_repo(workspace)?)?;
        self.store_graph(plan, source, &[], None)
    }

    /// The only way to a graph outside the workspace and the user's registered projects: a
    /// repository this engine made itself.
    pub(crate) fn create_demo_task(&self, plan: TaskGraphPlan) -> Result<TaskGraph> {
        let path = PathBuf::from(&plan.repo_path);
        self.require_demo_repo(&plan.id, &path)?;
        self.store_graph(plan, SourceRepo::identify(&path)?, &[], None)
    }

    /// `chosen_models` are models the user picked for this very graph. The persona's list does
    /// not have to repeat them; a plan can never name them itself.
    fn store_graph(
        &self,
        plan: TaskGraphPlan,
        source: SourceRepo,
        chosen_models: &[String],
        owner: Option<GraphOwner>,
    ) -> Result<TaskGraph> {
        let checked = graph::validate_plan(&plan)?;
        if plan.budget_total > MAX_GRAPH_BUDGET {
            return fail(
                ErrorCode::BudgetExceeded,
                format!("a graph may hold at most {MAX_GRAPH_BUDGET} units"),
            );
        }
        let buddy = self
            .list_buddies()?
            .into_iter()
            .find(|b| b.id == plan.buddy_id)
            .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("buddy {:?}", plan.buddy_id)))?;
        let lead = self.persona(&buddy.persona_id)?;
        for tool in ["plan_dag", "spawn_worker"] {
            require_tool(&lead, tool)?;
        }
        if plan.budget_total > lead.max_budget_units {
            return fail(
                ErrorCode::PolicyDenied,
                format!("{} may plan at most {} units", lead.id, lead.max_budget_units),
            );
        }
        let worker = self.persona(WORKER_PERSONA)?;

        let own_branch = format!("{MANAGED_PREFIX}{}", plan.id);
        if source.branch(&own_branch)? != BranchState::Missing {
            return fail(ErrorCode::TargetBranchInvalid, format!("branch {own_branch:?} already exists"));
        }
        let target_branch = plan.target_branch.unwrap_or_else(|| own_branch.clone());
        source.validate_branch(&target_branch)?;
        let base_commit = match source.branch(&target_branch)? {
            BranchState::At(sha) => sha,
            BranchState::Missing if target_branch == own_branch => source.head()?,
            BranchState::Missing => {
                return fail(
                    ErrorCode::TargetBranchInvalid,
                    format!("branch {target_branch:?} does not exist"),
                );
            }
        };

        let nodes = plan
            .nodes
            .into_iter()
            .map(|n| {
                let policy = effective_policy(&worker, &n, chosen_models)?;
                Ok(TaskNode {
                    depth: checked.depths[&n.id],
                    id: n.id,
                    title: n.title,
                    goal: n.goal,
                    non_goals: n.non_goals,
                    deps: n.deps,
                    allowed_paths: parse_patterns(&n.allowed_paths)?.iter().map(|p| p.display()).collect(),
                    allowed_read_paths: n.allowed_read_paths.unwrap_or_else(|| vec![".".into()]),
                    verify_cmd: n.verify_cmd.filter(|c| !c.trim().is_empty()),
                    budget_units: n.budget_units,
                    engine: n.engine,
                    policy,
                    status: NodeStatus::Pending,
                    run_count: 0,
                    attempt_token: 0,
                    attempt_id: None,
                    baseline_commit: None,
                    candidate_commit: None,
                    changed_files: vec![],
                    diff_total_bytes: 0,
                    diff_complete: true,
                    log_total_bytes: 0,
                    summary: String::new(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let now = now_wall_ms();
        let g = TaskGraph {
            id: plan.id,
            version: 1,
            buddy_id: buddy.id,
            project_id: self.config.workspace_id.clone(),
            title: plan.title,
            goal: plan.goal,
            owner,
            repo_path: source.root().display().to_string(),
            repo: source.identity().clone(),
            binding_id: self.binding().id,
            base_commit,
            target_branch,
            max_concurrency: plan
                .max_concurrency
                .unwrap_or(graph::DEFAULT_MAX_CONCURRENCY)
                .clamp(1, graph::MAX_CONCURRENCY),
            max_depth: plan.max_depth.unwrap_or(graph::DEFAULT_MAX_DEPTH).min(graph::MAX_DEPTH),
            combo_test_cmd: plan.combo_test_cmd.filter(|c| !c.trim().is_empty()),
            status: GraphStatus::Running,
            started_at_ms: None,
            last_error: None,
            integration: None,
            integration_generation: 0,
            created_at_ms: now,
            updated_at_ms: now,
            budget: Default::default(),
            nodes,
        };
        let mut conn = self.db();
        self.check_not_draining()?;
        store::insert(&mut conn, &g, plan.budget_total)?;
        drop(conn);
        self.get_graph(&g.id)
    }

    /// Turns a user's request into a one-node graph on the configured workspace.
    pub fn create_task(&self, task: NewTask) -> Result<TaskGraph> {
        self.create_task_for(AgentEngineKind::Codex, task)
    }

    /// Like [`M1Engine::create_task`], for the agent of the user's choice.
    pub fn create_task_for(&self, agent: AgentEngineKind, task: NewTask) -> Result<TaskGraph> {
        self.create_task_on(agent, None, &[], task)
    }

    /// Like [`M1Engine::create_task_for`], but on the project the user is working in and with
    /// the model picked for it. The caller has checked that both are the user's own choice.
    ///
    /// `project_dir` is the workspace itself or the top of another Git repository. The latter
    /// is remembered with its identity at first use; a different repository that later appears
    /// at the same path is refused until [`M1Engine::forget_project`].
    pub fn create_project_task(
        &self,
        agent: AgentEngineKind,
        project_dir: &Path,
        task: NewTask,
    ) -> Result<TaskGraph> {
        let chosen: Vec<String> = task.model.iter().cloned().collect();
        self.create_task_on(agent, Some(project_dir), &chosen, task)
    }

    fn create_task_on(
        &self,
        agent: AgentEngineKind,
        project_dir: Option<&Path>,
        chosen_models: &[String],
        task: NewTask,
    ) -> Result<TaskGraph> {
        self.check_not_draining()?;
        let (workspace, source) = match project_dir {
            Some(dir) => self.open_project(dir)?,
            None => {
                let workspace = self.require_workspace()?.clone();
                workspace.verify_root()?;
                let source = SourceRepo::open_bound(workspace.root(), &self.bound_repo(&workspace)?)?;
                (workspace, source)
            }
        };
        let workspace = &workspace;
        let checks = project_checks(workspace)?;
        let title = task.title.trim();
        let prompt = task.prompt.trim();
        if title.is_empty() || title.len() > MAX_TITLE || prompt.is_empty() || prompt.len() > MAX_PROMPT {
            return fail(
                ErrorCode::InvalidArgument,
                format!("title must be 1..={MAX_TITLE} bytes and prompt 1..={MAX_PROMPT} bytes"),
            );
        }
        let worker = self.persona(WORKER_PERSONA)?;
        let instructions = format!(
            "{prompt}\n\nYou may change only these paths: {}. Everything else is read-only. \
             There is no Git repository and no network. Finish with a short summary.",
            task.allowed_paths.join(", ")
        );
        let engine = match (agent, task.model) {
            (AgentEngineKind::Codex, model) => EngineSpec::Codex {
                prompt: instructions,
                model,
                effort: task.effort,
                attachments: task.attachments,
            },
            (AgentEngineKind::ClaudeCode, model) => EngineSpec::ClaudeCode {
                prompt: instructions,
                model,
                effort: task.effort,
                attachments: task.attachments,
            },
            (AgentEngineKind::Antigravity, model) => EngineSpec::Antigravity {
                prompt: instructions,
                model,
                effort: task.effort,
                attachments: task.attachments,
            },
            (AgentEngineKind::AcpStdio, _) if task.effort.is_some() => {
                return Err(M1Error::capability_unsupported("effort"));
            }
            (AgentEngineKind::AcpStdio, None) => EngineSpec::AcpStdio {
                prompt: instructions,
                resume_session: None,
                attachments: task.attachments,
            },
            (AgentEngineKind::AcpStdio, Some(_)) => return Err(M1Error::capability_unsupported("model")),
            (AgentEngineKind::Scripted, _) => {
                return fail(ErrorCode::InvalidArgument, "a task needs an agent");
            }
        };
        let id = self.new_graph_id()?;
        let plan = TaskGraphPlan {
            id,
            buddy_id: task.buddy_id.unwrap_or_else(|| "buddy-lead".into()),
            title: title.into(),
            goal: prompt.into(),
            repo_path: workspace.root().display().to_string(),
            target_branch: task.target_branch,
            // Leaves room for retries, which reserve budget again.
            budget_total: self.persona(buddy::LEAD_PERSONA)?.max_budget_units,
            max_concurrency: Some(1),
            max_depth: Some(1),
            combo_test_cmd: given(task.combo_test_cmd).or(checks.combo_test_cmd),
            nodes: vec![TaskNodeSpec {
                id: "worker-1".into(),
                title: title.into(),
                goal: prompt.into(),
                non_goals: vec![],
                deps: vec![],
                allowed_paths: task.allowed_paths,
                allowed_read_paths: None,
                verify_cmd: given(task.verify_cmd).or(checks.verify_cmd),
                budget_units: worker.max_budget_units,
                engine,
            }],
        };
        self.store_graph(plan, source, chosen_models, task.owner)
    }

    /// Notes under which policy of its project a graph may run from now on. Call it when the user
    /// starts or approves the graph. It never moves to another project, and what is running
    /// keeps the policy it was started under.
    pub fn set_graph_owner(&self, graph_id: &str, owner: &GraphOwner) -> Result<()> {
        store::mutate(&mut self.db(), graph_id, |_, g| {
            if g.owner.as_ref().is_some_and(|o| o.project_id != owner.project_id) {
                return fail(
                    ErrorCode::PolicyDenied,
                    "ERR_PROJECT_MISMATCH: this task is of another project",
                );
            }
            let existing_team_id = g.owner.as_ref().and_then(|o| o.team_id.clone());
            if let (Some(existing), Some(incoming)) = (existing_team_id.as_deref(), owner.team_id.as_deref())
                && existing != incoming
            {
                return fail(ErrorCode::PolicyDenied, "ERR_TEAM_MISMATCH: this task belongs to another team");
            }
            if g.nodes.iter().all(|n| n.status != NodeStatus::Running) {
                let mut next = owner.clone();
                if next.team_id.is_none() {
                    next.team_id = existing_team_id;
                }
                g.owner = Some(next);
            }
            Ok(())
        })
        .map(drop)
    }

    /// Opens the user's project at `dir`: the bound workspace, or another repository under the
    /// identity it had when it was first used.
    fn open_project(&self, dir: &Path) -> Result<(WorkspaceGuard, SourceRepo)> {
        if let Some(w) = &self.workspace
            && fs::canonicalize(dir).ok().as_deref() == Some(w.root())
        {
            w.verify_root()?;
            return Ok((w.clone(), SourceRepo::open_bound(w.root(), &self.bound_repo(w)?)?));
        }
        let guard = WorkspaceGuard::read_only(dir)?;
        let found = SourceRepo::identify(guard.root())?;
        if found.root() != guard.root() {
            return fail(
                ErrorCode::Git,
                format!("{} is not the top level of a Git repository", guard.root().display()),
            );
        }
        let root = guard.root().display().to_string();
        let conn = self.db();
        if let Some(known) = project_repo(&conn, &root)? {
            let same = SourceRepo::open_bound(guard.root(), &known)?;
            if known.initial_commit.is_some() {
                return Ok((guard, same));
            }
        }
        // First use, or the first commit of a repository that had none.
        conn.execute(
            "INSERT OR REPLACE INTO m1_project_repo (root, repo, bound_at_ms) VALUES (?1, ?2, ?3)",
            params![root, serde_json::to_string(found.identity())?, now_wall_ms() as i64],
        )?;
        drop(conn);
        Ok((guard, found))
    }

    /// Drops the remembered identity of a project the user removed. Its graphs stay readable.
    pub fn forget_project(&self, dir: &Path) -> Result<()> {
        // It is stored as the system names it: on Windows with the verbatim prefix.
        self.db().execute(
            r"DELETE FROM m1_project_repo WHERE root IN (?1, '\\?\' || ?1)",
            [dir.display().to_string()],
        )?;
        Ok(())
    }

    pub(crate) fn new_graph_id(&self) -> Result<String> {
        Ok(format!("graph-{}", random_hex(&self.db())?))
    }

    // ------------------------------------------------------------------ terminal

    /// Runs one read-only tool in the workspace. Audit rows keep a digest, not the command.
    pub fn run_terminal(&self, line: &str) -> Result<CommandOutput> {
        self.run_terminal_on(None, line)
    }

    /// Like [`M1Engine::run_terminal`], in the directory of the project the user works in.
    pub fn run_project_terminal(&self, project_dir: &Path, line: &str) -> Result<CommandOutput> {
        self.run_terminal_on(Some(project_dir), line)
    }

    fn run_terminal_on(&self, project_dir: Option<&Path>, line: &str) -> Result<CommandOutput> {
        let command = CommandLine::parse(line);
        let label = command.as_ref().map_or("(other)", CommandLine::label).to_owned();
        let result = command.and_then(|command| {
            let bound = self.workspace.as_ref().filter(|w| {
                project_dir.is_none_or(|d| fs::canonicalize(d).ok().as_deref() == Some(w.root()))
            });
            match (project_dir, bound) {
                (Some(dir), None) => {
                    let guard = WorkspaceGuard::read_only(dir)?;
                    terminal::exec(&guard, &|| Ok(self.open_project(dir)?.1.identity().clone()), &command)
                }
                _ => {
                    let workspace = self.require_workspace()?;
                    terminal::exec(workspace, &|| self.bound_repo(workspace), &command)
                }
            }
        });
        if let Err(e) = &result {
            let target = format!("{label} sha256:{}", &sha256_hex(line.as_bytes())[..16]);
            memory::audit(&self.db(), "user", "terminal_exec", &target, false, e.code().as_str())?;
        }
        result
    }
}

/// Commands a project defines for its own checks, in `.wovra/verify.json` of the workspace.
/// They are copied into the graph when it is created; a task can never change them.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectChecks {
    /// Checks one worker's result.
    #[serde(default)]
    verify_cmd: Option<String>,
    /// Checks the combination of all results. Without it nothing can be approved.
    #[serde(default)]
    combo_test_cmd: Option<String>,
}

fn given(command: Option<String>) -> Option<String> {
    command.filter(|c| !c.trim().is_empty())
}

/// A missing file means no commands. An unreadable or malformed one is an error, because
/// ignoring it would silently drop the project's tests.
fn project_checks(workspace: &WorkspaceGuard) -> Result<ProjectChecks> {
    let name = format!("{PROJECT_CONFIG_DIR}/verify.json");
    if workspace.inspect(std::slice::from_ref(&name))?.iter().all(Option::is_none) {
        return Ok(ProjectChecks::default());
    }
    let invalid = |why: String| M1Error::new(ErrorCode::VerifyConfigInvalid, format!("{name}: {why}"));
    let body = workspace.read(&name, MAX_PROJECT_CONFIG + 1)?;
    if body.len() as u64 > MAX_PROJECT_CONFIG {
        return Err(invalid(format!("larger than {MAX_PROJECT_CONFIG} bytes")));
    }
    let checks: ProjectChecks = serde_json::from_slice(&body).map_err(|e| invalid(e.to_string()))?;
    Ok(ProjectChecks { verify_cmd: given(checks.verify_cmd), combo_test_cmd: given(checks.combo_test_cmd) })
}

fn require_tool(persona: &Persona, tool: &str) -> Result<()> {
    if persona.allowed_tools.iter().any(|t| t == tool) {
        return Ok(());
    }
    fail(ErrorCode::PolicyDenied, format!("{} does not have the tool {tool}", persona.id))
}

/// Intersects what a node asks for with what its persona permits.
fn effective_policy(
    persona: &Persona,
    node: &TaskNodeSpec,
    chosen_models: &[String],
) -> Result<EffectivePolicy> {
    let mut tools = vec!["read_workspace".to_owned(), "write_workspace".to_owned()];
    if node.verify_cmd.is_some() {
        tools.push("run_verify".into());
    }
    for tool in &tools {
        require_tool(persona, tool)?;
    }
    if node.budget_units > persona.max_budget_units {
        return fail(
            ErrorCode::PolicyDenied,
            format!(
                "node {} asks for {} units, {} allows {}",
                node.id, node.budget_units, persona.id, persona.max_budget_units
            ),
        );
    }
    let model = match &node.engine {
        EngineSpec::Codex { model: Some(m), .. }
        | EngineSpec::ClaudeCode { model: Some(m), .. }
        | EngineSpec::Antigravity { model: Some(m), .. } => {
            if !persona.allowed_models.contains(m) && !chosen_models.contains(m) {
                return fail(ErrorCode::PolicyDenied, format!("{} may not use model {m:?}", persona.id));
            }
            m.clone()
        }
        other => other.kind().as_str().into(),
    };
    Ok(EffectivePolicy {
        persona_id: persona.id.clone(),
        persona_version: persona.version,
        tools,
        models: vec![model],
        max_budget_units: persona.max_budget_units,
    })
}

/// Storage directory name for `(account, workspace, replica)`. A replica stored next to the
/// state root is keyed by its relative path, so moving the whole folder keeps the binding.
fn storage_key(config: &EngineConfig, root: &Path) -> Result<String> {
    let replica = &config.replica_path;
    let parent = replica.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let absolute = fs::canonicalize(parent)?.join(replica.file_name().unwrap_or_default());
    let relative = root.parent().and_then(|base| absolute.strip_prefix(base).ok()).unwrap_or(&absolute);
    let framed = serde_json::to_vec(&(&config.account_id, &config.workspace_id, relative.to_string_lossy()))?;
    Ok(format!("ws-{}", &sha256_hex(&framed)[..32]))
}

/// Random identity of this installation, created once.
fn device_id(root: &Path) -> Result<String> {
    let lock = File::options().create(true).truncate(false).write(true).open(root.join("device.lock"))?;
    lock.lock()?;
    let path = root.join("device_id");
    match fs::read_to_string(&path) {
        Ok(id) => {
            let id = id.trim();
            if id
                .strip_prefix("dev-")
                .is_none_or(|h| h.len() != 32 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                // Replacing it would silently detach this device's private memories.
                return fail(ErrorCode::StateDirUnsafe, format!("{} is corrupt", path.display()));
            }
            Ok(id.to_owned())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::io::Write;
            let id = format!("dev-{}", random_hex(&Connection::open_in_memory()?)?);
            let temp = root.join("device_id.new");
            {
                let mut file = File::create(&temp)?;
                file.write_all(id.as_bytes())?;
                file.sync_all()?;
            }
            fs::rename(&temp, &path)?;
            Ok(id)
        }
        Err(e) => Err(e.into()),
    }
}

fn open_database(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if mode != "wal" {
        return fail(ErrorCode::Storage, format!("WAL is unavailable, got {mode}"));
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL; PRAGMA fullfsync = ON; PRAGMA checkpoint_fullfsync = ON;
         PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;",
    )?;
    let revisions = memory::revision_schema();
    let change = match conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? {
        0 => [
            CONFIG_SCHEMA,
            binding::SCHEMA,
            session::SCHEMA,
            memory::SCHEMA,
            &revisions,
            store::SCHEMA,
            store::ARTIFACT_SCHEMA,
            workdir::SCHEMA,
        ]
        .concat(),
        3 => [&revisions, store::ARTIFACT_SCHEMA, store::MIGRATE_BLOBS, store::REVOKE_APPROVALS].concat(),
        SCHEMA_VERSION => {
            store::ensure_resume_sessions_table(&conn)?;
            conn.execute_batch(PROJECT_REPO_SCHEMA)?;
            store::ensure_pending_stop_table(&conn)?;
            return Ok(conn);
        }
        other => {
            return fail(
                ErrorCode::SchemaUnsupported,
                format!("m1.db has schema {other}, expected {SCHEMA_VERSION}"),
            );
        }
    };
    conn.execute_batch(&format!(
        "BEGIN IMMEDIATE; {change} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
    ))?;
    store::ensure_resume_sessions_table(&conn)?;
    conn.execute_batch(PROJECT_REPO_SCHEMA)?;
    store::ensure_pending_stop_table(&conn)?;
    Ok(conn)
}

#[cfg(test)]
mod drain_sync_tests {
    use super::*;
    use std::sync::{Barrier, mpsc};

    #[test]
    fn sync_draining_critical_section_never_deadlocks_while_db_holder_calls_check_not_draining() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = dir.path().join("state");
        let replica_path = dir.path().join("replica.db");
        fs::write(&replica_path, b"").unwrap();
        let engine = Arc::new(
            M1Engine::open(EngineConfig {
                state_root,
                account_id: "acct-1".into(),
                workspace_id: "ws-1".into(),
                replica_path,
                workspace_dir: None,
                rebind: false,
                codex: CodexConfig::default(),
                limits: RunLimits::default(),
            })
            .unwrap(),
        );

        let db_held = Arc::new(Barrier::new(2));
        let drain_set = Arc::new(Barrier::new(2));
        let (done_tx, done_rx) = mpsc::channel();

        let eng_a = Arc::clone(&engine);
        let db_held_a = Arc::clone(&db_held);
        let drain_set_a = Arc::clone(&drain_set);
        let tx_a = done_tx.clone();
        let t_a = std::thread::spawn(move || {
            // Thread A holds `db()` BEFORE Thread B sets draining and enters `sync_draining_critical_section()`.
            let _conn = eng_a.db();
            db_held_a.wait();
            // Wait until Thread B has set `draining = true` and is entering `sync_draining_critical_section()`.
            drain_set_a.wait();
            // Give Thread B a brief moment to block on `db()` inside `sync_draining_critical_section()`.
            std::thread::sleep(Duration::from_millis(50));
            // Under the old ABBA bug, Thread B held `drain_gate` while waiting for `db()`,
            // so calling `check_not_draining()` here would permanently deadlock!
            let res = eng_a.check_not_draining();
            let err = res.expect_err("check_not_draining must reject once draining=true");
            assert!(err.message().contains("ERR_DAEMON_DRAINING_FOR_UPDATE"), "unexpected error: {err}");
            drop(_conn);
            let _ = tx_a.send("A");
        });

        let eng_b = Arc::clone(&engine);
        let db_held_b = Arc::clone(&db_held);
        let drain_set_b = Arc::clone(&drain_set);
        let t_b = std::thread::spawn(move || {
            db_held_b.wait();
            eng_b.set_draining_for_update(true);
            drain_set_b.wait();
            eng_b.sync_draining_critical_section();
            let _ = done_tx.send("B");
        });

        // Bounded completion check (<= 2s): fails loudly if any deadlock ever returns!
        let first = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ABBA deadlock detected: first thread did not finish within 2s");
        let second = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ABBA deadlock detected: second thread did not finish within 2s");
        assert_ne!(first, second);
        t_a.join().unwrap();
        t_b.join().unwrap();
    }
}
