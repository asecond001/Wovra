//! Wovra M1 single-machine workbench engine:
//! - Buddies & versioned Personas
//! - 3-domain persistent Memory + Proposals + ACL pre-filtering + Tombstones
//! - Path Sandbox (`WorkspaceGuard`) denying host directory & credential reads
//! - Persistent Lead DAG TaskGraph with restart recovery (no re-run of completed nodes)
//! - Isolated Git clones + Single Integrator (merge/discard + combo-test semantic conflict detection)
//! - Codex CLI adapter (`codex exec --json -s workspace-write`)
//! - `theme.json`, `layout.json`, `plugin.json` desktop customization contracts

pub mod buddy;
pub mod codex;
pub mod config;
pub mod error;
pub mod git_iso;
pub mod graph;
pub mod memory;
pub mod sandbox;

pub use buddy::{Buddy, Persona};
pub use codex::{AdapterCapabilities, CodexAdapter, CommandOutput, EngineSpec, FileEdit, StreamEvent};
pub use config::{LayoutConfig, PluginManifest, ThemeConfig, ThemeLoadResult};
pub use error::{M1Error, Result};
pub use git_iso::{IntegrationOutcome, WorkerCommit};
pub use graph::{GraphStatus, MailMessage, NodeStatus, TaskGraph, TaskGraphPlan, TaskNode, TaskNodeSpec};
pub use memory::{AuditEvent, MemoryCaller, MemoryEntry, MemoryProposal, MemoryScope, MemorySource, MemoryStore, ProposalStatus};
pub use sandbox::WorkspaceGuard;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

const SCHEMA: &str = "
CREATE TABLE m1_buddy (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE m1_persona (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE m1_memory (id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, content_digest TEXT NOT NULL, tombstoned INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX m1_memory_scope ON m1_memory (scope_key, tombstoned);
CREATE TABLE m1_memory_proposal (id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, status TEXT NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE m1_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at_ms INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, allowed INTEGER NOT NULL, reason TEXT NOT NULL);
CREATE TABLE m1_config (key TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE m1_plugin (id TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE m1_graph (id TEXT PRIMARY KEY, updated_at_ms INTEGER NOT NULL, body TEXT NOT NULL) WITHOUT ROWID;
";

pub fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Persistent single-machine M1 engine owned by `wovrad`.
pub struct M1Engine {
    state_dir: PathBuf,
    local_device_id: String,
    conn: Mutex<Connection>,
    codex: CodexAdapter,
}

impl M1Engine {
    pub fn open(state_dir: impl AsRef<Path>, local_device_id: impl Into<String>) -> Result<Self> {
        let state_dir = state_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&state_dir)?;
        let db_path = state_dir.join("m1.db");
        let conn = Connection::open(&db_path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        if mode != "wal" {
            return Err(M1Error::InvalidConfig(format!("WAL unavailable, got {mode}")));
        }
        conn.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA fullfsync = ON;
             PRAGMA checkpoint_fullfsync = ON;
             PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;",
        )?;
        let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if ver == 0 {
            conn.execute_batch(&format!("BEGIN IMMEDIATE; {SCHEMA} PRAGMA user_version = 1; COMMIT;"))?;
        }

        let local_device_id = local_device_id.into();
        let engine = Self {
            state_dir,
            local_device_id,
            conn: Mutex::new(conn),
            codex: CodexAdapter::discover(),
        };
        engine.seed_defaults()?;
        engine.recover_interrupted_graphs()?;
        Ok(engine)
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    pub fn codex_capabilities(&self) -> AdapterCapabilities {
        self.codex.capabilities()
    }

    fn seed_defaults(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let persona_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM m1_persona", [], |r| r.get(0))?;
        if persona_count == 0 {
            for p in buddy::default_personas() {
                conn.execute(
                    "INSERT INTO m1_persona (id, body) VALUES (?1, ?2)",
                    params![p.id, serde_json::to_string(&p)?],
                )?;
            }
        }
        let buddy_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM m1_buddy", [], |r| r.get(0))?;
        if buddy_count == 0 {
            for b in buddy::default_buddies(&self.local_device_id) {
                conn.execute(
                    "INSERT INTO m1_buddy (id, body) VALUES (?1, ?2)",
                    params![b.id, serde_json::to_string(&b)?],
                )?;
            }
        }
        let plugin_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM m1_plugin", [], |r| r.get(0))?;
        if plugin_count == 0 {
            let p = PluginManifest::builtin_worker_metrics();
            conn.execute(
                "INSERT INTO m1_plugin (id, body) VALUES (?1, ?2)",
                params![p.id, serde_json::to_string(&p)?],
            )?;
        }
        let has_theme: Option<String> = conn
            .query_row("SELECT key FROM m1_config WHERE key = 'theme'", [], |r| r.get(0))
            .optional()?;
        if has_theme.is_none() {
            conn.execute(
                "INSERT INTO m1_config (key, body) VALUES ('theme', ?1)",
                [serde_json::to_string(&ThemeConfig::default_dark())?],
            )?;
        }
        let has_layout: Option<String> = conn
            .query_row("SELECT key FROM m1_config WHERE key = 'layout'", [], |r| r.get(0))
            .optional()?;
        if has_layout.is_none() {
            conn.execute(
                "INSERT INTO m1_config (key, body) VALUES ('layout', ?1)",
                [serde_json::to_string(&LayoutConfig::buddy_chat())?],
            )?;
        }
        Ok(())
    }

    // --------------------------------------------------------- Buddies / Personas

    pub fn list_buddies(&self) -> Result<Vec<Buddy>> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT body FROM m1_buddy ORDER BY id")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn list_personas(&self) -> Result<Vec<Persona>> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT body FROM m1_persona ORDER BY id")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    // --------------------------------------------------------- Memory & Proposals

    #[allow(clippy::too_many_arguments)]
    pub fn propose_memory(
        &self,
        id: impl Into<String>,
        scope: MemoryScope,
        title: impl Into<String>,
        content: impl Into<String>,
        source: MemorySource,
        proposed_by: impl Into<String>,
        confidence: f32,
        allowed_models: Vec<String>,
        expires_at_ms: Option<u64>,
    ) -> Result<MemoryProposal> {
        let mut conn = self.conn.lock().unwrap();
        MemoryStore::propose(
            &mut conn,
            id,
            scope,
            title,
            content,
            source,
            proposed_by,
            confidence,
            allowed_models,
            expires_at_ms,
            now_wall_ms(),
        )
    }

    pub fn approve_proposal(&self, proposal_id: &str, memory_id: &str) -> Result<MemoryEntry> {
        let mut conn = self.conn.lock().unwrap();
        MemoryStore::approve_proposal(&mut conn, proposal_id, memory_id, now_wall_ms())
    }

    pub fn reject_proposal(&self, proposal_id: &str) -> Result<MemoryProposal> {
        let mut conn = self.conn.lock().unwrap();
        MemoryStore::reject_proposal(&mut conn, proposal_id)
    }

    pub fn get_memory(&self, caller: &MemoryCaller, memory_id: &str) -> Result<MemoryEntry> {
        let conn = self.conn.lock().unwrap();
        MemoryStore::get_authorized(&conn, caller, memory_id)
    }

    pub fn query_memory_scope(
        &self,
        caller: &MemoryCaller,
        scope: &MemoryScope,
        keyword: Option<&str>,
    ) -> Result<Vec<MemoryEntry>> {
        let conn = self.conn.lock().unwrap();
        MemoryStore::query_scope(&conn, caller, scope, keyword)
    }

    pub fn list_visible_memories(&self, caller: &MemoryCaller) -> Result<Vec<MemoryEntry>> {
        let conn = self.conn.lock().unwrap();
        MemoryStore::list_visible(&conn, caller)
    }

    pub fn list_proposals(&self) -> Result<Vec<MemoryProposal>> {
        let conn = self.conn.lock().unwrap();
        MemoryStore::list_proposals(&conn)
    }

    pub fn delete_memory(&self, memory_id: &str) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        MemoryStore::delete_tombstone(&mut conn, memory_id, now_wall_ms())
    }

    pub fn audit_log(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        let conn = self.conn.lock().unwrap();
        MemoryStore::audit_log(&conn, limit)
    }

    // --------------------------------------------------------- Theme / Layout / Plugin

    pub fn get_theme(&self) -> Result<ThemeConfig> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row("SELECT body FROM m1_config WHERE key = 'theme'", [], |r| r.get(0))
            .optional()?;
        Ok(raw
            .map(|s| ThemeConfig::load_with_fallback(&s).theme)
            .unwrap_or_else(ThemeConfig::default_dark))
    }

    pub fn set_theme_json(&self, json_str: &str) -> Result<ThemeLoadResult> {
        let res = ThemeConfig::load_with_fallback(json_str);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO m1_config (key, body) VALUES ('theme', ?1)",
            [serde_json::to_string(&res.theme)?],
        )?;
        Ok(res)
    }

    pub fn get_layout(&self) -> Result<LayoutConfig> {
        let conn = self.conn.lock().unwrap();
        let raw: Option<String> = conn
            .query_row("SELECT body FROM m1_config WHERE key = 'layout'", [], |r| r.get(0))
            .optional()?;
        Ok(raw
            .map(|s| LayoutConfig::load_or_safe_mode(&s).0)
            .unwrap_or_else(LayoutConfig::buddy_chat))
    }

    pub fn set_layout(&self, layout: &LayoutConfig) -> Result<LayoutConfig> {
        let serialized = serde_json::to_string(layout)?;
        let (validated, _) = LayoutConfig::load_or_safe_mode(&serialized);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO m1_config (key, body) VALUES ('layout', ?1)",
            [serde_json::to_string(&validated)?],
        )?;
        Ok(validated)
    }

    pub fn list_plugins(&self) -> Result<Vec<PluginManifest>> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT body FROM m1_plugin ORDER BY id")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn install_plugin(&self, manifest: PluginManifest) -> Result<PluginManifest> {
        manifest.validate()?;
        let conn = self.conn.lock().unwrap();
        if let Some(old_raw) = conn
            .query_row("SELECT body FROM m1_plugin WHERE id = ?1", [&manifest.id], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
        {
            let old: PluginManifest = serde_json::from_str(&old_raw)?;
            manifest.check_upgrade_from(&old)?;
        }
        conn.execute(
            "INSERT OR REPLACE INTO m1_plugin (id, body) VALUES (?1, ?2)",
            params![manifest.id, serde_json::to_string(&manifest)?],
        )?;
        Ok(manifest)
    }

    // --------------------------------------------------------- DAG TaskGraph & Recovery

    /// On Lead/daemon startup, any `Running` nodes from an interrupted process are
    /// reset to `Queued`, while `Completed` nodes are preserved and never re-run.
    pub fn recover_interrupted_graphs(&self) -> Result<usize> {
        let graphs = self.list_graphs()?;
        let mut recovered = 0usize;
        for mut g in graphs {
            let mut changed = false;
            for n in &mut g.nodes {
                if n.status == NodeStatus::Running {
                    n.status = NodeStatus::Queued;
                    changed = true;
                }
            }
            if changed {
                g.updated_at_ms = now_wall_ms();
                self.save_graph(&g)?;
                recovered += 1;
            }
        }
        Ok(recovered)
    }

    pub fn create_graph(&self, plan: TaskGraphPlan) -> Result<TaskGraph> {
        let reserved = graph::validate_plan(&plan)?;
        let repo = Path::new(&plan.repo_path);
        let base_commit = git_iso::head_commit(repo)?;
        let now = now_wall_ms();
        let nodes = plan
            .nodes
            .into_iter()
            .map(|n| TaskNode {
                id: n.id,
                title: n.title,
                goal: n.goal,
                non_goals: n.non_goals,
                deps: n.deps,
                allowed_paths: n.allowed_paths,
                verify_cmd: n.verify_cmd,
                budget_units: n.budget_units,
                depth: n.depth,
                engine: n.engine,
                status: NodeStatus::Pending,
                run_count: 0,
                worktree_path: None,
                candidate_commit: None,
                changed_files: vec![],
                diff: String::new(),
                summary: String::new(),
                output_log: String::new(),
                mailbox: vec![],
            })
            .collect();

        let g = TaskGraph {
            id: plan.id,
            buddy_id: plan.buddy_id,
            goal: plan.goal,
            repo_path: plan.repo_path,
            base_commit,
            target_branch: plan.target_branch,
            budget_total: plan.budget_total,
            budget_reserved: reserved,
            max_concurrency: plan.max_concurrency.unwrap_or(graph::DEFAULT_MAX_CONCURRENCY).max(1),
            max_depth: plan.max_depth.unwrap_or(graph::DEFAULT_MAX_DEPTH),
            combo_test_cmd: plan.combo_test_cmd,
            status: GraphStatus::Running,
            nodes,
            integration: None,
            created_at_ms: now,
            updated_at_ms: now,
        };
        self.save_graph(&g)?;
        Ok(g)
    }

    pub fn get_graph(&self, graph_id: &str) -> Result<TaskGraph> {
        let conn = self.conn.lock().unwrap();
        let body: String = conn
            .query_row("SELECT body FROM m1_graph WHERE id = ?1", [graph_id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| M1Error::NotFound(format!("task graph {graph_id}")))?;
        Ok(serde_json::from_str(&body)?)
    }

    pub fn list_graphs(&self) -> Result<Vec<TaskGraph>> {
        let conn = self.conn.lock().unwrap();
        let mut st = conn.prepare("SELECT body FROM m1_graph ORDER BY updated_at_ms DESC")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn save_graph(&self, graph: &TaskGraph) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO m1_graph (id, updated_at_ms, body) VALUES (?1, ?2, ?3)",
            params![graph.id, graph.updated_at_ms as i64, serde_json::to_string(graph)?],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Executes one wave of ready nodes concurrently in isolated Git clones.
    /// Already-`Completed` or `Discarded` nodes are NEVER re-run.
    pub fn run_next_wave(&self, graph_id: &str) -> Result<(TaskGraph, Vec<String>)> {
        self.run_next_wave_with_stream(graph_id, |_, _| {})
    }

    /// Same as [`Self::run_next_wave`], invoking `on_event(node_id, event)` in real time
    /// as streaming JSONL events arrive from Codex / worker adapters.
    pub fn run_next_wave_with_stream<F>(
        &self,
        graph_id: &str,
        on_event: F,
    ) -> Result<(TaskGraph, Vec<String>)>
    where
        F: Fn(&str, &codex::StreamEvent) + Sync,
    {
        let mut g = self.get_graph(graph_id)?;
        let wave_ids = graph::select_next_wave(&g);
        if wave_ids.is_empty() {
            return Ok((g, vec![]));
        }

        // Persist `Running` state BEFORE launching worker threads.
        let mut launch_specs = Vec::new();
        for id in &wave_ids {
            if let Some(node) = g.nodes.iter_mut().find(|n| &n.id == id) {
                node.status = NodeStatus::Running;
                node.run_count += 1;
                let wt = self.state_dir.join("worktrees").join(&g.id).join(&node.id);
                node.worktree_path = Some(wt.display().to_string());
                launch_specs.push((
                    node.id.clone(),
                    PathBuf::from(&g.repo_path),
                    g.base_commit.clone(),
                    wt,
                    node.allowed_paths.clone(),
                    node.engine.clone(),
                    node.verify_cmd.clone(),
                ));
            }
        }
        g.updated_at_ms = now_wall_ms();
        self.save_graph(&g)?;

        type NodeRunResult = (String, Result<(codex::ExecutionOutput, Option<WorkerCommit>)>);
        // Run disjoint worker nodes concurrently on scoped OS threads.
        let results: Vec<NodeRunResult> =
            std::thread::scope(|s| {
                let on_ev = &on_event;
                let handles: Vec<_> = launch_specs
                    .into_iter()
                    .map(|(nid, repo, base, wt, allowed, engine, verify)| {
                        let codex = &self.codex;
                        s.spawn(move || {
                            let res = (|| {
                                git_iso::create_isolated_clone(&repo, &base, &wt)?;
                                let guard = WorkspaceGuard::new(&wt, allowed)?;
                                let mut cb = |ev: &codex::StreamEvent| on_ev(&nid, ev);
                                let exec =
                                    codex.run_streaming(&wt, &guard, &engine, verify.as_deref(), &mut cb)?;
                                let commit = if exec.exit_code == 0 {
                                    git_iso::commit_worker_changes(&wt, &guard, &nid, &exec.summary)?
                                } else {
                                    None
                                };
                                Ok((exec, commit))
                            })();
                            (nid, res)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });

        // Persist final wave outcomes durably.
        let mut g = self.get_graph(graph_id)?;
        for (nid, res) in results {
            if let Some(node) = g.nodes.iter_mut().find(|n| n.id == nid) {
                match res {
                    Ok((exec, commit)) => {
                        node.summary = exec.summary;
                        node.output_log = exec.log;
                        if exec.exit_code == 0 {
                            node.status = NodeStatus::Completed;
                            if let Some(c) = commit {
                                node.candidate_commit = Some(c.commit_sha);
                                node.changed_files = c.changed_files;
                                node.diff = c.diff;
                            }
                        } else {
                            node.status = NodeStatus::Failed;
                        }
                    }
                    Err(e) => {
                        node.status = NodeStatus::Failed;
                        node.summary = e.to_string();
                        node.output_log = e.to_string();
                    }
                }
            }
        }

        if g.nodes.iter().any(|n| n.status == NodeStatus::Failed) {
            g.status = GraphStatus::Failed;
        } else if g
            .nodes
            .iter()
            .all(|n| matches!(n.status, NodeStatus::Completed | NodeStatus::Discarded))
        {
            g.status = GraphStatus::ReadyToIntegrate;
        }
        g.updated_at_ms = now_wall_ms();
        self.save_graph(&g)?;
        Ok((g, wave_ids))
    }

    /// Runs waves until no runnable nodes remain (all completed/discarded or a failure occurred).
    pub fn run_graph(&self, graph_id: &str) -> Result<TaskGraph> {
        loop {
            let (g, ran) = self.run_next_wave(graph_id)?;
            if ran.is_empty() {
                return Ok(g);
            }
        }
    }

    /// Discards a single worker's changes so the integrator excludes its commit.
    pub fn discard_node(&self, graph_id: &str, node_id: &str) -> Result<TaskGraph> {
        let mut g = self.get_graph(graph_id)?;
        let node = g
            .nodes
            .iter_mut()
            .find(|n| n.id == node_id)
            .ok_or_else(|| M1Error::NotFound(format!("node {node_id}")))?;
        node.status = NodeStatus::Discarded;
        node.candidate_commit = None;
        node.summary = "discarded by user".into();
        if let Some(ref wt) = node.worktree_path {
            let _ = std::fs::remove_dir_all(wt);
        }
        g.updated_at_ms = now_wall_ms();
        self.save_graph(&g)?;
        Ok(g)
    }

    /// Runs the single Integrator over all `Completed` worker candidates (excluding
    /// `Discarded` ones), running `combo_test_cmd` to catch semantic conflicts.
    pub fn integrate_graph(
        &self,
        graph_id: &str,
        approve_merge: bool,
    ) -> Result<(TaskGraph, IntegrationOutcome)> {
        let mut g = self.get_graph(graph_id)?;
        let candidates: Vec<WorkerCommit> = g
            .nodes
            .iter()
            .filter(|n| n.status == NodeStatus::Completed)
            .filter_map(|n| {
                Some(WorkerCommit {
                    node_id: n.id.clone(),
                    worktree_path: n.worktree_path.clone()?,
                    commit_sha: n.candidate_commit.clone()?,
                    changed_files: n.changed_files.clone(),
                    diff: n.diff.clone(),
                })
            })
            .collect();

        let integ_dir = self.state_dir.join("worktrees").join(&g.id).join("_integrator");
        let outcome = git_iso::integrate_candidates(
            Path::new(&g.repo_path),
            &integ_dir,
            &g.base_commit,
            &g.target_branch,
            &candidates,
            g.combo_test_cmd.as_deref(),
            approve_merge,
        )?;

        g.status = match &outcome {
            IntegrationOutcome::Merged { .. } => GraphStatus::Merged,
            IntegrationOutcome::VerifiedCandidate { .. } => GraphStatus::ReadyToIntegrate,
            IntegrationOutcome::TextConflict { .. }
            | IntegrationOutcome::SemanticConflict { .. }
            | IntegrationOutcome::BaseMoved { .. } => GraphStatus::Conflict,
            IntegrationOutcome::NothingToMerge => g.status,
        };
        g.integration = Some(outcome.clone());
        g.updated_at_ms = now_wall_ms();
        self.save_graph(&g)?;
        Ok((g, outcome))
    }

    /// Workspace-scoped terminal command runner for the desktop terminal pane.
    /// Rejects obvious host-escape/sensitive path access before execution.
    pub fn run_scoped_terminal(&self, workspace_root: &Path, command_str: &str) -> Result<CommandOutput> {
        let guard = WorkspaceGuard::new(workspace_root, vec![])?;
        let trimmed = command_str.trim();
        if trimmed.is_empty() {
            return Ok(CommandOutput { exit_code: 0, stdout: String::new(), stderr: String::new() });
        }
        // Reject explicit references to sensitive host directories/files in scoped terminal.
        for forbidden in [
            "/etc/passwd",
            "/etc/shadow",
            "~/.ssh",
            ".ssh/",
            ".aws/",
            ".tokenvane-signing",
            "docker.sock",
            "../..",
        ] {
            if trimmed.contains(forbidden) {
                let conn = self.conn.lock().unwrap();
                let _ = MemoryStore::record_audit(
                    &conn,
                    now_wall_ms(),
                    "desktop-terminal",
                    "terminal_exec",
                    trimmed,
                    false,
                    &format!("forbidden host path reference `{forbidden}` rejected"),
                );
                return Err(M1Error::SandboxViolation(format!(
                    "scoped terminal rejected host path reference `{forbidden}`"
                )));
            }
        }
        codex::run_worktree_command(guard.root(), trimmed)
    }
}
