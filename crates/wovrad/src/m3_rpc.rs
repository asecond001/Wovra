//! `m3.*` JSON RPCs for multi-machine fleet status, Runner inventory, routed task submission,
//! safe CAS merge of independently verified artifacts (`m3.task.merge`), encrypted backup &
//! restore drill verification, old-Home isolation confirmation, ADR §7.2 fault drills, and
//! real execution adapter discovery via `wovra_m1::discover_all_adapters()`.
//!
//! Supports BOTH a local Home (`m2.home.start`) AND a remote always-on VPS Home (`execute_enabled = false`)
//! configured via `WOVRA_REMOTE_HOME_IDENTITY` over authenticated mTLS 1.3 (P0-2).

use crate::m2_rpc::M2HomeManager;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use wovra_m1::{
    AgentEngineKind, AuthenticatedSession, ErrorCode, M1Error, discover_all_adapters,
};
use wovra_net::{
    IsolationLevel, IsolationProof, M3TaskSubmitSpec, PairedIdentity, SignedSealedReceipt,
    admin_confirm_isolation, admin_get_task_payload, admin_home_status, admin_list_m3_tasks,
    admin_list_runners, admin_submit_m3_task, fetch_object_chunked_with_meta,
};
use wovra_protocol::{hex, sha256, v1::HomeMode};
use wovra_runner::{safe_cas_publish_bundle, safe_cas_publish_restricted_snapshot};
use wovra_sim::drills::{DrillsReport, run_all_drills};
use wovra_store::{
    BackupCreateSummary, Durability, HomeDb, create_encrypted_backup, restore_encrypted_backup,
    verify_encrypted_backup,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupIndexEntry {
    backup_id: String,
    path: String,
    object_count: usize,
    total_bytes: u64,
    sha256: String,
    created_at_ms: u64,
}

impl From<BackupCreateSummary> for BackupIndexEntry {
    fn from(s: BackupCreateSummary) -> Self {
        Self {
            backup_id: s.backup_id,
            path: s.path,
            object_count: s.object_count,
            total_bytes: s.total_bytes,
            sha256: s.sha256,
            created_at_ms: s.created_at_ms,
        }
    }
}

struct InFlightM3Merge {
    task_id: String,
    status: &'static str,
    detail: String,
}

#[derive(Default)]
struct M3DrainGate {
    draining: bool,
    next_seq: u64,
    in_flight_merges: HashMap<u64, InFlightM3Merge>,
}

/// RAII guard registering an in-flight M3 artifact download + CAS publish atomically under the
/// same `drain_gate` lock checked by `draining_for_update` (P0-2).
struct InFlightM3MergeGuard {
    gate: Arc<Mutex<M3DrainGate>>,
    seq: u64,
}

impl Drop for InFlightM3MergeGuard {
    fn drop(&mut self) {
        self.gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight_merges
            .remove(&self.seq);
    }
}

pub(crate) type MergeStageHook = Arc<dyn Fn(&str) + Send + Sync>;

pub struct M3Manager {
    m2: Arc<M2HomeManager>,
    workspace_dir: Option<PathBuf>,
    remote_home_path: Option<PathBuf>,
    backups_dir: PathBuf,
    backups_index: Mutex<Vec<BackupIndexEntry>>,
    last_drills: Mutex<Option<DrillsReport>>,
    draining_for_update: Arc<AtomicBool>,
    drain_gate: Arc<Mutex<M3DrainGate>>,
    merge_stage_hook: Mutex<Option<MergeStageHook>>,
}

impl M3Manager {
    pub fn new(
        m2: Arc<M2HomeManager>,
        state_root: &Path,
        workspace_dir: Option<PathBuf>,
        draining_for_update: Arc<AtomicBool>,
        remote_home_path: Option<PathBuf>,
    ) -> Self {
        let backups_dir = state_root.join("backups");
        let index = load_backups_index(&backups_dir);
        Self {
            m2,
            workspace_dir,
            remote_home_path,
            backups_dir,
            backups_index: Mutex::new(index),
            last_drills: Mutex::new(None),
            draining_for_update,
            drain_gate: Arc::new(Mutex::new(M3DrainGate::default())),
            merge_stage_hook: Mutex::new(None),
        }
    }

    pub fn set_draining_for_update(&self, draining: bool) {
        self.drain_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .draining = draining;
    }

    pub fn sync_draining_critical_section(&self) {
        let _g = self.drain_gate.lock().unwrap_or_else(|e| e.into_inner());
    }

    pub fn set_merge_stage_hook_for_test(&self, hook: Option<MergeStageHook>) {
        *self.merge_stage_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    async fn fire_merge_stage_hook(&self, stage: &'static str) {
        let hook = self
            .merge_stage_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(h) = hook {
            let _ = tokio::task::spawn_blocking(move || h(stage)).await;
        }
    }

    fn begin_in_flight_merge(&self, task_id: &str) -> Result<InFlightM3MergeGuard, M1Error> {
        let mut gate = self.drain_gate.lock().unwrap_or_else(|e| e.into_inner());
        if gate.draining || self.draining_for_update.load(Ordering::SeqCst) {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_DAEMON_DRAINING_FOR_UPDATE: daemon is paused for pending update installation",
            ));
        }
        gate.next_seq = gate.next_seq.wrapping_add(1);
        let seq = gate.next_seq;
        gate.in_flight_merges.insert(
            seq,
            InFlightM3Merge {
                task_id: task_id.to_owned(),
                status: "merging",
                detail: format!("{task_id} (m3.task.merge)"),
            },
        );
        Ok(InFlightM3MergeGuard {
            gate: Arc::clone(&self.drain_gate),
            seq,
        })
    }

    fn check_not_draining(&self) -> Result<(), M1Error> {
        let gate = self.drain_gate.lock().unwrap_or_else(|e| e.into_inner());
        if gate.draining || self.draining_for_update.load(Ordering::SeqCst) {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_DAEMON_DRAINING_FOR_UPDATE: daemon is paused for pending update installation",
            ));
        }
        Ok(())
    }

    /// Loads the mTLS identity for an external always-on Home (`WOVRA_REMOTE_HOME_IDENTITY`), so
    /// that the desktop can dispatch to and inspect it (P0-2). An unreadable identity counts as
    /// none here, except for a paired replica: it has no other Home it could mean.
    fn remote_home_identity(&self) -> Result<Option<PairedIdentity>, M1Error> {
        match self.remote_home_identity_strict() {
            Err(_) if self.m2.mode().may_run_home() => Ok(None),
            other => other,
        }
    }

    /// Strict remote Home identity loader for update preflight: if `WOVRA_REMOTE_HOME_IDENTITY`
    /// is configured, any read/parse failure is surfaced as an explicit error (fail-closed).
    fn remote_home_identity_strict(&self) -> Result<Option<PairedIdentity>, M1Error> {
        let Some(path) = &self.remote_home_path else {
            if self.m2.mode().may_run_home() {
                return Ok(None);
            }
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_REMOTE_HOME_IDENTITY: mode paired-remote needs WOVRA_REMOTE_HOME_IDENTITY",
            ));
        };
        let raw = fs::read_to_string(path).map_err(|e| {
            M1Error::new(
                ErrorCode::Io,
                format!("ERR_REMOTE_HOME_IDENTITY: cannot read {path:?}: {e}"),
            )
        })?;
        let id: PairedIdentity = serde_json::from_str(&raw).map_err(|e| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                format!("ERR_REMOTE_HOME_IDENTITY: invalid identity JSON: {e}"),
            )
        })?;
        Ok(Some(id))
    }

    /// Returns all active / transitional M3 multi-machine tasks: any task with an active attempt
    /// OR in a non-terminal active/transitional state (`leased`, `claimed`, `running`, `verifying`,
    /// `reconciling`, `cancel_requested`, `pause_requested`). Never swallows Home query errors (P0-1).
    pub async fn active_transitional_tasks(&self) -> Result<Vec<Value>, M1Error> {
        const ACTIVE_STATES: &[&str] = &[
            "leased",
            "claimed",
            "running",
            "verifying",
            "reconciling",
            "cancel_requested",
            "pause_requested",
        ];
        let tasks = if let Some(rt) = self.m2.running_runtime().await {
            rt.list_m3_tasks(None).map_err(net_err)?
        } else if self.remote_home_path.is_none() {
            // Also for a paired replica: without a Home it cannot have handed out any task.
            Vec::new()
        } else if let Some(remote) = self.remote_home_identity_strict()? {
            admin_list_m3_tasks(&remote, None).await.map_err(net_err)?
        } else {
            Vec::new()
        };
        let in_flight_merges: Vec<(String, &'static str, String)> = {
            let gate = self.drain_gate.lock().unwrap_or_else(|e| e.into_inner());
            gate.in_flight_merges
                .values()
                .map(|m| (m.task_id.clone(), m.status, m.detail.clone()))
                .collect()
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for (tid, st, detail) in in_flight_merges {
            if seen.insert(tid.clone()) {
                out.push(json!({
                    "kind": "m3_task",
                    "id": tid,
                    "status": st,
                    "detail": detail,
                }));
            }
        }
        for t in tasks {
            let st = t.state.trim().to_ascii_lowercase();
            if (t.has_active_attempt || ACTIVE_STATES.contains(&st.as_str()))
                && seen.insert(t.task_id.clone())
            {
                out.push(json!({
                    "kind": "m3_task",
                    "id": t.task_id,
                    "status": st,
                    "detail": format!("{} ({})", t.task_id, t.engine),
                }));
            }
        }
        Ok(out)
    }

    pub async fn call(
        self: &Arc<Self>,
        _session: &AuthenticatedSession,
        method: &str,
        params: &str,
    ) -> Result<Value, M1Error> {
        let raw = if params.trim().is_empty() { "{}" } else { params };
        // A backup is made of, or restored for, a Home on this machine.
        if matches!(method, "m3.backup.create" | "m3.backup.verify_restore") {
            self.m2.mode().check_local_home(method)?;
        }
        match method {
            "m3.fleet.status" => self.fleet_status().await,
            "m3.runner.list" => self.runner_list().await,
            "m3.task.submit" => {
                let p: TaskSubmitParams = parse_args(raw)?;
                self.task_submit(p).await
            }
            "m3.task.list" => {
                let p: TaskListParams = parse_args(raw)?;
                self.task_list(p).await
            }
            "m3.task.merge" => {
                let p: TaskMergeParams = parse_args(raw)?;
                self.task_merge(p).await
            }
            "m3.backup.create" => {
                let p: BackupCreateParams = parse_args(raw)?;
                self.backup_create(p).await
            }
            "m3.backup.verify_restore" => {
                let p: BackupVerifyParams = parse_args(raw)?;
                self.backup_verify_restore(p).await
            }
            "m3.home.confirm_isolation" => {
                let p: ConfirmIsolationParams = parse_args(raw)?;
                self.home_confirm_isolation(p).await
            }
            "m3.drills.run" => {
                let p: DrillsRunParams = parse_args(raw)?;
                self.drills_run(p).await
            }
            "m3.adapters.list" => self.adapters_list().await,
            _ => Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("unknown m3 method {method:?}"),
            )),
        }
    }

    async fn fleet_status(&self) -> Result<Value, M1Error> {
        let (home_scope, backup_supported, home_mode, execute_enabled, old_home_id, old_home_epoch, runners, tasks) =
            if let Some(rt) = self.m2.running_runtime().await {
                let mode = rt.home_mode().map(home_mode_str).unwrap_or("unspecified");
                let exec = rt.execute_enabled();
                let origin = rt.restore_origin().ok().flatten();
                let runners = rt.list_runners().map_err(net_err)?;
                let tasks = rt.list_m3_tasks(None).map_err(net_err)?;
                (
                    "local",
                    true,
                    mode.to_owned(),
                    exec,
                    origin.as_ref().map(|o| o.old_home_id.clone()),
                    origin.as_ref().map(|o| o.old_home_epoch),
                    runners,
                    tasks,
                )
            } else if let Some(remote) = self.remote_home_identity()? {
                let st = admin_home_status(&remote).await.map_err(net_err)?;
                let runners = admin_list_runners(&remote).await.map_err(net_err)?;
                let tasks = admin_list_m3_tasks(&remote, None).await.map_err(net_err)?;
                (
                    "remote",
                    false,
                    st.home_mode,
                    st.execute_enabled,
                    st.old_home_id,
                    st.old_home_epoch,
                    runners,
                    tasks,
                )
            } else {
                let local_exists = self.m2.home_dir().join("home.db").is_file();
                (
                    "stopped",
                    local_exists,
                    "stopped".to_owned(),
                    true,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                )
            };

        let backups = self
            .backups_index
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let drills_summary = self
            .last_drills
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .map(format_drills_json);

        Ok(json!({
            "home_scope": home_scope,
            "daemon_role_mode": self.m2.mode(),
            "backup_supported": backup_supported,
            "home_mode": home_mode,
            "execute_enabled": execute_enabled,
            "old_home_id": old_home_id,
            "old_home_epoch": old_home_epoch,
            "runners": runners,
            "tasks": tasks,
            "backups": backups,
            "drills_summary": drills_summary,
        }))
    }

    async fn runner_list(&self) -> Result<Value, M1Error> {
        let runners = if let Some(rt) = self.m2.running_runtime().await {
            rt.list_runners().map_err(net_err)?
        } else if let Some(remote) = self.remote_home_identity()? {
            admin_list_runners(&remote).await.map_err(net_err)?
        } else {
            Vec::new()
        };
        Ok(json!({ "runners": runners }))
    }

    async fn task_submit(&self, p: TaskSubmitParams) -> Result<Value, M1Error> {
        self.check_not_draining()?;
        let min_iso = p.min_isolation_level.as_deref().map(parse_isolation);
        let spec = M3TaskSubmitSpec {
            task_id: p.task_id,
            session: if p.session.trim().is_empty() {
                "main".to_owned()
            } else {
                p.session
            },
            prompt: p.prompt,
            needs: p.needs,
            pinned_runner: p.pinned_runner.filter(|s| !s.trim().is_empty()),
            verifier_runner: p.verifier_runner.filter(|s| !s.trim().is_empty()),
            engine: p.engine.unwrap_or_else(|| "codex".to_owned()),
            required_model: p.required_model.filter(|s| !s.trim().is_empty()),
            residency: p.residency.filter(|s| !s.trim().is_empty()),
            min_isolation_level: min_iso,
            repo_baseline: p.repo_baseline.filter(|s| !s.trim().is_empty()),
            allowed_paths: p.allowed_paths,
            verify_cmd: p.verify_cmd.filter(|s| !s.trim().is_empty()),
            budget_units: p.budget_units.unwrap_or(1).max(1),
            retry_safe: p.retry_safe.unwrap_or(false),
            history_access: p.history_access.unwrap_or(true),
        };
        let res = if let Some(rt) = self.m2.running_runtime().await {
            rt.submit_m3_task(spec).map_err(net_err)?
        } else if let Some(remote) = self.remote_home_identity()? {
            admin_submit_m3_task(&remote, &spec).await.map_err(net_err)?
        } else {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "Home server is not running and WOVRA_REMOTE_HOME_IDENTITY is not configured",
            ));
        };
        serde_json::to_value(res).map_err(M1Error::from)
    }

    async fn task_list(&self, p: TaskListParams) -> Result<Value, M1Error> {
        let session_filter = p.session.as_deref().filter(|s| !s.trim().is_empty());
        let tasks = if let Some(rt) = self.m2.running_runtime().await {
            rt.list_m3_tasks(session_filter).map_err(net_err)?
        } else if let Some(remote) = self.remote_home_identity()? {
            admin_list_m3_tasks(&remote, session_filter)
                .await
                .map_err(net_err)?
        } else {
            Vec::new()
        };
        Ok(json!({ "tasks": tasks }))
    }

    /// Safe CAS publish of an independently verified M3 task artifact into the desktop workspace
    /// repository (`refs/heads/wovra/m3-<task_id>` by default — NEVER runs `git reset --hard`!) (P0-1, P0-6).
    async fn task_merge(&self, p: TaskMergeParams) -> Result<Value, M1Error> {
        // P0-2: Atomically check `!draining_for_update` and register this in-flight M3 artifact
        // download + CAS publish under the SAME drain lock until completion!
        let _in_flight = self.begin_in_flight_merge(&p.task_id)?;
        let repo_dir = self.workspace_dir.clone().ok_or_else(|| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                "workspace directory is not configured for m3.task.merge",
            )
        })?;
        let tasks = if let Some(rt) = self.m2.running_runtime().await {
            rt.list_m3_tasks(None).map_err(net_err)?
        } else if let Some(remote) = self.remote_home_identity()? {
            admin_list_m3_tasks(&remote, None).await.map_err(net_err)?
        } else {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "Home server is not running and WOVRA_REMOTE_HOME_IDENTITY is not configured",
            ));
        };
        let task = tasks
            .into_iter()
            .find(|t| t.task_id == p.task_id)
            .ok_or_else(|| M1Error::new(ErrorCode::NotFound, format!("task {} not found", p.task_id)))?;
        if task.state != "succeeded" || task.verification_status != "verified" {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "ERR_APPROVAL_BINDING_MISMATCH: task {} is not independently verified (state={}, verification_status={})",
                    p.task_id, task.state, task.verification_status
                ),
            ));
        }
        let manifest = task.artifact_manifest.ok_or_else(|| {
            M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_APPROVAL_BINDING_MISMATCH: task has no artifact_manifest",
            )
        })?;
        let manifest_commit = manifest
            .get("result_commit_or_patch")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let manifest_bundle = manifest
            .get("bundle_or_patch_object")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let handoff_kind = manifest
            .get("handoff_kind")
            .and_then(|v| v.as_str())
            .unwrap_or("git_bundle");
        let manifest_baseline = manifest
            .get("baseline_commit")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        if manifest_commit != p.candidate_sha || manifest_bundle != p.bundle_sha256 {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_APPROVAL_BINDING_MISMATCH: candidate_sha or bundle_sha256 does not match verified ArtifactManifest",
            ));
        }

        // Fetch verified artifact bytes & frozen `M3TaskPayload` (P0-3: required for RestrictedSnapshot!).
        let (bundle_bytes, frozen_payload) = if let Some(rt) = self.m2.running_runtime().await {
            let bytes = rt
                .read_object_for_session(&p.bundle_sha256, &task.session)
                .map_err(net_err)?;
            let pl = rt.get_task_payload(&p.task_id).map_err(net_err)?;
            (bytes, pl)
        } else if let Some(remote) = self.remote_home_identity()? {
            let staging = tempfile::tempdir().map_err(io_err)?;
            let fetched = fetch_object_chunked_with_meta(
                &remote,
                &p.bundle_sha256,
                Some(&task.session),
                Some(staging.path()),
            )
            .await
            .map_err(net_err)?;
            let pl = admin_get_task_payload(&remote, &p.task_id)
                .await
                .map_err(net_err)?;
            (fetched.bytes, pl)
        } else {
            return Err(M1Error::new(ErrorCode::InvalidArgument, "Home unavailable"));
        };
        if hex(&sha256(&bundle_bytes)) != p.bundle_sha256.to_ascii_lowercase() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_INTEGRITY: downloaded artifact sha256 mismatch",
            ));
        }
        self.fire_merge_stage_hook("m3_merge").await;

        let (frozen_baseline, allowed_paths) = if handoff_kind == "restricted_snapshot" {
            let pl = frozen_payload.ok_or_else(|| {
                M1Error::new(
                    ErrorCode::InvalidArgument,
                    "ERR_APPROVAL_BINDING_MISMATCH: missing frozen task payload for restricted_snapshot merge",
                )
            })?;
            let fb = pl
                .baseline_commit
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    M1Error::new(
                        ErrorCode::InvalidArgument,
                        "ERR_APPROVAL_BINDING_MISMATCH: frozen task payload missing baseline_commit",
                    )
                })?;
            let write_paths = pl.write_paths().to_vec();
            if write_paths.is_empty() {
                return Err(M1Error::new(
                    ErrorCode::InvalidArgument,
                    "ERR_APPROVAL_BINDING_MISMATCH: frozen task payload missing allowed_paths for restricted_snapshot merge",
                ));
            }
            if manifest_baseline.trim().is_empty() {
                return Err(M1Error::new(
                    ErrorCode::InvalidArgument,
                    "ERR_APPROVAL_BINDING_MISMATCH: verified manifest missing baseline_commit",
                ));
            }
            (fb, write_paths)
        } else {
            (String::new(), Vec::new())
        };

        let target_branch = p.target_branch.unwrap_or_else(|| "main".to_owned());
        let publish_branch = p
            .publish_branch
            .unwrap_or_else(|| format!("wovra/m3-{}", p.task_id));
        let expected_head = p.expected_target_sha.clone();
        let expected_candidate = p.candidate_sha.clone();
        let publish_ref = format!("refs/heads/{publish_branch}");
        let handoff_kind_owned = handoff_kind.to_owned();
        let merge_msg = format!("wovra(m3-restricted): {}", p.task_id);
        let commit = tokio::task::spawn_blocking(move || {
            if handoff_kind_owned == "restricted_snapshot" {
                safe_cas_publish_restricted_snapshot(
                    &repo_dir,
                    &target_branch,
                    &publish_branch,
                    &expected_head,
                    &frozen_baseline,
                    &manifest_baseline,
                    &expected_candidate,
                    &allowed_paths,
                    &merge_msg,
                    &bundle_bytes,
                )
            } else {
                safe_cas_publish_bundle(
                    &repo_dir,
                    &target_branch,
                    &publish_branch,
                    &expected_head,
                    &expected_candidate,
                    &bundle_bytes,
                )
            }
        })
        .await
        .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?
        .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, e.to_string()))?;

        Ok(json!({
            "merged": true,
            "task_id": p.task_id,
            "publish_ref": publish_ref,
            "candidate_sha": commit,
            "expected_target_sha": p.expected_target_sha,
            "bundle_sha256": p.bundle_sha256,
        }))
    }

    async fn backup_create(&self, p: BackupCreateParams) -> Result<Value, M1Error> {
        let rt_opt = self.m2.running_runtime().await;
        // P1-8: Strictly bind backups to the selected Home — NEVER create/backup an empty local
        // home.db when connected to a remote Home (`WOVRA_REMOTE_HOME_IDENTITY`)!
        if rt_opt.is_none() && self.remote_home_identity()?.is_some() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_REMOTE_BACKUP_UNSUPPORTED: connected to a remote Home without remote backup support; run `wovra backup create` on the Home host",
            ));
        }
        if p.passphrase.len() < 8 {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "backup passphrase must be at least 8 characters",
            ));
        }
        let home_dir = self.m2.home_dir().to_path_buf();
        if rt_opt.is_none() && !home_dir.join("home.db").is_file() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_HOME_NOT_INITIALIZED: local Home database does not exist; refusing to create empty backup",
            ));
        }
        fs::create_dir_all(&self.backups_dir).map_err(io_err)?;
        let now_ms = wall_now_ms();
        let file_name = format!("home-backup-{now_ms}.wovrabk");
        let out_path = self.backups_dir.join(file_name);

        let out_for_task = out_path.clone();
        let pass = p.passphrase;
        let summary =
            tokio::task::spawn_blocking(move || -> Result<BackupCreateSummary, M1Error> {
                if let Some(rt) = rt_opt {
                    rt.create_encrypted_backup(&out_for_task, &pass)
                        .map_err(net_err)
                } else {
                    let db = HomeDb::open(&home_dir, Durability::Full)
                        .map_err(|e| M1Error::new(ErrorCode::Storage, e.to_string()))?;
                    create_encrypted_backup(&db, &out_for_task, &pass)
                        .map_err(|e| M1Error::new(ErrorCode::Storage, e.to_string()))
                }
            })
            .await
            .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))??;

        let entry = BackupIndexEntry::from(summary.clone());
        if let Ok(mut guard) = self.backups_index.lock() {
            guard.insert(0, entry);
            save_backups_index(&self.backups_dir, &guard);
        }

        // Never echo or log the passphrase!
        Ok(json!({
            "backup_id": summary.backup_id,
            "path": summary.path,
            "object_count": summary.object_count,
            "total_bytes": summary.total_bytes,
            "sha256": summary.sha256,
            "created_at_ms": summary.created_at_ms,
        }))
    }

    async fn backup_verify_restore(&self, p: BackupVerifyParams) -> Result<Value, M1Error> {
        if self.m2.running_runtime().await.is_none() && self.remote_home_identity()?.is_some() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_REMOTE_BACKUP_UNSUPPORTED: connected to a remote Home without remote backup support",
            ));
        }
        let backup_path = PathBuf::from(&p.backup_path);
        if !backup_path.is_file() {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                format!("backup file not found: {}", backup_path.display()),
            ));
        }
        let pass = p.passphrase;
        let summary = tokio::task::spawn_blocking(move || {
            let verify = verify_encrypted_backup(&backup_path, &pass)
                .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, e.to_string()))?;
            if !verify.ok {
                return Ok::<_, M1Error>(verify);
            }
            // Run a real atomic isolated restore drill into a fresh non-existent target dir inside tmp.
            let tmp = tempfile::tempdir().map_err(io_err)?;
            let drill_target = tmp.path().join("restored-home");
            let now = wovra_core::Now {
                mono_ms: 0,
                wall_ms: wall_now_ms(),
            };
            let (_db, _dec, restored_summary) = restore_encrypted_backup(
                &backup_path,
                &pass,
                &drill_target,
                "home-restore-drill",
                now,
            )
            .map_err(|e| M1Error::new(ErrorCode::Storage, e.to_string()))?;
            Ok(restored_summary)
        })
        .await
        .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))??;

        Ok(json!({
            "ok": summary.ok,
            "home_mode": summary.home_mode,
            "verified_objects": summary.verified_objects,
            "missing_objects": summary.missing_objects.len(),
            "tampered_objects": summary.tampered_objects.len(),
            "missing_object_digests": summary.missing_objects,
            "tampered_object_digests": summary.tampered_objects,
            "can_confirm_isolation": summary.can_confirm_isolation,
            "pki_restored": summary.pki_restored,
            "old_home_id": summary.old_home_id,
            "old_home_epoch": summary.old_home_epoch,
        }))
    }

    async fn home_confirm_isolation(&self, p: ConfirmIsolationParams) -> Result<Value, M1Error> {
        let proof = p.proof.or_else(|| {
            p.sealed_receipt
                .map(|receipt| IsolationProof::SealedReceipt { receipt })
                .or_else(|| {
                    p.external_attestation
                        .map(|operator_reason| IsolationProof::ExternalAttestation { operator_reason })
                })
        });
        if let Some(rt) = self.m2.running_runtime().await {
            let mode = rt
                .confirm_isolation(&p.old_home_id, p.old_home_epoch, proof)
                .map_err(net_err)?;
            let confirmed = mode == HomeMode::Active;
            Ok(json!({
                "home_mode": home_mode_str(mode),
                "confirmed": confirmed,
            }))
        } else if let Some(remote) = self.remote_home_identity()? {
            let mode = admin_confirm_isolation(
                &remote,
                &p.old_home_id,
                p.old_home_epoch,
                proof.as_ref(),
            )
            .await
            .map_err(net_err)?;
            Ok(json!({
                "home_mode": mode,
                "confirmed": mode == "active",
            }))
        } else {
            Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "Home server is not running; call m2.home.start first",
            ))
        }
    }

    async fn drills_run(self: &Arc<Self>, p: DrillsRunParams) -> Result<Value, M1Error> {
        let iterations = p.iterations_per_drill.unwrap_or(100).clamp(1, 500);
        let report = tokio::task::spawn_blocking(move || run_all_drills(iterations))
            .await
            .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?;
        let json_val = format_drills_json(report.clone());
        if let Ok(mut guard) = self.last_drills.lock() {
            *guard = Some(report);
        }
        Ok(json_val)
    }

    async fn adapters_list(&self) -> Result<Value, M1Error> {
        let infos = tokio::task::spawn_blocking(discover_all_adapters)
            .await
            .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?;
        let adapters: Vec<Value> = infos
            .into_iter()
            .map(|info| {
                let kind = match info.engine {
                    AgentEngineKind::Codex => "cli_exec_json",
                    AgentEngineKind::ClaudeCode => "cli_stream_json",
                    AgentEngineKind::AcpStdio => "acp_stdio_jsonrpc",
                    AgentEngineKind::Scripted => "scripted",
                };
                json!({
                    "id": info.engine.as_str(),
                    "kind": kind,
                    "available": info.available,
                    "capabilities": {
                        "resume": info.capabilities.resume,
                        "cancel": info.capabilities.cancel,
                        "steer": info.capabilities.steer,
                        "streaming": info.capabilities.streaming,
                    },
                    "protocol_version": info.capabilities.protocol_version,
                    "capabilities_known": info.capabilities_known,
                    "binary_path": info.binary_path,
                    "version": info.version,
                    "sandbox_mode": info.sandbox_mode,
                    "error_code": info.error_code,
                    "detail": info.detail,
                })
            })
            .collect();
        Ok(json!({ "adapters": adapters }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskSubmitParams {
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    session: String,
    prompt: String,
    #[serde(default)]
    needs: Vec<String>,
    #[serde(default)]
    pinned_runner: Option<String>,
    #[serde(default)]
    verifier_runner: Option<String>,
    #[serde(default)]
    engine: Option<String>,
    #[serde(default)]
    required_model: Option<String>,
    #[serde(default)]
    residency: Option<String>,
    #[serde(default)]
    min_isolation_level: Option<String>,
    #[serde(default)]
    repo_baseline: Option<String>,
    #[serde(default)]
    allowed_paths: Vec<String>,
    #[serde(default)]
    verify_cmd: Option<String>,
    #[serde(default)]
    budget_units: Option<u64>,
    #[serde(default)]
    retry_safe: Option<bool>,
    #[serde(default)]
    history_access: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskListParams {
    #[serde(default)]
    session: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskMergeParams {
    task_id: String,
    candidate_sha: String,
    expected_target_sha: String,
    bundle_sha256: String,
    #[serde(default)]
    target_branch: Option<String>,
    #[serde(default)]
    publish_branch: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupCreateParams {
    passphrase: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupVerifyParams {
    backup_path: String,
    passphrase: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmIsolationParams {
    old_home_id: String,
    old_home_epoch: u64,
    #[serde(default)]
    proof: Option<IsolationProof>,
    #[serde(default)]
    sealed_receipt: Option<SignedSealedReceipt>,
    #[serde(default)]
    external_attestation: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DrillsRunParams {
    #[serde(default)]
    iterations_per_drill: Option<usize>,
}

fn parse_args<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, M1Error> {
    serde_json::from_str(raw)
        .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, format!("parameters: {e}")))
}

fn net_err(e: wovra_net::NetError) -> M1Error {
    match e {
        wovra_net::NetError::NotFound(m) => M1Error::new(ErrorCode::NotFound, m),
        wovra_net::NetError::Storage(m) => M1Error::new(ErrorCode::Storage, m),
        other => M1Error::new(ErrorCode::InvalidArgument, other.to_string()),
    }
}

fn io_err(e: std::io::Error) -> M1Error {
    M1Error::new(ErrorCode::Io, e.to_string())
}

fn home_mode_str(m: HomeMode) -> &'static str {
    match m {
        HomeMode::Active => "active",
        HomeMode::RestoredReadOnly => "restored_read_only",
        HomeMode::Sealed => "sealed",
        HomeMode::Unspecified => "unspecified",
    }
}

fn parse_isolation(s: &str) -> IsolationLevel {
    match s.to_ascii_lowercase().as_str() {
        "none" => IsolationLevel::None,
        "workspace_sandbox" | "sandbox" => IsolationLevel::WorkspaceSandbox,
        "container" => IsolationLevel::Container,
        "micro_vm" | "microvm" => IsolationLevel::MicroVm,
        _ => IsolationLevel::Worktree,
    }
}

fn format_drills_json(report: DrillsReport) -> Value {
    let drills: Vec<Value> = report
        .drills
        .into_iter()
        .map(|d| {
            json!({
                "name": d.name,
                "iterations": d.iterations,
                "passed": d.passed,
                "failed": d.failed,
                "sample_trace_ids": d.sample_trace_ids,
            })
        })
        .collect();
    json!({
        "ok": report.ok,
        "total_iterations": report.total_iterations,
        "drills": drills,
    })
}

fn wall_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn load_backups_index(dir: &Path) -> Vec<BackupIndexEntry> {
    let p = dir.join("index.json");
    fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_backups_index(dir: &Path, entries: &[BackupIndexEntry]) {
    let _ = fs::create_dir_all(dir);
    let p = dir.join("index.json");
    if let Ok(raw) = serde_json::to_string_pretty(entries) {
        let _ = fs::write(p, raw);
    }
}
