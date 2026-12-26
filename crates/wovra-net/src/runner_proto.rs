//! M3 Runner wire types, capability descriptors, routing constraints, and independent
//! verification messages carried over mTLS 1.3 WSS `/v1/runner`.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

/// M1-compatible project check file `<workspace>/.wovra/verify.json` (P1-4).
/// Strictly matches `wovra-m1`'s `ProjectChecks` schema (`#[serde(deny_unknown_fields)]`) so
/// M1 and M3 share `.wovra/verify.json` with 100% compatibility!
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectVerifyPolicyFile {
    #[serde(default)]
    pub verify_cmd: Option<String>,
    #[serde(default)]
    pub combo_test_cmd: Option<String>,
}

/// Dedicated M3 extension policy file `<workspace>/.wovra/m3-policy.json` (P0-3, P1-4).
/// Strictly validated with `#[serde(deny_unknown_fields)]` and reloaded live on every new submit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectM3PolicyFile {
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub default_engine: Option<String>,
    #[serde(default)]
    pub default_isolation: Option<IsolationLevel>,
}

/// Consistent per-submit snapshot resolved from explicit CLI overrides + live disk policy files (P0-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProjectPolicy {
    pub verify_cmd: Option<String>,
    pub allowed_paths: Vec<String>,
    pub default_engine: String,
    pub default_min_isolation: IsolationLevel,
}

/// Server-side project defaults used to freeze `baseline_commit`, `verify_cmd`, `engine`,
/// `min_isolation`, and `allowed_paths` BEFORE core dispatch on ordinary client `Submit` and
/// management `submit_m3_task` (P0-1, P0-3, P0-4, P1-4).
///
/// Explicitly separates CLI/config overrides (`default_verify_cmd`, `default_allowed_paths`,
/// `cli_engine_override`, `cli_isolation_override`) from live disk policy files
/// (`.wovra/verify.json` + `.wovra/m3-policy.json`) which are NEVER cached at startup and are
/// re-read & validated atomically on every new submit!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectTaskDefaults {
    #[serde(default)]
    pub repo_dir: Option<PathBuf>,
    #[serde(default)]
    pub default_baseline_commit: Option<String>,
    #[serde(default = "default_engine")]
    pub default_engine: String,
    /// Explicit CLI/test override for `verify_cmd` (takes precedence over `.wovra/verify.json`).
    #[serde(default)]
    pub default_verify_cmd: Option<String>,
    #[serde(default = "default_min_isolation")]
    pub default_min_isolation: IsolationLevel,
    /// Explicit CLI/test override for `allowed_paths` (takes precedence over `.wovra/m3-policy.json`).
    #[serde(default)]
    pub default_allowed_paths: Vec<String>,
    /// Explicit CLI override for default engine (distinguished from built-in `"codex"` fallback).
    #[serde(default)]
    pub cli_engine_override: Option<String>,
    /// Explicit CLI override for default isolation (distinguished from built-in fallback).
    #[serde(default)]
    pub cli_isolation_override: Option<IsolationLevel>,
    /// When `true` (production `wovrad` local Home and `wovra home start`), BOTH `baseline_commit`
    /// and `verify_cmd` MUST resolve before dispatch — refuses dispatching tasks with empty baseline
    /// or empty verify command (P0-1).
    #[serde(default)]
    pub enforce_frozen_baseline_and_verify: bool,
}

fn default_min_isolation() -> IsolationLevel {
    IsolationLevel::Worktree
}

impl Default for ProjectTaskDefaults {
    fn default() -> Self {
        Self {
            repo_dir: None,
            default_baseline_commit: None,
            default_engine: default_engine(),
            default_verify_cmd: None,
            default_min_isolation: IsolationLevel::Worktree,
            default_allowed_paths: Vec::new(),
            cli_engine_override: None,
            cli_isolation_override: None,
            enforce_frozen_baseline_and_verify: false,
        }
    }
}

impl ProjectTaskDefaults {
    /// Builds production `ProjectTaskDefaults` bound to a desktop/Home workspace repository (P0-1, P0-3).
    /// Intentionally does NOT cache `.wovra/verify.json` or `.wovra/m3-policy.json` at startup —
    /// both policy files are loaded live and validated on every new task submission!
    pub fn from_workspace_dir(repo_dir: PathBuf) -> Self {
        Self {
            repo_dir: Some(repo_dir),
            default_min_isolation: IsolationLevel::WorkspaceSandbox,
            enforce_frozen_baseline_and_verify: true,
            ..Self::default()
        }
    }

    fn read_optional_json_policy<T: serde::de::DeserializeOwned + Default>(
        path: &std::path::Path,
        label: &str,
    ) -> std::result::Result<T, String> {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str::<T>(&raw)
                .map_err(|e| format!("ERR_POLICY_INVALID: {label}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(format!("ERR_POLICY_INVALID: failed to read {label}: {e}")),
        }
    }

    /// Reads and validates `.wovra/verify.json` + `.wovra/m3-policy.json` live from disk on every
    /// new submit (single consistent snapshot per submit), merging with explicit CLI overrides (P0-3, P1-4).
    /// Malformed or unreadable policy files fail closed with `Err("ERR_POLICY_INVALID: ...")`!
    pub fn load_live_policy_snapshot(&self) -> std::result::Result<ResolvedProjectPolicy, String> {
        let (verify_file, m3_file) = if let Some(ref repo) = self.repo_dir {
            let v = Self::read_optional_json_policy::<ProjectVerifyPolicyFile>(
                &repo.join(".wovra").join("verify.json"),
                ".wovra/verify.json",
            )?;
            let m = Self::read_optional_json_policy::<ProjectM3PolicyFile>(
                &repo.join(".wovra").join("m3-policy.json"),
                ".wovra/m3-policy.json",
            )?;
            (v, m)
        } else {
            (
                ProjectVerifyPolicyFile::default(),
                ProjectM3PolicyFile::default(),
            )
        };

        let verify_cmd = self
            .default_verify_cmd
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| verify_file.verify_cmd.filter(|s| !s.trim().is_empty()));
        let allowed_paths = if !self.default_allowed_paths.is_empty() {
            self.default_allowed_paths.clone()
        } else {
            m3_file.allowed_paths
        };
        let default_engine = self
            .cli_engine_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| m3_file.default_engine.filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| self.default_engine.clone());
        let default_min_isolation = self
            .cli_isolation_override
            .or(m3_file.default_isolation)
            .unwrap_or(self.default_min_isolation);

        Ok(ResolvedProjectPolicy {
            verify_cmd,
            allowed_paths,
            default_engine,
            default_min_isolation,
        })
    }
}

/// Network deployment morphology for Home (ADR §9.1 R3, §9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    #[default]
    LanDirect,
    PublicDirectMtls,
}

/// Ordered execution isolation level reported by a Runner and required by tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationLevel {
    #[default]
    None,
    Worktree,
    WorkspaceSandbox,
    Container,
    MicroVm,
}

impl IsolationLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            IsolationLevel::None => "none",
            IsolationLevel::Worktree => "worktree",
            IsolationLevel::WorkspaceSandbox => "workspace_sandbox",
            IsolationLevel::Container => "container",
            IsolationLevel::MicroVm => "micro_vm",
        }
    }
}

/// Rich capability snapshot advertised by a Runner on `/v1/runner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerCapabilities {
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub toolchains: Vec<String>,
    #[serde(default)]
    pub repo_baselines: Vec<String>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub isolation_level: IsolationLevel,
    pub free_slots: u32,
    pub on_ac_power: bool,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub residency: Option<String>,
    #[serde(default)]
    pub cost_tier: u32,
    #[serde(default)]
    pub verified_platform: bool,
    #[serde(default)]
    pub arbitrary_cli_allowed: bool,
    #[serde(default = "default_true")]
    pub healthy: bool,
    /// Explicitly separates execution capability from independent verification (P0-2).
    /// Verifier-only runners set `can_execute = false` and advertise 0 execution slots.
    #[serde(default = "default_true")]
    pub can_execute: bool,
    /// Whether this runner is able to perform independent verification leases (P0-2).
    #[serde(default = "default_true")]
    pub can_verify: bool,
    /// Exact execution engines configured on this runner (e.g. `["codex", "claude", "acp"]`) (P0-2).
    #[serde(default = "default_supported_engines")]
    pub supported_engines: Vec<String>,
    /// Per-engine exact model bindings (e.g. `{"codex": ["gpt-5.4"], "claude": ["claude-sonnet-4"]}`) (P0-5).
    /// When non-empty, a model advertised under engine A NEVER satisfies a task targeting engine B!
    #[serde(default)]
    pub engine_models: BTreeMap<String, Vec<String>>,
}

fn default_true() -> bool {
    true
}

fn default_supported_engines() -> Vec<String> {
    vec!["codex".to_owned()]
}

impl Default for RunnerCapabilities {
    fn default() -> Self {
        Self {
            os: String::new(),
            arch: String::new(),
            toolchains: Vec::new(),
            repo_baselines: Vec::new(),
            models: Vec::new(),
            isolation_level: IsolationLevel::None,
            free_slots: 0,
            on_ac_power: false,
            labels: Vec::new(),
            residency: None,
            cost_tier: 0,
            verified_platform: false,
            arbitrary_cli_allowed: false,
            healthy: true,
            can_execute: true,
            can_verify: true,
            supported_engines: default_supported_engines(),
            engine_models: BTreeMap::new(),
        }
    }
}

impl RunnerCapabilities {
    /// Strict per-engine model check (P0-5): if `engine_models` is configured, ONLY models
    /// explicitly bound to `engine` qualify; never allows cross-engine model bleed!
    pub fn supports_engine_model(&self, engine: &str, model: &str) -> bool {
        let eng = engine.trim().to_ascii_lowercase();
        if !self.can_execute
            || !self
                .supported_engines
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&eng))
        {
            return false;
        }
        if !self.engine_models.is_empty() {
            return self
                .engine_models
                .iter()
                .any(|(k, mods)| k.eq_ignore_ascii_case(&eng) && mods.iter().any(|m| m == model));
        }
        self.models.iter().any(|m| m == model)
    }

    /// Returns the flattened capability tag set advertised to `wovra_core`'s `Heartbeat`.
    pub fn capability_tags(&self) -> Vec<String> {
        let mut tags = BTreeSet::new();
        if !self.os.is_empty() {
            tags.insert(self.os.clone());
        }
        if !self.arch.is_empty() {
            tags.insert(self.arch.clone());
        }
        for t in &self.toolchains {
            if !t.is_empty() {
                tags.insert(t.clone());
            }
        }
        for l in &self.labels {
            if !l.is_empty() {
                tags.insert(l.clone());
            }
        }
        if self.can_execute {
            tags.insert("role:execute".into());
            for eng in &self.supported_engines {
                let norm = eng.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    tags.insert(format!("engine:{norm}"));
                }
            }
            if !self.engine_models.is_empty() {
                for (eng, mods) in &self.engine_models {
                    let norm = eng.trim().to_ascii_lowercase();
                    if self
                        .supported_engines
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&norm))
                    {
                        for m in mods {
                            if !m.is_empty() {
                                tags.insert(format!("engine_model:{norm}:{m}"));
                                tags.insert(format!("model:{m}"));
                            }
                        }
                    }
                }
            } else {
                for m in &self.models {
                    if !m.is_empty() {
                        tags.insert(format!("model:{m}"));
                        for eng in &self.supported_engines {
                            let norm = eng.trim().to_ascii_lowercase();
                            if !norm.is_empty() {
                                tags.insert(format!("engine_model:{norm}:{m}"));
                            }
                        }
                    }
                }
            }
        }
        if self.can_verify {
            tags.insert("role:verify".into());
        }
        if let Some(ref r) = self.residency
            && !r.is_empty()
        {
            tags.insert(format!("residency:{r}"));
        }
        // Advertise every isolation tier satisfied up to `self.isolation_level` (P0-3),
        // so `wovra-core` dispatch and Runner claim enforcement strictly reject under-isolated nodes.
        for level in [
            IsolationLevel::Worktree,
            IsolationLevel::WorkspaceSandbox,
            IsolationLevel::Container,
            IsolationLevel::MicroVm,
        ] {
            if self.isolation_level >= level {
                tags.insert(format!("isolation:{}", level.as_str()));
            }
        }
        tags.into_iter().collect()
    }
}

/// Public snapshot of a registered Runner returned by `m3.runner.list` and `m3.fleet.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerSummary {
    pub device_id: String,
    pub os: String,
    pub arch: String,
    pub toolchains: Vec<String>,
    pub repo_baselines: Vec<String>,
    pub models: Vec<String>,
    pub isolation_level: IsolationLevel,
    pub free_slots: u32,
    pub on_ac_power: bool,
    pub labels: Vec<String>,
    pub residency: Option<String>,
    pub cost_tier: u32,
    pub verified_platform: bool,
    pub arbitrary_cli_allowed: bool,
    pub last_heartbeat_ms: u64,
    pub healthy: bool,
    pub online: bool,
    #[serde(default = "default_true")]
    pub can_execute: bool,
    #[serde(default = "default_true")]
    pub can_verify: bool,
    #[serde(default)]
    pub supported_engines: Vec<String>,
    #[serde(default)]
    pub engine_models: BTreeMap<String, Vec<String>>,
}

/// Structured M3 task submission parameters routed by Home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M3TaskSubmitSpec {
    #[serde(default)]
    pub task_id: Option<String>,
    pub session: String,
    pub prompt: String,
    #[serde(default)]
    pub needs: Vec<String>,
    #[serde(default)]
    pub pinned_runner: Option<String>,
    #[serde(default)]
    pub verifier_runner: Option<String>,
    #[serde(default = "default_engine")]
    pub engine: String,
    #[serde(default)]
    pub required_model: Option<String>,
    #[serde(default)]
    pub residency: Option<String>,
    #[serde(default)]
    pub min_isolation_level: Option<IsolationLevel>,
    #[serde(default)]
    pub repo_baseline: Option<String>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub verify_cmd: Option<String>,
    #[serde(default = "default_budget")]
    pub budget_units: u64,
    #[serde(default)]
    pub retry_safe: bool,
    /// `true` uses incremental Git bundle handoff; `false` uses `RestrictedSnapshotManifest` (P1-11).
    #[serde(default = "default_true")]
    pub history_access: bool,
}

/// Immutable content-addressed task input object stored in Home's ObjectStore and referenced
/// by `Submit.input` -> `Lease.input` so Runners execute real user tasks instead of placeholders (P0-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M3TaskPayload {
    pub task_id: String,
    pub session: String,
    pub prompt: String,
    pub engine: String,
    #[serde(default)]
    pub required_model: Option<String>,
    #[serde(default)]
    pub baseline_commit: Option<String>,
    #[serde(default)]
    pub min_isolation_level: IsolationLevel,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub verify_cmd: Option<String>,
    #[serde(default = "default_true")]
    pub history_access: bool,
}

fn default_engine() -> String {
    "codex".to_owned()
}

fn default_budget() -> u64 {
    1
}

/// Result of submitting an M3 routed task on Home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M3TaskSubmitResult {
    pub task_id: String,
    pub command_id: String,
    pub state: String,
    pub routing_reason: String,
    pub assigned_runner: Option<String>,
}

/// Summary view of a task in `m3.task.list` and `m3.fleet.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct M3TaskView {
    pub task_id: String,
    pub session: String,
    pub rev: u64,
    pub state: String,
    #[serde(default)]
    pub has_active_attempt: bool,
    pub engine: String,
    pub assigned_runner: Option<String>,
    pub verifier_runner: Option<String>,
    pub routing_reason: String,
    pub artifact_manifest: Option<serde_json::Value>,
    pub verification_status: String,
    pub created_at_ms: u64,
}

/// JSON control messages exchanged alongside Protobuf `wovra.v1.Envelope` frames on `/v1/runner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunnerControlFrame {
    /// Runner -> Home: advertises rich host capabilities and health.
    RegisterCapabilities(RunnerCapabilities),
    /// Home -> Independent Verifier Runner: requests verification of a completed execution attempt,
    /// carrying Home-derived frozen task constraints so executor-tampered manifests are rejected (P0-5).
    VerifyLease {
        task_id: String,
        #[serde(default)]
        attempt_id: String,
        rev: u64,
        #[serde(default)]
        assignment_id: String,
        session: String,
        executor_device_id: String,
        #[serde(default)]
        manifest_digest: String,
        manifest_json: String,
        #[serde(default)]
        expected_baseline_commit: Option<String>,
        #[serde(default)]
        expected_verify_cmd: Option<String>,
        #[serde(default)]
        expected_allowed_paths: Vec<String>,
        #[serde(default = "default_true")]
        expected_history_access: bool,
    },
    /// Verifier Runner -> Home: reports clean isolated verification result bound to `(task, attempt, rev, assignment_id, manifest)` (P1-4).
    VerifyReport {
        task_id: String,
        #[serde(default)]
        attempt_id: String,
        rev: u64,
        #[serde(default)]
        assignment_id: String,
        #[serde(default)]
        manifest_digest: String,
        #[serde(default)]
        result_commit_or_patch: String,
        passed: bool,
        exit_code: i32,
        log_object: Option<String>,
        summary: String,
    },
    /// Home -> Verifier Runner: explicit acknowledgement that a `VerifyReport` was committed, bound to `assignment_id` (P1-4, P1-10).
    VerifyReportAck {
        task_id: String,
        attempt_id: String,
        #[serde(default)]
        assignment_id: String,
        accepted: bool,
        message: String,
    },
    /// Verifier Runner -> Home: releases an assigned verification back to Home after transient
    /// infrastructure/transfer errors WITHOUT marking the task `Failed` (`passed = false`), bound to `assignment_id` (P1-4, P1-8).
    VerifyRelease {
        task_id: String,
        attempt_id: String,
        rev: u64,
        #[serde(default)]
        assignment_id: String,
        reason: String,
    },
    /// Verifier Runner -> Home: periodically renews an active verification assignment while a
    /// long-running verification command is executing so Home does not prematurely reassign (P1-5).
    /// Strictly bound to `(task_id, attempt_id, rev, assignment_id)`!
    VerifyRenew {
        task_id: String,
        attempt_id: String,
        rev: u64,
        #[serde(default)]
        assignment_id: String,
    },
    /// Home -> Verifier Runner: immediately cancels an active verification assignment when the
    /// task is cancelled while in `Verifying` (P1-3).
    VerifyCancel {
        task_id: String,
        attempt_id: String,
        #[serde(default)]
        assignment_id: String,
        reason: String,
    },
}
