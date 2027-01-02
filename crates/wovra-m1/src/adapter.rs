//! One interface for all coding agents, and what their adapters share (ADR §5.4).
//!
//! An adapter says what its agent can really do. Whatever is missing is refused with
//! [`ErrorCode::CapabilityUnsupported`]; nothing similar is done in its place.

use crate::{
    acp::{AcpAdapter, AcpConfig, SteerOutcome},
    antigravity::{AntigravityAdapter, AntigravityConfig},
    claude::{ClaudeAdapter, ClaudeConfig},
    codex::{self, CodexAdapter, CodexConfig, EngineSpec, RunContext, StreamEvent},
    error::{ErrorCode, M1Error, Result, fail},
    graph::GraphOwner,
    process::ProcessExitProof,
    supervisor::{Supervised, SupervisionError},
    util::{clip, now_wall_ms},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    env, fmt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Instant,
};
pub use wovra_proxy::{
    AttemptChannelToken, BrokerEndpoint, EgressProfile, MonotonicClock, ResumeBoundaryKey, SanitizedToolEnv,
    StrictBrokerHandle, StrippedAccessToken, SubscriptionAuthGate, SubscriptionProxyHandle,
    SystemMonotonicClock, can_access_private_memory,
};

/// Longest message that can be put into a running turn.
const MAX_STEER: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AgentEngineKind {
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "claude", alias = "claude_code")]
    ClaudeCode,
    #[serde(rename = "antigravity", alias = "agy")]
    Antigravity,
    #[serde(rename = "acp", alias = "acp_stdio")]
    AcpStdio,
    #[serde(rename = "scripted")]
    Scripted,
}

impl AgentEngineKind {
    /// The name used in stored attempts, plans and listings.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::ClaudeCode => "claude",
            Self::Antigravity => "antigravity",
            Self::AcpStdio => "acp",
            Self::Scripted => "scripted",
        }
    }
}

impl EngineSpec {
    /// The model that was asked for, if any.
    pub fn model(&self) -> Option<&str> {
        match self {
            Self::Codex { model, .. } | Self::ClaudeCode { model, .. } | Self::Antigravity { model, .. } => {
                model.as_deref()
            }
            Self::AcpStdio { .. } | Self::Scripted { .. } => None,
        }
    }

    pub fn effort(&self) -> Option<&str> {
        match self {
            Self::Codex { effort, .. }
            | Self::ClaudeCode { effort, .. }
            | Self::Antigravity { effort, .. } => effort.as_deref(),
            Self::AcpStdio { .. } | Self::Scripted { .. } => None,
        }
    }

    pub fn kind(&self) -> AgentEngineKind {
        match self {
            Self::Codex { .. } => AgentEngineKind::Codex,
            Self::ClaudeCode { .. } => AgentEngineKind::ClaudeCode,
            Self::Antigravity { .. } => AgentEngineKind::Antigravity,
            Self::AcpStdio { .. } => AgentEngineKind::AcpStdio,
            Self::Scripted { .. } => AgentEngineKind::Scripted,
        }
    }

    pub fn attachments(&self) -> &[AttachmentRef] {
        match self {
            Self::Codex { attachments, .. }
            | Self::ClaudeCode { attachments, .. }
            | Self::Antigravity { attachments, .. }
            | Self::AcpStdio { attachments, .. } => attachments,
            Self::Scripted { .. } => &[],
        }
    }
}

/// Subdirectory inside an attempt's `private` directory where read-only copies of turn
/// attachments are staged (outside `work`, keeping the repository working tree clean).
pub const ATTACHMENTS_DIR_NAME: &str = "wovra-attachments";

/// Metadata and local path for one user-uploaded file or picture delivered to an agent turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRef {
    pub path: PathBuf,
    pub filename: String,
    pub mime_type: String,
    pub byte_size: u64,
    pub is_image: bool,
}

/// Sanitizes an attachment filename into a safe single path component for staging.
pub(crate) fn sanitize_staged_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).trim();
    let mut clean = String::with_capacity(base.len().min(120));
    for ch in base.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            clean.push('_');
        } else {
            clean.push(ch);
        }
        if clean.len() >= 120 {
            break;
        }
    }
    let clean = clean.trim_matches(['.', ' ']);
    if clean.is_empty() || clean == "." || clean == ".." { "attachment".to_owned() } else { clean.to_owned() }
}

/// Stages read-only copies of `attachments` into `<private>/wovra-attachments/<idx>-<safe_filename>`.
/// Opens every source strictly without following symlinks and creates each destination exclusively.
/// Returns updated [`AttachmentRef`] values pointing to the canonical staged paths.
pub(crate) fn stage_attachments_in_private(
    private: &Path,
    attachments: &[AttachmentRef],
) -> Result<Vec<AttachmentRef>> {
    if attachments.is_empty() {
        return Ok(Vec::new());
    }
    let dir = private.join(ATTACHMENTS_DIR_NAME);
    let canonical_dir = crate::util::ensure_private_dir(&dir)?;
    let mut staged = Vec::with_capacity(attachments.len());
    for (idx, att) in attachments.iter().enumerate() {
        let safe_name = sanitize_staged_filename(&att.filename);
        let dest = canonical_dir.join(format!("{}-{safe_name}", idx + 1));
        if dest.parent() != Some(canonical_dir.as_path()) {
            return fail(ErrorCode::PathDenied, "staged attachment escaped attachments directory");
        }
        let mut src_file = open_source_attachment_nofollow(&att.path, &att.filename)?;
        let mut dst_opts = std::fs::OpenOptions::new();
        dst_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts.mode(0o400);
        }
        let mut dst_file = dst_opts.open(&dest).map_err(|e| {
            M1Error::new(
                ErrorCode::PathDenied,
                format!("cannot create staged attachment {:?}: {e}", dest.display()),
            )
        })?;
        let copied = std::io::copy(&mut src_file, &mut dst_file)?;
        dst_file.sync_all()?;
        drop(dst_file);
        let canonical_dest = std::fs::canonicalize(&dest)?;
        if !canonical_dest.starts_with(&canonical_dir) {
            let _ = std::fs::remove_file(&dest);
            return fail(ErrorCode::PathDenied, "staged attachment resolved outside attachments directory");
        }
        staged.push(AttachmentRef {
            path: canonical_dest,
            filename: att.filename.clone(),
            mime_type: att.mime_type.clone(),
            byte_size: copied,
            is_image: att.is_image,
        });
    }
    Ok(staged)
}

fn open_source_attachment_nofollow(path: &Path, filename: &str) -> Result<std::fs::File> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(M1Error::new(
                ErrorCode::NotFound,
                format!("attachment {filename:?} is unavailable for staging: {e}"),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return fail(
            ErrorCode::PathDenied,
            format!("attachment {filename:?} source path is a symlink and cannot be staged"),
        );
    }
    if !meta.file_type().is_file() {
        return fail(ErrorCode::InvalidArgument, format!("attachment {filename:?} is not a regular file"));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
            return M1Error::new(
                ErrorCode::PathDenied,
                format!("attachment {filename:?} source path is a symlink and cannot be staged"),
            );
        }
        if e.kind() == std::io::ErrorKind::NotFound {
            M1Error::new(ErrorCode::NotFound, format!("attachment {filename:?} is unavailable: {e}"))
        } else {
            M1Error::from(e)
        }
    })?;
    if !file.metadata()?.is_file() {
        return fail(ErrorCode::InvalidArgument, format!("attachment {filename:?} is not a regular file"));
    }
    Ok(file)
}

/// Formats a structured `[Attached Files]` manifest block for agent prompts.
pub fn format_attachments_manifest(attachments: &[AttachmentRef]) -> String {
    if attachments.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "[Attached Files]\nThe user attached the following read-only files (stored outside the repository):\n",
    );
    for (idx, att) in attachments.iter().enumerate() {
        let kind = if att.is_image { "image" } else { "file" };
        out.push_str(&format!(
            "{}. {} ({}, {}, {} bytes) -> {}\n",
            idx + 1,
            att.filename,
            kind,
            att.mime_type,
            att.byte_size,
            att.path.display()
        ));
    }
    out
}

/// Appends the structured `[Attached Files]` manifest block to `prompt` when attachments are present.
pub fn append_attachments_manifest(prompt: &str, attachments: &[AttachmentRef]) -> String {
    if attachments.is_empty() {
        return prompt.to_owned();
    }
    let manifest = format_attachments_manifest(attachments);
    if prompt.trim().is_empty() { manifest } else { format!("{prompt}\n\n{manifest}") }
}

/// Returns the common parent attachments directory when all attachments reside under it.
pub(crate) fn attachments_dir_of(private: &Path, attachments: &[AttachmentRef]) -> Option<PathBuf> {
    if attachments.is_empty() {
        return None;
    }
    let candidate = private.join(ATTACHMENTS_DIR_NAME);
    if candidate.is_dir() {
        return Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
    }
    attachments.first().and_then(|a| a.path.parent()).map(Path::to_path_buf)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineCapabilities {
    /// Continues an earlier session of the agent.
    pub resume: bool,
    /// Ends a running turn.
    pub cancel: bool,
    /// Accepts further messages while a turn is running.
    pub steer: bool,
    /// Reports progress while a turn is running.
    pub streaming: bool,
    pub protocol_version: String,
}

/// Progress of a turn. Credentials have been removed from every field.
pub type AgentStreamEvent = StreamEvent;

// ------------------------------------------------ cross-mode resume guard (ADR-002 §2.1 #2)

/// Decision returned by [`SessionResumeGate`] before allowing `session/resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResumeDecision {
    AllowResume { session_id: String },
    FreshSessionRequired(String),
}

/// Live model & memory authorization re-checks that MUST succeed on every resume or checkpoint load.
///
/// Defaults fail-closed (`model_authorized = false`, `memory_authorized = false`) so callers
/// must explicitly attest positive live authorization via [`ResumeAuthRecheck::verified`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeAuthRecheck {
    pub model_authorized: bool,
    pub memory_authorized: bool,
    /// Set to `true` if the session has or may inject `BuddyPrivate` memory; enforces U2xU3 ban.
    pub carries_private_memory: bool,
}

impl ResumeAuthRecheck {
    /// Constructs a positive live authorization re-check result.
    pub fn verified(carries_private_memory: bool) -> Self {
        Self { model_authorized: true, memory_authorized: true, carries_private_memory }
    }
}

/// Trusted persisted session record stored by Wovra when a session is created (ADR-002 §2.1 #2).
///
/// The resume gate loads this record from [`PersistedSessionRegistry`] and checks
/// `ephemeral_home_path` live on disk so a deleted ephemeral `$HOME` ALWAYS forces `session/new`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedSessionRecord {
    pub boundary_key: ResumeBoundaryKey,
    pub ephemeral_home_path: PathBuf,
}

/// Host-owned registry of trusted prior session records used to verify `session/resume`
/// authoritatively instead of trusting caller-supplied prior keys or `home_survived` booleans.
#[derive(Debug, Clone, Default)]
pub struct PersistedSessionRegistry(Arc<RwLock<HashMap<String, PersistedSessionRecord>>>);

impl PersistedSessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, session_id: impl Into<String>, record: PersistedSessionRecord) {
        self.0.write().unwrap_or_else(PoisonError::into_inner).insert(session_id.into(), record);
    }

    pub fn get(&self, session_id: &str) -> Option<PersistedSessionRecord> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).get(session_id).cloned()
    }

    pub fn remove(&self, session_id: &str) -> Option<PersistedSessionRecord> {
        self.0.write().unwrap_or_else(PoisonError::into_inner).remove(session_id)
    }
}

/// Authoritative launch state derived by the host/scheduler for the launching turn (NOT supplied
/// by untrusted task specs). Used by [`SessionResumeGate::check_resume_authoritative`] to construct
/// the current 12-field [`ResumeBoundaryKey`] and verify live authorization before `session/resume`.
///
/// `provider_account_id`, `model`, `policy_generation`, and `accesses_buddy_private` are `Option`
/// so callers NEVER fabricate placeholders like `"local"`, `"acp-default"`, `1`, or `false` —
/// missing authoritative evidence forces `session/new`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeResumeLaunchState {
    pub account_id: String,
    pub workspace_id: String,
    pub buddy_id: String,
    pub device_id: String,
    pub engine_identity: String,
    pub provider_account_id: Option<String>,
    pub egress_profile: EgressProfile,
    pub model: Option<String>,
    pub policy_generation: Option<u64>,
    pub memory_auth_version: u64,
    pub baseline_digest: String,
    pub live_model_authorized: bool,
    pub live_memory_authorized: bool,
    pub accesses_buddy_private: Option<bool>,
}

impl AuthoritativeResumeLaunchState {
    /// Derives the authoritative 12-field [`ResumeBoundaryKey`] for `session_id` from resolved
    /// launch parameters, returning `None` if `provider_account_id`, `model`, or
    /// `policy_generation` is missing/blank.
    pub fn derive_current_key(&self, session_id: &str) -> Option<ResumeBoundaryKey> {
        let provider_account_id =
            self.provider_account_id.as_deref().map(str::trim).filter(|s| !s.is_empty())?.to_owned();
        let model = self.model.as_deref().map(str::trim).filter(|s| !s.is_empty())?.to_owned();
        let policy_generation = self.policy_generation?;
        Some(ResumeBoundaryKey {
            account_id: self.account_id.clone(),
            workspace_id: self.workspace_id.clone(),
            buddy_id: self.buddy_id.clone(),
            session_id: session_id.to_owned(),
            device_id: self.device_id.clone(),
            engine_identity: self.engine_identity.clone(),
            provider_account_id,
            egress_profile: self.egress_profile,
            model,
            policy_generation,
            memory_auth_version: self.memory_auth_version,
            baseline_digest: self.baseline_digest.clone(),
        })
    }
}

/// Cross-mode `resume` boundary guard (ADR-002 §2.1 #2).
///
/// Enforces that ANY change across the 12-field [`ResumeBoundaryKey`]—especially
/// `BrokeredStrict` <-> `ScopedEgressSubscription` or provider/engine switches—OR missing registry
/// record, missing authoritative launch state, deleted ephemeral `$HOME` on disk, OR failed live
/// model/memory auth re-check ALWAYS returns [`ResumeDecision::FreshSessionRequired`].
pub struct SessionResumeGate;

impl SessionResumeGate {
    /// Checks whether `prior` may be resumed under `current` boundary parameters assuming positive
    /// live model & memory auth without private memory. Prefer [`Self::check_resume_authoritative`]
    /// at actual launch boundaries.
    pub fn check_resume(
        prior: &ResumeBoundaryKey,
        current: &ResumeBoundaryKey,
        ephemeral_home_destroyed: bool,
    ) -> ResumeDecision {
        Self::check_resume_with_auth(
            prior,
            current,
            ephemeral_home_destroyed,
            &ResumeAuthRecheck::verified(false),
        )
    }

    /// Full resume gate including mandatory live model & memory authorization re-checks.
    pub fn check_resume_with_auth(
        prior: &ResumeBoundaryKey,
        current: &ResumeBoundaryKey,
        ephemeral_home_destroyed: bool,
        auth: &ResumeAuthRecheck,
    ) -> ResumeDecision {
        if ephemeral_home_destroyed {
            return ResumeDecision::FreshSessionRequired(
                "ephemeral $HOME was destroyed; resume cannot be promised".into(),
            );
        }
        if !auth.model_authorized {
            return ResumeDecision::FreshSessionRequired("live model authorization re-check failed".into());
        }
        if !auth.memory_authorized {
            return ResumeDecision::FreshSessionRequired("live memory authorization re-check failed".into());
        }
        if auth.carries_private_memory
            && let Err(e) = can_access_private_memory(current.egress_profile, true)
        {
            return ResumeDecision::FreshSessionRequired(format!(
                "U2xU3 private memory boundary violation on resume: {e}"
            ));
        }
        if let Err(e) = prior.ensure_compatible(current) {
            return ResumeDecision::FreshSessionRequired(e.to_string());
        }
        ResumeDecision::AllowResume { session_id: current.session_id.clone() }
    }

    /// Authoritative launch-bound resume gate (ADR-002 §2.1 #2, P0 #1):
    /// - Loads the trusted prior session record from `registry` (refuses unknown sessions).
    /// - Verifies LIVE on disk that `prior.ephemeral_home_path` still exists as a directory AND
    ///   that the canonicalized `actual_launch_home` mounted for this attempt equals the
    ///   canonicalized `prior.ephemeral_home_path` (a fresh per-attempt `$HOME` ALWAYS forces
    ///   `session/new`).
    /// - Constructs `current_key` authoritatively from `launch` (requiring non-fabricated
    ///   `provider_account_id`, `model`, `policy_generation`, and `accesses_buddy_private`) and
    ///   verifies `actual_egress_profile` / `actual_model` match `launch`.
    pub fn check_resume_authoritative(
        requested_session_id: &str,
        registry: Option<&PersistedSessionRegistry>,
        launch: Option<&AuthoritativeResumeLaunchState>,
        actual_egress_profile: EgressProfile,
        actual_requested_model: Option<&str>,
        actual_accesses_buddy_private: bool,
        actual_launch_home: &Path,
    ) -> ResumeDecision {
        if requested_session_id.trim().is_empty() {
            return ResumeDecision::FreshSessionRequired("empty resume_session id".into());
        }
        let Some(registry) = registry else {
            return ResumeDecision::FreshSessionRequired(
                "unguarded session/resume refused: missing trusted PersistedSessionRegistry".into(),
            );
        };
        let Some(launch) = launch else {
            return ResumeDecision::FreshSessionRequired(
                "unguarded session/resume refused: missing AuthoritativeResumeLaunchState".into(),
            );
        };
        let Some(prior) = registry.get(requested_session_id) else {
            return ResumeDecision::FreshSessionRequired(format!(
                "session {requested_session_id:?} not found in trusted PersistedSessionRegistry"
            ));
        };
        if prior.boundary_key.session_id != requested_session_id {
            return ResumeDecision::FreshSessionRequired(
                "persisted session record session_id does not match requested resume_session".into(),
            );
        }
        if launch.egress_profile != actual_egress_profile {
            return ResumeDecision::FreshSessionRequired(format!(
                "actual launch egress_profile {:?} differs from authoritative launch state {:?}",
                actual_egress_profile, launch.egress_profile
            ));
        }
        let Some(current_key) = launch.derive_current_key(requested_session_id) else {
            return ResumeDecision::FreshSessionRequired(
                "unguarded session/resume refused: missing authoritative resolved model, provider_account_id, or policy_generation"
                    .into(),
            );
        };
        let Some(launch_private_memory) = launch.accesses_buddy_private else {
            return ResumeDecision::FreshSessionRequired(
                "unguarded session/resume refused: missing authoritative BuddyPrivate memory access attestation"
                    .into(),
            );
        };
        if let Some(req_model) = actual_requested_model
            && req_model != current_key.model
        {
            return ResumeDecision::FreshSessionRequired(format!(
                "actual launch model {:?} differs from authoritative launch state {:?}",
                req_model, current_key.model
            ));
        }
        // Live filesystem check: prior preserved $HOME must exist on disk AND match the exact
        // canonicalized $HOME mounted for this launch (never reuse across a fresh per-attempt $HOME).
        let ephemeral_home_destroyed =
            prior.ephemeral_home_path.as_os_str().is_empty() || !prior.ephemeral_home_path.is_dir();
        if !ephemeral_home_destroyed {
            let prior_canon = std::fs::canonicalize(&prior.ephemeral_home_path).ok();
            let actual_canon = std::fs::canonicalize(actual_launch_home).ok();
            match (prior_canon, actual_canon) {
                (Some(p), Some(a)) if p == a => {}
                _ => {
                    return ResumeDecision::FreshSessionRequired(format!(
                        "actual launch $HOME {:?} does not match prior preserved $HOME {:?}; forcing session/new",
                        actual_launch_home, prior.ephemeral_home_path
                    ));
                }
            }
        }
        let auth = ResumeAuthRecheck {
            model_authorized: launch.live_model_authorized,
            memory_authorized: launch.live_memory_authorized,
            carries_private_memory: launch_private_memory || actual_accesses_buddy_private,
        };
        Self::check_resume_with_auth(&prior.boundary_key, &current_key, ephemeral_home_destroyed, &auth)
    }
}

// ----------------------------------------------- upstream usage normalization (ADR-002 §1.4 #3)

/// Whether an upstream usage report represents cumulative totals or a per-turn/per-event delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageReportMode {
    Cumulative,
    Delta,
}

/// Certainty level of normalized token/cost usage for hard budget declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetCertainty {
    VerifiedExact,
    ApproximateNoHardBudget,
    MissingUnknown,
}

/// Scope variant for Claude ACP usage reporting (`acp-extension-claude@97bf87944c39`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeUsageScope {
    TurnDelta,
    SessionCumulative,
    SubagentScoped(String),
}

/// Upstream engine source descriptor for normalizing differing Codex and Claude ACP usage semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamUsageSource {
    /// `acp-extension-codex@7ff0aa3f9a15`: resumed sessions are approximate and root usage
    /// excludes subagents unless explicitly included.
    CodexAcp { session_id: String, resumed_session: bool, includes_subagents: bool },
    /// `acp-extension-claude@97bf87944c39`: differs between turn delta, cumulative session, and
    /// subagent-scoped usage reports.
    ClaudeAcp { session_id: String, scope_kind: ClaudeUsageScope },
    /// Google Antigravity CLI (`agy --output-format stream-json`).
    AntigravityCli { session_id: String },
    /// Generic/unspecified ACP adapter whose provider semantics are unknown.
    /// NEVER guesses Codex vs Claude; ALWAYS yields `ApproximateNoHardBudget` or `MissingUnknown`.
    GenericAcp { session_id: String },
}

/// Normalized upstream ACP usage record (ADR-002 §1.4 #3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedUsageRecord {
    pub usage_scope_id: String,
    pub mode: UsageReportMode,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub missing_report: bool,
    pub late_report: bool,
    pub certainty: BudgetCertainty,
}

impl NormalizedUsageRecord {
    /// Explicitly enforces ADR-002 §1.4 #3 & §2.3 #3: unattended hard budgets are prohibited when
    /// `egress_profile == ScopedEgressSubscription` OR `self.certainty != VerifiedExact`.
    pub fn allows_unattended_hard_budget(&self, egress_profile: EgressProfile) -> Result<()> {
        ensure_unattended_hard_budget_allowed(egress_profile, self.certainty)
    }

    /// Parses raw JSON usage payload from an ACP notification/result and normalizes it according
    /// to `source`.
    pub fn from_acp_json(source: &UpstreamUsageSource, payload: Option<&Value>, late_report: bool) -> Self {
        let Some(obj) = payload.and_then(Value::as_object) else {
            return normalize_upstream_usage(source, None, None, true, late_report);
        };
        let input_tokens = obj.get("inputTokens").or_else(|| obj.get("input_tokens")).and_then(Value::as_u64);
        let output_tokens =
            obj.get("outputTokens").or_else(|| obj.get("output_tokens")).and_then(Value::as_u64);
        let missing = input_tokens.is_none() && output_tokens.is_none();
        normalize_upstream_usage(source, input_tokens, output_tokens, missing, late_report)
    }
}

/// Aggregated normalized usage summary for an entire turn (ADR-002 §1.4 #3).
///
/// Properly accumulates multiple [`UsageReportMode::Delta`] notifications (`(20, 5) + (3, 1) = (23, 6)`),
/// tracks cumulative readings, preserves `late_report` / `missing_report`, and propagates the
/// conservative [`BudgetCertainty`] to the scheduler accounting layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedUsageSummary {
    pub usage_scope_id: String,
    pub mode: UsageReportMode,
    pub total_input_tokens: Option<u64>,
    pub total_output_tokens: Option<u64>,
    pub report_count: u32,
    pub missing_report: bool,
    pub late_report: bool,
    pub certainty: BudgetCertainty,
}

impl NormalizedUsageSummary {
    /// Explicitly enforces ADR-002 §1.4 #3 & §2.3 #3: unattended hard budgets are prohibited when
    /// `egress_profile == ScopedEgressSubscription` OR `self.certainty != VerifiedExact`.
    pub fn allows_unattended_hard_budget(&self, egress_profile: EgressProfile) -> Result<()> {
        ensure_unattended_hard_budget_allowed(egress_profile, self.certainty)
    }
}

fn downgrade_certainty(current: Option<BudgetCertainty>, next: BudgetCertainty) -> BudgetCertainty {
    match (current, next) {
        (None, n) => n,
        (Some(BudgetCertainty::MissingUnknown), _) | (_, BudgetCertainty::MissingUnknown) => {
            BudgetCertainty::MissingUnknown
        }
        (Some(BudgetCertainty::ApproximateNoHardBudget), _)
        | (_, BudgetCertainty::ApproximateNoHardBudget) => BudgetCertainty::ApproximateNoHardBudget,
        (Some(BudgetCertainty::VerifiedExact), BudgetCertainty::VerifiedExact) => {
            BudgetCertainty::VerifiedExact
        }
    }
}

/// Accumulates zero or more normalized upstream usage notifications over a turn into a single
/// [`NormalizedUsageSummary`].
#[derive(Debug, Clone)]
pub struct UsageAccumulator {
    source: UpstreamUsageSource,
    usage_scope_id: Option<String>,
    mode: Option<UsageReportMode>,
    total_input_tokens: Option<u64>,
    total_output_tokens: Option<u64>,
    report_count: u32,
    any_late: bool,
    any_missing: bool,
    certainty: Option<BudgetCertainty>,
}

impl UsageAccumulator {
    pub fn new(source: UpstreamUsageSource) -> Self {
        Self {
            source,
            usage_scope_id: None,
            mode: None,
            total_input_tokens: None,
            total_output_tokens: None,
            report_count: 0,
            any_late: false,
            any_missing: false,
            certainty: None,
        }
    }

    pub fn has_reports(&self) -> bool {
        self.report_count > 0 || self.any_missing
    }

    /// Normalizes `payload` against the trusted `source` and merges it into the running turn total.
    pub fn record_payload(&mut self, payload: &Value, late_report: bool) -> NormalizedUsageRecord {
        let record = NormalizedUsageRecord::from_acp_json(&self.source, Some(payload), late_report);
        self.record(record.clone());
        record
    }

    /// Merges a pre-normalized [`NormalizedUsageRecord`] into the running turn total.
    pub fn record(&mut self, record: NormalizedUsageRecord) {
        self.usage_scope_id = Some(record.usage_scope_id);
        self.any_late |= record.late_report;
        if let Some(prev_mode) = self.mode {
            if prev_mode != record.mode {
                // Mixing cumulative and delta reports in one scope cannot be exact.
                self.certainty =
                    Some(downgrade_certainty(self.certainty, BudgetCertainty::ApproximateNoHardBudget));
            }
        } else {
            self.mode = Some(record.mode);
        }
        if record.missing_report {
            self.any_missing = true;
            self.certainty = Some(downgrade_certainty(
                self.certainty,
                if self.report_count == 0 {
                    BudgetCertainty::MissingUnknown
                } else {
                    BudgetCertainty::ApproximateNoHardBudget
                },
            ));
            return;
        }
        self.report_count = self.report_count.saturating_add(1);
        match record.mode {
            UsageReportMode::Delta => {
                if let Some(inp) = record.input_tokens {
                    self.total_input_tokens = Some(self.total_input_tokens.unwrap_or(0).saturating_add(inp));
                }
                if let Some(out) = record.output_tokens {
                    self.total_output_tokens =
                        Some(self.total_output_tokens.unwrap_or(0).saturating_add(out));
                }
            }
            UsageReportMode::Cumulative => {
                if let Some(inp) = record.input_tokens {
                    if self.total_input_tokens.is_some_and(|prev| inp < prev) {
                        self.certainty = Some(downgrade_certainty(
                            self.certainty,
                            BudgetCertainty::ApproximateNoHardBudget,
                        ));
                    }
                    self.total_input_tokens = Some(inp);
                }
                if let Some(out) = record.output_tokens {
                    if self.total_output_tokens.is_some_and(|prev| out < prev) {
                        self.certainty = Some(downgrade_certainty(
                            self.certainty,
                            BudgetCertainty::ApproximateNoHardBudget,
                        ));
                    }
                    self.total_output_tokens = Some(out);
                }
            }
        }
        self.certainty = Some(downgrade_certainty(self.certainty, record.certainty));
    }

    /// Produces the final [`NormalizedUsageSummary`]. If no valid usage report arrived, returns
    /// `missing_report = true` and `certainty = BudgetCertainty::MissingUnknown`.
    pub fn finish(&self) -> NormalizedUsageSummary {
        if self.report_count == 0 {
            let missing = NormalizedUsageRecord::from_acp_json(&self.source, None, self.any_late);
            return NormalizedUsageSummary {
                usage_scope_id: self.usage_scope_id.clone().unwrap_or(missing.usage_scope_id),
                mode: self.mode.unwrap_or(missing.mode),
                total_input_tokens: None,
                total_output_tokens: None,
                report_count: 0,
                missing_report: true,
                late_report: self.any_late,
                certainty: BudgetCertainty::MissingUnknown,
            };
        }
        let mut certainty = self.certainty.unwrap_or(BudgetCertainty::ApproximateNoHardBudget);
        if self.any_late || self.any_missing {
            certainty = downgrade_certainty(Some(certainty), BudgetCertainty::ApproximateNoHardBudget);
        }
        let fallback = normalize_upstream_usage(&self.source, None, None, true, false);
        NormalizedUsageSummary {
            usage_scope_id: self.usage_scope_id.clone().unwrap_or(fallback.usage_scope_id),
            mode: self.mode.unwrap_or(fallback.mode),
            total_input_tokens: self.total_input_tokens,
            total_output_tokens: self.total_output_tokens,
            report_count: self.report_count,
            missing_report: self.any_missing,
            late_report: self.any_late,
            certainty,
        }
    }
}

/// Normalizes upstream Codex, Claude, or generic ACP usage reports into a [`NormalizedUsageRecord`].
pub fn normalize_upstream_usage(
    source: &UpstreamUsageSource,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    missing_report: bool,
    late_report: bool,
) -> NormalizedUsageRecord {
    let missing = missing_report || (input_tokens.is_none() && output_tokens.is_none());
    match source {
        UpstreamUsageSource::CodexAcp { session_id, resumed_session, includes_subagents } => {
            let usage_scope_id = if *includes_subagents {
                format!("codex:session:{session_id}:all")
            } else {
                format!("codex:session:{session_id}:root_only")
            };
            let mode = if *resumed_session { UsageReportMode::Cumulative } else { UsageReportMode::Delta };
            let certainty = if missing {
                BudgetCertainty::MissingUnknown
            } else if *resumed_session || !*includes_subagents || late_report {
                // Codex resumed usage is approximate and root usage excludes subagents.
                BudgetCertainty::ApproximateNoHardBudget
            } else if input_tokens.is_some() && output_tokens.is_some() {
                BudgetCertainty::VerifiedExact
            } else {
                BudgetCertainty::ApproximateNoHardBudget
            };
            NormalizedUsageRecord {
                usage_scope_id,
                mode,
                input_tokens: (!missing).then_some(input_tokens).flatten(),
                output_tokens: (!missing).then_some(output_tokens).flatten(),
                missing_report: missing,
                late_report,
                certainty,
            }
        }
        UpstreamUsageSource::ClaudeAcp { session_id, scope_kind } => {
            let (usage_scope_id, mode, scope_is_subagent) = match scope_kind {
                ClaudeUsageScope::TurnDelta => {
                    (format!("claude:turn:{session_id}"), UsageReportMode::Delta, false)
                }
                ClaudeUsageScope::SessionCumulative => {
                    (format!("claude:session:{session_id}"), UsageReportMode::Cumulative, false)
                }
                ClaudeUsageScope::SubagentScoped(sub_id) => {
                    (format!("claude:subagent:{session_id}:{sub_id}"), UsageReportMode::Cumulative, true)
                }
            };
            let certainty = if missing {
                BudgetCertainty::MissingUnknown
            } else if late_report || scope_is_subagent {
                BudgetCertainty::ApproximateNoHardBudget
            } else if input_tokens.is_some() && output_tokens.is_some() {
                BudgetCertainty::VerifiedExact
            } else {
                BudgetCertainty::ApproximateNoHardBudget
            };
            NormalizedUsageRecord {
                usage_scope_id,
                mode,
                input_tokens: (!missing).then_some(input_tokens).flatten(),
                output_tokens: (!missing).then_some(output_tokens).flatten(),
                missing_report: missing,
                late_report,
                certainty,
            }
        }
        UpstreamUsageSource::AntigravityCli { session_id } => {
            // The CLI documents neither whether a report is a step or a total nor whether agents
            // it starts are included, so its numbers never count as exact.
            let certainty = if missing {
                BudgetCertainty::MissingUnknown
            } else {
                BudgetCertainty::ApproximateNoHardBudget
            };
            NormalizedUsageRecord {
                usage_scope_id: format!("antigravity:session:{session_id}"),
                mode: UsageReportMode::Delta,
                input_tokens: (!missing).then_some(input_tokens).flatten(),
                output_tokens: (!missing).then_some(output_tokens).flatten(),
                missing_report: missing,
                late_report,
                certainty,
            }
        }
        UpstreamUsageSource::GenericAcp { session_id } => {
            let certainty = if missing {
                BudgetCertainty::MissingUnknown
            } else {
                // Unspecified provider semantics can NEVER claim VerifiedExact.
                BudgetCertainty::ApproximateNoHardBudget
            };
            NormalizedUsageRecord {
                usage_scope_id: format!("acp:generic:{session_id}"),
                mode: UsageReportMode::Delta,
                input_tokens: (!missing).then_some(input_tokens).flatten(),
                output_tokens: (!missing).then_some(output_tokens).flatten(),
                missing_report: missing,
                late_report,
                certainty,
            }
        }
    }
}

/// Explicitly prohibits declaring unattended hard budgets when `egress_profile` is
/// [`EgressProfile::ScopedEgressSubscription`] OR `certainty != BudgetCertainty::VerifiedExact`.
pub fn ensure_unattended_hard_budget_allowed(
    egress_profile: EgressProfile,
    certainty: BudgetCertainty,
) -> Result<()> {
    if egress_profile == EgressProfile::ScopedEgressSubscription {
        return fail(
            ErrorCode::PolicyDenied,
            "unattended hard budget is prohibited under ScopedEgressSubscription",
        );
    }
    if certainty != BudgetCertainty::VerifiedExact {
        return fail(
            ErrorCode::PolicyDenied,
            format!("unattended hard budget requires VerifiedExact certainty, got {certainty:?}"),
        );
    }
    Ok(())
}

// ------------------------------------------------ credential-zero egress launch (ADR-002 §2.3)

/// Authoritative per-attempt identity bound at dispatch to verify `AttemptChannelToken`
/// `(attempt_id, fence)` and [`VerifiedSubscriptionGrant`] `(task_id, attempt_id)` (ADR-002 §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AttemptIdentity {
    pub task_id: String,
    pub attempt_id: String,
    pub fence: u64,
}

/// Host-side proxy stream/tunnel cutoff hook invoked AT stop initiation (BEFORE waiting for child
/// exit) and on turn termination.
#[derive(Clone)]
pub struct ProxyCutoffHook(Arc<dyn Fn() -> std::result::Result<(), String> + Send + Sync>);

impl ProxyCutoffHook {
    pub fn new<F>(f: F) -> Self
    where
        F: Fn() -> std::result::Result<(), String> + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }

    /// Binds a cutoff hook directly to a live [`StrictBrokerHandle`] for `attempt_id`.
    /// Propagates failure if EITHER `trigger_stop_line` OR `revoke_attempt` fails!
    pub fn for_strict_broker(handle: StrictBrokerHandle, attempt_id: impl Into<String>) -> Self {
        let attempt_id = attempt_id.into();
        Self::new(move || {
            let stopped = handle.trigger_stop_line(&attempt_id);
            let revoked = handle.revoke_attempt(&attempt_id);
            if !stopped || !revoked {
                return Err(format!(
                    "strict broker cutoff failed for attempt {attempt_id:?} (stopped={stopped}, revoked={revoked})"
                ));
            }
            Ok(())
        })
    }

    /// Binds a cutoff hook directly to a live [`SubscriptionProxyHandle`].
    pub fn for_subscription_proxy(handle: SubscriptionProxyHandle) -> Self {
        Self::new(move || {
            handle.trigger_stop_line();
            handle.revoke();
            // The endpoint belongs to one attempt, which is over.
            handle.shutdown();
            Ok(())
        })
    }

    pub fn invoke(&self) -> std::result::Result<(), String> {
        (self.0)()
    }
}

impl fmt::Debug for ProxyCutoffHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyCutoffHook(<fn>)")
    }
}

#[derive(Debug)]
enum CutoffState {
    Idle,
    InFlight,
    Done(std::result::Result<(), String>),
}

#[derive(Debug)]
struct CutoffGuardInner {
    hook: Option<ProxyCutoffHook>,
    require_hook: bool,
    state: CutoffState,
}

/// Shared, idempotent, deadline-bounded proxy cutoff guard invoked AT stop initiation (e.g. inside
/// `AttemptControl::stop`, `Client::poll`, or `supervisor::Hooks::on_cutoff`) and awaited strictly
/// within `stop_deadline` so a slow/hung cutoff hook NEVER delays `ChildGuard::stop` or overruns
/// `stop_deadline` (ADR-002 §2.4, P0 #4).
#[derive(Debug, Clone)]
pub struct CutoffGuard(Arc<(Mutex<CutoffGuardInner>, std::sync::Condvar)>);

impl CutoffGuard {
    /// Creates a guard bound to `egress`. Real proxy profiles (`BrokeredStrict` /
    /// `ScopedEgressSubscription`) REQUIRE a cutoff hook (fail-closed if absent).
    pub fn from_egress(egress: &EgressLaunchConfig) -> Self {
        match egress {
            EgressLaunchConfig::BrokeredStrict { cutoff_hook, .. }
            | EgressLaunchConfig::ScopedEgressSubscription { cutoff_hook, .. } => Self(Arc::new((
                Mutex::new(CutoffGuardInner {
                    hook: cutoff_hook.clone(),
                    require_hook: true,
                    state: CutoffState::Idle,
                }),
                std::sync::Condvar::new(),
            ))),
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => Self::noop(),
        }
    }

    /// No-op cutoff guard for offline scripted / test-fake turns with no host proxy.
    pub fn noop() -> Self {
        Self(Arc::new((
            Mutex::new(CutoffGuardInner { hook: None, require_hook: false, state: CutoffState::Idle }),
            std::sync::Condvar::new(),
        )))
    }

    /// Starts the proxy cutoff hook AT MOST ONCE without blocking the caller so child process
    /// termination can run concurrently and strictly within `stop_deadline` (P0 #4).
    pub fn trigger_async(&self) {
        let (lock, cvar) = &*self.0;
        let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if !matches!(guard.state, CutoffState::Idle) {
            return;
        }
        match guard.hook.clone() {
            Some(hook) => {
                guard.state = CutoffState::InFlight;
                let shared = Arc::clone(&self.0);
                std::thread::spawn(move || {
                    let res = hook.invoke();
                    let (lock, cvar) = &*shared;
                    let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    st.state = CutoffState::Done(res);
                    cvar.notify_all();
                });
            }
            None if guard.require_hook => {
                guard.state = CutoffState::Done(Err("no proxy cutoff hook bound to attempt egress".into()));
                cvar.notify_all();
            }
            None => {
                guard.state = CutoffState::Done(Ok(()));
                cvar.notify_all();
            }
        }
    }

    /// Initiates proxy cutoff (idempotently) and waits for completion strictly up to
    /// `stop_deadline`. If cutoff does not finish by `stop_deadline`, returns `Err` immediately
    /// (keeping unfinished cleanup in background) so `ProcessExitProof::Indeterminate` is reported
    /// without overrunning `stop_deadline` (P0 #4).
    pub fn trigger_bounded(&self, stop_deadline: Instant) -> std::result::Result<(), String> {
        self.trigger_async();
        let (lock, cvar) = &*self.0;
        let mut guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match &guard.state {
                CutoffState::Done(res) => return res.clone(),
                CutoffState::Idle => {
                    drop(guard);
                    self.trigger_async();
                    guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                }
                CutoffState::InFlight => {
                    let remaining = stop_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err("proxy cutoff did not complete before stop_deadline".into());
                    }
                    let (next, _) =
                        cvar.wait_timeout(guard, remaining).unwrap_or_else(PoisonError::into_inner);
                    guard = next;
                }
            }
        }
    }

    /// Invokes the proxy cutoff hook AT MOST ONCE and caches its result.
    pub fn trigger(&self) -> std::result::Result<(), String> {
        self.trigger_bounded(Instant::now() + std::time::Duration::from_secs(30))
    }

    pub fn was_triggered(&self) -> bool {
        let (lock, _) = &*self.0;
        !matches!(lock.lock().unwrap_or_else(PoisonError::into_inner).state, CutoffState::Idle)
    }

    pub fn last_result(&self) -> Option<std::result::Result<(), String>> {
        let (lock, _) = &*self.0;
        match &lock.lock().unwrap_or_else(PoisonError::into_inner).state {
            CutoffState::Done(res) => Some(res.clone()),
            _ => None,
        }
    }
}

fn stripped_token_digest(token: &StrippedAccessToken) -> [u8; 32] {
    let (var, val) = token.env_pair();
    let mut hasher = Sha256::new();
    hasher.update(b"wovra.stripped_token.v1\0");
    hasher.update(var.as_bytes());
    hasher.update([0]);
    hasher.update(val.as_bytes());
    hasher.finalize().into()
}

/// Non-forgeable, attempt-bound authorization grant for `ScopedEgressSubscription` (ADR-002 §2.3).
///
/// All fields are strictly private; constructible ONLY via [`VerifiedSubscriptionGrant::mint`],
/// which binds `(task_id, attempt_id, stripped_token SHA-256, authoritative_private_memory)` and
/// validates a live [`SubscriptionAuthGate`] (3-layer defense), `TaskOperatorConfirmation`,
/// `PresenceLease`, [`StrippedAccessToken`] expiry, and U2xU3 non-`BuddyPrivate` state.
/// Retains the live gate, monotonic clock, and authoritative private-memory flag and RE-VALIDATES
/// against the ACTUAL launching `(task_id, attempt_id, injected_token)` right at process spawn.
#[derive(Clone)]
pub struct VerifiedSubscriptionGrant {
    gate: Arc<RwLock<SubscriptionAuthGate>>,
    clock: Arc<dyn MonotonicClock>,
    task_id: String,
    attempt_id: String,
    token_sha256: [u8; 32],
    token_expires_at_ms: u64,
    authoritative_private_memory: Arc<AtomicBool>,
    _sealed: (),
}

impl fmt::Debug for VerifiedSubscriptionGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedSubscriptionGrant")
            .field("task_id", &self.task_id)
            .field("attempt_id", &self.attempt_id)
            .field("token_expires_at_ms", &self.token_expires_at_ms)
            .field("authoritative_private_memory", &self.authoritative_private_memory.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl VerifiedSubscriptionGrant {
    /// Mints a non-forgeable grant bound to `attempt` (`task_id`, `attempt_id`), the exact
    /// `token` digest + expiry, and the live `authoritative_private_memory` authorization state.
    pub fn mint(
        gate: Arc<RwLock<SubscriptionAuthGate>>,
        clock: Arc<dyn MonotonicClock>,
        attempt: &AttemptIdentity,
        token: &StrippedAccessToken,
        now_wall_ms: u64,
        authoritative_private_memory: Arc<AtomicBool>,
    ) -> Result<Self> {
        if attempt.task_id.trim().is_empty() || attempt.attempt_id.trim().is_empty() {
            return fail(
                ErrorCode::PolicyDenied,
                "VerifiedSubscriptionGrant requires non-empty task_id and attempt_id",
            );
        }
        if authoritative_private_memory.load(Ordering::SeqCst) {
            can_access_private_memory(EgressProfile::ScopedEgressSubscription, true).map_err(|e| {
                M1Error::new(ErrorCode::PolicyDenied, format!("U2xU3 private memory isolation denied: {e}"))
            })?;
        }
        if token.expires_at_ms <= now_wall_ms {
            return fail(
                ErrorCode::PolicyDenied,
                "StrippedAccessToken is already expired at grant mint time",
            );
        }
        let grant = Self {
            gate,
            clock,
            task_id: attempt.task_id.clone(),
            attempt_id: attempt.attempt_id.clone(),
            token_sha256: stripped_token_digest(token),
            token_expires_at_ms: token.expires_at_ms,
            authoritative_private_memory,
            _sealed: (),
        };
        grant.revalidate_for_launch(attempt, token, now_wall_ms, false)?;
        Ok(grant)
    }

    /// Re-validates the live [`SubscriptionAuthGate`], ACTUAL launching `(task_id, attempt_id)`,
    /// exact injected [`StrippedAccessToken`] digest + expiry, `PresenceLease` / screen lock /
    /// revocation / stop-line, and BOTH authoritative & caller `BuddyPrivate` flags right at spawn.
    pub fn revalidate_for_launch(
        &self,
        actual_attempt: &AttemptIdentity,
        injected_token: &StrippedAccessToken,
        now_wall_ms: u64,
        caller_accesses_private_memory: bool,
    ) -> Result<()> {
        let private_memory =
            caller_accesses_private_memory || self.authoritative_private_memory.load(Ordering::SeqCst);
        if private_memory {
            can_access_private_memory(EgressProfile::ScopedEgressSubscription, true).map_err(|e| {
                M1Error::new(ErrorCode::PolicyDenied, format!("U2xU3 private memory isolation denied: {e}"))
            })?;
            return fail(
                ErrorCode::PolicyDenied,
                "BuddyPrivate memory is unconditionally forbidden under ScopedEgressSubscription",
            );
        }
        if actual_attempt.task_id != self.task_id || actual_attempt.attempt_id != self.attempt_id {
            return fail(
                ErrorCode::PolicyDenied,
                format!(
                    "VerifiedSubscriptionGrant bound to ({:?}, {:?}) cannot be used for ({:?}, {:?})",
                    self.task_id, self.attempt_id, actual_attempt.task_id, actual_attempt.attempt_id
                ),
            );
        }
        if stripped_token_digest(injected_token) != self.token_sha256 {
            return fail(
                ErrorCode::PolicyDenied,
                "injected StrippedAccessToken does not match VerifiedSubscriptionGrant binding",
            );
        }
        if injected_token.expires_at_ms <= now_wall_ms || self.token_expires_at_ms <= now_wall_ms {
            return fail(
                ErrorCode::PolicyDenied,
                "StrippedAccessToken expired before launch; refusing ScopedEgressSubscription",
            );
        }
        let now_mono_ms = self.clock.now_mono_ms();
        let gate = self
            .gate
            .read()
            .map_err(|_| M1Error::new(ErrorCode::PolicyDenied, "SubscriptionAuthGate lock poisoned"))?;
        if gate.task_id != actual_attempt.task_id {
            return fail(
                ErrorCode::PolicyDenied,
                format!(
                    "SubscriptionAuthGate task_id {:?} does not match launching task_id {:?}",
                    gate.task_id, actual_attempt.task_id
                ),
            );
        }
        gate.authorize(now_mono_ms).map_err(|e| {
            M1Error::new(
                ErrorCode::PolicyDenied,
                format!("ScopedEgressSubscription live launch re-validation failed: {e}"),
            )
        })
    }

    pub fn task_id(&self) -> &str {
        &self.task_id
    }

    pub fn attempt_id(&self) -> &str {
        &self.attempt_id
    }
}

/// Mandatory egress launch configuration shared across Codex, Claude, and ACP adapters (ADR-002 §2.3).
///
/// - [`EgressLaunchConfig::BrokeredStrict`]: Long-lived real API keys NEVER enter the sandbox
///   (neither written to `auth.json` nor injected as `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`).
///   The sandbox receives ONLY the per-attempt ephemeral channel token + proxy endpoint, network
///   is restricted strictly to the host broker endpoint, and child tools use [`SanitizedToolEnv`].
/// - [`EgressLaunchConfig::ScopedEgressSubscription`]: Requires a non-forgeable
///   [`VerifiedSubscriptionGrant`] re-validated live at launch against the actual launching
///   `(task_id, attempt_id, stripped_access_token, authoritative_private_memory)`, injects ONLY
///   [`StrippedAccessToken`] (never refresh tokens or long-lived keys), and hard-bans `BuddyPrivate`.
#[derive(Clone)]
pub enum EgressLaunchConfig {
    BrokeredStrict {
        proxy_endpoint: BrokerEndpoint,
        ephemeral_channel_token: AttemptChannelToken,
        allowed_models: BTreeSet<String>,
        cutoff_hook: Option<ProxyCutoffHook>,
    },
    ScopedEgressSubscription {
        connect_proxy_endpoint: BrokerEndpoint,
        stripped_access_token: StrippedAccessToken,
        grant: VerifiedSubscriptionGrant,
        cutoff_hook: Option<ProxyCutoffHook>,
    },
    /// Offline scripted/fake test-harness mode with network strictly disabled.
    /// Compiled ONLY in test builds (`#[cfg(any(test, feature = "test-fixtures"))]`).
    #[cfg(any(test, feature = "test-fixtures"))]
    TestFake { profile: EgressProfile },
}

impl fmt::Debug for EgressLaunchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BrokeredStrict { proxy_endpoint, ephemeral_channel_token, allowed_models, cutoff_hook } => {
                f.debug_struct("EgressLaunchConfig::BrokeredStrict")
                    .field("proxy_endpoint", proxy_endpoint)
                    .field("ephemeral_channel_token", ephemeral_channel_token)
                    .field("allowed_models", allowed_models)
                    .field("cutoff_hook", cutoff_hook)
                    .finish()
            }
            Self::ScopedEgressSubscription {
                connect_proxy_endpoint,
                stripped_access_token,
                grant,
                cutoff_hook,
            } => f
                .debug_struct("EgressLaunchConfig::ScopedEgressSubscription")
                .field("connect_proxy_endpoint", connect_proxy_endpoint)
                .field("stripped_access_token", stripped_access_token)
                .field("grant", grant)
                .field("cutoff_hook", cutoff_hook)
                .finish(),
            #[cfg(any(test, feature = "test-fixtures"))]
            Self::TestFake { profile } => {
                f.debug_struct("EgressLaunchConfig::TestFake").field("profile", profile).finish()
            }
        }
    }
}

impl EgressLaunchConfig {
    /// Convenience constructor for [`EgressLaunchConfig::BrokeredStrict`] bound directly to a live
    /// [`StrictBrokerHandle`] with automatic stream cutoff on termination.
    pub fn brokered_strict_with_handle(
        handle: StrictBrokerHandle,
        ephemeral_channel_token: AttemptChannelToken,
    ) -> Self {
        let proxy_endpoint = handle.endpoint().clone();
        let allowed_models = ephemeral_channel_token.allowed_models.clone();
        let attempt_id = ephemeral_channel_token.attempt_id.clone();
        Self::BrokeredStrict {
            proxy_endpoint,
            ephemeral_channel_token,
            allowed_models,
            cutoff_hook: Some(ProxyCutoffHook::for_strict_broker(handle, attempt_id)),
        }
    }

    /// Convenience constructor for [`EgressLaunchConfig::ScopedEgressSubscription`] bound directly
    /// to a live [`SubscriptionProxyHandle`] and a non-forgeable [`VerifiedSubscriptionGrant`].
    pub fn scoped_subscription_with_handle(
        handle: SubscriptionProxyHandle,
        stripped_access_token: StrippedAccessToken,
        grant: VerifiedSubscriptionGrant,
    ) -> Self {
        let connect_proxy_endpoint = handle.endpoint().clone();
        Self::ScopedEgressSubscription {
            connect_proxy_endpoint,
            stripped_access_token,
            grant,
            cutoff_hook: Some(ProxyCutoffHook::for_subscription_proxy(handle)),
        }
    }

    pub fn profile(&self) -> EgressProfile {
        match self {
            Self::BrokeredStrict { .. } => EgressProfile::BrokeredStrict,
            Self::ScopedEgressSubscription { .. } => EgressProfile::ScopedEgressSubscription,
            #[cfg(any(test, feature = "test-fixtures"))]
            Self::TestFake { profile } => *profile,
        }
    }

    /// Invokes the bound host-side proxy stream/tunnel cutoff hook.
    /// Returns `Err` if a real proxy profile has no bound cutoff hook (fail-closed -> `Indeterminate`).
    pub fn invoke_cutoff(&self) -> std::result::Result<(), String> {
        match self {
            Self::BrokeredStrict { cutoff_hook, .. } | Self::ScopedEgressSubscription { cutoff_hook, .. } => {
                match cutoff_hook {
                    Some(hook) => hook.invoke(),
                    None => Err("no proxy cutoff hook bound to attempt egress".into()),
                }
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            Self::TestFake { .. } => Ok(()),
        }
    }

    /// Non-spawning readiness check used by `AdapterInfo` / `ready()`.
    /// Actual process launches MUST call [`Self::validate_for_launch_bound`].
    pub fn validate_static_readiness(&self) -> Result<()> {
        match self {
            Self::BrokeredStrict { ephemeral_channel_token, allowed_models, .. } => {
                let raw = ephemeral_channel_token.expose_channel_token();
                if raw.trim().is_empty()
                    || raw.starts_with("sk-")
                    || raw.starts_with("sk-ant-")
                    || raw.starts_with("sk-proj-")
                {
                    return fail(ErrorCode::PolicyDenied, "invalid BrokeredStrict ephemeral channel token");
                }
                if allowed_models.is_empty() {
                    return fail(ErrorCode::PolicyDenied, "BrokeredStrict allowed_models cannot be empty");
                }
                Ok(())
            }
            Self::ScopedEgressSubscription { stripped_access_token, grant, .. } => {
                let synth = AttemptIdentity {
                    task_id: grant.task_id().to_owned(),
                    attempt_id: grant.attempt_id().to_owned(),
                    fence: 1,
                };
                grant.revalidate_for_launch(&synth, stripped_access_token, now_wall_ms(), false)
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            Self::TestFake { .. } => Ok(()),
        }
    }

    /// Validates ALL egress launch invariants bound to the launching [`AttemptIdentity`] right
    /// before spawning any sandboxed adapter process (ADR-002 §2.3).
    pub fn validate_for_launch_bound(
        &self,
        attempt: Option<&AttemptIdentity>,
        requested_model: Option<&str>,
        accesses_buddy_private: bool,
        now_wall: u64,
    ) -> Result<()> {
        if accesses_buddy_private {
            can_access_private_memory(self.profile(), true).map_err(|e| {
                M1Error::new(ErrorCode::PolicyDenied, format!("U2xU3 private memory isolation denied: {e}"))
            })?;
        }
        match self {
            Self::BrokeredStrict { ephemeral_channel_token, allowed_models, .. } => {
                let Some(attempt) = attempt else {
                    return fail(
                        ErrorCode::PolicyDenied,
                        "BrokeredStrict launch requires an authoritative AttemptIdentity (attempt_id, fence)",
                    );
                };
                if attempt.task_id.trim().is_empty()
                    || attempt.attempt_id.trim().is_empty()
                    || attempt.fence == 0
                {
                    return fail(
                        ErrorCode::PolicyDenied,
                        "BrokeredStrict requires non-empty task_id, attempt_id, and fence > 0",
                    );
                }
                if ephemeral_channel_token.attempt_id != attempt.attempt_id
                    || ephemeral_channel_token.fence != attempt.fence
                {
                    return fail(
                        ErrorCode::PolicyDenied,
                        format!(
                            "AttemptChannelToken ({:?}, fence={}) does not match active claim ({:?}, fence={})",
                            ephemeral_channel_token.attempt_id,
                            ephemeral_channel_token.fence,
                            attempt.attempt_id,
                            attempt.fence
                        ),
                    );
                }
                let raw = ephemeral_channel_token.expose_channel_token();
                if raw.trim().is_empty() {
                    return fail(ErrorCode::PolicyDenied, "BrokeredStrict ephemeral channel token is empty");
                }
                if raw.starts_with("sk-") || raw.starts_with("sk-ant-") || raw.starts_with("sk-proj-") {
                    return fail(
                        ErrorCode::PolicyDenied,
                        "BrokeredStrict refuses real long-lived API key in place of ephemeral channel token",
                    );
                }
                if allowed_models.is_empty() {
                    return fail(ErrorCode::PolicyDenied, "BrokeredStrict allowed_models cannot be empty");
                }
                if let Some(model) = requested_model
                    && (!allowed_models.contains(model)
                        || !ephemeral_channel_token.allowed_models.contains(model))
                {
                    return fail(
                        ErrorCode::PolicyDenied,
                        format!("model {model:?} is not allowed by BrokeredStrict attempt token"),
                    );
                }
                Ok(())
            }
            Self::ScopedEgressSubscription { stripped_access_token, grant, .. } => {
                let Some(attempt) = attempt else {
                    return fail(
                        ErrorCode::PolicyDenied,
                        "ScopedEgressSubscription launch requires an authoritative AttemptIdentity",
                    );
                };
                grant.revalidate_for_launch(
                    attempt,
                    stripped_access_token,
                    now_wall,
                    accesses_buddy_private,
                )?;
                let (env_name, token_val) = stripped_access_token.env_pair();
                if token_val.trim().is_empty() {
                    return fail(ErrorCode::PolicyDenied, "StrippedAccessToken is empty");
                }
                let upper = env_name.to_ascii_uppercase();
                if upper.contains("API_KEY") || upper.contains("REFRESH") {
                    return fail(
                        ErrorCode::PolicyDenied,
                        format!("forbidden credential env var {env_name:?} in ScopedEgressSubscription"),
                    );
                }
                Ok(())
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            Self::TestFake { .. } => Ok(()),
        }
    }

    /// Formats a [`BrokerEndpoint`] into the URI passed to the sandboxed adapter.
    pub fn endpoint_url(endpoint: &BrokerEndpoint) -> String {
        match endpoint {
            #[cfg(unix)]
            BrokerEndpoint::UnixSocket(path) => format!("unix://{}", path.display()),
            BrokerEndpoint::Loopback(addr) => format!("http://{addr}"),
        }
    }

    /// Returns any localhost TCP ports that the sandbox must permit to reach the host proxy.
    pub fn local_ports(&self) -> Vec<u16> {
        match self {
            Self::BrokeredStrict { proxy_endpoint, .. } => {
                proxy_endpoint.loopback_addr().map(|addr| vec![addr.port()]).unwrap_or_default()
            }
            Self::ScopedEgressSubscription { connect_proxy_endpoint, .. } => {
                connect_proxy_endpoint.loopback_addr().map(|addr| vec![addr.port()]).unwrap_or_default()
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            Self::TestFake { .. } => Vec::new(),
        }
    }

    /// Returns any Unix domain socket paths that the sandbox must permit to reach the host proxy.
    pub fn unix_sockets(&self) -> Vec<PathBuf> {
        #[cfg(unix)]
        {
            match self {
                Self::BrokeredStrict { proxy_endpoint: BrokerEndpoint::UnixSocket(p), .. }
                | Self::ScopedEgressSubscription {
                    connect_proxy_endpoint: BrokerEndpoint::UnixSocket(p),
                    ..
                } => vec![p.clone()],
                _ => Vec::new(),
            }
        }
        #[cfg(not(unix))]
        {
            Vec::new()
        }
    }

    /// Returns a [`SanitizedToolEnv`] for any child tool subprocess spawned inside the sandbox,
    /// guaranteeing ZERO proxy auth, channel tokens, API keys, or proxy routing vars leak.
    pub fn sanitized_tool_env(&self, home_dir: &Path, tmp_dir: &Path) -> SanitizedToolEnv {
        SanitizedToolEnv::new(home_dir, tmp_dir)
    }
}

#[derive(Debug, Clone, Default)]
pub struct AgentTurnRequest {
    pub prompt: String,
    /// `None` leaves the choice to the agent.
    pub model: Option<String>,
    /// Optional reasoning effort (`none`, `low`, `medium`, `high`, `xhigh`, `max`).
    pub effort: Option<String>,
    /// Session of an earlier turn that this one continues.
    pub resume_session: Option<String>,
    /// Keep a clone to reach the turn while it runs.
    pub control: TurnControl,
    /// Authoritative attempt identity `(task_id, attempt_id, fence)` bound at dispatch.
    pub attempt: Option<AttemptIdentity>,
    /// Host-owned registry of trusted persisted sessions (MANDATORY for `session/resume`).
    pub session_registry: Option<PersistedSessionRegistry>,
    /// Authoritative launch state derived from host/scheduler state (MANDATORY for `session/resume`).
    pub resume_launch_state: Option<AuthoritativeResumeLaunchState>,
    /// Credential-zero egress configuration (MANDATORY for live launches; fail-closed if absent).
    pub egress: Option<EgressLaunchConfig>,
    /// Shared idempotent proxy cutoff guard invoked AT stop initiation (BEFORE waiting for exit).
    pub cutoff_guard: Option<CutoffGuard>,
    /// Set to `true` when this turn injects or accesses `BuddyPrivate` memory (enforces U2xU3).
    pub accesses_buddy_private: bool,
    /// Explicit stop-line deadline; `session/cancel` grace (`<= 2s`) never overruns this instant.
    pub stop_deadline: Option<Instant>,
    /// Trusted upstream usage normalization source for live ACP usage tracking (ADR-002 §1.4 #3).
    pub usage_source: Option<UpstreamUsageSource>,
    /// Read-only attachments staged for this turn.
    pub attachments: Vec<AttachmentRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurnResult {
    pub summary: String,
    /// The agent's own name of the session, for [`AgentTurnRequest::resume_session`].
    pub session_id: Option<String>,
    /// Normalized & accumulated upstream ACP usage summary when usage reporting is active.
    pub usage: Option<NormalizedUsageSummary>,
    /// Honest ADR-002 §2.4 stop-line exit proof (never fabricates `Stopped` without containment).
    pub exit_proof: ProcessExitProof,
}

/// What is known about an agent without running a turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub engine: AgentEngineKind,
    /// Installed, logged in and confinable on this platform.
    pub available: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub capabilities: EngineCapabilities,
    /// `false` while only the agent itself could tell its capabilities, which it does when a
    /// turn starts. Until then none is claimed.
    pub capabilities_known: bool,
    pub sandbox_mode: String,
    /// Stable code and explanation of why the agent is not available.
    pub error_code: Option<String>,
    pub detail: Option<String>,
}

pub trait AgentAdapter: Send + Sync {
    fn kind(&self) -> AgentEngineKind;

    /// Neither runs a turn nor costs anything.
    fn info(&self) -> AdapterInfo;

    /// Runs one turn to its end and confirms that the agent reported it as completed.
    ///
    /// The caller creates `ctx.work` and `ctx.private`. Afterwards, whatever the result, it
    /// removes `ctx.private` with [`codex::remove_private`] and then compares the whole of
    /// `ctx.work` with the frozen baseline, before any command from the repository runs.
    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult>;
}

pub(crate) fn describe(
    engine: AgentEngineKind,
    binary: Option<&Path>,
    version: Option<String>,
    capabilities: EngineCapabilities,
    ready: Result<()>,
) -> AdapterInfo {
    let error = ready.err();
    AdapterInfo {
        engine,
        available: error.is_none(),
        binary_path: binary.map(|p| p.display().to_string()),
        version,
        capabilities,
        capabilities_known: true,
        sandbox_mode: "seatbelt:worktree-write".into(),
        error_code: error.as_ref().map(|e| e.code().to_string()),
        detail: error.map(|e| e.message().to_owned()),
    }
}

// ------------------------------------------------------------------- a running turn

/// Queued steer payload delivered to an active turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QueuedSteer {
    pub steer_id: Option<String>,
    pub logical_input_id: Option<String>,
    pub text: String,
}

/// Reaches a turn from other threads, or from its own event callback.
#[derive(Debug, Clone, Default)]
pub struct TurnControl(Arc<ControlState>);

#[derive(Debug)]
struct ActiveTurnState {
    capabilities: EngineCapabilities,
    uses_lody_steer: bool,
    closed: bool,
    next_auto_steer_seq: u64,
    tx: mpsc::Sender<QueuedSteer>,
    reserved_steer_ids: HashSet<String>,
}

#[derive(Debug, Default)]
struct ControlState {
    cancel: AtomicBool,
    turn: Mutex<Option<ActiveTurnState>>,
    steer_outcomes: Mutex<Vec<SteerOutcome>>,
    usage_summary: Mutex<Option<NormalizedUsageSummary>>,
    exit_proof: Mutex<Option<ProcessExitProof>>,
}

/// Exists while the agent works on a prompt.
pub(crate) struct ActiveTurn {
    control: TurnControl,
    pub messages: mpsc::Receiver<QueuedSteer>,
}

impl ActiveTurn {
    /// Atomically closes steer admission BEFORE draining queued messages so no concurrent caller
    /// can enqueue a steer after the final drain begins (P1 #7).
    pub(crate) fn close_admission(&self) {
        let mut guard = self.control.0.turn.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = guard.as_mut() {
            state.closed = true;
        }
        // Dropping `ActiveTurnState` closes `tx` immediately while keeping `self.messages`
        // readable for draining every message admitted before this barrier.
        *guard = None;
    }
}

impl Drop for ActiveTurn {
    fn drop(&mut self) {
        self.close_admission();
    }
}

impl TurnControl {
    pub(crate) fn begin(&self, capabilities: EngineCapabilities) -> ActiveTurn {
        self.begin_with_lody(capabilities, false)
    }

    pub(crate) fn begin_with_lody(
        &self,
        capabilities: EngineCapabilities,
        uses_lody_steer: bool,
    ) -> ActiveTurn {
        let (tx, messages) = mpsc::channel();
        *self.0.turn.lock().unwrap_or_else(PoisonError::into_inner) = Some(ActiveTurnState {
            capabilities,
            uses_lody_steer,
            closed: false,
            next_auto_steer_seq: 0,
            tx,
            reserved_steer_ids: HashSet::new(),
        });
        ActiveTurn { control: self.clone(), messages }
    }

    pub(crate) fn cancel_requested(&self) -> bool {
        self.0.cancel.load(Ordering::SeqCst)
    }

    pub(crate) fn record_steer_outcome(&self, outcome: SteerOutcome) {
        self.0.steer_outcomes.lock().unwrap_or_else(PoisonError::into_inner).push(outcome);
    }

    /// Returns all typed [`SteerOutcome`] records observed during this turn.
    pub fn steer_outcomes(&self) -> Vec<SteerOutcome> {
        self.0.steer_outcomes.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn set_usage_summary(&self, summary: Option<NormalizedUsageSummary>) {
        *self.0.usage_summary.lock().unwrap_or_else(PoisonError::into_inner) = summary;
    }

    /// Returns the per-attempt normalized usage summary captured on BOTH success and error paths.
    pub fn usage_summary(&self) -> Option<NormalizedUsageSummary> {
        self.0.usage_summary.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn set_exit_proof(&self, proof: ProcessExitProof) {
        *self.0.exit_proof.lock().unwrap_or_else(PoisonError::into_inner) = Some(proof);
    }

    /// Records proof on early supervisor errors after including the proxy cutoff result.
    pub(crate) fn supervised_result(
        &self,
        result: std::result::Result<Supervised, SupervisionError>,
        cutoff: &std::result::Result<(), String>,
    ) -> Result<Supervised> {
        result.map_err(|mut failure| {
            if let Err(reason) = cutoff {
                failure.mark_unconfirmed(&format!("proxy stream cutoff unproven: {reason}"));
            }
            if let Some(proof) = &failure.exit_proof {
                self.set_exit_proof(proof.clone());
            }
            failure.into_error()
        })
    }

    /// Returns the honest ADR-002 §2.4 [`ProcessExitProof`] captured on BOTH success and error paths.
    pub fn exit_proof(&self) -> Option<ProcessExitProof> {
        self.0.exit_proof.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn active_mut<T>(&self, then: impl FnOnce(&mut ActiveTurnState) -> Result<T>) -> Result<T> {
        match &mut *self.0.turn.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(state) if !state.closed => then(state),
            _ => fail(ErrorCode::TurnNotActive, "the agent is not working on a prompt right now"),
        }
    }

    /// What the agent of the running turn declared.
    pub fn capabilities(&self) -> Result<EngineCapabilities> {
        self.active_mut(|s| Ok(s.capabilities.clone()))
    }

    /// Puts a message into the running turn. `Ok` means that it is on its way; whether the
    /// agent took it follows as a `steer.accepted` / `steer.applied`, `steer.rejected` /
    /// `steer.rejected_not_executed`, or `steer.unconfirmed` / `steer.uncertain` event.
    ///
    /// When the running turn uses `_meta.lody.steering`, allocates and reserves a unique steer ID
    /// in the SAME namespace as [`Self::steer_lody`] BEFORE queuing so mixing both APIs can never
    /// collide on IDs.
    pub fn steer(&self, text: &str) -> Result<()> {
        if text.trim().is_empty() || text.len() > MAX_STEER {
            return fail(ErrorCode::InvalidArgument, format!("a message must have 1..={MAX_STEER} bytes"));
        }
        self.active_mut(|s| {
            if !s.capabilities.steer {
                return Err(M1Error::capability_unsupported("steer"));
            }
            if s.uses_lody_steer {
                let id = loop {
                    s.next_auto_steer_seq += 1;
                    let candidate = format!("steer-auto-{}", s.next_auto_steer_seq);
                    if s.reserved_steer_ids.insert(candidate.clone()) {
                        break candidate;
                    }
                };
                s.tx.send(QueuedSteer {
                    steer_id: Some(id.clone()),
                    logical_input_id: Some(id),
                    text: text.to_owned(),
                })
                .map_err(|_| M1Error::new(ErrorCode::TurnNotActive, "the turn just ended"))
            } else {
                s.tx.send(QueuedSteer { steer_id: None, logical_input_id: None, text: text.to_owned() })
                    .map_err(|_| M1Error::new(ErrorCode::TurnNotActive, "the turn just ended"))
            }
        })
    }

    /// Sends a typed Lody `_lody/session/steer` message with explicit durable `steer_id` and
    /// `logical_input_id`. Requires negotiated `_meta.lody.steering` (refuses legacy-only peers)
    /// and reserves `steer_id` in the unified namespace BEFORE queuing so duplicate IDs are
    /// rejected immediately.
    pub fn steer_lody(&self, steer_id: &str, logical_input_id: &str, text: &str) -> Result<()> {
        if steer_id.trim().is_empty() || logical_input_id.trim().is_empty() {
            return fail(ErrorCode::InvalidArgument, "steer_id and logical_input_id must be non-empty");
        }
        if text.trim().is_empty() || text.len() > MAX_STEER {
            return fail(ErrorCode::InvalidArgument, format!("a message must have 1..={MAX_STEER} bytes"));
        }
        self.active_mut(|s| {
            if !s.uses_lody_steer {
                return Err(M1Error::capability_unsupported("lody.steering"));
            }
            if !s.reserved_steer_ids.insert(steer_id.to_owned()) {
                return fail(
                    ErrorCode::InvalidArgument,
                    format!("duplicate steer_id {steer_id:?} already reserved for this turn"),
                );
            }
            s.tx.send(QueuedSteer {
                steer_id: Some(steer_id.to_owned()),
                logical_input_id: Some(logical_input_id.to_owned()),
                text: text.to_owned(),
            })
            .map_err(|_| M1Error::new(ErrorCode::TurnNotActive, "the turn just ended"))
        })
    }

    /// Asks the agent to end the running turn, which then fails with
    /// [`ErrorCode::ProcessCancelled`]. An agent without this ability can still be stopped
    /// through [`RunContext::cancel`], which ends its processes.
    pub fn cancel(&self) -> Result<()> {
        self.active_mut(|s| {
            if !s.capabilities.cancel {
                return Err(M1Error::capability_unsupported("cancel"));
            }
            self.0.cancel.store(true, Ordering::SeqCst);
            Ok(())
        })
    }
}

// ------------------------------------------------------------------------- Codex

impl CodexAdapter {
    fn engine_capabilities() -> EngineCapabilities {
        EngineCapabilities {
            resume: false,
            cancel: true,
            steer: false,
            streaming: true,
            protocol_version: "codex-exec-json".into(),
        }
    }
}

impl AgentAdapter for CodexAdapter {
    fn kind(&self) -> AgentEngineKind {
        AgentEngineKind::Codex
    }

    fn info(&self) -> AdapterInfo {
        let c = self.capabilities();
        AdapterInfo {
            sandbox_mode: c.sandbox_mode,
            ..describe(
                self.kind(),
                c.binary_path.as_deref().map(Path::new),
                c.version,
                Self::engine_capabilities(),
                self.ready(),
            )
        }
    }

    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult> {
        if request.resume_session.is_some() {
            return Err(M1Error::capability_unsupported("resume"));
        }
        let _turn = request.control.begin(Self::engine_capabilities());
        let (summary, exit_proof) = self.run_codex_with_egress(
            &request.prompt,
            request.model.as_deref(),
            request.effort.as_deref(),
            &request.attachments,
            &request.control,
            request.attempt.as_ref(),
            request.egress.as_ref(),
            request.cutoff_guard.as_ref(),
            request.stop_deadline,
            request.accesses_buddy_private,
            ctx,
        )?;
        Ok(AgentTurnResult { summary, session_id: None, usage: None, exit_proof })
    }
}

// ----------------------------------------------------------------------- all adapters

/// Everything the host needs to decide how one claimed attempt may reach the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressLaunchRequest {
    pub attempt: AttemptIdentity,
    pub engine: AgentEngineKind,
    pub graph_id: String,
    /// The project the graph was created for, and the policy it may run under. A directory does
    /// not tell: several projects can share one.
    pub owner: Option<GraphOwner>,
    /// Canonical root of the repository the graph runs on.
    pub repo_path: PathBuf,
    /// The model the turn asks for; `None` leaves the choice to the agent.
    pub model: Option<String>,
}

/// Attempt-bound egress factory invoked by the scheduler per `(task_id, attempt_id, fence)` so
/// each claimed attempt gets its own fresh `AttemptChannelToken` or `VerifiedSubscriptionGrant`.
/// `Ok(None)` means the host has no opinion; then only a statically configured egress counts.
pub type EgressProvider =
    Arc<dyn Fn(&EgressLaunchRequest) -> Result<Option<EgressLaunchConfig>> + Send + Sync>;

/// Configuration of the adapters besides Codex, which has [`CodexConfig`].
#[derive(Clone, Default)]
pub struct AdapterSettings {
    pub claude: ClaudeConfig,
    pub antigravity: AntigravityConfig,
    pub acp: AcpConfig,
    /// Mandatory egress launch configuration for Codex turns (fail-closed if `None` and no provider).
    pub codex_egress: Option<EgressLaunchConfig>,
    /// Mandatory egress launch configuration for Claude turns (fail-closed if `None` and no provider).
    pub claude_egress: Option<EgressLaunchConfig>,
    /// Mandatory egress launch configuration for Antigravity turns (fail-closed if `None` and no provider).
    pub antigravity_egress: Option<EgressLaunchConfig>,
    /// Attempt-bound egress provider invoked by the scheduler on every attempt dispatch.
    pub egress_provider: Option<EgressProvider>,
}

impl fmt::Debug for AdapterSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdapterSettings")
            .field("claude", &self.claude)
            .field("antigravity", &self.antigravity)
            .field("acp", &self.acp)
            .field("codex_egress", &self.codex_egress)
            .field("claude_egress", &self.claude_egress)
            .field("antigravity_egress", &self.antigravity_egress)
            .field("egress_provider", &self.egress_provider.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

impl AdapterSettings {
    pub fn from_env() -> Self {
        let var = |name: &str| env::var_os(name).filter(|v| !v.is_empty());
        // Test builds only: every agent may then run as an offline fake with the network off.
        #[cfg(feature = "test-fixtures")]
        let fake = |name: &str| {
            (var(name).as_deref() == Some(std::ffi::OsStr::new("1")))
                .then_some(EgressLaunchConfig::TestFake { profile: EgressProfile::BrokeredStrict })
        };
        #[cfg(not(feature = "test-fixtures"))]
        let fake = |_: &str| None;
        Self {
            claude: ClaudeConfig::from_vars(var),
            antigravity: AntigravityConfig::from_vars(var),
            acp: AcpConfig::from_vars(var),
            codex_egress: fake("WOVRA_TEST_FAKE_CODEX_EGRESS"),
            claude_egress: fake("WOVRA_TEST_FAKE_CLAUDE_EGRESS"),
            antigravity_egress: fake("WOVRA_TEST_FAKE_AGY_EGRESS"),
            egress_provider: None,
        }
    }
}

pub struct AdapterSet {
    pub codex: CodexAdapter,
    pub claude: ClaudeAdapter,
    pub antigravity: AntigravityAdapter,
    pub acp: AcpAdapter,
    egress_provider: Option<EgressProvider>,
}

impl AdapterSet {
    pub fn new(codex: CodexConfig, settings: AdapterSettings) -> Self {
        let mut codex = CodexAdapter::new(codex);
        codex.set_egress(settings.codex_egress);
        let mut claude = ClaudeAdapter::new(settings.claude);
        claude.set_egress(settings.claude_egress);
        let mut antigravity = AntigravityAdapter::new(settings.antigravity);
        antigravity.set_egress(settings.antigravity_egress);
        if settings.egress_provider.is_some() {
            codex.expect_attempt_egress();
            claude.expect_attempt_egress();
            antigravity.expect_attempt_egress();
        }
        Self {
            codex,
            claude,
            antigravity,
            acp: AcpAdapter::new(settings.acp),
            egress_provider: settings.egress_provider,
        }
    }

    pub fn from_env() -> Self {
        let binary = env::var_os("WOVRA_CODEX_BIN").filter(|v| !v.is_empty()).map(PathBuf::from);
        Self::new(CodexConfig { binary, auth_home: None }, AdapterSettings::from_env())
    }

    /// Returns the statically configured [`EgressLaunchConfig`] for `kind`, if any.
    pub fn egress_for(&self, kind: AgentEngineKind) -> Option<&EgressLaunchConfig> {
        match kind {
            AgentEngineKind::Codex => self.codex.egress(),
            AgentEngineKind::ClaudeCode => self.claude.egress(),
            AgentEngineKind::Antigravity => self.antigravity.egress(),
            AgentEngineKind::AcpStdio => self.acp.egress(),
            AgentEngineKind::Scripted => None,
        }
    }

    /// Resolves the attempt-bound [`EgressLaunchConfig`] for `request`, preferring the dynamic
    /// [`EgressProvider`] so each `(attempt_id, fence)` receives its own bound token.
    pub fn resolve_egress(&self, request: &EgressLaunchRequest) -> Result<Option<EgressLaunchConfig>> {
        if request.engine == AgentEngineKind::Scripted {
            return Ok(None);
        }
        if let Some(provider) = &self.egress_provider
            && let Some(egress) = provider(request)?
        {
            return Ok(Some(egress));
        }
        Ok(self.egress_for(request.engine).cloned())
    }

    /// `None` for scripted edits, which need no agent.
    pub fn get(&self, kind: AgentEngineKind) -> Option<&dyn AgentAdapter> {
        match kind {
            AgentEngineKind::Codex => Some(&self.codex),
            AgentEngineKind::ClaudeCode => Some(&self.claude),
            AgentEngineKind::Antigravity => Some(&self.antigravity),
            AgentEngineKind::AcpStdio => Some(&self.acp),
            AgentEngineKind::Scripted => None,
        }
    }

    pub fn infos(&self) -> Vec<AdapterInfo> {
        [&self.codex as &dyn AgentAdapter, &self.claude, &self.antigravity, &self.acp]
            .map(AgentAdapter::info)
            .into()
    }

    /// Runs what a task node asks for with full attempt-bound egress, authoritative resume state,
    /// stop-line cutoff guard, and normalized usage return.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_with_result(
        &self,
        spec: &EngineSpec,
        control: &TurnControl,
        attempt: AttemptIdentity,
        egress: Option<EgressLaunchConfig>,
        resume_launch_state: Option<AuthoritativeResumeLaunchState>,
        session_registry: Option<PersistedSessionRegistry>,
        stop_deadline: Option<Instant>,
        cutoff_guard: Option<CutoffGuard>,
        staged_attachments: Vec<AttachmentRef>,
        ctx: &mut RunContext<'_>,
    ) -> Result<AgentTurnResult> {
        let Some(adapter) = self.get(spec.kind()) else {
            return Ok(AgentTurnResult {
                summary: self.codex.run(spec, ctx)?,
                session_id: None,
                usage: None,
                exit_proof: ProcessExitProof::Stopped,
            });
        };
        let mut request = AgentTurnRequest {
            control: control.clone(),
            attempt: Some(attempt),
            egress,
            resume_launch_state,
            session_registry,
            stop_deadline,
            cutoff_guard,
            attachments: staged_attachments,
            ..AgentTurnRequest::default()
        };
        match spec {
            EngineSpec::Codex { prompt, model, effort, .. }
            | EngineSpec::ClaudeCode { prompt, model, effort, .. }
            | EngineSpec::Antigravity { prompt, model, effort, .. } => {
                request.prompt.clone_from(prompt);
                request.model.clone_from(model);
                request.effort.clone_from(effort);
            }
            EngineSpec::AcpStdio { prompt, resume_session, .. } => {
                request.prompt.clone_from(prompt);
                request.resume_session.clone_from(resume_session);
            }
            EngineSpec::Scripted { .. } => {}
        }
        adapter.run_turn(&request, ctx)
    }

    /// Runs what a task node asks for and returns the summary.
    pub fn run(&self, spec: &EngineSpec, control: &TurnControl, ctx: &mut RunContext<'_>) -> Result<String> {
        let Some(adapter) = self.get(spec.kind()) else { return self.codex.run(spec, ctx) };
        let mut request = AgentTurnRequest { control: control.clone(), ..AgentTurnRequest::default() };
        match spec {
            EngineSpec::Codex { prompt, model, effort, attachments }
            | EngineSpec::ClaudeCode { prompt, model, effort, attachments }
            | EngineSpec::Antigravity { prompt, model, effort, attachments } => {
                request.prompt.clone_from(prompt);
                request.model.clone_from(model);
                request.effort.clone_from(effort);
                request.attachments.clone_from(attachments);
            }
            EngineSpec::AcpStdio { prompt, resume_session, attachments } => {
                request.prompt.clone_from(prompt);
                request.resume_session.clone_from(resume_session);
                request.attachments.clone_from(attachments);
            }
            EngineSpec::Scripted { .. } => {}
        }
        Ok(adapter.run_turn(&request, ctx)?.summary)
    }
}

/// Every agent this installation knows, whether it can be used or not, as configured by the
/// environment (`WOVRA_CODEX_BIN`, `WOVRA_CLAUDE_BIN`, `WOVRA_ACP_BIN`).
pub fn discover_all_adapters() -> Vec<AdapterInfo> {
    AdapterSet::from_env().infos()
}

// ------------------------------------------------------------------- shared by adapters

/// Names what an agent gets without the values, which include live tokens.
pub(crate) fn debug_prepared_env(
    f: &mut fmt::Formatter<'_>,
    name: &str,
    env_vars: &[(String, String)],
    local_ports: &[u16],
    secrets: &[String],
) -> fmt::Result {
    let names: Vec<&str> = env_vars.iter().map(|(k, _)| k.as_str()).collect();
    f.debug_struct(name)
        .field("env_var_names", &names)
        .field("local_ports", &local_ports)
        .field("secrets", &format_args!("[{} redacted]", secrets.len()))
        .finish()
}

pub(crate) fn is_executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else { return false };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    meta.is_file()
}

/// Candidate executable paths on Windows for a CLI tool (`codex`, `claude`, `acp`) checking
/// `.exe`, `.cmd`, `.bat`, and bare names across `%LOCALAPPDATA%`, `%APPDATA%\npm`, and `PATH`.
pub fn windows_binary_candidates(
    name: &str,
    local_app_data: Option<&Path>,
    app_data: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> Vec<PathBuf> {
    let suffixes = [".exe", ".cmd", ".bat", ""];
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(lad) = local_app_data {
        dirs.push(lad.join("Programs").join(name));
        dirs.push(lad.join(name));
    }
    if let Some(ad) = app_data {
        dirs.push(ad.join("npm"));
    }
    if let Some(p) = path_env {
        dirs.extend(env::split_paths(p).filter(|d| !d.as_os_str().is_empty()));
    }
    let mut out = Vec::new();
    for d in dirs {
        for sfx in suffixes {
            out.push(d.join(format!("{name}{sfx}")));
        }
    }
    out
}

#[cfg(test)]
mod windows_discovery_tests {
    use super::*;

    #[test]
    fn windows_binary_candidates_cover_localappdata_appdata_npm_and_path_extensions() {
        let lad = Path::new("/tmp/LocalAppData");
        let ad = Path::new("/tmp/AppData");
        let path = std::ffi::OsStr::new("/tmp/custom-bin");
        let cands = windows_binary_candidates("codex", Some(lad), Some(ad), Some(path));
        assert!(cands.contains(&lad.join("Programs").join("codex").join("codex.exe")));
        assert!(cands.contains(&ad.join("npm").join("codex.cmd")));
        assert!(cands.contains(&Path::new("/tmp/custom-bin").join("codex.exe")));
        assert!(cands.contains(&Path::new("/tmp/custom-bin").join("codex.cmd")));
    }
}

/// Splits a byte stream into lines, however it was cut into reads.
#[derive(Default)]
pub(crate) struct Lines {
    partial: Vec<u8>,
    /// Bytes of `partial` that are known to hold no line end.
    scanned: usize,
}

impl Lines {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.partial.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(end) = self.partial[self.scanned..].iter().position(|b| *b == b'\n') {
            let rest = self.partial.split_off(self.scanned + end + 1);
            let mut line = std::mem::replace(&mut self.partial, rest);
            line.pop();
            out.push(line);
            self.scanned = 0;
        }
        self.scanned = self.partial.len();
        out
    }

    /// The unfinished last line.
    pub fn rest(&mut self) -> Vec<u8> {
        self.scanned = 0;
        std::mem::take(&mut self.partial)
    }

    pub fn pending(&self) -> usize {
        self.partial.len()
    }
}

/// The attempt's log. Everything is redacted on its way in.
pub(crate) struct Log<'a> {
    secrets: &'a [String],
    pub text: String,
    cut: bool,
}

impl<'a> Log<'a> {
    pub fn new(secrets: &'a [String]) -> Self {
        Self { secrets, text: String::new(), cut: false }
    }

    pub fn line(&mut self, text: &str) {
        if self.cut {
            return;
        }
        let text = codex::redact(text, self.secrets);
        if self.text.len() + text.len() < codex::MAX_LOG_BYTES {
            self.text.push_str(&text);
            self.text.push('\n');
        } else {
            self.cut = true;
            self.text.push_str("[log truncated]\n");
        }
    }
}

/// Why the agent's program did not run at all, if that is what happened. Asked only about a
/// process that printed nothing.
pub(crate) fn not_run(exit_code: Option<i32>, stderr: &str, unavailable: ErrorCode) -> Option<M1Error> {
    let reason = clip(stderr.trim(), 600);
    match exit_code {
        // What a shell reports when it cannot execute a program.
        Some(126 | 127) => {
            Some(M1Error::new(unavailable, format!("the program cannot be executed: {reason}")))
        }
        Some(c) if c != 0 && reason.starts_with("sandbox-exec:") => Some(M1Error::new(
            ErrorCode::IsolationUnavailable,
            format!("the sandbox could not be set up: {reason}"),
        )),
        _ => None,
    }
}

/// The user's proxy settings helper (retained for unit tests of local-port / credential parsing).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Proxies {
    /// Ports of proxies on this machine.
    pub ports: Vec<u16>,
    /// Logins contained in the settings.
    pub secrets: Vec<String>,
}

#[cfg(test)]
impl Proxies {
    /// Takes the local port and the login out of an address the agent is going to use.
    pub fn note(&mut self, url: &str) {
        self.ports.extend(local_port(url));
        if let Some((login, _)) = authority(url).rsplit_once('@') {
            self.secrets.push(login.to_owned());
            self.secrets.extend(login.split_once(':').map(|(_, password)| password.to_owned()));
        }
    }
}

#[cfg(test)]
fn authority(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or("")
}

#[cfg(test)]
fn local_port(url: &str) -> Option<u16> {
    let place = authority(url).rsplit('@').next()?;
    let (host, port) = match place.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
        _ => (place, if url.starts_with("https:") { 443 } else { 80 }),
    };
    let local = host.eq_ignore_ascii_case("localhost") || host == "[::1]" || host.starts_with("127.");
    local.then_some(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_found_however_they_were_cut() {
        for size in [1, 2, 5, 100] {
            let mut lines = Lines::default();
            let found: Vec<Vec<u8>> =
                b"one\n\nthree\nrest".chunks(size).flat_map(|c| lines.push(c)).collect();
            assert_eq!(found, [&b"one"[..], b"", b"three"]);
            assert_eq!((lines.pending(), lines.rest()), (4, b"rest".to_vec()));
        }
    }

    #[test]
    fn only_local_addresses_open_a_local_port() {
        for (url, port) in [
            ("http://127.0.0.1:7890", Some(7890)),
            ("http://user:pw@localhost:8080/x", Some(8080)),
            ("socks5://[::1]:1080", Some(1080)),
            ("https://localhost/api", Some(443)),
            ("127.0.0.1:99", Some(99)),
            ("https://proxy.example:3128", None),
            ("http://127.0.0.1:1@proxy.example:3128", None),
            ("http://localhost:99999", None),
        ] {
            assert_eq!(local_port(url), port, "{url}");
        }
        let mut p = Proxies::default();
        p.note("http://user:hunter2hunter2@proxy.example:3128");
        assert_eq!(p.secrets, ["user:hunter2hunter2", "hunter2hunter2"]);
    }

    #[test]
    fn a_turn_offers_what_its_agent_declared_and_only_while_it_runs() {
        let control = TurnControl::default();
        let code = |r: Result<()>| r.unwrap_err().code();
        assert_eq!(code(control.steer("x")), ErrorCode::TurnNotActive);
        assert_eq!(code(control.cancel()), ErrorCode::TurnNotActive);

        let turn = control.begin(EngineCapabilities::default());
        assert_eq!(code(control.steer("x")), ErrorCode::CapabilityUnsupported);
        assert_eq!(code(control.cancel()), ErrorCode::CapabilityUnsupported);
        assert!(!control.cancel_requested());
        drop(turn);

        let turn = control.begin(EngineCapabilities { steer: true, cancel: true, ..Default::default() });
        assert_eq!(code(control.steer("  ")), ErrorCode::InvalidArgument);
        control.steer("go left").unwrap();
        assert_eq!(turn.messages.try_recv().unwrap().text, "go left");
        control.cancel().unwrap();
        assert!(control.cancel_requested());
        drop(turn);
        assert_eq!(code(control.steer("x")), ErrorCode::TurnNotActive);
    }

    #[test]
    fn engine_names_are_the_same_everywhere() {
        for (json, kind) in [
            (r#"{"kind":"codex","prompt":"p"}"#, AgentEngineKind::Codex),
            (r#"{"kind":"claude","prompt":"p","model":"m"}"#, AgentEngineKind::ClaudeCode),
            (r#"{"kind":"claude_code","prompt":"p"}"#, AgentEngineKind::ClaudeCode),
            (r#"{"kind":"acp","prompt":"p","resume_session":"s"}"#, AgentEngineKind::AcpStdio),
            (r#"{"kind":"acp_stdio","prompt":"p"}"#, AgentEngineKind::AcpStdio),
            (r#"{"kind":"scripted","edits":[]}"#, AgentEngineKind::Scripted),
        ] {
            let spec: EngineSpec = serde_json::from_str(json).unwrap();
            assert_eq!(spec.kind(), kind);
            let stored = serde_json::to_value(&spec).unwrap();
            assert_eq!(
                (stored["kind"].as_str(), serde_json::to_value(kind).unwrap().as_str()),
                (Some(kind.as_str()), Some(kind.as_str()))
            );
        }
    }

    fn sample_boundary_key() -> ResumeBoundaryKey {
        ResumeBoundaryKey {
            account_id: "acct-1".into(),
            workspace_id: "ws-1".into(),
            buddy_id: "buddy-1".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            engine_identity: "codex-acp-1.12.0".into(),
            provider_account_id: "prov-openai-1".into(),
            egress_profile: EgressProfile::BrokeredStrict,
            model: "gpt-5.4".into(),
            policy_generation: 4,
            memory_auth_version: 2,
            baseline_digest: "sha256:abcd1234".into(),
        }
    }

    #[test]
    fn session_resume_gate_forces_fresh_session_on_any_12_field_change_destroyed_home_or_auth_fail() {
        let base = sample_boundary_key();
        assert_eq!(
            SessionResumeGate::check_resume(&base, &base, false),
            ResumeDecision::AllowResume { session_id: "sess-1".into() }
        );

        // Destroyed ephemeral $HOME ALWAYS forces a fresh session even if all 12 fields match.
        assert!(matches!(
            SessionResumeGate::check_resume(&base, &base, true),
            ResumeDecision::FreshSessionRequired(_)
        ));

        // Mutating ANY of the 12 boundary fields (including BrokeredStrict <-> ScopedEgressSubscription
        // and provider/engine switch) ALWAYS forces a fresh session.
        type Mutator = fn(&mut ResumeBoundaryKey);
        let mutations: [(&str, Mutator); 12] = [
            ("account_id", |k| k.account_id = "acct-2".into()),
            ("workspace_id", |k| k.workspace_id = "ws-2".into()),
            ("buddy_id", |k| k.buddy_id = "buddy-2".into()),
            ("session_id", |k| k.session_id = "sess-2".into()),
            ("device_id", |k| k.device_id = "dev-2".into()),
            ("engine_identity", |k| k.engine_identity = "claude-acp-0.79.0".into()),
            ("provider_account_id", |k| k.provider_account_id = "prov-anthropic-1".into()),
            ("egress_profile", |k| k.egress_profile = EgressProfile::ScopedEgressSubscription),
            ("model", |k| k.model = "claude-sonnet-4-5".into()),
            ("policy_generation", |k| k.policy_generation += 1),
            ("memory_auth_version", |k| k.memory_auth_version += 1),
            ("baseline_digest", |k| k.baseline_digest = "sha256:9999".into()),
        ];
        for (field, mutate) in mutations {
            let mut next = base.clone();
            mutate(&mut next);
            assert!(
                matches!(
                    SessionResumeGate::check_resume(&base, &next, false),
                    ResumeDecision::FreshSessionRequired(_)
                ),
                "changing {field} MUST require a fresh session"
            );
        }

        // Failed live model or memory auth re-check forces a fresh session.
        let model_fail = ResumeAuthRecheck {
            model_authorized: false,
            memory_authorized: true,
            carries_private_memory: false,
        };
        assert!(matches!(
            SessionResumeGate::check_resume_with_auth(&base, &base, false, &model_fail),
            ResumeDecision::FreshSessionRequired(_)
        ));
        let mem_fail = ResumeAuthRecheck {
            model_authorized: true,
            memory_authorized: false,
            carries_private_memory: false,
        };
        assert!(matches!(
            SessionResumeGate::check_resume_with_auth(&base, &base, false, &mem_fail),
            ResumeDecision::FreshSessionRequired(_)
        ));
        // Default ResumeAuthRecheck is fail-closed!
        assert!(matches!(
            SessionResumeGate::check_resume_with_auth(&base, &base, false, &ResumeAuthRecheck::default()),
            ResumeDecision::FreshSessionRequired(_)
        ));

        // U2xU3: carrying private memory under ScopedEgressSubscription forces fresh session!
        let mut sub_key = base.clone();
        sub_key.egress_profile = EgressProfile::ScopedEgressSubscription;
        let private_recheck = ResumeAuthRecheck::verified(true);
        assert!(matches!(
            SessionResumeGate::check_resume_with_auth(&sub_key, &sub_key, false, &private_recheck),
            ResumeDecision::FreshSessionRequired(_)
        ));

        // Authoritative launch-bound resume check (P0 #1): requires PersistedSessionRegistry,
        // live on-disk ephemeral $HOME directory, and AuthoritativeResumeLaunchState!
        let home_dir = tempfile::tempdir().unwrap();
        let other_home_dir = tempfile::tempdir().unwrap();
        let registry = PersistedSessionRegistry::new();
        registry.insert(
            "sess-1",
            PersistedSessionRecord {
                boundary_key: base.clone(),
                ephemeral_home_path: home_dir.path().to_path_buf(),
            },
        );
        let auth_launch = AuthoritativeResumeLaunchState {
            account_id: base.account_id.clone(),
            workspace_id: base.workspace_id.clone(),
            buddy_id: base.buddy_id.clone(),
            device_id: base.device_id.clone(),
            engine_identity: base.engine_identity.clone(),
            provider_account_id: Some(base.provider_account_id.clone()),
            egress_profile: EgressProfile::BrokeredStrict,
            model: Some(base.model.clone()),
            policy_generation: Some(base.policy_generation),
            memory_auth_version: base.memory_auth_version,
            baseline_digest: base.baseline_digest.clone(),
            live_model_authorized: true,
            live_memory_authorized: true,
            accesses_buddy_private: Some(false),
        };
        // Missing authoritative model, provider_account_id, policy_generation, or private-memory attestation MUST force fresh session!
        for bad_launch in [
            AuthoritativeResumeLaunchState { model: None, ..auth_launch.clone() },
            AuthoritativeResumeLaunchState { provider_account_id: None, ..auth_launch.clone() },
            AuthoritativeResumeLaunchState { policy_generation: None, ..auth_launch.clone() },
            AuthoritativeResumeLaunchState { accesses_buddy_private: None, ..auth_launch.clone() },
        ] {
            assert!(matches!(
                SessionResumeGate::check_resume_authoritative(
                    "sess-1",
                    Some(&registry),
                    Some(&bad_launch),
                    EgressProfile::BrokeredStrict,
                    Some("gpt-5.4"),
                    false,
                    home_dir.path(),
                ),
                ResumeDecision::FreshSessionRequired(_)
            ));
        }
        // Fresh per-attempt $HOME differing from preserved $HOME MUST force fresh session!
        assert!(matches!(
            SessionResumeGate::check_resume_authoritative(
                "sess-1",
                Some(&registry),
                Some(&auth_launch),
                EgressProfile::BrokeredStrict,
                Some("gpt-5.4"),
                false,
                other_home_dir.path(),
            ),
            ResumeDecision::FreshSessionRequired(_)
        ));
        assert_eq!(
            SessionResumeGate::check_resume_authoritative(
                "sess-1",
                Some(&registry),
                Some(&auth_launch),
                EgressProfile::BrokeredStrict,
                Some("gpt-5.4"),
                false,
                home_dir.path(),
            ),
            ResumeDecision::AllowResume { session_id: "sess-1".into() }
        );
        // Missing registry or launch state ALWAYS forces fresh session!
        assert!(matches!(
            SessionResumeGate::check_resume_authoritative(
                "sess-1",
                None,
                Some(&auth_launch),
                EgressProfile::BrokeredStrict,
                Some("gpt-5.4"),
                false,
                home_dir.path(),
            ),
            ResumeDecision::FreshSessionRequired(_)
        ));
        assert!(matches!(
            SessionResumeGate::check_resume_authoritative(
                "sess-1",
                Some(&registry),
                None,
                EgressProfile::BrokeredStrict,
                Some("gpt-5.4"),
                false,
                home_dir.path(),
            ),
            ResumeDecision::FreshSessionRequired(_)
        ));
        // Actual egress mismatch ALWAYS forces fresh session!
        assert!(matches!(
            SessionResumeGate::check_resume_authoritative(
                "sess-1",
                Some(&registry),
                Some(&auth_launch),
                EgressProfile::ScopedEgressSubscription,
                Some("gpt-5.4"),
                false,
                home_dir.path(),
            ),
            ResumeDecision::FreshSessionRequired(_)
        ));
        // Deleting the prior session's ephemeral $HOME on disk MUST force fresh session LIVE!
        let missing_path = home_dir.path().to_path_buf();
        drop(home_dir);
        assert!(!missing_path.exists());
        assert!(matches!(
            SessionResumeGate::check_resume_authoritative(
                "sess-1",
                Some(&registry),
                Some(&auth_launch),
                EgressProfile::BrokeredStrict,
                Some("gpt-5.4"),
                false,
                &missing_path,
            ),
            ResumeDecision::FreshSessionRequired(_)
        ));
    }

    #[test]
    fn usage_accumulator_sums_deltas_and_propagates_certainty() {
        let mut acc = UsageAccumulator::new(UpstreamUsageSource::ClaudeAcp {
            session_id: "c-delta".into(),
            scope_kind: ClaudeUsageScope::TurnDelta,
        });
        acc.record_payload(&serde_json::json!({ "inputTokens": 20, "outputTokens": 5 }), false);
        acc.record_payload(&serde_json::json!({ "inputTokens": 3, "outputTokens": 1 }), false);
        let summary = acc.finish();
        assert_eq!(summary.usage_scope_id, "claude:turn:c-delta");
        assert_eq!(summary.mode, UsageReportMode::Delta);
        assert_eq!(summary.total_input_tokens, Some(23));
        assert_eq!(summary.total_output_tokens, Some(6));
        assert_eq!(summary.report_count, 2);
        assert!(!summary.missing_report);
        assert!(!summary.late_report);
        assert_eq!(summary.certainty, BudgetCertainty::VerifiedExact);
        summary.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap();
        assert_eq!(
            summary
                .allows_unattended_hard_budget(EgressProfile::ScopedEgressSubscription)
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );

        // GenericAcp NEVER guesses provider and NEVER claims VerifiedExact.
        let mut generic = UsageAccumulator::new(UpstreamUsageSource::GenericAcp { session_id: "g-1".into() });
        generic.record_payload(&serde_json::json!({ "inputTokens": 10, "outputTokens": 2 }), false);
        let gsum = generic.finish();
        assert_eq!(gsum.certainty, BudgetCertainty::ApproximateNoHardBudget);
        assert_eq!(
            gsum.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
    }

    #[test]
    fn upstream_usage_normalization_and_hard_budget_enforcement() {
        // Codex fresh session with subagents included -> VerifiedExact.
        let codex_exact = normalize_upstream_usage(
            &UpstreamUsageSource::CodexAcp {
                session_id: "s1".into(),
                resumed_session: false,
                includes_subagents: true,
            },
            Some(120),
            Some(45),
            false,
            false,
        );
        assert_eq!(codex_exact.mode, UsageReportMode::Delta);
        assert_eq!(codex_exact.certainty, BudgetCertainty::VerifiedExact);
        codex_exact.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap();
        // NEVER allowed under ScopedEgressSubscription even when tokens are exact!
        assert_eq!(
            codex_exact
                .allows_unattended_hard_budget(EgressProfile::ScopedEgressSubscription)
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );

        // Codex resumed session -> ApproximateNoHardBudget; root-only (excludes subagents) -> ApproximateNoHardBudget.
        let codex_resumed = normalize_upstream_usage(
            &UpstreamUsageSource::CodexAcp {
                session_id: "s1".into(),
                resumed_session: true,
                includes_subagents: true,
            },
            Some(500),
            Some(200),
            false,
            false,
        );
        assert_eq!(codex_resumed.mode, UsageReportMode::Cumulative);
        assert_eq!(codex_resumed.certainty, BudgetCertainty::ApproximateNoHardBudget);
        assert_eq!(
            codex_resumed.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        let codex_root_only = normalize_upstream_usage(
            &UpstreamUsageSource::CodexAcp {
                session_id: "s1".into(),
                resumed_session: false,
                includes_subagents: false,
            },
            Some(100),
            Some(30),
            false,
            false,
        );
        assert_eq!(codex_root_only.usage_scope_id, "codex:session:s1:root_only");
        assert_eq!(codex_root_only.certainty, BudgetCertainty::ApproximateNoHardBudget);

        // Claude differing scopes (TurnDelta vs SessionCumulative vs SubagentScoped) + late/missing.
        let claude_cum = NormalizedUsageRecord::from_acp_json(
            &UpstreamUsageSource::ClaudeAcp {
                session_id: "c1".into(),
                scope_kind: ClaudeUsageScope::SessionCumulative,
            },
            Some(&serde_json::json!({ "inputTokens": 300, "outputTokens": 90 })),
            false,
        );
        assert_eq!(claude_cum.usage_scope_id, "claude:session:c1");
        assert_eq!(claude_cum.mode, UsageReportMode::Cumulative);
        assert_eq!(claude_cum.certainty, BudgetCertainty::VerifiedExact);

        let claude_late = NormalizedUsageRecord::from_acp_json(
            &UpstreamUsageSource::ClaudeAcp {
                session_id: "c1".into(),
                scope_kind: ClaudeUsageScope::TurnDelta,
            },
            Some(&serde_json::json!({ "input_tokens": 50, "output_tokens": 10 })),
            true,
        );
        assert!(claude_late.late_report);
        assert_eq!(claude_late.certainty, BudgetCertainty::ApproximateNoHardBudget);
        assert_eq!(
            claude_late.allows_unattended_hard_budget(EgressProfile::BrokeredStrict).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        let missing = NormalizedUsageRecord::from_acp_json(
            &UpstreamUsageSource::ClaudeAcp {
                session_id: "c1".into(),
                scope_kind: ClaudeUsageScope::TurnDelta,
            },
            None,
            false,
        );
        assert!(missing.missing_report);
        assert_eq!(missing.certainty, BudgetCertainty::MissingUnknown);
        assert_eq!(
            ensure_unattended_hard_budget_allowed(EgressProfile::BrokeredStrict, missing.certainty)
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );
    }
}

#[cfg(test)]
mod attachment_delivery_tests {
    use super::*;
    use crate::{
        antigravity::{AntigravityAdapter, AntigravityConfig},
        claude::{ClaudeAdapter, ClaudeConfig},
        codex::{CodexAdapter, EngineSpec},
        isolation::{AgentBox, AgentNetworkMode},
    };

    #[test]
    fn engine_spec_deserializes_without_attachments_field_for_backwards_compat() {
        let raw = r#"{"kind":"codex","prompt":"hello","model":"gpt-5"}"#;
        let spec: EngineSpec = serde_json::from_str(raw).unwrap();
        assert!(spec.attachments().is_empty());
        let reserialized = serde_json::to_string(&spec).unwrap();
        assert!(!reserialized.contains("attachments"));
    }

    #[test]
    fn stage_attachments_creates_readonly_copies_and_sanitizes_filenames() {
        let tmp = tempfile::tempdir().unwrap();
        let src_img = tmp.path().join("blob-img");
        let src_doc = tmp.path().join("blob-doc");
        std::fs::write(&src_img, b"fake-png-bytes").unwrap();
        std::fs::write(&src_doc, b"hello document").unwrap();
        let private = tmp.path().join("private");
        std::fs::create_dir_all(&private).unwrap();

        let refs = vec![
            AttachmentRef {
                path: src_img,
                filename: "../../evil/shot.png".into(),
                mime_type: "image/png".into(),
                byte_size: 14,
                is_image: true,
            },
            AttachmentRef {
                path: src_doc,
                filename: "report\x00final.txt".into(),
                mime_type: "text/plain".into(),
                byte_size: 14,
                is_image: false,
            },
        ];

        let staged = stage_attachments_in_private(&private, &refs).unwrap();
        assert_eq!(staged.len(), 2);
        let att_dir = std::fs::canonicalize(private.join(ATTACHMENTS_DIR_NAME)).unwrap();
        assert!(staged[0].path.starts_with(&att_dir));
        assert!(staged[1].path.starts_with(&att_dir));
        assert_eq!(staged[0].path.file_name().unwrap(), "1-shot.png");
        assert_eq!(staged[1].path.file_name().unwrap(), "2-report_final.txt");
        assert_eq!(std::fs::read(&staged[0].path).unwrap(), b"fake-png-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&staged[0].path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o400, "staged attachments must be read-only");
        }
        // `remove_private` cleanly deletes the read-only staged files.
        crate::codex::remove_private(&private).unwrap();
        assert!(!private.exists());
    }

    #[cfg(unix)]
    #[test]
    fn stage_attachments_rejects_symlink_source_and_preexisting_destination() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("secret.txt");
        std::fs::write(&secret, b"host-secret").unwrap();
        let link = tmp.path().join("blob-link");
        symlink(&secret, &link).unwrap();

        let private = tmp.path().join("private");
        std::fs::create_dir_all(&private).unwrap();

        let err = stage_attachments_in_private(
            &private,
            &[AttachmentRef {
                path: link,
                filename: "notes.txt".into(),
                mime_type: "text/plain".into(),
                byte_size: 11,
                is_image: false,
            }],
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PathDenied);
        assert!(!private.join(ATTACHMENTS_DIR_NAME).join("1-notes.txt").exists());

        // Pre-existing file at destination must also fail exclusive creation.
        let real = tmp.path().join("real.txt");
        std::fs::write(&real, b"real-content").unwrap();
        let existing_dest = private.join(ATTACHMENTS_DIR_NAME).join("1-notes.txt");
        std::fs::write(&existing_dest, b"preexisting").unwrap();
        let err = stage_attachments_in_private(
            &private,
            &[AttachmentRef {
                path: real,
                filename: "notes.txt".into(),
                mime_type: "text/plain".into(),
                byte_size: 12,
                is_image: false,
            }],
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PathDenied);
    }

    #[test]
    fn codex_claude_and_antigravity_build_attachment_args_config_and_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let private = tmp.path().join("private");
        let att_dir = private.join(ATTACHMENTS_DIR_NAME);
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&att_dir).unwrap();
        let img_path = att_dir.join("1-ui.png");
        let txt_path = att_dir.join("2-spec.md");
        std::fs::write(&img_path, b"png").unwrap();
        std::fs::write(&txt_path, b"# spec").unwrap();

        let attachments = vec![
            AttachmentRef {
                path: img_path.clone(),
                filename: "ui.png".into(),
                mime_type: "image/png".into(),
                byte_size: 3,
                is_image: true,
            },
            AttachmentRef {
                path: txt_path.clone(),
                filename: "spec.md".into(),
                mime_type: "text/markdown".into(),
                byte_size: 6,
                is_image: false,
            },
        ];

        // Prompt manifest lists both attachments with readable staged paths.
        let prompt = append_attachments_manifest("Check the screenshot", &attachments);
        assert!(prompt.contains("[Attached Files]"));
        assert!(prompt.contains("ui.png (image, image/png, 3 bytes)"));
        assert!(prompt.contains(&img_path.display().to_string()));
        assert!(prompt.contains("spec.md (file, text/markdown, 6 bytes)"));
        assert!(prompt.contains(&txt_path.display().to_string()));

        // Codex: `-i` only for image attachments, and read-only rule in `config.toml`.
        let last_msg = private.join("last-message.txt");
        let codex_args =
            CodexAdapter::exec_args_with_attachments(&work, &last_msg, Some("gpt-5"), &attachments);
        let img_flag_pos = codex_args.iter().position(|a| a == "-i").expect("expected -i flag");
        assert_eq!(codex_args[img_flag_pos + 1], img_path.display().to_string());
        assert_eq!(codex_args.iter().filter(|a| *a == "-i").count(), 1);
        assert_eq!(codex_args.last().map(String::as_str), Some("-"));

        let codex_cfg = CodexAdapter::exec_config_with_attachments(
            &work,
            &private.join("tmp"),
            &[".".into()],
            Some(&att_dir),
        )
        .unwrap();
        let quoted_att_dir = serde_json::to_string(&att_dir.display().to_string()).unwrap();
        assert!(codex_cfg.contains(&format!("{quoted_att_dir} = \"read\"")));

        // Claude: `--add-dir <attachments_dir>` when supported in `--help`, omitted when unsupported.
        let claude = ClaudeAdapter::new(ClaudeConfig::default());
        let claude_with = claude
            .args_with_help("--add-dir <dir> --effort <level>", Some("sonnet"), Some("high"), Some(&att_dir))
            .unwrap();
        let add_dir_pos = claude_with.iter().position(|a| a == "--add-dir").expect("expected --add-dir");
        assert_eq!(claude_with[add_dir_pos + 1], att_dir.display().to_string());
        let claude_without =
            claude.args_with_help("--effort <level>", Some("sonnet"), None, Some(&att_dir)).unwrap();
        assert!(!claude_without.iter().any(|a| a == "--add-dir"));

        // Antigravity: `--image <path>` for image attachments when advertised in `--help`.
        let agy = AntigravityAdapter::new(AntigravityConfig::default());
        let agy_with = agy.build_args_with_help("--image <path>", Some("neon"), Some("high"), &attachments);
        let agy_img_pos = agy_with.iter().position(|a| a == "--image").expect("expected --image");
        assert_eq!(agy_with[agy_img_pos + 1], img_path.display().to_string());
        assert_eq!(agy_with.iter().filter(|a| *a == "--image").count(), 1);
        let agy_without = agy.build_args_with_help("--no-server", Some("neon"), None, &attachments);
        assert!(!agy_without.iter().any(|a| a == "--image"));

        // Seatbelt profile denies writes to `<private>/wovra-attachments` while allowing reads.
        let fake_prog = tmp.path().join("prog");
        std::fs::write(&fake_prog, b"#!/bin/sh\n").unwrap();
        let spec = AgentBox {
            work: &work,
            private: &private,
            program: &fake_prog,
            runtime: &[],
            allowed_files: &[],
            pinned_launch: false,
            home_override: None,
            network: AgentNetworkMode::Disabled,
        }
        .build_seatbelt_profile()
        .unwrap();
        assert!(spec.profile.contains("(deny file-write* (subpath (param \"ATTACHMENTS\")))"));
        assert!(spec.params.iter().any(|(k, _)| k == "ATTACHMENTS"));
    }
}
