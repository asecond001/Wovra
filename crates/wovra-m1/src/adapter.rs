//! One interface for all coding agents, and what their adapters share (ADR §5.4).
//!
//! An adapter says what its agent can really do. Whatever is missing is refused with
//! [`ErrorCode::CapabilityUnsupported`]; nothing similar is done in its place.

use crate::{
    acp::{AcpAdapter, AcpConfig, SteerOutcome},
    claude::{ClaudeAdapter, ClaudeConfig},
    codex::{self, CodexAdapter, CodexConfig, EngineSpec, RunContext, StreamEvent},
    error::{ErrorCode, M1Error, Result, fail},
    util::{clip, now_wall_ms},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashSet},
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
            Self::AcpStdio => "acp",
            Self::Scripted => "scripted",
        }
    }
}

impl EngineSpec {
    pub fn kind(&self) -> AgentEngineKind {
        match self {
            Self::Codex { .. } => AgentEngineKind::Codex,
            Self::ClaudeCode { .. } => AgentEngineKind::ClaudeCode,
            Self::AcpStdio { .. } => AgentEngineKind::AcpStdio,
            Self::Scripted { .. } => AgentEngineKind::Scripted,
        }
    }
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

/// Complete context passed on an [`AgentTurnRequest`] to guard `session/resume` against cross-mode
/// or cross-boundary context reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeGuardContext {
    pub prior: ResumeBoundaryKey,
    pub current: ResumeBoundaryKey,
    pub ephemeral_home_destroyed: bool,
    pub auth_recheck: ResumeAuthRecheck,
}

/// Actual launch parameters bound to the current turn, verified against [`ResumeGuardContext`]
/// before any ACP `session/resume` or `session/load` is permitted (ADR-002 §2.1 #2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActualLaunchContext<'a> {
    pub requested_session_id: &'a str,
    pub egress_profile: Option<EgressProfile>,
    pub requested_model: Option<&'a str>,
    pub accesses_buddy_private: bool,
}

/// Cross-mode `resume` boundary guard (ADR-002 §2.1 #2).
///
/// Enforces that ANY change across the 12-field [`ResumeBoundaryKey`]—especially
/// `BrokeredStrict` <-> `ScopedEgressSubscription` or provider/engine switches—OR missing guard
/// evidence, mismatch against the actual launch profile/model/session_id,
/// `ephemeral_home_destroyed == true`, OR failed live model/memory auth re-check ALWAYS returns
/// [`ResumeDecision::FreshSessionRequired`].
pub struct SessionResumeGate;

impl SessionResumeGate {
    /// Checks whether `prior` may be resumed under `current` boundary parameters assuming positive
    /// live model & memory auth without private memory. Prefer [`Self::check_resume_for_launch`]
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

    /// Mandatory launch-bound resume gate: NEVER permits an unguarded `resume_session` to pass
    /// through. Requires authenticated `(prior, current)` keys bound to the ACTUAL launch
    /// `egress_profile`, `model`, `requested_session_id`, positive live auth, and intact home.
    pub fn check_resume_for_launch(
        guard: Option<&ResumeGuardContext>,
        actual: &ActualLaunchContext<'_>,
    ) -> ResumeDecision {
        let Some(guard) = guard else {
            return ResumeDecision::FreshSessionRequired(
                "unguarded session/resume refused: missing authenticated ResumeGuardContext".into(),
            );
        };
        if actual.requested_session_id.trim().is_empty()
            || guard.prior.session_id != actual.requested_session_id
            || guard.current.session_id != actual.requested_session_id
        {
            return ResumeDecision::FreshSessionRequired(
                "resume_session does not match authenticated ResumeBoundaryKey.session_id".into(),
            );
        }
        match actual.egress_profile {
            None => {
                return ResumeDecision::FreshSessionRequired(
                    "missing actual launch egress_profile for resume verification".into(),
                );
            }
            Some(actual_profile) if actual_profile != guard.current.egress_profile => {
                return ResumeDecision::FreshSessionRequired(format!(
                    "actual launch egress_profile {:?} differs from resume guard {:?}",
                    actual_profile, guard.current.egress_profile
                ));
            }
            Some(_) => {}
        }
        if let Some(req_model) = actual.requested_model
            && req_model != guard.current.model
        {
            return ResumeDecision::FreshSessionRequired(format!(
                "actual launch model {:?} differs from resume guard {:?}",
                req_model, guard.current.model
            ));
        }
        let effective_auth = ResumeAuthRecheck {
            model_authorized: guard.auth_recheck.model_authorized,
            memory_authorized: guard.auth_recheck.memory_authorized,
            carries_private_memory: guard.auth_recheck.carries_private_memory
                || actual.accesses_buddy_private,
        };
        Self::check_resume_with_auth(
            &guard.prior,
            &guard.current,
            guard.ephemeral_home_destroyed,
            &effective_auth,
        )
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

/// Normalizes upstream Codex or Claude ACP usage reports into a [`NormalizedUsageRecord`].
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

/// Host-side proxy stream/tunnel cutoff hook invoked on cancel, timeout, stop-line, or turn end.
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
    pub fn for_strict_broker(handle: StrictBrokerHandle, attempt_id: impl Into<String>) -> Self {
        let attempt_id = attempt_id.into();
        Self::new(move || {
            let _ = handle.trigger_stop_line(&attempt_id);
            let _ = handle.revoke_attempt(&attempt_id);
            Ok(())
        })
    }

    /// Binds a cutoff hook directly to a live [`SubscriptionProxyHandle`].
    pub fn for_subscription_proxy(handle: SubscriptionProxyHandle) -> Self {
        Self::new(move || {
            handle.trigger_stop_line();
            handle.revoke();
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

/// Non-forgeable, attempt-bound authorization grant for `ScopedEgressSubscription` (ADR-002 §2.3).
///
/// All fields are strictly private; constructible ONLY via [`VerifiedSubscriptionGrant::mint`],
/// which validates a live [`SubscriptionAuthGate`] (3-layer defense), `TaskOperatorConfirmation`,
/// `PresenceLease`, [`StrippedAccessToken`] expiry, and authoritative non-`BuddyPrivate` state.
/// Retains the live gate and monotonic clock and RE-VALIDATES right at actual process launch.
#[derive(Clone)]
pub struct VerifiedSubscriptionGrant {
    gate: Arc<RwLock<SubscriptionAuthGate>>,
    clock: Arc<dyn MonotonicClock>,
    task_id: String,
    token_expires_at_ms: u64,
    buddy_private_allowed: bool,
    _sealed: (),
}

impl fmt::Debug for VerifiedSubscriptionGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedSubscriptionGrant")
            .field("task_id", &self.task_id)
            .field("token_expires_at_ms", &self.token_expires_at_ms)
            .field("buddy_private_allowed", &self.buddy_private_allowed)
            .finish_non_exhaustive()
    }
}

impl VerifiedSubscriptionGrant {
    /// Mints a non-forgeable grant ONLY after validating the live 3-layer [`SubscriptionAuthGate`],
    /// task binding, [`StrippedAccessToken`] expiry, and U2xU3 non-`BuddyPrivate` constraint.
    pub fn mint(
        gate: Arc<RwLock<SubscriptionAuthGate>>,
        clock: Arc<dyn MonotonicClock>,
        task_id: impl Into<String>,
        token: &StrippedAccessToken,
        now_wall_ms: u64,
        accesses_buddy_private: bool,
    ) -> Result<Self> {
        if accesses_buddy_private {
            can_access_private_memory(EgressProfile::ScopedEgressSubscription, true).map_err(|e| {
                M1Error::new(ErrorCode::PolicyDenied, format!("U2xU3 private memory isolation denied: {e}"))
            })?;
        }
        let task_id = task_id.into();
        if task_id.trim().is_empty() {
            return fail(ErrorCode::PolicyDenied, "VerifiedSubscriptionGrant requires non-empty task_id");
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
            task_id,
            token_expires_at_ms: token.expires_at_ms,
            buddy_private_allowed: false,
            _sealed: (),
        };
        grant.revalidate_at_launch(now_wall_ms, accesses_buddy_private)?;
        Ok(grant)
    }

    /// Re-validates the live [`SubscriptionAuthGate`], `task_id` binding, `PresenceLease` / screen
    /// lock / revocation / stop-line, `StrippedAccessToken` expiry, and U2xU3 `BuddyPrivate` ban
    /// right at actual process launch.
    pub fn revalidate_at_launch(&self, now_wall_ms: u64, accesses_buddy_private: bool) -> Result<()> {
        if accesses_buddy_private || self.buddy_private_allowed {
            can_access_private_memory(EgressProfile::ScopedEgressSubscription, true).map_err(|e| {
                M1Error::new(ErrorCode::PolicyDenied, format!("U2xU3 private memory isolation denied: {e}"))
            })?;
            return fail(
                ErrorCode::PolicyDenied,
                "BuddyPrivate memory is unconditionally forbidden under ScopedEgressSubscription",
            );
        }
        if self.token_expires_at_ms <= now_wall_ms {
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
        if gate.task_id != self.task_id {
            return fail(
                ErrorCode::PolicyDenied,
                format!(
                    "SubscriptionAuthGate task_id {:?} does not match grant task_id {:?}",
                    gate.task_id, self.task_id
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
}

/// Mandatory egress launch configuration shared across Codex, Claude, and ACP adapters (ADR-002 §2.3).
///
/// - [`EgressLaunchConfig::BrokeredStrict`]: Long-lived real API keys NEVER enter the sandbox
///   (neither written to `auth.json` nor injected as `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`).
///   The sandbox receives ONLY the per-attempt ephemeral channel token + proxy endpoint, network
///   is restricted strictly to the host broker endpoint, and child tools use [`SanitizedToolEnv`].
/// - [`EgressLaunchConfig::ScopedEgressSubscription`]: Requires a non-forgeable
///   [`VerifiedSubscriptionGrant`] re-validated live at launch, injects ONLY
///   [`StrippedAccessToken`] (never refresh tokens or long-lived keys), and hard-bans `BuddyPrivate`.
/// - [`EgressLaunchConfig::TestFake`]: Offline test-fixture mode ONLY (network completely disabled;
///   zero real network egress). Production paths MUST NEVER default to this variant.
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
    /// Offline scripted/fake test-harness mode with network strictly disabled (`AgentNetworkMode::Disabled`).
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
            Self::TestFake { .. } => Ok(()),
        }
    }

    /// Validates egress launch invariants right before spawning any sandboxed adapter process,
    /// including live re-validation of [`VerifiedSubscriptionGrant`] under `ScopedEgressSubscription`.
    pub fn validate_for_launch(
        &self,
        requested_model: Option<&str>,
        accesses_buddy_private: bool,
    ) -> Result<()> {
        self.validate_for_launch_at(requested_model, accesses_buddy_private, now_wall_ms())
    }

    /// Deterministic-wall-clock variant of [`Self::validate_for_launch`].
    pub fn validate_for_launch_at(
        &self,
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
                grant.revalidate_at_launch(now_wall, accesses_buddy_private)?;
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
    /// Session of an earlier turn that this one continues.
    pub resume_session: Option<String>,
    /// Keep a clone to reach the turn while it runs.
    pub control: TurnControl,
    /// Authenticated 12-field cross-mode `resume` boundary guard (MANDATORY for `session/resume`).
    pub resume_guard: Option<ResumeGuardContext>,
    /// Credential-zero egress configuration (MANDATORY for live launches; fail-closed if absent).
    pub egress: Option<EgressLaunchConfig>,
    /// Set to `true` when this turn injects or accesses `BuddyPrivate` memory (enforces U2xU3).
    pub accesses_buddy_private: bool,
    /// Explicit stop-line deadline; `session/cancel` grace (`<= 2s`) never overruns this instant.
    pub stop_deadline: Option<Instant>,
    /// Optional upstream usage normalization source for live ACP usage tracking (ADR-002 §1.4 #3).
    pub usage_source: Option<UpstreamUsageSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurnResult {
    pub summary: String,
    /// The agent's own name of the session, for [`AgentTurnRequest::resume_session`].
    pub session_id: Option<String>,
    /// Normalized upstream ACP usage record when usage reporting is active (including missing/late).
    pub usage: Option<NormalizedUsageRecord>,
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
    tx: mpsc::Sender<QueuedSteer>,
    reserved_steer_ids: HashSet<String>,
}

#[derive(Debug, Default)]
struct ControlState {
    cancel: AtomicBool,
    turn: Mutex<Option<ActiveTurnState>>,
    steer_outcomes: Mutex<Vec<SteerOutcome>>,
}

/// Exists while the agent works on a prompt.
pub(crate) struct ActiveTurn {
    control: TurnControl,
    pub messages: mpsc::Receiver<QueuedSteer>,
}

impl Drop for ActiveTurn {
    fn drop(&mut self) {
        *self.control.0.turn.lock().unwrap_or_else(PoisonError::into_inner) = None;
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
        *self.0.turn.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(ActiveTurnState { capabilities, uses_lody_steer, tx, reserved_steer_ids: HashSet::new() });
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

    fn active_mut<T>(&self, then: impl FnOnce(&mut ActiveTurnState) -> Result<T>) -> Result<T> {
        match &mut *self.0.turn.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(state) => then(state),
            None => fail(ErrorCode::TurnNotActive, "the agent is not working on a prompt right now"),
        }
    }

    /// What the agent of the running turn declared.
    pub fn capabilities(&self) -> Result<EngineCapabilities> {
        self.active_mut(|s| Ok(s.capabilities.clone()))
    }

    /// Puts a message into the running turn. `Ok` means that it is on its way; whether the
    /// agent took it follows as a `steer.accepted` / `steer.applied`, `steer.rejected` /
    /// `steer.rejected_not_executed`, or `steer.unconfirmed` / `steer.uncertain` event.
    pub fn steer(&self, text: &str) -> Result<()> {
        if text.trim().is_empty() || text.len() > MAX_STEER {
            return fail(ErrorCode::InvalidArgument, format!("a message must have 1..={MAX_STEER} bytes"));
        }
        self.active_mut(|s| {
            if !s.capabilities.steer {
                return Err(M1Error::capability_unsupported("steer"));
            }
            s.tx.send(QueuedSteer { steer_id: None, logical_input_id: None, text: text.to_owned() })
                .map_err(|_| M1Error::new(ErrorCode::TurnNotActive, "the turn just ended"))
        })
    }

    /// Sends a typed Lody `_lody/session/steer` message with explicit durable `steer_id` and
    /// `logical_input_id`. Requires negotiated `_meta.lody.steering` (refuses legacy-only peers)
    /// and reserves `steer_id` before queuing so duplicate IDs are rejected immediately.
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
        let summary = self.run_codex_with_egress(
            &request.prompt,
            request.model.as_deref(),
            &request.control,
            request.egress.as_ref(),
            request.accesses_buddy_private,
            ctx,
        )?;
        Ok(AgentTurnResult { summary, session_id: None, usage: None })
    }
}

// ----------------------------------------------------------------------- all adapters

/// Configuration of the adapters besides Codex, which has [`CodexConfig`].
#[derive(Debug, Clone, Default)]
pub struct AdapterSettings {
    pub claude: ClaudeConfig,
    pub acp: AcpConfig,
    /// Mandatory egress launch configuration for Codex turns (fail-closed if `None`).
    pub codex_egress: Option<EgressLaunchConfig>,
    /// Mandatory egress launch configuration for Claude turns (fail-closed if `None`).
    pub claude_egress: Option<EgressLaunchConfig>,
}

impl AdapterSettings {
    pub fn from_env() -> Self {
        let var = |name: &str| env::var_os(name).filter(|v| !v.is_empty());
        Self {
            claude: ClaudeConfig::from_vars(var),
            acp: AcpConfig::from_vars(var),
            codex_egress: None,
            claude_egress: None,
        }
    }
}

pub struct AdapterSet {
    pub codex: CodexAdapter,
    pub claude: ClaudeAdapter,
    pub acp: AcpAdapter,
}

impl AdapterSet {
    pub fn new(codex: CodexConfig, settings: AdapterSettings) -> Self {
        let mut codex = CodexAdapter::new(codex);
        codex.set_egress(settings.codex_egress);
        let mut claude = ClaudeAdapter::new(settings.claude);
        claude.set_egress(settings.claude_egress);
        Self { codex, claude, acp: AcpAdapter::new(settings.acp) }
    }

    pub fn from_env() -> Self {
        let binary = env::var_os("WOVRA_CODEX_BIN").filter(|v| !v.is_empty()).map(PathBuf::from);
        Self::new(CodexConfig { binary, auth_home: None }, AdapterSettings::from_env())
    }

    /// Returns the configured [`EgressLaunchConfig`] for `kind`, if any.
    pub fn egress_for(&self, kind: AgentEngineKind) -> Option<&EgressLaunchConfig> {
        match kind {
            AgentEngineKind::Codex => self.codex.egress(),
            AgentEngineKind::ClaudeCode => self.claude.egress(),
            AgentEngineKind::AcpStdio => self.acp.egress(),
            AgentEngineKind::Scripted => None,
        }
    }

    /// `None` for scripted edits, which need no agent.
    pub fn get(&self, kind: AgentEngineKind) -> Option<&dyn AgentAdapter> {
        match kind {
            AgentEngineKind::Codex => Some(&self.codex),
            AgentEngineKind::ClaudeCode => Some(&self.claude),
            AgentEngineKind::AcpStdio => Some(&self.acp),
            AgentEngineKind::Scripted => None,
        }
    }

    pub fn infos(&self) -> Vec<AdapterInfo> {
        [&self.codex as &dyn AgentAdapter, &self.claude, &self.acp].map(AgentAdapter::info).into()
    }

    /// Runs what a task node asks for and returns the summary.
    pub fn run(&self, spec: &EngineSpec, control: &TurnControl, ctx: &mut RunContext<'_>) -> Result<String> {
        let Some(adapter) = self.get(spec.kind()) else { return self.codex.run(spec, ctx) };
        let mut request = AgentTurnRequest { control: control.clone(), ..AgentTurnRequest::default() };
        match spec {
            EngineSpec::Codex { prompt, model } | EngineSpec::ClaudeCode { prompt, model } => {
                request.prompt.clone_from(prompt);
                request.model.clone_from(model);
            }
            EngineSpec::AcpStdio { prompt, resume_session, resume_guard } => {
                request.prompt.clone_from(prompt);
                request.resume_session.clone_from(resume_session);
                request.resume_guard = resume_guard.as_deref().cloned();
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

        // Launch-bound check_resume_for_launch: missing guard OR mismatched actual egress/model/session MUST force fresh!
        let valid_guard = ResumeGuardContext {
            prior: base.clone(),
            current: base.clone(),
            ephemeral_home_destroyed: false,
            auth_recheck: ResumeAuthRecheck::verified(false),
        };
        let actual_ok = ActualLaunchContext {
            requested_session_id: "sess-1",
            egress_profile: Some(EgressProfile::BrokeredStrict),
            requested_model: Some("gpt-5.4"),
            accesses_buddy_private: false,
        };
        assert_eq!(
            SessionResumeGate::check_resume_for_launch(Some(&valid_guard), &actual_ok),
            ResumeDecision::AllowResume { session_id: "sess-1".into() }
        );
        assert!(matches!(
            SessionResumeGate::check_resume_for_launch(None, &actual_ok),
            ResumeDecision::FreshSessionRequired(_)
        ));
        let wrong_egress = ActualLaunchContext {
            egress_profile: Some(EgressProfile::ScopedEgressSubscription),
            ..actual_ok.clone()
        };
        assert!(matches!(
            SessionResumeGate::check_resume_for_launch(Some(&valid_guard), &wrong_egress),
            ResumeDecision::FreshSessionRequired(_)
        ));
        let wrong_model = ActualLaunchContext { requested_model: Some("gpt-other"), ..actual_ok.clone() };
        assert!(matches!(
            SessionResumeGate::check_resume_for_launch(Some(&valid_guard), &wrong_model),
            ResumeDecision::FreshSessionRequired(_)
        ));
        let wrong_sid = ActualLaunchContext { requested_session_id: "sess-other", ..actual_ok };
        assert!(matches!(
            SessionResumeGate::check_resume_for_launch(Some(&valid_guard), &wrong_sid),
            ResumeDecision::FreshSessionRequired(_)
        ));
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
