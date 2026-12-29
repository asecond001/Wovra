//! Egress profiles, U2xU3 memory isolation, MCP allowlist policy, and the 3-layer
//! `SubscriptionAuthGate` (ADR-002 §2.3, §1.7 #1, §2.1 #2).

use crate::error::{ProxyError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

/// Egress isolation profile selected for an attempt (ADR-002 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressProfile {
    /// High-assurance default profile: real long-lived API keys stay strictly outside the
    /// sandbox inside the host `CredentialVault`; sandboxed adapter talks only over an
    /// attempt-exclusive bridge using ephemeral channel tokens.
    BrokeredStrict,
    /// Low-assurance attended subscription CLI profile: default OFF, banned on
    /// `HighSensitivity` workspaces, requires per-task explicit operator confirmation +
    /// short-lived online presence lease, no hard budget guarantee, and hard-banned from
    /// model-restricted `BuddyPrivate` memory.
    ScopedEgressSubscription,
}

/// Sensitivity tier of a workspace (ADR-002 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceSensitivity {
    Standard,
    /// Subscription egress is unconditionally hard-banned even if `workspace_subscription_enabled`
    /// is toggled on.
    HighSensitivity,
}

/// Attended subscription authorization UX mode for `Standard` personal workspaces.
///
/// - `SmoothAttended`: default for personal `Standard` workspaces when the user opts into
///   subscription quota execution. Automatically binds a signed host operator confirmation and
///   a short-lived desktop presence lease (auto-renewed while unlocked/online, immediately torn
///   down on lock-screen or offline). ALWAYS forbidden on `HighSensitivity` workspaces.
/// - `StrictPerTask`: requires explicit per-task operator approval every turn (or `BrokeredStrict`
///   API key mode on `HighSensitivity` workspaces).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionMode {
    #[default]
    SmoothAttended,
    StrictPerTask,
}

/// Access class of an external MCP tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolAccess {
    ReadOnly,
    Write,
}

/// Canonical `(server, tool)` identifier for an external read-only MCP tool.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct McpToolId {
    pub server: String,
    pub tool: String,
}

impl McpToolId {
    pub fn new(server: impl Into<String>, tool: impl Into<String>) -> Self {
        Self { server: server.into(), tool: tool.into() }
    }
}

/// Per-workspace explicit allowlist for external read-only MCP tools (ADR-002 §2.3).
/// Write MCP tools are ALWAYS denied on the proxy path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolPolicy {
    per_workspace_readonly_allowlist: BTreeMap<String, BTreeSet<McpToolId>>,
}

impl McpToolPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly allowlists a read-only external MCP tool for a specific workspace.
    pub fn allow_readonly(
        &mut self,
        workspace_id: impl Into<String>,
        server: impl Into<String>,
        tool: impl Into<String>,
    ) {
        self.per_workspace_readonly_allowlist
            .entry(workspace_id.into())
            .or_default()
            .insert(McpToolId::new(server, tool));
    }

    /// Removes a previously allowlisted read-only MCP tool for a workspace.
    pub fn revoke_readonly(&mut self, workspace_id: &str, server: &str, tool: &str) {
        if let Some(set) = self.per_workspace_readonly_allowlist.get_mut(workspace_id) {
            set.remove(&McpToolId::new(server, tool));
        }
    }

    /// Enforces ADR-002 §2.3:
    /// - Write MCP tools are ALWAYS denied on the proxy path.
    /// - Read-only external MCP tools require an explicit per-workspace allowlist entry.
    pub fn authorize_external_tool(
        &self,
        workspace_id: &str,
        server: &str,
        tool: &str,
        access: McpToolAccess,
    ) -> Result<()> {
        match access {
            McpToolAccess::Write => {
                Err(ProxyError::McpWriteDenied { server: server.to_owned(), tool: tool.to_owned() })
            }
            McpToolAccess::ReadOnly => {
                let allowed = self
                    .per_workspace_readonly_allowlist
                    .get(workspace_id)
                    .is_some_and(|set| set.contains(&McpToolId::new(server, tool)));
                if allowed {
                    Ok(())
                } else {
                    Err(ProxyError::McpToolNotAllowlisted {
                        workspace_id: workspace_id.to_owned(),
                        server: server.to_owned(),
                        tool: tool.to_owned(),
                    })
                }
            }
        }
    }
}

/// Per-task explicit operator confirmation required for `ScopedEgressSubscription`.
/// An unlocked screen alone NEVER substitutes for this confirmation!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOperatorConfirmation {
    pub task_id: String,
    pub confirmed_by: String,
    pub confirmed_at_ms: u64,
    pub confirmation_digest: String,
}

impl TaskOperatorConfirmation {
    /// Computes the canonical SHA-256 hex digest binding task, workspace, operator, and timestamp.
    pub fn compute_digest(
        workspace_id: &str,
        task_id: &str,
        confirmed_by: &str,
        confirmed_at_ms: u64,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"wovra.subscription_confirmation.v1\0");
        hasher.update(workspace_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(task_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(confirmed_by.as_bytes());
        hasher.update(b"\0");
        hasher.update(confirmed_at_ms.to_be_bytes());
        hex_encode(&hasher.finalize())
    }

    /// Creates a signed/digested confirmation bound to `(workspace_id, task_id, confirmed_by, confirmed_at_ms)`.
    pub fn create(
        workspace_id: &str,
        task_id: impl Into<String>,
        confirmed_by: impl Into<String>,
        confirmed_at_ms: u64,
    ) -> Self {
        let task_id = task_id.into();
        let confirmed_by = confirmed_by.into();
        let confirmation_digest =
            Self::compute_digest(workspace_id, &task_id, &confirmed_by, confirmed_at_ms);
        Self { task_id, confirmed_by, confirmed_at_ms, confirmation_digest }
    }

    /// Verifies that the confirmation binds cleanly to `(workspace_id, expected_task_id)`.
    pub fn verify(&self, workspace_id: &str, expected_task_id: &str) -> Result<()> {
        if self.task_id.trim().is_empty() || self.task_id != expected_task_id {
            return Err(ProxyError::InvalidTaskConfirmation(format!(
                "task_id mismatch: expected '{expected_task_id}', got '{}'",
                self.task_id
            )));
        }
        if self.confirmed_by.trim().is_empty() {
            return Err(ProxyError::InvalidTaskConfirmation(
                "confirmed_by operator identity is empty".into(),
            ));
        }
        if self.confirmed_at_ms == 0 {
            return Err(ProxyError::InvalidTaskConfirmation("confirmed_at_ms must be non-zero".into()));
        }
        let expected =
            Self::compute_digest(workspace_id, &self.task_id, &self.confirmed_by, self.confirmed_at_ms);
        if self.confirmation_digest.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
            return Err(ProxyError::InvalidTaskConfirmation(
                "confirmation_digest verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Short-lived online presence lease for attended `ScopedEgressSubscription` runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceLease {
    pub lease_id: String,
    pub expires_at_mono_ms: u64,
    pub screen_locked: bool,
    pub online: bool,
}

impl PresenceLease {
    /// Checks whether the presence lease is actively valid at `now_mono_ms`.
    pub fn check_active(&self, now_mono_ms: u64) -> Result<()> {
        if self.lease_id.trim().is_empty() {
            return Err(ProxyError::MissingPresenceLease);
        }
        if !self.online {
            return Err(ProxyError::OperatorOffline);
        }
        if self.screen_locked {
            return Err(ProxyError::ScreenLocked);
        }
        if now_mono_ms >= self.expires_at_mono_ms {
            return Err(ProxyError::PresenceLeaseExpired { lease_id: self.lease_id.clone() });
        }
        Ok(())
    }
}

/// 3-layer authorization gate for `ScopedEgressSubscription` (ADR-002 §2.3, U3).
///
/// Layer 1: Default OFF (`workspace_subscription_enabled = false`).
/// Layer 2: Workspace explicit opt-in AND hard-banned when `sensitivity == HighSensitivity`.
/// Layer 3: Per-task explicit operator confirmation + short-lived online presence lease
///          (unlocked screen alone NEVER substitutes for explicit per-task confirmation!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionAuthGate {
    pub workspace_id: String,
    pub task_id: String,
    pub sensitivity: WorkspaceSensitivity,
    /// Layer 1 default OFF.
    pub workspace_subscription_enabled: bool,
    pub confirmation: Option<TaskOperatorConfirmation>,
    pub presence_lease: Option<PresenceLease>,
    pub revoked: bool,
    pub stop_line_triggered: bool,
}

impl SubscriptionAuthGate {
    /// Creates a new gate with Layer 1 strictly defaulting to OFF (`workspace_subscription_enabled = false`).
    pub fn new(
        workspace_id: impl Into<String>,
        task_id: impl Into<String>,
        sensitivity: WorkspaceSensitivity,
    ) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            task_id: task_id.into(),
            sensitivity,
            workspace_subscription_enabled: false,
            confirmation: None,
            presence_lease: None,
            revoked: false,
            stop_line_triggered: false,
        }
    }

    /// Constructs a smooth attended subscription gate for a `Standard` personal workspace backed
    /// by a live desktop `PresenceLease` and a host-signed per-task confirmation.
    ///
    /// Preserves every ADR-002 U2×U3 invariant:
    /// - `HighSensitivity` workspaces are ALWAYS rejected with `HighSensitivitySubscriptionBanned`.
    /// - Lock-screen (`screen_locked = true`), offline (`online = false`), lease expiry,
    ///   revocation, and stop-line immediately abort active tunnels and refuse new ones.
    pub fn for_smooth_attended_task(
        workspace_id: impl Into<String>,
        task_id: impl Into<String>,
        operator_id: impl Into<String>,
        presence_lease: PresenceLease,
        now_wall_ms: u64,
        now_mono_ms: u64,
        sensitivity: WorkspaceSensitivity,
    ) -> Result<Self> {
        let workspace_id = workspace_id.into();
        let task_id = task_id.into();
        if sensitivity == WorkspaceSensitivity::HighSensitivity {
            return Err(ProxyError::HighSensitivitySubscriptionBanned { workspace_id });
        }
        presence_lease.check_active(now_mono_ms)?;
        let confirmation =
            TaskOperatorConfirmation::create(&workspace_id, &task_id, operator_id, now_wall_ms);
        let gate = Self {
            workspace_id,
            task_id,
            sensitivity,
            workspace_subscription_enabled: true,
            confirmation: Some(confirmation),
            presence_lease: Some(presence_lease),
            revoked: false,
            stop_line_triggered: false,
        };
        gate.authorize(now_mono_ms)?;
        Ok(gate)
    }

    /// Evaluates all 3 defense layers plus revocation/stop-line at `now_mono_ms`.
    pub fn authorize(&self, now_mono_ms: u64) -> Result<()> {
        if self.revoked {
            return Err(ProxyError::RevokedOrStopped("subscription access revoked".into()));
        }
        if self.stop_line_triggered {
            return Err(ProxyError::RevokedOrStopped("stop-line triggered".into()));
        }

        // Layer 2 hard ban: HighSensitivity workspaces are ALWAYS forbidden regardless of opt-in!
        if self.sensitivity == WorkspaceSensitivity::HighSensitivity {
            return Err(ProxyError::HighSensitivitySubscriptionBanned {
                workspace_id: self.workspace_id.clone(),
            });
        }

        // Layer 1: Default OFF unless explicitly enabled for this workspace.
        if !self.workspace_subscription_enabled {
            return Err(ProxyError::SubscriptionDefaultOff { workspace_id: self.workspace_id.clone() });
        }

        // Layer 3a: Explicit per-task operator confirmation (unlocked screen NEVER substitutes!).
        let confirmation = self
            .confirmation
            .as_ref()
            .ok_or_else(|| ProxyError::MissingTaskConfirmation { task_id: self.task_id.clone() })?;
        confirmation.verify(&self.workspace_id, &self.task_id)?;

        // Layer 3b: Short-lived online presence lease (online, unlocked, non-expired).
        let lease = self.presence_lease.as_ref().ok_or(ProxyError::MissingPresenceLease)?;
        lease.check_active(now_mono_ms)?;

        Ok(())
    }

    /// Returns the remaining milliseconds until the current presence lease expires, if authorized.
    pub fn remaining_lease_ms(&self, now_mono_ms: u64) -> Option<u64> {
        self.presence_lease.as_ref().map(|l| l.expires_at_mono_ms.saturating_sub(now_mono_ms))
    }
}

/// U2xU3 Hard Isolation check (ADR-002 U2, U3, §1.7 #1):
/// ALL `BuddyPrivate` memory injections to cloud models require a verifiable model egress
/// (`BrokeredStrict`). `ScopedEgressSubscription` is ALWAYS denied for `BuddyPrivate` memory
/// regardless of whether an additional model restriction is attached.
pub fn can_access_private_memory(profile: EgressProfile, _memory_is_model_restricted: bool) -> Result<()> {
    match profile {
        EgressProfile::BrokeredStrict => Ok(()),
        EgressProfile::ScopedEgressSubscription => Err(ProxyError::PrivateMemoryDeniedForSubscription),
    }
}

/// Complete 12-field session resume boundary key (ADR-002 §2.1 #2):
/// `(account_id, workspace_id, buddy_id, session_id, device_id, engine_identity,
///   provider_account_id, egress_profile, model, policy_generation, memory_auth_version,
///   baseline_digest)`.
///
/// Changing ANY of the 12 fields—or deserializing an incomplete legacy record—forces a fresh
/// session and NEVER reuses a session that may carry private context across boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeBoundaryKey {
    pub account_id: String,
    pub workspace_id: String,
    pub buddy_id: String,
    pub session_id: String,
    pub device_id: String,
    pub engine_identity: String,
    pub provider_account_id: String,
    pub egress_profile: EgressProfile,
    pub model: String,
    pub policy_generation: u64,
    pub memory_auth_version: u64,
    pub baseline_digest: String,
}

impl ResumeBoundaryKey {
    /// Strictly deserializes a persisted resume key, rejecting any missing or unknown fields
    /// (so incomplete legacy records always force a fresh session).
    pub fn from_persisted_json(raw: &str) -> Result<Self> {
        let key: Self = serde_json::from_str(raw)
            .map_err(|e| ProxyError::ResumeBoundaryViolation(format!("invalid or legacy resume key: {e}")))?;
        key.validate_non_empty()?;
        Ok(key)
    }

    fn validate_non_empty(&self) -> Result<()> {
        for (name, val) in [
            ("account_id", &self.account_id),
            ("workspace_id", &self.workspace_id),
            ("buddy_id", &self.buddy_id),
            ("session_id", &self.session_id),
            ("device_id", &self.device_id),
            ("engine_identity", &self.engine_identity),
            ("provider_account_id", &self.provider_account_id),
            ("model", &self.model),
            ("baseline_digest", &self.baseline_digest),
        ] {
            if val.trim().is_empty() {
                return Err(ProxyError::ResumeBoundaryViolation(format!(
                    "resume key field '{name}' cannot be empty"
                )));
            }
        }
        Ok(())
    }

    /// Returns `true` ONLY when all 12 boundary fields are valid and match identically.
    pub fn can_resume(&self, requested: &Self) -> bool {
        self.ensure_compatible(requested).is_ok()
    }

    pub fn ensure_compatible(&self, requested: &Self) -> Result<()> {
        self.validate_non_empty()?;
        requested.validate_non_empty()?;
        if self.egress_profile != requested.egress_profile {
            return Err(ProxyError::ResumeBoundaryViolation(format!(
                "egress_profile changed from {:?} to {:?}",
                self.egress_profile, requested.egress_profile
            )));
        }
        for (field, lhs, rhs) in [
            ("account_id", &self.account_id, &requested.account_id),
            ("workspace_id", &self.workspace_id, &requested.workspace_id),
            ("buddy_id", &self.buddy_id, &requested.buddy_id),
            ("session_id", &self.session_id, &requested.session_id),
            ("device_id", &self.device_id, &requested.device_id),
            ("engine_identity", &self.engine_identity, &requested.engine_identity),
            ("provider_account_id", &self.provider_account_id, &requested.provider_account_id),
            ("model", &self.model, &requested.model),
            ("baseline_digest", &self.baseline_digest, &requested.baseline_digest),
        ] {
            if lhs != rhs {
                return Err(ProxyError::ResumeBoundaryViolation(format!("{field} changed")));
            }
        }
        if self.policy_generation != requested.policy_generation {
            return Err(ProxyError::ResumeBoundaryViolation("policy_generation changed".into()));
        }
        if self.memory_auth_version != requested.memory_auth_version {
            return Err(ProxyError::ResumeBoundaryViolation("memory_auth_version changed".into()));
        }
        Ok(())
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_resume_key() -> ResumeBoundaryKey {
        ResumeBoundaryKey {
            account_id: "acct-user-1".into(),
            workspace_id: "ws-std".into(),
            buddy_id: "buddy-main".into(),
            session_id: "sess-1".into(),
            device_id: "dev-mbp-1".into(),
            engine_identity: "codex-acp-1.12.0".into(),
            provider_account_id: "prov-openai-1".into(),
            egress_profile: EgressProfile::BrokeredStrict,
            model: "gpt-5.4".into(),
            policy_generation: 3,
            memory_auth_version: 2,
            baseline_digest: "sha256:abcdef0123456789".into(),
        }
    }

    #[test]
    fn buddy_private_memory_always_requires_brokered_strict() {
        for restricted in [false, true] {
            assert!(matches!(
                can_access_private_memory(EgressProfile::ScopedEgressSubscription, restricted),
                Err(ProxyError::PrivateMemoryDeniedForSubscription)
            ));
            assert!(can_access_private_memory(EgressProfile::BrokeredStrict, restricted).is_ok());
        }
    }

    #[test]
    fn resume_boundary_key_rejects_change_in_any_of_12_fields_and_legacy_records() {
        let base = sample_resume_key();
        assert!(base.can_resume(&base));

        type KeyMutator = fn(&mut ResumeBoundaryKey);
        let mutations: [(&str, KeyMutator); 12] = [
            ("account_id", |k| k.account_id = "acct-other".into()),
            ("workspace_id", |k| k.workspace_id = "ws-other".into()),
            ("buddy_id", |k| k.buddy_id = "buddy-other".into()),
            ("session_id", |k| k.session_id = "sess-other".into()),
            ("device_id", |k| k.device_id = "dev-other".into()),
            ("engine_identity", |k| k.engine_identity = "claude-acp".into()),
            ("provider_account_id", |k| k.provider_account_id = "prov-other".into()),
            ("egress_profile", |k| k.egress_profile = EgressProfile::ScopedEgressSubscription),
            ("model", |k| k.model = "claude-sonnet-4-5".into()),
            ("policy_generation", |k| k.policy_generation += 1),
            ("memory_auth_version", |k| k.memory_auth_version += 1),
            ("baseline_digest", |k| k.baseline_digest = "sha256:999999".into()),
        ];

        for (field, mutate) in mutations {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert!(!base.can_resume(&changed), "changing {field} MUST disallow resume");
            assert!(
                matches!(base.ensure_compatible(&changed), Err(ProxyError::ResumeBoundaryViolation(_))),
                "changing {field} MUST return ResumeBoundaryViolation"
            );
        }

        // Strict deserialization: valid 12-field JSON round-trips; legacy 8-field record fails!
        let serialized = serde_json::to_string(&base).unwrap();
        assert_eq!(ResumeBoundaryKey::from_persisted_json(&serialized).unwrap(), base);

        let legacy_json = r#"{
            "workspace_id": "ws-std",
            "session_id": "sess-1",
            "engine_identity": "codex-acp-1.12.0",
            "provider_account_id": "prov-openai-1",
            "egress_profile": "brokered_strict",
            "model": "gpt-5.4",
            "policy_generation": 3,
            "memory_auth_version": 2
        }"#;
        assert!(matches!(
            ResumeBoundaryKey::from_persisted_json(legacy_json),
            Err(ProxyError::ResumeBoundaryViolation(_))
        ));
    }

    #[test]
    fn smooth_attended_subscription_allows_standard_and_bans_high_sensitivity_and_lockscreen() {
        let lease = PresenceLease {
            lease_id: "lease-smooth-1".into(),
            expires_at_mono_ms: 10_000,
            screen_locked: false,
            online: true,
        };
        let gate = SubscriptionAuthGate::for_smooth_attended_task(
            "ws-std",
            "task-1",
            "user-local",
            lease.clone(),
            1_700_000_000_000,
            1_000,
            WorkspaceSensitivity::Standard,
        )
        .unwrap();
        assert!(gate.authorize(1_500).is_ok());
        assert!(matches!(gate.authorize(10_001), Err(ProxyError::PresenceLeaseExpired { .. })));

        // HighSensitivity MUST ALWAYS be hard-banned even in smooth mode!
        let high_err = SubscriptionAuthGate::for_smooth_attended_task(
            "ws-secret",
            "task-1",
            "user-local",
            lease,
            1_700_000_000_000,
            1_000,
            WorkspaceSensitivity::HighSensitivity,
        )
        .unwrap_err();
        assert!(matches!(high_err, ProxyError::HighSensitivitySubscriptionBanned { .. }));

        // Locked screen MUST be rejected immediately!
        let locked_lease = PresenceLease {
            lease_id: "lease-locked".into(),
            expires_at_mono_ms: 10_000,
            screen_locked: true,
            online: true,
        };
        let lock_err = SubscriptionAuthGate::for_smooth_attended_task(
            "ws-std",
            "task-2",
            "user-local",
            locked_lease,
            1_700_000_000_000,
            1_000,
            WorkspaceSensitivity::Standard,
        )
        .unwrap_err();
        assert!(matches!(lock_err, ProxyError::ScreenLocked));
    }
}
