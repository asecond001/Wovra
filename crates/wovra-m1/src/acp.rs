//! Adapter for agents that speak the [Agent Client Protocol](https://agentclientprotocol.com)
//! version 1 over stdio: one JSON-RPC 2.0 message per line.
//!
//! The agent runs in [`AgentBox`]. A turn is `initialize`, then `session/new` or
//! `session/resume`, then one `session/prompt`. It counts only if every line is a valid message
//! and the prompt was answered with `end_turn`; the exit code alone proves nothing.
//!
//! What the agent can do is taken from its answer to `initialize`:
//!
//! * the standard `agentCapabilities`, where `sessionCapabilities.resume` stands for resuming,
//!   cancelling and streaming belong to every agent, and steering does not exist;
//! * Wovra's extension: an object `capabilities` with the booleans `resume`, `cancel`, `steer`
//!   and `streaming`. It replaces the above, and what it leaves out is not supported.
//!
//! A list `requiredCapabilities` names what the agent insists on; an unknown entry ends the run.
//!
//! Text arrives in small pieces, and a credential may be cut anywhere. Pieces are therefore put
//! together until redaction can see whole lines before anything is handed out or logged.

use crate::{
    adapter::{
        self, ActiveTurn, AdapterInfo, AgentAdapter, AgentEngineKind, AgentTurnRequest, AgentTurnResult,
        CutoffGuard, EgressLaunchConfig, EgressProfile, EngineCapabilities, Lines, Log,
        PersistedSessionRegistry, ResumeDecision, SessionResumeGate, UpstreamUsageSource, UsageAccumulator,
    },
    codex::{RunContext, StreamEvent, redact, redact_values},
    error::{ErrorCode, M1Error, Result, fail},
    isolation::{self, AgentBox, AgentNetworkMode},
    process::{self, DescendantCoverage, ProcessExitProof},
    supervisor::{self, Hooks, Limits, Termination},
    util::{clip, now_wall_ms},
};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    env,
    ffi::OsString,
    fmt, fs,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const PROTOCOL_VERSION: u64 = 1;
const CAPABILITIES: [&str; 4] = ["resume", "cancel", "steer", "streaming"];
/// Locked `LodyAI/acp-extension-core` reference commit (ADR-002 §2.1).
pub const LODY_SPEC_REF: &str = "LodyAI/acp-extension-core@9fc8d81d3bcd";
/// Exact Lody agent capability key under `_meta.lody`.
pub const LODY_CAPABILITY_STEERING: &str = "steering";
/// Exact Lody JSON-RPC steer method name.
pub const LODY_STEER_METHOD: &str = "_lody/session/steer";
/// Explicit JSON-RPC invalid-request code that proves a steer was rejected before execution.
pub const JSON_RPC_INVALID_REQUEST: i64 = -32600;
/// Time for the agent to open a session.
const HANDSHAKE: Duration = Duration::from_secs(60);
/// Upper bound on `session/cancel` grace window (always bounded within `stop_deadline`).
pub const MAX_CANCEL_GRACE: Duration = Duration::from_secs(2);
/// Time for the agent to exit once its input has ended.
const EXIT_GRACE: Duration = Duration::from_secs(2);
const MAX_OUTPUT: usize = 256 * 1024 * 1024;
const MAX_LINE: usize = 16 * 1024 * 1024;
/// Text without a safe place to cut it that is held back at most.
const MAX_HELD: usize = 64 * 1024;
const MAX_ANSWER: usize = 64 * 1024;
/// "Authentication required" in the protocol.
const AUTH_REQUIRED: i64 = -32000;
/// Variables of the sandbox that a configuration cannot replace (test-fixture mode).
#[cfg(any(test, feature = "test-fixtures"))]
const RESERVED: &[&str] = &["HOME", "TMPDIR", "PATH", "LANG", "PYTHONDONTWRITEBYTECODE"];

// ------------------------------------------------ Lody _meta.lody negotiation (ADR-002 §2.1)

/// Item-by-item `_meta.lody` capability set matching `LodyAI/acp-extension-core@9fc8d81d3bcd`.
///
/// Standard ACP `resume` is judged independently via `agentCapabilities.sessionCapabilities.resume`
/// and is intentionally NOT part of `_meta.lody`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LodyCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default)]
    pub steering: bool,
    #[serde(default)]
    pub upstream_turn: bool,
    #[serde(default)]
    pub config_policy: bool,
    #[serde(default)]
    pub usage: bool,
    #[serde(default)]
    pub subagent_events: bool,
    #[serde(default)]
    pub fork_at_turn: bool,
}

impl LodyCapabilities {
    /// Exact capabilities that Wovra's M5 client actually implements and declares.
    /// Unsupported fields remain `false` and are omitted from `initialize`.
    pub fn wovra_client_default() -> Self {
        Self {
            version: Some("0.4.0".into()),
            transport: Some("stdio".into()),
            steering: true,
            upstream_turn: false,
            config_policy: false,
            usage: true,
            subagent_events: false,
            fork_at_turn: false,
        }
    }

    /// Serializes ONLY the fields actually supported (`Some` / `true`) for `clientCapabilities._meta.lody`.
    pub fn to_client_meta_json(&self) -> Value {
        let mut obj = Map::new();
        if let Some(version) = &self.version {
            obj.insert("version".into(), json!(version));
        }
        if let Some(transport) = &self.transport {
            obj.insert("transport".into(), json!(transport));
        }
        for (key, enabled) in [
            ("steering", self.steering),
            ("upstreamTurn", self.upstream_turn),
            ("configPolicy", self.config_policy),
            ("usage", self.usage),
            ("subagentEvents", self.subagent_events),
            ("forkAtTurn", self.fork_at_turn),
        ] {
            if enabled {
                obj.insert(key.into(), json!(true));
            }
        }
        Value::Object(obj)
    }

    /// Item-by-item negotiation intersection between agent-advertised (`self`) and client-supported
    /// (`client`) `_meta.lody` capabilities (ADR-002 §2.1).
    ///
    /// Enforces strict version and transport compatibility: incompatible major version (or `0.x`
    /// minor version mismatch) or mismatched transport cleanly disables ALL Lody extensions!
    pub fn intersect(&self, client: &Self) -> Self {
        let Some(agent_ver) = self.version.as_deref() else {
            return Self::default();
        };
        let Some(client_ver) = client.version.as_deref() else {
            return Self::default();
        };
        if !lody_versions_compatible(agent_ver, client_ver) {
            return Self::default();
        }
        let (Some(agent_tr), Some(client_tr)) = (self.transport.as_deref(), client.transport.as_deref())
        else {
            return Self::default();
        };
        if agent_tr != client_tr {
            return Self::default();
        }
        Self {
            version: Some(agent_ver.to_owned()),
            transport: Some(agent_tr.to_owned()),
            steering: self.steering && client.steering,
            upstream_turn: self.upstream_turn && client.upstream_turn,
            config_policy: self.config_policy && client.config_policy,
            usage: self.usage && client.usage,
            subagent_events: self.subagent_events && client.subagent_events,
            fork_at_turn: self.fork_at_turn && client.fork_at_turn,
        }
    }

    /// Parses `_meta.lody` from an ACP `initialize` response (`agentCapabilities._meta.lody`,
    /// falling back to top-level `_meta.lody`). Rejects malformed non-object or non-boolean fields.
    pub fn parse_from_initialize(answer: &Value) -> Result<Option<Self>> {
        let lody_val = if let Some(ac) = answer.get("agentCapabilities").and_then(Value::as_object) {
            match ac.get("_meta") {
                None | Some(Value::Null) => None,
                Some(Value::Object(meta)) => meta.get("lody"),
                Some(_) => return fail(ErrorCode::AcpProtocol, "agentCapabilities._meta is not an object"),
            }
        } else {
            None
        }
        .or_else(|| answer.get("_meta").and_then(Value::as_object).and_then(|meta| meta.get("lody")));

        let Some(lody_val) = lody_val else {
            return Ok(None);
        };
        if lody_val.is_null() {
            return Ok(None);
        }
        let Some(obj) = lody_val.as_object() else {
            return fail(ErrorCode::AcpProtocol, "_meta.lody is not an object");
        };

        let opt_str = |key: &str| -> Result<Option<String>> {
            match obj.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.clone())),
                Some(_) => {
                    fail(ErrorCode::AcpProtocol, format!("_meta.lody.{key} must be a non-empty string"))
                }
            }
        };
        let cap_flag = |key: &str| -> Result<bool> {
            match obj.get(key) {
                None | Some(Value::Null) => Ok(false),
                Some(Value::Bool(b)) => Ok(*b),
                Some(Value::Object(inner)) => match inner.get("enabled").or_else(|| inner.get("supported")) {
                    None | Some(Value::Null) => Ok(true),
                    Some(Value::Bool(b)) => Ok(*b),
                    Some(_) => {
                        fail(ErrorCode::AcpProtocol, format!("_meta.lody.{key} enabled flag is not boolean"))
                    }
                },
                Some(_) => {
                    fail(ErrorCode::AcpProtocol, format!("_meta.lody.{key} is not a boolean or object"))
                }
            }
        };

        Ok(Some(Self {
            version: opt_str("version")?,
            transport: opt_str("transport")?,
            steering: cap_flag("steering")?,
            upstream_turn: cap_flag("upstreamTurn")?,
            config_policy: cap_flag("configPolicy")?,
            usage: cap_flag("usage")?,
            subagent_events: cap_flag("subagentEvents")?,
            fork_at_turn: cap_flag("forkAtTurn")?,
        }))
    }
}

/// Parses `"MAJOR.MINOR(.PATCH)?"` semver prefix and enforces strict compatibility:
/// - Major versions MUST match.
/// - For `0.x` pre-1.0 versions, minor versions MUST also match.
fn lody_versions_compatible(agent_version: &str, client_version: &str) -> bool {
    let parse = |s: &str| -> Option<(u64, u64)> {
        let s = s.trim().strip_prefix('v').unwrap_or(s.trim());
        let mut parts = s.split('.');
        let major: u64 = parts.next()?.parse().ok()?;
        let minor: u64 = parts.next()?.split(['-', '+']).next()?.parse().ok()?;
        if let Some(patch_part) = parts.next() {
            let _: u64 = patch_part.split(['-', '+']).next()?.parse().ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some((major, minor))
    };
    let (Some((a_maj, a_min)), Some((c_maj, c_min))) = (parse(agent_version), parse(client_version)) else {
        return false;
    };
    if a_maj != c_maj {
        return false;
    }
    if a_maj == 0 { a_min == c_min } else { true }
}

/// Complete negotiated capabilities combining standard ACP v1 and `_meta.lody`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NegotiatedCapabilities {
    pub engine: EngineCapabilities,
    pub lody: LodyCapabilities,
    /// `true` when steering was negotiated via `_meta.lody.steering` (`_lody/session/steer`);
    /// `false` for legacy Wovra `capabilities.steer` (`session/steer`) or no steering.
    pub uses_lody_steer: bool,
}

// ------------------------------------------------ typed steer & outcome (ADR-002 §2.1 / §2.2)

/// Typed `_lody/session/steer` request carrying durable input identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SteerRequest {
    pub session_id: String,
    pub steer_id: String,
    pub logical_input_id: String,
    pub text: String,
}

/// Outcome of a `_lody/session/steer` invocation (ADR-002 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SteerOutcome {
    /// Confirmed ONLY by an exact `(sessionId, steerId)` match on `steer_applied` notification.
    Applied { session_id: String, steer_id: String, logical_input_id: String },
    /// Confirmed NOT executed ONLY by an explicit JSON-RPC invalid-request rejection (`code == -32600`).
    RejectedNotExecuted {
        session_id: String,
        steer_id: String,
        logical_input_id: String,
        code: i64,
        reason: String,
    },
    /// Cannot prove non-execution (`failed`, disconnect, cancel, timeout, non-`-32600` error, or
    /// unmatched `(sessionId, steerId)`). MUST NEVER be automatically retried.
    Uncertain { session_id: String, steer_id: String, logical_input_id: String, reason: String },
}

impl SteerOutcome {
    /// `Uncertain` (and already-settled) steers MUST NEVER be retried automatically.
    pub fn may_auto_retry(&self) -> bool {
        false
    }

    /// Only `RejectedNotExecuted` proves the input was not consumed by the running turn.
    pub fn is_proven_unconsumed(&self) -> bool {
        matches!(self, Self::RejectedNotExecuted { .. })
    }
}

/// Tracks in-flight `_lody/session/steer` requests and settles each by exact `(sessionId, steerId)`
/// matching or explicit `-32600` rejection, never auto-retrying uncertain outcomes.
#[derive(Debug, Default)]
pub struct SteerTracker {
    by_rpc_id: HashMap<u64, SteerRequest>,
    by_steer_id: HashMap<String, (u64, SteerRequest)>,
    settled: Vec<SteerOutcome>,
}

impl SteerTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_inflight(&mut self, rpc_id: u64, req: SteerRequest) -> Result<()> {
        if req.session_id.trim().is_empty()
            || req.steer_id.trim().is_empty()
            || req.logical_input_id.trim().is_empty()
        {
            return fail(
                ErrorCode::InvalidArgument,
                "SteerRequest requires non-empty session_id, steer_id, and logical_input_id",
            );
        }
        if self.by_steer_id.contains_key(&req.steer_id) || self.by_rpc_id.contains_key(&rpc_id) {
            return fail(
                ErrorCode::InvalidArgument,
                format!("duplicate in-flight steer_id {:?} or rpc_id {rpc_id}", req.steer_id),
            );
        }
        self.by_steer_id.insert(req.steer_id.clone(), (rpc_id, req.clone()));
        self.by_rpc_id.insert(rpc_id, req);
        Ok(())
    }

    pub fn inflight_count(&self) -> usize {
        self.by_steer_id.len()
    }

    pub fn settled_outcomes(&self) -> &[SteerOutcome] {
        &self.settled
    }

    fn remove_by_rpc_id(&mut self, rpc_id: u64) -> Option<SteerRequest> {
        let req = self.by_rpc_id.remove(&rpc_id)?;
        self.by_steer_id.remove(&req.steer_id);
        Some(req)
    }

    fn remove_by_exact_pair(&mut self, session_id: &str, steer_id: &str) -> Option<SteerRequest> {
        let matches = self
            .by_steer_id
            .get(steer_id)
            .is_some_and(|(_, req)| req.session_id == session_id && req.steer_id == steer_id);
        if !matches {
            return None;
        }
        let (rpc_id, req) = self.by_steer_id.remove(steer_id)?;
        self.by_rpc_id.remove(&rpc_id);
        Some(req)
    }

    /// Processes a JSON-RPC result for `_lody/session/steer`.
    /// Note: An RPC OK ack does NOT alone prove `Applied`—only exact `(sessionId, steerId)` on
    /// `steer_applied` notification promotes to `Applied`. An explicit `"failed"` status in the
    /// result immediately settles as `Uncertain` (never retried automatically).
    pub fn on_rpc_result(&mut self, rpc_id: u64, result: &Value) -> Option<SteerOutcome> {
        let status = result.get("status").and_then(Value::as_str);
        let failed = matches!(status, Some("failed" | "error"))
            || result.get("failed").and_then(Value::as_bool) == Some(true);
        if failed {
            let req = self.remove_by_rpc_id(rpc_id)?;
            let reason = result
                .get("reason")
                .or_else(|| result.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("agent reported steer failed")
                .to_owned();
            let outcome = SteerOutcome::Uncertain {
                session_id: req.session_id,
                steer_id: req.steer_id,
                logical_input_id: req.logical_input_id,
                reason,
            };
            self.settled.push(outcome.clone());
            return Some(outcome);
        }
        None
    }

    /// Processes a JSON-RPC error response for `_lody/session/steer`.
    /// - `code == -32600` -> `SteerOutcome::RejectedNotExecuted`
    /// - Any other code -> `SteerOutcome::Uncertain` (never auto-retried)
    pub fn on_rpc_error(&mut self, rpc_id: u64, code: i64, message: &str) -> Option<SteerOutcome> {
        let req = self.remove_by_rpc_id(rpc_id)?;
        let outcome = if code == JSON_RPC_INVALID_REQUEST {
            SteerOutcome::RejectedNotExecuted {
                session_id: req.session_id,
                steer_id: req.steer_id,
                logical_input_id: req.logical_input_id,
                code,
                reason: message.to_owned(),
            }
        } else {
            SteerOutcome::Uncertain {
                session_id: req.session_id,
                steer_id: req.steer_id,
                logical_input_id: req.logical_input_id,
                reason: format!("JSON-RPC error {code}: {message}"),
            }
        };
        self.settled.push(outcome.clone());
        Some(outcome)
    }

    /// Processes a `steer_applied` notification. ONLY an exact `(sessionId, steerId)` match
    /// promotes the matching in-flight steer to [`SteerOutcome::Applied`].
    pub fn on_steer_applied(&mut self, session_id: &str, steer_id: &str) -> Option<SteerOutcome> {
        let req = self.remove_by_exact_pair(session_id, steer_id)?;
        let outcome = SteerOutcome::Applied {
            session_id: req.session_id,
            steer_id: req.steer_id,
            logical_input_id: req.logical_input_id,
        };
        self.settled.push(outcome.clone());
        Some(outcome)
    }

    /// Processes a `steer_failed` notification matching `(sessionId, steerId)` as `Uncertain`.
    pub fn on_steer_failed(
        &mut self,
        session_id: &str,
        steer_id: &str,
        reason: &str,
    ) -> Option<SteerOutcome> {
        let req = self.remove_by_exact_pair(session_id, steer_id)?;
        let outcome = SteerOutcome::Uncertain {
            session_id: req.session_id,
            steer_id: req.steer_id,
            logical_input_id: req.logical_input_id,
            reason: reason.to_owned(),
        };
        self.settled.push(outcome.clone());
        Some(outcome)
    }

    /// Settles all remaining unmatched/in-flight steers (on disconnect, cancel, timeout, or turn
    /// end) as [`SteerOutcome::Uncertain`] — NEVER retried automatically.
    pub fn settle_remaining_uncertain(&mut self, reason: &str) -> Vec<SteerOutcome> {
        let mut remaining: Vec<(u64, SteerRequest)> = self.by_rpc_id.drain().collect();
        self.by_steer_id.clear();
        remaining.sort_by_key(|(rpc_id, _)| *rpc_id);
        let mut out = Vec::with_capacity(remaining.len());
        for (_, req) in remaining {
            let outcome = SteerOutcome::Uncertain {
                session_id: req.session_id,
                steer_id: req.steer_id,
                logical_input_id: req.logical_input_id,
                reason: reason.to_owned(),
            };
            self.settled.push(outcome.clone());
            out.push(outcome);
        }
        out
    }
}

// ------------------------------------------------ adapter artifact pinning (ADR-002 §2.1 #3)

/// Returns the canonical platform identifier for the currently running host (`"<os>-<arch>"`).
pub fn current_artifact_platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Cryptographically pinned auxiliary binary/artifact descriptor (e.g. resolved CLI binary or
/// extension SDK artifact) verified alongside the ACP adapter binary (ADR-002 §2.1 #3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryArtifactSpec {
    pub name: String,
    pub version: String,
    /// Expected 64-character hex-encoded SHA-256 digest of the resolved artifact on disk.
    pub sha256: String,
}

/// Locked adapter artifact pin verified cryptographically before launching an ACP adapter binary
/// (ADR-002 §2.1 #3).
///
/// Carries an Ed25519 signature over the canonical binding payload covering
/// `(adapter_name, version, platform, binary_sha256, cli_artifact, sdk_artifact)` verified against
/// a caller-supplied trusted pinned public key (NEVER trusting a self-asserted boolean!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterArtifactPin {
    pub adapter_name: String,
    pub version: String,
    pub platform: String,
    /// Expected 64-character hex-encoded SHA-256 digest of the adapter binary.
    pub binary_sha256: String,
    /// Optional pinned resolved CLI binary (name, version, SHA-256) bound under the Ed25519 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_artifact: Option<BinaryArtifactSpec>,
    /// Optional pinned resolved SDK artifact (name, version, SHA-256) bound under the Ed25519 signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_artifact: Option<BinaryArtifactSpec>,
    /// 128-character hex-encoded 64-byte Ed25519 signature over [`Self::canonical_signing_bytes`].
    pub ed25519_signature_hex: String,
}

impl AdapterArtifactPin {
    /// Deterministic domain-separated byte payload covered by `ed25519_signature_hex`.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"wovra.adapter_artifact_pin.v2\0");
        out.extend_from_slice(self.adapter_name.as_bytes());
        out.push(0);
        out.extend_from_slice(self.version.as_bytes());
        out.push(0);
        out.extend_from_slice(self.platform.as_bytes());
        out.push(0);
        out.extend_from_slice(self.binary_sha256.trim().to_ascii_lowercase().as_bytes());
        out.push(0);
        if let Some(cli) = &self.cli_artifact {
            out.extend_from_slice(cli.name.as_bytes());
            out.push(0);
            out.extend_from_slice(cli.version.as_bytes());
            out.push(0);
            out.extend_from_slice(cli.sha256.trim().to_ascii_lowercase().as_bytes());
        }
        out.push(0);
        if let Some(sdk) = &self.sdk_artifact {
            out.extend_from_slice(sdk.name.as_bytes());
            out.push(0);
            out.extend_from_slice(sdk.version.as_bytes());
            out.push(0);
            out.extend_from_slice(sdk.sha256.trim().to_ascii_lowercase().as_bytes());
        }
        out
    }
}

/// Pair of an [`AdapterArtifactPin`], the pinned 32-byte Ed25519 trusted public key configured
/// by Wovra (never deserialized from untrusted pin payloads), and any resolved CLI/SDK artifact
/// paths verified before launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedAdapterArtifact {
    pub pin: AdapterArtifactPin,
    pub trusted_ed25519_pubkey: [u8; 32],
    pub resolved_cli_binary: Option<PathBuf>,
    pub resolved_sdk_artifact: Option<PathBuf>,
}

fn decode_hex_bytes(hex: &str, expected_len: usize) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() != expected_len * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(expected_len);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn verify_file_sha256(path: &Path, expected_hex: &str, label: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return fail(
            ErrorCode::PolicyDenied,
            format!("artifact pin for {label} has invalid SHA-256 digest format"),
        );
    }
    let bytes = fs::read(path).map_err(|e| {
        M1Error::new(
            ErrorCode::AcpUnavailable,
            format!("cannot read pinned artifact {label} at {}: {e}", path.display()),
        )
    })?;
    let digest = Sha256::digest(&bytes);
    let mut actual = String::with_capacity(64);
    for b in digest {
        use fmt::Write as _;
        let _ = write!(&mut actual, "{b:02x}");
    }
    if actual != expected {
        return fail(
            ErrorCode::PolicyDenied,
            format!("artifact SHA-256 mismatch for {label}: expected {expected}, got {actual}"),
        );
    }
    Ok(())
}

/// Cryptographically verifies `binary_path` against `pin` and `trusted_ed25519_pubkey`, enforcing:
/// 1. Non-empty adapter metadata and exact platform binding (`pin.platform == current_platform`).
/// 2. Valid Ed25519 signature over `pin.canonical_signing_bytes()` against `trusted_ed25519_pubkey`.
/// 3. Exact SHA-256 digest match of the actual `binary_path` bytes on disk.
pub fn verify_adapter_artifact_pin(
    binary_path: &Path,
    pin: &AdapterArtifactPin,
    trusted_ed25519_pubkey: &[u8; 32],
    current_platform: &str,
) -> Result<()> {
    if pin.adapter_name.trim().is_empty() || pin.version.trim().is_empty() || pin.platform.trim().is_empty() {
        return fail(
            ErrorCode::PolicyDenied,
            "adapter artifact pin requires non-empty adapter_name, version, and platform",
        );
    }
    if pin.platform != current_platform {
        return fail(
            ErrorCode::PolicyDenied,
            format!(
                "adapter artifact pin platform {:?} does not match running platform {:?}",
                pin.platform, current_platform
            ),
        );
    }
    let Some(sig_bytes) = decode_hex_bytes(&pin.ed25519_signature_hex, 64) else {
        return fail(
            ErrorCode::PolicyDenied,
            format!("adapter artifact pin for {} has invalid Ed25519 signature hex", pin.adapter_name),
        );
    };
    let payload = pin.canonical_signing_bytes();
    UnparsedPublicKey::new(&ED25519, trusted_ed25519_pubkey).verify(&payload, &sig_bytes).map_err(|_| {
        M1Error::new(
            ErrorCode::PolicyDenied,
            format!(
                "adapter artifact Ed25519 signature verification failed for {}@{} ({})",
                pin.adapter_name, pin.version, pin.platform
            ),
        )
    })?;

    verify_file_sha256(
        binary_path,
        &pin.binary_sha256,
        &format!("{}@{} ({})", pin.adapter_name, pin.version, pin.platform),
    )
}

/// Canonical, cryptographically verified artifact paths and specs bound directly into ACP
/// execution so the launched binary and runtime CLI/SDK paths CANNOT diverge from verified pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPinnedArtifacts {
    pub adapter_binary: PathBuf,
    pub adapter_name: String,
    pub adapter_version: String,
    pub cli_binary: (PathBuf, BinaryArtifactSpec),
    pub sdk_artifact: (PathBuf, BinaryArtifactSpec),
}

/// Verifies a full [`PinnedAdapterArtifact`] including the adapter binary AND BOTH resolved CLI
/// binary and SDK artifact against the Ed25519-signed manifest (P1 #8), returning canonical
/// verified paths to bind directly into execution.
pub fn verify_pinned_adapter_artifact(
    binary_path: &Path,
    pinned: &PinnedAdapterArtifact,
    current_platform: &str,
) -> Result<VerifiedPinnedArtifacts> {
    let canonical_adapter = fs::canonicalize(binary_path).map_err(|e| {
        M1Error::new(
            ErrorCode::AcpUnavailable,
            format!("cannot canonicalize pinned adapter binary {}: {e}", binary_path.display()),
        )
    })?;
    verify_adapter_artifact_pin(
        &canonical_adapter,
        &pinned.pin,
        &pinned.trusted_ed25519_pubkey,
        current_platform,
    )?;
    let (cli_spec, cli_path) = match (&pinned.pin.cli_artifact, &pinned.resolved_cli_binary) {
        (Some(spec), Some(cli_path)) => {
            if spec.name.trim().is_empty() || spec.version.trim().is_empty() {
                return fail(
                    ErrorCode::PolicyDenied,
                    "pinned CLI artifact requires non-empty name and version",
                );
            }
            let canonical_cli = fs::canonicalize(cli_path).map_err(|e| {
                M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("cannot canonicalize resolved CLI binary {}: {e}", cli_path.display()),
                )
            })?;
            verify_file_sha256(&canonical_cli, &spec.sha256, &format!("cli:{}@{}", spec.name, spec.version))?;
            (spec.clone(), canonical_cli)
        }
        (Some(spec), None) => {
            return fail(
                ErrorCode::PolicyDenied,
                format!(
                    "signed pin requires resolved CLI binary {}@{} but none was supplied",
                    spec.name, spec.version
                ),
            );
        }
        (None, Some(cli_path)) => {
            return fail(
                ErrorCode::PolicyDenied,
                format!("resolved CLI binary {} is not covered by signed pin", cli_path.display()),
            );
        }
        (None, None) => {
            return fail(
                ErrorCode::PolicyDenied,
                "incomplete adapter artifact pin: signed CLI artifact dependency pin is required",
            );
        }
    };
    let (sdk_spec, sdk_path) = match (&pinned.pin.sdk_artifact, &pinned.resolved_sdk_artifact) {
        (Some(spec), Some(sdk_path)) => {
            if spec.name.trim().is_empty() || spec.version.trim().is_empty() {
                return fail(
                    ErrorCode::PolicyDenied,
                    "pinned SDK artifact requires non-empty name and version",
                );
            }
            let canonical_sdk = fs::canonicalize(sdk_path).map_err(|e| {
                M1Error::new(
                    ErrorCode::PolicyDenied,
                    format!("cannot canonicalize resolved SDK artifact {}: {e}", sdk_path.display()),
                )
            })?;
            verify_file_sha256(&canonical_sdk, &spec.sha256, &format!("sdk:{}@{}", spec.name, spec.version))?;
            (spec.clone(), canonical_sdk)
        }
        (Some(spec), None) => {
            return fail(
                ErrorCode::PolicyDenied,
                format!(
                    "signed pin requires resolved SDK artifact {}@{} but none was supplied",
                    spec.name, spec.version
                ),
            );
        }
        (None, Some(sdk_path)) => {
            return fail(
                ErrorCode::PolicyDenied,
                format!("resolved SDK artifact {} is not covered by signed pin", sdk_path.display()),
            );
        }
        (None, None) => {
            return fail(
                ErrorCode::PolicyDenied,
                "incomplete adapter artifact pin: signed SDK artifact dependency pin is required",
            );
        }
    };
    Ok(VerifiedPinnedArtifacts {
        adapter_binary: canonical_adapter,
        adapter_name: pinned.pin.adapter_name.clone(),
        adapter_version: pinned.pin.version.clone(),
        cli_binary: (cli_path, cli_spec),
        sdk_artifact: (sdk_path, sdk_spec),
    })
}

// ------------------------------------------------ M5 no ApprovalParked & cancel grace (ADR-002 §2.4)

/// M5 turn parking policy (ADR-002 §2.4): `ApprovalParked` is explicitly forbidden.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnParkPolicy {
    #[default]
    M5CheckpointOrTerminateOnly,
}

/// Action requested when a running turn encounters an approval boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnParkAction {
    CheckpointRelease,
    TerminateAndPersistIntent,
    /// Strictly forbidden in M5!
    ApprovalParked,
}

impl TurnParkPolicy {
    /// Enforces ADR-002 §2.4: rejects [`TurnParkAction::ApprovalParked`] in M5.
    pub fn validate_action(self, action: TurnParkAction) -> Result<()> {
        match (self, action) {
            (Self::M5CheckpointOrTerminateOnly, TurnParkAction::ApprovalParked) => fail(
                ErrorCode::PolicyDenied,
                "ApprovalParked is forbidden in M5; checkpoint-release or terminate attempt instead",
            ),
            (
                Self::M5CheckpointOrTerminateOnly,
                TurnParkAction::CheckpointRelease | TurnParkAction::TerminateAndPersistIntent,
            ) => Ok(()),
        }
    }
}

/// Computes the `session/cancel` grace window strictly bounded within `stop_deadline`:
/// `cancel_grace = min(2s, remaining_until(stop_deadline))`.
pub fn bounded_cancel_grace(now: Instant, stop_deadline: Instant) -> Duration {
    MAX_CANCEL_GRACE.min(stop_deadline.saturating_duration_since(now))
}

/// The part of a turn that is kept for ending the agent's processes once it was asked to stop.
fn kill_reserve(window: Duration) -> Duration {
    Duration::from_millis(310).min(window / 2)
}

/// How long before `stop_deadline` a turn that runs out of time is asked to stop. The time for
/// ending the processes comes on top of the grace, which would otherwise be used up by it.
///
/// `window` is what the agent had from its start. The timeout may have begun long before.
fn cancel_lead(window: Duration) -> Duration {
    MAX_CANCEL_GRACE.min(window / 10) + kill_reserve(window)
}

#[derive(Clone)]
pub struct AcpConfig {
    /// `WOVRA_ACP_BIN`. There is no default agent.
    pub binary: Option<PathBuf>,
    /// `WOVRA_ACP_ARGS`, a JSON array of strings.
    pub args: Vec<String>,
    /// Variables for the agent, usually its login. Their values are redacted everywhere.
    /// `WOVRA_ACP_ENV` lists the names of variables to pass on, separated by commas.
    pub env: Vec<(String, String)>,
    /// Directories besides the program itself that it is loaded from (`WOVRA_ACP_RUNTIME_DIRS`).
    pub runtime_dirs: Vec<PathBuf>,
    /// Whether the agent may use the network, e.g. for its model (`WOVRA_ACP_NETWORK=1`).
    pub network: bool,
    /// Why the configuration cannot be used. Reported instead of running something else.
    pub invalid: Option<String>,
    /// Locked Ed25519-signed artifact pin + trusted public key (REQUIRED in production builds!).
    pub artifact_pin: Option<PinnedAdapterArtifact>,
    /// Enforces signed artifact pins before launch. Defaults to `true`.
    /// Production builds ALWAYS require a verified pin regardless of this field; only test builds
    /// (`test-fixtures`) may set this to `false` for ephemeral fake-script harnesses.
    pub require_verified_pins: bool,
    /// M5 turn parking policy (forbids `ApprovalParked`).
    pub park_policy: TurnParkPolicy,
    /// Mandatory credential-zero egress launch configuration (ADR-002 §2.3; fail-closed if `None`).
    pub egress: Option<EgressLaunchConfig>,
    /// Trusted upstream usage source for this adapter (NEVER guessed from `resumed_session`).
    pub default_usage_source: Option<UpstreamUsageSource>,
    /// Optional host-owned persisted session registry used when `request.session_registry` is None.
    pub session_registry: Option<PersistedSessionRegistry>,
    /// Authoritative resolved model bound to this ACP adapter (optional; `None` forces `session/new`).
    pub resolved_model: Option<String>,
    /// Authoritative provider account ID bound to this ACP adapter (optional; `None` forces `session/new`).
    pub provider_account_id: Option<String>,
    /// Authoritative policy generation bound to this ACP adapter (optional; `None` forces `session/new`).
    pub policy_generation: Option<u64>,
    /// Authoritative `BuddyPrivate` memory access flag for this ACP adapter (optional; `None` forces `session/new`).
    pub accesses_buddy_private: Option<bool>,
}

impl Default for AcpConfig {
    fn default() -> Self {
        Self {
            binary: None,
            args: Vec::new(),
            env: Vec::new(),
            runtime_dirs: Vec::new(),
            network: false,
            invalid: None,
            artifact_pin: None,
            require_verified_pins: true,
            park_policy: TurnParkPolicy::default(),
            egress: None,
            default_usage_source: None,
            session_registry: None,
            resolved_model: None,
            provider_account_id: None,
            policy_generation: None,
            accesses_buddy_private: None,
        }
    }
}

impl fmt::Debug for AcpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpConfig")
            .field("binary", &self.binary)
            .field("env", &self.env.iter().map(|(name, _)| name).collect::<Vec<_>>())
            .field("runtime_dirs", &self.runtime_dirs)
            .field("network", &self.network)
            .field("invalid", &self.invalid)
            .field("artifact_pin", &self.artifact_pin)
            .field("require_verified_pins", &self.require_verified_pins)
            .field("park_policy", &self.park_policy)
            .field("egress", &self.egress)
            .field("default_usage_source", &self.default_usage_source)
            .finish_non_exhaustive()
    }
}

impl AcpConfig {
    pub(crate) fn from_vars(var: impl Fn(&str) -> Option<OsString>) -> Self {
        let mut out = Self {
            binary: var("WOVRA_ACP_BIN").map(Into::into),
            runtime_dirs: var("WOVRA_ACP_RUNTIME_DIRS")
                .map(|v| env::split_paths(&v).collect())
                .unwrap_or_default(),
            network: var("WOVRA_ACP_NETWORK").is_some_and(|v| v == "1"),
            ..Self::default()
        };
        if let Some(args) = var("WOVRA_ACP_ARGS") {
            match args.to_str().and_then(|a| serde_json::from_str(a).ok()) {
                Some(args) => out.args = args,
                None => out.invalid = Some("WOVRA_ACP_ARGS is not a JSON array of strings".into()),
            }
        }
        for name in var("WOVRA_ACP_ENV").unwrap_or_default().to_string_lossy().split(',').map(str::trim) {
            match var(name).filter(|_| !name.is_empty()).map(OsString::into_string) {
                Some(Ok(value)) => out.env.push((name.into(), value)),
                Some(Err(_)) => out.invalid = Some(format!("{name} is not valid text")),
                None => {}
            }
        }
        out
    }
}

pub struct AcpAdapter {
    config: AcpConfig,
}

impl AcpAdapter {
    pub fn new(config: AcpConfig) -> Self {
        Self { config }
    }

    pub fn egress(&self) -> Option<&EgressLaunchConfig> {
        self.config.egress.as_ref()
    }

    pub fn resolved_model(&self) -> Option<&str> {
        self.config.resolved_model.as_deref()
    }

    pub fn provider_account_id(&self) -> Option<&str> {
        self.config.provider_account_id.as_deref()
    }

    pub fn policy_generation(&self) -> Option<u64> {
        self.config.policy_generation
    }

    pub fn accesses_buddy_private(&self) -> Option<bool> {
        self.config.accesses_buddy_private
    }

    fn usable_binary(&self) -> Result<&Path> {
        let binary = match (&self.config.invalid, self.config.binary.as_deref()) {
            (Some(why), _) => return fail(ErrorCode::AcpUnavailable, why.clone()),
            (None, Some(b)) if adapter::is_executable(b) => b,
            (None, Some(b)) => {
                return fail(ErrorCode::AcpUnavailable, format!("{} is not an executable file", b.display()));
            }
            (None, None) => {
                return fail(ErrorCode::AcpUnavailable, "no ACP agent is configured; set WOVRA_ACP_BIN");
            }
        };
        if let Some(pinned) = &self.config.artifact_pin {
            verify_pinned_adapter_artifact(binary, pinned, &current_artifact_platform())?;
        }
        Ok(binary)
    }

    /// Enforces Ed25519-signed artifact pins before spawning an ACP adapter process (P1 #8).
    /// Production builds ALWAYS require a verified full-chain pin (adapter + CLI + SDK); only test
    /// builds with `require_verified_pins == false` may run ephemeral unpinned fake scripts.
    pub fn verify_launch_pins(&self, binary: &Path) -> Result<Option<VerifiedPinnedArtifacts>> {
        if let Some(pinned) = &self.config.artifact_pin {
            return verify_pinned_adapter_artifact(binary, pinned, &current_artifact_platform()).map(Some);
        }
        #[cfg(not(any(test, feature = "test-fixtures")))]
        {
            let _ = binary;
            fail(ErrorCode::PolicyDenied, "ACP launch refused: missing Ed25519-signed PinnedAdapterArtifact")
        }
        #[cfg(any(test, feature = "test-fixtures"))]
        {
            let _ = binary;
            if self.config.require_verified_pins {
                return fail(
                    ErrorCode::PolicyDenied,
                    "ACP launch refused: require_verified_pins is enabled but artifact_pin is None",
                );
            }
            Ok(None)
        }
    }

    fn ready(&self) -> Result<()> {
        self.usable_binary()?;
        if !isolation::available() {
            return fail(
                ErrorCode::IsolationUnavailable,
                "no verified sandbox for ACP agents on this platform",
            );
        }
        Ok(())
    }
}

impl AgentAdapter for AcpAdapter {
    fn kind(&self) -> AgentEngineKind {
        AgentEngineKind::AcpStdio
    }

    fn info(&self) -> AdapterInfo {
        let unknown =
            EngineCapabilities { protocol_version: PROTOCOL_VERSION.to_string(), ..Default::default() };
        AdapterInfo {
            capabilities_known: false,
            ..adapter::describe(self.kind(), self.config.binary.as_deref(), None, unknown, self.ready())
        }
    }

    fn run_turn(&self, request: &AgentTurnRequest, ctx: &mut RunContext<'_>) -> Result<AgentTurnResult> {
        if request.model.is_some() {
            return Err(M1Error::capability_unsupported("model"));
        }
        let binary = self.usable_binary()?;
        let verified_pins = self.verify_launch_pins(binary)?;
        // ADR-002 §2.3 (P0 #2): EgressLaunchConfig is MANDATORY; fail-closed if absent!
        let Some(effective_egress) = request.egress.as_ref().or(self.config.egress.as_ref()) else {
            return fail(
                ErrorCode::PolicyDenied,
                "ACP launch refused: missing authorized EgressLaunchConfig",
            );
        };
        effective_egress.validate_for_launch_bound(
            request.attempt.as_ref(),
            request.model.as_deref(),
            request.accesses_buddy_private,
            now_wall_ms(),
        )?;
        let local_ports = effective_egress.local_ports();
        let unix_sockets = effective_egress.unix_sockets();
        let network_mode = match effective_egress {
            EgressLaunchConfig::BrokeredStrict { .. } => {
                AgentNetworkMode::BrokerOnly { local_ports: &local_ports, unix_sockets: &unix_sockets }
            }
            EgressLaunchConfig::ScopedEgressSubscription { .. } => {
                AgentNetworkMode::ProxyOnly { local_ports: &local_ports, unix_sockets: &unix_sockets }
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => AgentNetworkMode::Disabled,
        };
        match effective_egress {
            EgressLaunchConfig::BrokeredStrict { ephemeral_channel_token, .. } => {
                *ctx.secrets = vec![ephemeral_channel_token.expose_channel_token().to_owned()];
            }
            EgressLaunchConfig::ScopedEgressSubscription { stripped_access_token, .. } => {
                *ctx.secrets = vec![stripped_access_token.env_pair().1.to_owned()];
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => {
                *ctx.secrets = self.config.env.iter().map(|(_, value)| value.clone()).collect();
            }
        }
        let secrets = &*ctx.secrets;

        let started = Instant::now();
        let timeout_deadline = started + ctx.timeout;
        let stop_deadline = request.stop_deadline.map_or(timeout_deadline, |dl| dl.min(timeout_deadline));
        if Instant::now() >= stop_deadline {
            return fail(ErrorCode::ProcessTimeout, "stop_deadline already expired before ACP launch");
        }

        // P1 #5: Execute the exact canonical verified binary and allowlist ONLY the exact
        // verified canonical CLI/SDK files (NEVER wildcard parent directories!).
        let mut allowed_files: Vec<PathBuf> = Vec::new();
        let launch_program = if let Some(v) = &verified_pins {
            allowed_files.push(v.cli_binary.0.clone());
            allowed_files.push(v.sdk_artifact.0.clone());
            v.adapter_binary.as_path()
        } else {
            binary
        };

        // P0 #1: Mount the prior session's preserved `$HOME` ONLY if the authoritative resume gate
        // approves resuming that exact on-disk directory; otherwise mount a fresh per-attempt `$HOME`
        // so `Client::negotiated` is guaranteed to force `session/new`!
        let session_registry = request.session_registry.as_ref().or(self.config.session_registry.as_ref());
        let preserved_resume_home: Option<PathBuf> = request.resume_session.as_deref().and_then(|sid| {
            let prior = session_registry?.get(sid)?;
            if !prior.ephemeral_home_path.is_dir() {
                return None;
            }
            match SessionResumeGate::check_resume_authoritative(
                sid,
                session_registry,
                request.resume_launch_state.as_ref(),
                effective_egress.profile(),
                request.model.as_deref(),
                request.accesses_buddy_private,
                &prior.ephemeral_home_path,
            ) {
                ResumeDecision::AllowResume { .. } => fs::canonicalize(&prior.ephemeral_home_path).ok(),
                ResumeDecision::FreshSessionRequired(_) => None,
            }
        });

        // P1 #5: On pinned launches, disable implicit `node_modules` ancestor read grants AND
        // grant read access ONLY to the exact verified pinned files (no wildcard dirs!).
        let pinned_launch = verified_pins.is_some();
        let runtime_dirs: &[PathBuf] = if pinned_launch { &[] } else { &self.config.runtime_dirs };
        let mut cmd = AgentBox {
            work: ctx.work,
            private: ctx.private,
            program: launch_program,
            runtime: runtime_dirs,
            allowed_files: &allowed_files,
            pinned_launch,
            home_override: preserved_resume_home.as_deref(),
            network: network_mode,
        }
        .command(&self.config.args)?;
        // P1 #5: Bind verified canonical CLI/SDK paths & versions directly into execution env!
        if let Some(v) = &verified_pins {
            cmd.env("WOVRA_PINNED_ADAPTER_NAME", &v.adapter_name)
                .env("WOVRA_PINNED_ADAPTER_VERSION", &v.adapter_version)
                .env("WOVRA_PINNED_CLI_BIN", &v.cli_binary.0)
                .env("WOVRA_PINNED_CLI_VERSION", &v.cli_binary.1.version)
                .env("WOVRA_PINNED_SDK_PATH", &v.sdk_artifact.0)
                .env("WOVRA_PINNED_SDK_VERSION", &v.sdk_artifact.1.version);
        }
        let sanitized_terminal_enabled =
            matches!(effective_egress, EgressLaunchConfig::BrokeredStrict { .. });
        match effective_egress {
            EgressLaunchConfig::BrokeredStrict { proxy_endpoint, ephemeral_channel_token, .. } => {
                let url = EgressLaunchConfig::endpoint_url(proxy_endpoint);
                cmd.env("WOVRA_PROXY_URL", &url)
                    .env("WOVRA_ATTEMPT_TOKEN", ephemeral_channel_token.expose_channel_token());
                #[cfg(unix)]
                if let wovra_proxy::BrokerEndpoint::UnixSocket(sock) = proxy_endpoint {
                    cmd.env("WOVRA_PROXY_SOCKET", sock);
                }
            }
            EgressLaunchConfig::ScopedEgressSubscription {
                connect_proxy_endpoint,
                stripped_access_token,
                ..
            } => {
                let url = EgressLaunchConfig::endpoint_url(connect_proxy_endpoint);
                let (var, val) = stripped_access_token.env_pair();
                cmd.env("HTTPS_PROXY", &url).env("HTTP_PROXY", &url).env(var, val);
            }
            #[cfg(any(test, feature = "test-fixtures"))]
            EgressLaunchConfig::TestFake { .. } => {
                // Offline test fixture only (AgentNetworkMode::Disabled).
                cmd.envs(
                    self.config
                        .env
                        .iter()
                        .filter(|(k, _)| !RESERVED.contains(&k.as_str()))
                        .map(|(k, v)| (k, v)),
                );
            }
        }

        let actual_egress_profile = effective_egress.profile();
        let cutoff_guard =
            request.cutoff_guard.clone().unwrap_or_else(|| CutoffGuard::from_egress(effective_egress));
        let canonical_private = fs::canonicalize(ctx.private)?;
        let actual_launch_home = preserved_resume_home.unwrap_or_else(|| canonical_private.join("home"));
        let terminal_cancel = std::sync::Arc::new(AtomicBool::new(false));
        let terminal_pids =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<process::RecordedProcess>::new()));
        let terminal_exit_failures = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (tx, input) = mpsc::channel();
        let client = RefCell::new(Client {
            request,
            secrets,
            work: fs::canonicalize(ctx.work)?,
            private_dir: canonical_private,
            actual_launch_home,
            sanitized_terminal_enabled,
            next_terminal_seq: 0,
            terminals: HashMap::new(),
            terminal_cancel: std::sync::Arc::clone(&terminal_cancel),
            terminal_pids: std::sync::Arc::clone(&terminal_pids),
            terminal_exit_failures: std::sync::Arc::clone(&terminal_exit_failures),
            cancel: ctx.cancel,
            ran: ctx.started,
            on_event: &mut *ctx.on_event,
            started,
            stop_deadline,
            actual_egress_profile,
            cutoff_guard: cutoff_guard.clone(),
            config_session_registry: self.config.session_registry.as_ref(),
            default_usage_source: self.config.default_usage_source.as_ref(),
            lines: Lines::default(),
            received: 0,
            log: Log::new(secrets),
            held: Held::default(),
            answer: String::new(),
            out: Some(tx),
            next_id: 0,
            next_steer_seq: 0,
            pending: HashMap::new(),
            capabilities: EngineCapabilities::default(),
            client_lody: LodyCapabilities::wovra_client_default(),
            lody_capabilities: LodyCapabilities::default(),
            uses_lody_steer: false,
            park_policy: self.config.park_policy,
            steer_tracker: SteerTracker::new(),
            session: None,
            usage_accumulator: None,
            turn: None,
            tools: HashMap::new(),
            cancel_sent: None,
            cancel_deadline: None,
            cancelled: false,
            outcome: None,
            leave_until: None,
        });
        client.borrow_mut().open();
        let mut on_stdout = |bytes: &[u8]| client.borrow_mut().receive(bytes);
        let mut on_poll = || client.borrow_mut().poll();
        // P0 #4: Re-validate egress grant & stop_deadline IMMEDIATELY BEFORE releasing the start gate!
        let mut pre_release = || {
            if Instant::now() >= stop_deadline {
                return fail(
                    ErrorCode::ProcessTimeout,
                    "stop_deadline reached before ACP start gate release",
                );
            }
            effective_egress.validate_for_launch_bound(
                request.attempt.as_ref(),
                request.model.as_deref(),
                request.accesses_buddy_private,
                now_wall_ms(),
            )
        };
        // P0 #4: Initiate host-side proxy cutoff asynchronously BEFORE `guard.stop_bounded` on
        // EVERY stop cause so a delayed cutoff NEVER delays child kill or overruns `stop_deadline`!
        let cutoff_teardown = cutoff_guard.clone();
        let terminal_cancel_cutoff = std::sync::Arc::clone(&terminal_cancel);
        let mut on_cutoff = || {
            terminal_cancel_cutoff.store(true, Ordering::SeqCst);
            cutoff_teardown.trigger_async();
            Ok(())
        };
        let hooks = Hooks {
            input: Some(input),
            on_spawn: Some(&mut *ctx.on_spawn),
            pre_release_check: Some(&mut pre_release),
            on_cutoff: Some(&mut on_cutoff),
            on_stdout: Some(&mut on_stdout),
            on_poll: Some(&mut on_poll),
            stream_only: true,
            stop_deadline: Some(stop_deadline),
            ..Hooks::default()
        };
        let effective_timeout = stop_deadline.saturating_duration_since(Instant::now()).min(ctx.timeout);
        let out = supervisor::run_with_proof(cmd, Limits::new(effective_timeout, 0, 1024 * 1024), hooks);
        // P0 #4: Bound cutoff completion strictly within the absolute `stop_deadline`!
        let cutoff_result = cutoff_guard.trigger_bounded(stop_deadline);
        let mut client = client.into_inner();
        client.end();
        let Client { log, received, outcome, answer, session, cancelled, usage_accumulator, .. } = client;
        let usage_summary = usage_accumulator.map(|acc| acc.finish());
        // P1 #6: Persist per-attempt usage on TurnControl BEFORE returning Ok OR Err so scheduler
        // budget settlement ALWAYS sees usage & BudgetCertainty on BOTH success and error paths!
        request.control.set_usage_summary(usage_summary.clone());
        let cancelled = cancelled || ctx.cancel.load(Ordering::SeqCst);
        ctx.log.push_str(&log.text);
        let out = request.control.supervised_result(out, &cutoff_result)?;
        let stderr = redact(&String::from_utf8_lossy(&out.stderr), secrets);
        if !stderr.trim().is_empty() {
            ctx.log.push_str(&format!("[stderr]\n{stderr}\n"));
        }
        // P0 #2, P0 #3 & P0 #4: Honest ADR-002 §2.4 exit proof — missing PID after spawn,
        // unproven reap, OR any unproven terminal child exit ALWAYS yields `Indeterminate`!
        let owner = fs::canonicalize(ctx.work)
            .unwrap_or_else(|_| ctx.work.to_path_buf())
            .to_string_lossy()
            .into_owned();
        let tracked_terminal_pids =
            terminal_pids.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let term_failures =
            terminal_exit_failures.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let effective_cutoff = out.cutoff_error.clone().map(Err).unwrap_or(cutoff_result);
        let exit_proof = match effective_cutoff {
            Ok(()) if out.reap_unproven => ProcessExitProof::Indeterminate {
                reason: "child teardown did not finish before stop_deadline".into(),
            },
            Ok(()) if !term_failures.is_empty() => ProcessExitProof::Indeterminate {
                reason: format!("terminal descendant exit unproven: {}", term_failures.join("; ")),
            },
            Ok(()) => {
                let recorded = out.root_pid.as_slice();
                let coverage = if !out.spawned {
                    DescendantCoverage::NeverSpawned
                } else if recorded.is_empty() {
                    DescendantCoverage::Unproven
                } else if cfg!(target_os = "macos") {
                    DescendantCoverage::MacOsSeatbeltTreeVerified {
                        pipes_cleanly_drained: !matches!(
                            out.termination,
                            Termination::Undrained | Termination::ReadError
                        ),
                    }
                } else {
                    DescendantCoverage::ProcessGroupOnly
                };
                let tree_proof = process::prove_descendant_tree_exit(
                    &owner,
                    recorded,
                    &tracked_terminal_pids,
                    coverage,
                    true,
                    stop_deadline,
                );
                ProcessExitProof::from_supervised_termination(out.termination, tree_proof)
            }
            Err(reason) => {
                let proof = ProcessExitProof::Indeterminate {
                    reason: format!("proxy stream cutoff unproven: {reason}"),
                };
                request.control.set_exit_proof(proof);
                return fail(
                    ErrorCode::ProcessUnconfirmed,
                    format!("proxy stream cutoff unproven: {reason}"),
                );
            }
        };
        request.control.set_exit_proof(exit_proof.clone());
        if let ProcessExitProof::Indeterminate { reason } = &exit_proof {
            return fail(ErrorCode::ProcessUnconfirmed, reason.clone());
        }
        // `Cancelled` means that the client ended the run and is explained by `outcome`.
        let exit_code = out.exit_code;
        let stopped = out.termination == Termination::Cancelled
            || (cancelled && out.termination == Termination::TimedOut);
        if !stopped {
            out.completed("the ACP agent")?;
        }
        match outcome {
            Some(Err(e)) => Err(e),
            _ if cancelled => fail(ErrorCode::ProcessCancelled, "the turn was cancelled"),
            Some(Ok(())) if stopped || exit_code == Some(0) => {
                let summary = redact(answer.trim(), secrets);
                let summary = if summary.is_empty() { "the agent completed the turn" } else { &summary };
                Ok(AgentTurnResult {
                    summary: clip(summary, 4000).to_owned(),
                    session_id: session.filter(|s| redact(s, secrets) == *s),
                    usage: usage_summary,
                    exit_proof,
                })
            }
            _ => {
                let not_run = adapter::not_run(exit_code, &stderr, ErrorCode::AcpUnavailable);
                if let Some(e) = not_run.filter(|_| received == 0) {
                    return Err(e);
                }
                if exit_code == Some(0) {
                    return fail(ErrorCode::AcpProtocol, "the agent exited without completing the prompt");
                }
                fail(
                    ErrorCode::AcpFailed,
                    format!("the agent exited with {exit_code:?}: {}", clip(stderr.trim(), 600)),
                )
            }
        }
    }
}

/// Reads the answer to `initialize`, negotiating standard ACP v1 and `_meta.lody` item-by-item.
///
/// Standard ACP `resume` is derived STRICTLY from `agentCapabilities.sessionCapabilities.resume`
/// and is NEVER overridden by legacy `capabilities.resume` in either direction.
pub fn negotiate_with_lody(answer: &Value, client_lody: &LodyCapabilities) -> Result<NegotiatedCapabilities> {
    let version = answer.get("protocolVersion").and_then(Value::as_u64);
    if version != Some(PROTOCOL_VERSION) {
        let given = answer.get("protocolVersion").unwrap_or(&Value::Null).to_string();
        return fail(
            ErrorCode::AcpProtocol,
            format!("the agent answered with protocol version {}, not {PROTOCOL_VERSION}", clip(&given, 40)),
        );
    }
    let object = |key: &str| match answer.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v @ Value::Object(_)) => Ok(Some(v)),
        Some(_) => fail(ErrorCode::AcpProtocol, format!("{key} is not an object")),
    };
    match answer.get("requiredCapabilities") {
        None | Some(Value::Null) => {}
        Some(Value::Array(names)) => {
            for name in names {
                match name.as_str() {
                    Some(known)
                        if CAPABILITIES.contains(&known)
                            || (known == LODY_CAPABILITY_STEERING && client_lody.steering) => {}
                    Some(unknown) => return Err(M1Error::capability_unsupported(clip(unknown, 80))),
                    None => {
                        return fail(
                            ErrorCode::AcpProtocol,
                            "requiredCapabilities holds something else than names",
                        );
                    }
                }
            }
        }
        Some(_) => return fail(ErrorCode::AcpProtocol, "requiredCapabilities is not a list"),
    }
    let standard = object("agentCapabilities")?;
    // Standard ACP `resume` is judged STRICTLY via `sessionCapabilities.resume` (never overridden).
    let standard_resume =
        standard.and_then(|c| c.pointer("/sessionCapabilities/resume")).is_some_and(Value::is_object);
    let mut engine = EngineCapabilities {
        resume: standard_resume,
        cancel: true,
        steer: false,
        streaming: true,
        protocol_version: PROTOCOL_VERSION.to_string(),
    };
    let agent_lody = LodyCapabilities::parse_from_initialize(answer)?;
    let lody = agent_lody.as_ref().map(|a| a.intersect(client_lody)).unwrap_or_default();
    let mut uses_lody_steer = false;
    if lody.steering {
        engine.steer = true;
        uses_lody_steer = true;
    }
    if let Some(own) = object("capabilities")? {
        let [resume_flag, cancel, steer, streaming] = CAPABILITIES.map(|name| match own.get(name) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => fail(ErrorCode::AcpProtocol, format!("capability {name:?} is not true or false")),
        });
        // Validate type of legacy `resume` field, but NEVER let it override `standard_resume`!
        let _ = resume_flag?;
        (engine.cancel, engine.steer, engine.streaming) = (cancel?, steer?, streaming?);
        if lody.steering {
            engine.steer = true;
            uses_lody_steer = true;
        }
    }
    Ok(NegotiatedCapabilities { engine, lody, uses_lody_steer })
}

/// Reads the answer to `initialize`.
#[cfg(test)]
fn negotiate(answer: &Value) -> Result<EngineCapabilities> {
    Ok(negotiate_with_lody(answer, &LodyCapabilities::wovra_client_default())?.engine)
}

/// What a request of ours was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Initialize,
    New,
    Resume,
    Prompt,
    LegacySteer,
    LodySteer,
}

impl Call {
    fn method(self) -> &'static str {
        match self {
            Self::Initialize => "initialize",
            Self::New => "session/new",
            Self::Resume => "session/resume",
            Self::Prompt => "session/prompt",
            Self::LegacySteer => "session/steer",
            Self::LodySteer => LODY_STEER_METHOD,
        }
    }
}

/// Pieces of one kind of text that have not been handed out yet.
#[derive(Default)]
struct Held {
    kind: String,
    text: String,
    /// The rest up to the next change of kind is dropped, because it cannot be checked.
    dropping: bool,
}

struct SanitizedTerminalState {
    done: bool,
    output: String,
    exit_code: i32,
}

struct SanitizedTerminalHandle {
    cancel: std::sync::Arc<AtomicBool>,
    state: std::sync::Arc<(std::sync::Mutex<SanitizedTerminalState>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SanitizedTerminalHandle {
    /// Cancels the terminal and waits for its supervisor thread strictly bounded by
    /// `stop_deadline`. Returns `Err` if the thread panicked or did not complete by
    /// `stop_deadline` (propagated as `ProcessExitProof::Indeterminate`, P0 #2).
    fn cancel_and_join(&mut self, stop_deadline: Instant) -> std::result::Result<(), String> {
        self.cancel.store(true, Ordering::SeqCst);
        let Some(handle) = self.thread.take() else {
            return Ok(());
        };
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while !st.done {
            let remaining = stop_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                drop(st);
                // Detach unfinished thread join so `stop_deadline` is never overrun, and signal unproven!
                std::thread::spawn(move || {
                    let _ = handle.join();
                });
                return Err("terminal supervisor did not finish before stop_deadline".into());
            }
            let (next, _) = cvar
                .wait_timeout(st, remaining.min(Duration::from_millis(20)))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st = next;
        }
        drop(st);
        handle.join().map_err(|_| "terminal supervisor thread panicked".to_owned())
    }
}

struct Client<'a> {
    request: &'a AgentTurnRequest,
    secrets: &'a [String],
    work: PathBuf,
    private_dir: PathBuf,
    /// The actual canonical `$HOME` mounted into the launching sandbox (P0 #1).
    actual_launch_home: PathBuf,
    /// Enabled ONLY under `BrokeredStrict` where Wovra enforces Seatbelt + `SanitizedToolEnv`
    /// on every `terminal/create` call (P0 #2). Disabled (`"terminal": false`) otherwise.
    sanitized_terminal_enabled: bool,
    next_terminal_seq: u64,
    terminals: HashMap<String, SanitizedTerminalHandle>,
    terminal_cancel: std::sync::Arc<AtomicBool>,
    terminal_pids: std::sync::Arc<std::sync::Mutex<Vec<process::RecordedProcess>>>,
    terminal_exit_failures: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    cancel: &'a AtomicBool,
    ran: &'a Cell<bool>,
    on_event: &'a mut dyn FnMut(&StreamEvent),
    started: Instant,
    stop_deadline: Instant,
    actual_egress_profile: EgressProfile,
    cutoff_guard: CutoffGuard,
    config_session_registry: Option<&'a PersistedSessionRegistry>,
    default_usage_source: Option<&'a UpstreamUsageSource>,
    lines: Lines,
    received: usize,
    log: Log<'a>,
    held: Held,
    /// The agent's words since its last tool call.
    answer: String,
    /// `None` once the conversation is over, which ends the agent's input.
    out: Option<mpsc::Sender<Vec<u8>>>,
    next_id: u64,
    next_steer_seq: u64,
    pending: HashMap<u64, Call>,
    capabilities: EngineCapabilities,
    client_lody: LodyCapabilities,
    lody_capabilities: LodyCapabilities,
    uses_lody_steer: bool,
    park_policy: TurnParkPolicy,
    steer_tracker: SteerTracker,
    session: Option<String>,
    usage_accumulator: Option<UsageAccumulator>,
    turn: Option<ActiveTurn>,
    /// Kind and affected paths of the tool calls announced so far.
    tools: HashMap<String, (String, Vec<String>)>,
    /// When `session/cancel` was sent.
    cancel_sent: Option<Instant>,
    /// Hard deadline for the `session/cancel` grace window, strictly `<= stop_deadline`.
    cancel_deadline: Option<Instant>,
    /// The cancellation is somebody's decision, not the approaching end of the time.
    cancelled: bool,
    outcome: Option<Result<()>>,
    /// Until when the agent may exit by itself.
    leave_until: Option<Instant>,
}

impl Client<'_> {
    // ------------------------------------------------------------------ sending

    fn send(&mut self, message: Value) {
        if let Some(out) = &self.out {
            // Fails only when the agent is gone, which its exit will tell.
            let _ = out.send(format!("{message}\n").into_bytes());
        }
    }

    fn call(&mut self, call: Call, params: Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.pending.insert(id, call);
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": call.method(), "params": params }));
        id
    }

    fn open(&mut self) {
        // Under BrokeredStrict, Wovra offers `terminal` ONLY backed by host-enforced
        // `SanitizedToolEnv` (`isolation::run_sanitized_tool`) so child tool processes inherit
        // ZERO proxy tokens or API keys (P0 #3). Otherwise `terminal` stays disabled (`false`).
        // Client declares ONLY the `_meta.lody` fields it actually supports.
        let lody_meta = self.client_lody.to_client_meta_json();
        let params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "clientCapabilities": {
                "fs": { "readTextFile": false, "writeTextFile": false },
                "terminal": self.sanitized_terminal_enabled,
                "_meta": { "lody": lody_meta },
            },
            "clientInfo": { "name": "wovra", "version": env!("CARGO_PKG_VERSION") },
        });
        self.call(Call::Initialize, params);
    }

    fn record_steer_outcome(&mut self, outcome: SteerOutcome) {
        match &outcome {
            SteerOutcome::Applied { steer_id, .. } => self.event("steer.applied", steer_id),
            SteerOutcome::RejectedNotExecuted { reason, .. } => {
                self.event("steer.rejected_not_executed", reason)
            }
            SteerOutcome::Uncertain { reason, .. } => self.event("steer.uncertain", reason),
        }
        self.request.control.record_steer_outcome(outcome);
    }

    fn effective_usage_source(&self) -> UpstreamUsageSource {
        if let Some(src) = &self.request.usage_source {
            return src.clone();
        }
        if let Some(src) = self.default_usage_source {
            return src.clone();
        }
        // P1 #9: NEVER guess Codex vs Claude from `resumed_session`!
        let session_id = self.session.clone().unwrap_or_else(|| "unknown".into());
        UpstreamUsageSource::GenericAcp { session_id }
    }

    fn record_usage_payload(&mut self, payload: &Value, late: bool) {
        let source = self.effective_usage_source();
        let acc = self.usage_accumulator.get_or_insert_with(|| UsageAccumulator::new(source));
        let record = acc.record_payload(payload, late);
        let event_name = if late {
            "usage.late"
        } else if record.missing_report {
            "usage.missing"
        } else {
            "usage.recorded"
        };
        let preview = format!(
            "scope={} mode={:?} certainty={:?}",
            record.usage_scope_id, record.mode, record.certainty
        );
        self.event(event_name, &preview);
    }

    fn drain_queued_steers_as_uncertain(&mut self, reason: &str) {
        if let Some(turn) = self.turn.take() {
            // P1 #7: Atomically close steer admission BEFORE draining queued messages so no
            // concurrent caller can enqueue after the final drain begins!
            turn.close_admission();
            let session_id = self.session.clone().unwrap_or_default();
            let mut legacy_unsent = 0usize;
            for queued in turn.messages.try_iter() {
                if self.uses_lody_steer || queued.steer_id.is_some() {
                    let steer_id = queued.steer_id.unwrap_or_else(|| {
                        self.next_steer_seq += 1;
                        format!("steer-fallback-{}", self.next_steer_seq)
                    });
                    let logical_input_id = queued.logical_input_id.unwrap_or_else(|| steer_id.clone());
                    self.record_steer_outcome(SteerOutcome::Uncertain {
                        session_id: session_id.clone(),
                        steer_id,
                        logical_input_id,
                        reason: reason.to_owned(),
                    });
                } else {
                    legacy_unsent += 1;
                }
            }
            let unanswered = self.pending.values().filter(|c| **c == Call::LegacySteer).count();
            for _ in 0..legacy_unsent + unanswered {
                self.event("steer.unconfirmed", "the turn ended first");
            }
        }
    }

    // ------------------------------------------------------------------- ending

    fn fail(&mut self, code: ErrorCode, message: impl Into<String>) {
        self.finish(Err(M1Error::new(code, message)));
    }

    fn cancel_all_terminals(&mut self) {
        self.terminal_cancel.store(true, Ordering::SeqCst);
        for handle in self.terminals.values_mut() {
            handle.cancel.store(true, Ordering::SeqCst);
        }
    }

    fn join_all_terminals(&mut self) {
        self.cancel_all_terminals();
        let dl = self.stop_deadline;
        for (tid, mut handle) in self.terminals.drain() {
            if let Err(reason) = handle.cancel_and_join(dl) {
                self.terminal_exit_failures
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(format!("{tid}: {reason}"));
            }
        }
    }

    /// Ends the conversation. An error replaces an earlier success, never the reverse.
    fn finish(&mut self, outcome: Result<()>) {
        if !matches!(self.outcome, Some(Err(_))) {
            self.outcome = Some(outcome);
        }
        self.cancel_all_terminals();
        self.flush();
        let uncertain =
            self.steer_tracker.settle_remaining_uncertain("the turn ended before steer confirmation");
        for u in uncertain {
            self.record_steer_outcome(u);
        }
        self.drain_queued_steers_as_uncertain("the turn ended before queued steer could be confirmed");
        self.out = None;
    }

    /// Ends the conversation with an agent that did nothing wrong, which may exit by itself.
    fn part(&mut self, outcome: Result<()>) {
        self.leave_until = Some((Instant::now() + EXIT_GRACE).min(self.stop_deadline));
        self.finish(outcome);
    }

    /// The process has ended or was stopped.
    fn end(&mut self) {
        self.join_all_terminals();
        let rest = self.lines.rest();
        self.line(&rest);
        self.flush();
        let uncertain = self.steer_tracker.settle_remaining_uncertain("process ended or disconnected");
        for u in uncertain {
            self.record_steer_outcome(u);
        }
        self.drain_queued_steers_as_uncertain("process ended or disconnected");
        // P1 #6: Whenever a session ran without ANY usage report (even if `_meta.lody.usage` was
        // not negotiated), materialize a MissingUnknown summary so scheduler budget settlement
        // settles reserved budget as Unknown rather than unconditionally consuming it!
        if self.usage_accumulator.is_none() && self.session.is_some() {
            let source = self.effective_usage_source();
            self.usage_accumulator = Some(UsageAccumulator::new(source));
            self.event("usage.missing", "no usage report received before turn end");
        }
        self.out = None;
    }

    /// Runs every few milliseconds; `true` stops the agent.
    fn poll(&mut self) -> bool {
        let now = Instant::now();
        let stop = self.cancel.load(Ordering::SeqCst) || self.request.control.cancel_requested();
        self.cancelled |= stop && self.outcome.is_none();
        if stop || now >= self.stop_deadline {
            self.cancel_all_terminals();
        }
        if self.outcome.is_some() {
            return self.leave_until.is_none_or(|until| now >= until) || now >= self.stop_deadline;
        }
        if now >= self.stop_deadline {
            // P0 #4: Initiate proxy cutoff asynchronously AT stop initiation!
            self.cutoff_guard.trigger_async();
            let uncertain = self.steer_tracker.settle_remaining_uncertain("stop_deadline reached");
            for u in uncertain {
                self.record_steer_outcome(u);
            }
            if !self.cancelled {
                self.fail(ErrorCode::ProcessTimeout, "the turn reached stop_deadline");
            }
            return true;
        }
        if self.session.is_none() && self.started.elapsed() >= HANDSHAKE {
            self.cutoff_guard.trigger_async();
            self.fail(ErrorCode::ProcessTimeout, "the agent did not open a session in time");
            return true;
        }
        // `session/cancel` grace is strictly bounded by `min(2s, remaining_until(stop_deadline))`
        // so it NEVER overruns `stop_deadline` (ADR-002 §2.4).
        let window = self.stop_deadline.saturating_duration_since(self.started);
        // Without a turn there is nobody to ask yet, and no reason to cut the agent off early.
        let running_out = self.turn.is_some() && now + cancel_lead(window) >= self.stop_deadline;
        if stop || running_out {
            // P0 #4: Initiate host proxy cutoff asynchronously AT stop initiation!
            self.cutoff_guard.trigger_async();
            match self.cancel_sent {
                None if self.turn.is_some() && self.capabilities.cancel => {
                    let cancel_cap =
                        self.stop_deadline.checked_sub(kill_reserve(window)).unwrap_or(self.stop_deadline);
                    let grace = bounded_cancel_grace(now, cancel_cap);
                    if grace.is_zero() {
                        if !self.cancelled {
                            self.fail(ErrorCode::ProcessTimeout, "the turn reached stop_deadline");
                        }
                        return true;
                    }
                    self.cancel_sent = Some(now);
                    self.cancel_deadline = Some(now + grace);
                    self.send(json!({ "jsonrpc": "2.0", "method": "session/cancel", "params": { "sessionId": self.session } }));
                    self.event("cancel.sent", "");
                }
                None => return stop,
                Some(_) if self.cancel_deadline.is_some_and(|dl| now >= dl) => {
                    if !self.cancelled {
                        self.fail(ErrorCode::ProcessTimeout, "the turn ran out of time after session/cancel");
                    }
                    return true;
                }
                Some(_) => {}
            }
        }
        while let Some(queued) = self.turn.as_ref().and_then(|t| t.messages.try_recv().ok()) {
            if self.uses_lody_steer {
                let session_id = self.session.clone().unwrap_or_default();
                let steer_id = queued.steer_id.unwrap_or_else(|| {
                    self.next_steer_seq += 1;
                    format!("steer-fallback-{}", self.next_steer_seq)
                });
                let logical_input_id = queued.logical_input_id.unwrap_or_else(|| steer_id.clone());
                let next_rpc_id = self.next_id + 1;
                // P1 #7: Unified steer_id already reserved in TurnControl; register in SteerTracker
                // BEFORE transmitting the RPC so duplicates are NEVER sent on the wire!
                if let Err(err) = self.steer_tracker.register_inflight(
                    next_rpc_id,
                    SteerRequest {
                        session_id: session_id.clone(),
                        steer_id: steer_id.clone(),
                        logical_input_id: logical_input_id.clone(),
                        text: queued.text.clone(),
                    },
                ) {
                    self.event("steer.rejected_duplicate", err.message());
                    continue;
                }
                let params = json!({
                    "sessionId": session_id,
                    "steerId": steer_id,
                    "logicalInputId": logical_input_id,
                    "prompt": [{ "type": "text", "text": queued.text }],
                });
                let sent_id = self.call(Call::LodySteer, params);
                debug_assert_eq!(sent_id, next_rpc_id);
            } else {
                // Typed steers with explicit steer_id require negotiated `_meta.lody.steering`.
                if let Some(steer_id) = queued.steer_id {
                    let logical_input_id = queued.logical_input_id.unwrap_or_else(|| steer_id.clone());
                    self.record_steer_outcome(SteerOutcome::RejectedNotExecuted {
                        session_id: self.session.clone().unwrap_or_default(),
                        steer_id,
                        logical_input_id,
                        code: JSON_RPC_INVALID_REQUEST,
                        reason: "peer did not negotiate _meta.lody.steering".into(),
                    });
                    continue;
                }
                let params =
                    json!({ "sessionId": self.session, "prompt": [{ "type": "text", "text": queued.text }] });
                self.call(Call::LegacySteer, params);
            }
        }
        false
    }

    // ---------------------------------------------------------------- receiving

    fn receive(&mut self, bytes: &[u8]) {
        self.received = self.received.saturating_add(bytes.len());
        for line in self.lines.push(bytes) {
            self.line(&line);
        }
        if self.received > MAX_OUTPUT || self.lines.pending() > MAX_LINE {
            self.fail(ErrorCode::ProcessOutputLimit, "the agent printed too much");
        }
    }

    fn line(&mut self, raw: &[u8]) {
        if matches!(self.outcome, Some(Err(_))) || raw.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let message = serde_json::from_slice::<Value>(raw).ok();
        let shown = message
            .as_ref()
            .map_or_else(|| String::from_utf8_lossy(raw).into_owned(), |m| self.clean(m).to_string());
        if !message.as_ref().is_some_and(is_text_piece) {
            self.flush();
            self.log.line(&shown);
        }
        let understood = match message.as_ref().filter(|m| m.get("jsonrpc").is_some_and(|v| v == "2.0")) {
            Some(m) => self.message(m),
            None => false,
        };
        if !understood {
            let shown = redact(&shown, self.secrets);
            self.fail(
                ErrorCode::AcpProtocol,
                format!("not a valid JSON-RPC 2.0 message: {:?}", clip(&shown, 160)),
            );
        }
    }

    fn clean(&self, value: &Value) -> Value {
        let mut value = value.clone();
        redact_values(&mut value, self.secrets);
        value
    }

    /// `false` for a message that JSON-RPC or the protocol does not allow.
    fn message(&mut self, m: &Value) -> bool {
        let id = m.get("id");
        if let Some(method) = m.get("method") {
            let Some(method) = method.as_str() else { return false };
            let params = m.get("params").unwrap_or(&Value::Null);
            return match id {
                Some(id @ (Value::String(_) | Value::Number(_))) => {
                    self.asked(id, method, params);
                    true
                }
                Some(_) => false,
                None if method == "session/update" => self.update(params),
                None if method == "steer_applied" || method == "_lody/session/steer_applied" => {
                    self.handle_steer_applied_notification(params);
                    true
                }
                None if method == "steer_failed" || method == "_lody/session/steer_failed" => {
                    self.handle_steer_failed_notification(params);
                    true
                }
                None if method == "session/usage" || method == "_lody/session/usage" => {
                    let late = self.outcome.is_some();
                    let usage_val = params.get("usage").unwrap_or(params);
                    self.record_usage_payload(usage_val, late);
                    true
                }
                // Notifications nobody has to understand.
                None => true,
            };
        }
        let Some(rpc_id) = id.and_then(Value::as_u64) else { return false };
        let Some(call) = self.pending.remove(&rpc_id) else { return false };
        match (m.get("result"), m.get("error")) {
            (Some(result), None) => self.answered(rpc_id, call, result),
            (None, Some(error)) => {
                let (Some(code), Some(why)) =
                    (error.get("code").and_then(Value::as_i64), error.get("message").and_then(Value::as_str))
                else {
                    return false;
                };
                let why = redact(why, self.secrets);
                let why = clip(&why, 600);
                match call {
                    Call::LegacySteer => self.event("steer.rejected", why),
                    Call::LodySteer => {
                        if let Some(outcome) = self.steer_tracker.on_rpc_error(rpc_id, code, why) {
                            self.record_steer_outcome(outcome);
                        }
                    }
                    _ if code == AUTH_REQUIRED => {
                        self.fail(ErrorCode::AcpAuth, format!("the agent is not logged in: {why}"))
                    }
                    _ => self
                        .fail(ErrorCode::AcpFailed, format!("{} failed with {code}: {why}", call.method())),
                }
                true
            }
            _ => false,
        }
    }

    fn handle_steer_applied_notification(&mut self, params: &Value) {
        let session_id = params.get("sessionId").and_then(Value::as_str);
        let steer_id = params.get("steerId").and_then(Value::as_str);
        if let (Some(sid), Some(st_id)) = (session_id, steer_id)
            && let Some(outcome) = self.steer_tracker.on_steer_applied(sid, st_id)
        {
            self.record_steer_outcome(outcome);
        }
    }

    fn handle_steer_failed_notification(&mut self, params: &Value) {
        let session_id = params.get("sessionId").and_then(Value::as_str);
        let steer_id = params.get("steerId").and_then(Value::as_str);
        let reason = params
            .get("reason")
            .or_else(|| params.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("steer failed");
        let reason = redact(reason, self.secrets);
        if let (Some(sid), Some(st_id)) = (session_id, steer_id)
            && let Some(outcome) = self.steer_tracker.on_steer_failed(sid, st_id, &reason)
        {
            self.record_steer_outcome(outcome);
        }
    }

    fn answered(&mut self, rpc_id: u64, call: Call, result: &Value) -> bool {
        match call {
            Call::Initialize => match negotiate_with_lody(result, &self.client_lody) {
                Ok(negotiated) => self.negotiated(negotiated),
                Err(e) => self.part(Err(e)),
            },
            Call::New => match result.get("sessionId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                Some(session) => self.prompt(session.to_owned()),
                None => return false,
            },
            Call::Resume => {
                let asked = self.request.resume_session.clone().unwrap_or_default();
                if result.get("sessionId").is_some_and(|s| s != asked.as_str()) {
                    self.fail(ErrorCode::AcpProtocol, "the agent resumed a different session");
                    return true;
                }
                self.prompt(asked);
            }
            Call::Prompt => return self.stopped(result),
            Call::LegacySteer => self.event("steer.accepted", ""),
            Call::LodySteer => {
                if let Some(outcome) = self.steer_tracker.on_rpc_result(rpc_id, result) {
                    self.record_steer_outcome(outcome);
                }
            }
        }
        true
    }

    fn negotiated(&mut self, negotiated: NegotiatedCapabilities) {
        let capabilities = negotiated.engine;
        self.lody_capabilities = negotiated.lody;
        self.uses_lody_steer = negotiated.uses_lody_steer;
        let c = &capabilities;
        let shown =
            format!("resume={} cancel={} steer={} streaming={}", c.resume, c.cancel, c.steer, c.streaming);
        self.event("session.negotiated", &shown);
        let can_resume = capabilities.resume;
        self.capabilities = capabilities;
        let mut params = json!({ "cwd": self.work.display().to_string(), "mcpServers": [] });
        match &self.request.resume_session {
            None => {
                self.call(Call::New, params);
            }
            Some(session) => {
                // P0 #1: ALWAYS enforce authoritative SessionResumeGate backed by host-owned
                // PersistedSessionRegistry (live $HOME check on disk) + AuthoritativeResumeLaunchState!
                let registry = self.request.session_registry.as_ref().or(self.config_session_registry);
                match SessionResumeGate::check_resume_authoritative(
                    session,
                    registry,
                    self.request.resume_launch_state.as_ref(),
                    self.actual_egress_profile,
                    self.request.model.as_deref(),
                    self.request.accesses_buddy_private,
                    &self.actual_launch_home,
                ) {
                    ResumeDecision::FreshSessionRequired(reason) => {
                        self.event("resume.fresh_required", &reason);
                        self.call(Call::New, params);
                    }
                    ResumeDecision::AllowResume { session_id } => {
                        if !can_resume {
                            self.part(Err(M1Error::capability_unsupported("resume")));
                            return;
                        }
                        params["sessionId"] = json!(session_id);
                        self.call(Call::Resume, params);
                    }
                }
            }
        }
    }

    fn prompt(&mut self, session: String) {
        // From here on the turn may cost something.
        self.ran.set(true);
        let effective_prompt =
            adapter::append_attachments_manifest(&self.request.prompt, &self.request.attachments);
        let params =
            json!({ "sessionId": session, "prompt": [{ "type": "text", "text": effective_prompt }] });
        self.event("session.ready", &session);
        self.session = Some(session);
        self.turn =
            Some(self.request.control.begin_with_lody(self.capabilities.clone(), self.uses_lody_steer));
        self.call(Call::Prompt, params);
    }

    /// The prompt was answered. This alone decides how the turn ended.
    fn stopped(&mut self, result: &Value) -> bool {
        let Some(reason) = result.get("stopReason").and_then(Value::as_str) else { return false };
        if let Some(usage_val) = result.get("usage").or_else(|| result.pointer("/_meta/lody/usage")) {
            self.record_usage_payload(usage_val, false);
        }
        let outcome = match reason {
            "end_turn" => Ok(()),
            "cancelled" if self.cancelled => fail(ErrorCode::ProcessCancelled, "the turn was cancelled"),
            "cancelled" if self.cancel_sent.is_some() => {
                fail(ErrorCode::ProcessTimeout, "the turn ran out of time")
            }
            "cancelled" | "max_tokens" | "max_turn_requests" | "refusal" => {
                fail(ErrorCode::AcpFailed, format!("the agent stopped early: {reason}"))
            }
            _ => return false,
        };
        self.part(outcome);
        true
    }

    fn update(&mut self, params: &Value) -> bool {
        let (Some(session), Some(update)) =
            (params.get("sessionId").and_then(Value::as_str), params.get("update"))
        else {
            return false;
        };
        let Some(kind) = update.get("sessionUpdate").and_then(Value::as_str) else { return false };
        // Before the session is known, an update cannot belong to our prompt.
        if self.session.is_none() {
            return true;
        }
        if self.session.as_deref() != Some(session) {
            return false;
        }
        if let Some(text) = text_piece(update) {
            self.hold(kind, text);
            return true;
        }
        self.flush();
        if kind == "steer_applied" {
            if let Some(steer_id) = update.get("steerId").and_then(Value::as_str)
                && let Some(outcome) = self.steer_tracker.on_steer_applied(session, steer_id)
            {
                self.record_steer_outcome(outcome);
            }
            return true;
        }
        if kind == "steer_failed" {
            if let Some(steer_id) = update.get("steerId").and_then(Value::as_str) {
                let reason = update
                    .get("reason")
                    .or_else(|| update.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("steer failed");
                let reason = redact(reason, self.secrets);
                if let Some(outcome) = self.steer_tracker.on_steer_failed(session, steer_id, &reason) {
                    self.record_steer_outcome(outcome);
                }
            }
            return true;
        }
        if kind == "usage" || kind == "usage_update" {
            let late = self.outcome.is_some();
            let usage_val = update.get("usage").unwrap_or(update);
            self.record_usage_payload(usage_val, late);
            return true;
        }
        if kind == "approval_parked"
            && let Err(e) = self.park_policy.validate_action(TurnParkAction::ApprovalParked)
        {
            self.part(Err(e));
            return true;
        }
        if let Some(id) = update.get("toolCallId").and_then(Value::as_str) {
            if kind == "tool_call" {
                self.answer.clear();
            }
            self.note_tool(id, update);
        }
        let update = self.clean(update);
        let shown: Vec<&str> = ["title", "kind", "status"]
            .iter()
            .filter_map(|k| update.get(k).and_then(Value::as_str))
            .collect();
        self.event(kind, &shown.join(" "));
        true
    }

    // -------------------------------------------------------------- permissions

    fn note_tool(&mut self, id: &str, update: &Value) {
        let tool = self.tools.entry(id.to_owned()).or_default();
        if let Some(kind) = update.get("kind").and_then(Value::as_str) {
            kind.clone_into(&mut tool.0);
        }
        if let Some(places) = update.get("locations").and_then(Value::as_array) {
            tool.1 = places
                .iter()
                .map(|l| l.get("path").and_then(Value::as_str).unwrap_or("..").to_owned())
                .collect();
        }
    }

    fn asked(&mut self, id: &Value, method: &str, params: &Value) {
        let known = params.get("sessionId").and_then(Value::as_str) == self.session.as_deref();
        match method {
            "session/request_permission" if known => {
                let answer = json!({ "outcome": self.permission(params) });
                self.send(json!({ "jsonrpc": "2.0", "id": id, "result": answer }));
            }
            "terminal/create" if known && self.sanitized_terminal_enabled => {
                match self.sanitized_terminal_create(params) {
                    Ok(term_id) => {
                        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": { "terminalId": term_id } }));
                    }
                    Err((code, msg)) => {
                        self.send(
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": msg } }),
                        );
                    }
                }
            }
            "terminal/output" if known && self.sanitized_terminal_enabled => {
                let tid = params.get("terminalId").and_then(Value::as_str).unwrap_or_default();
                let maybe_result = self.terminals.get(tid).map(|handle| {
                    let st = handle.state.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut result = json!({
                        "output": st.output,
                        "truncated": false,
                    });
                    if st.done {
                        result["exitStatus"] = json!({ "exitCode": st.exit_code });
                    }
                    result
                });
                if let Some(result) = maybe_result {
                    self.send(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result,
                    }));
                } else {
                    self.send(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "unknown terminalId" }
                    }));
                }
            }
            "terminal/wait_for_exit" if known && self.sanitized_terminal_enabled => {
                let tid = params.get("terminalId").and_then(Value::as_str).unwrap_or_default().to_owned();
                match self.wait_for_sanitized_terminal(&tid) {
                    Ok(exit_code) => {
                        self.send(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "exitCode": exit_code }
                        }));
                    }
                    Err((code, msg)) => {
                        self.send(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": code, "message": msg }
                        }));
                    }
                }
            }
            "terminal/kill" if known && self.sanitized_terminal_enabled => {
                let tid = params.get("terminalId").and_then(Value::as_str).unwrap_or_default();
                if let Some(handle) = self.terminals.get_mut(tid) {
                    handle.cancel.store(true, Ordering::SeqCst);
                    self.send(json!({ "jsonrpc": "2.0", "id": id, "result": {} }));
                } else {
                    self.send(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "unknown terminalId" }
                    }));
                }
            }
            "terminal/release" if known && self.sanitized_terminal_enabled => {
                let tid = params.get("terminalId").and_then(Value::as_str).unwrap_or_default();
                let dl = self.stop_deadline;
                if let Some(mut handle) = self.terminals.remove(tid)
                    && let Err(reason) = handle.cancel_and_join(dl)
                {
                    self.terminal_exit_failures
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(format!("{tid}: {reason}"));
                }
                self.send(json!({ "jsonrpc": "2.0", "id": id, "result": {} }));
            }
            _ => {
                let error = json!({ "code": -32601, "message": "method not found" });
                self.send(json!({ "jsonrpc": "2.0", "id": id, "error": error }));
            }
        }
    }

    /// Waits for a confined ACP terminal to finish in short bounded slices so turn cancellation
    /// or `stop_deadline` aborts the terminal promptly instead of blocking the supervisor (P0 #2).
    fn wait_for_sanitized_terminal(&mut self, tid: &str) -> std::result::Result<i32, (i64, String)> {
        let Some(state_arc) = self.terminals.get(tid).map(|h| std::sync::Arc::clone(&h.state)) else {
            return Err((-32602, "unknown terminalId".into()));
        };
        let (lock, cvar) = &*state_arc;
        let mut guard = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while !guard.done {
            let stop = self.cancel.load(Ordering::SeqCst)
                || self.request.control.cancel_requested()
                || self.terminal_cancel.load(Ordering::SeqCst)
                || Instant::now() >= self.stop_deadline;
            if stop {
                drop(guard);
                self.cancel_all_terminals();
                let dl = self.stop_deadline;
                if let Some(handle) = self.terminals.get_mut(tid)
                    && let Err(reason) = handle.cancel_and_join(dl)
                {
                    self.terminal_exit_failures
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(format!("{tid}: {reason}"));
                }
                return Err((JSON_RPC_INVALID_REQUEST, "terminal cancelled or stop_deadline reached".into()));
            }
            let slice =
                self.stop_deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(20));
            if slice.is_zero() {
                drop(guard);
                self.cancel_all_terminals();
                return Err((JSON_RPC_INVALID_REQUEST, "stop_deadline reached".into()));
            }
            let (next_guard, _) =
                cvar.wait_timeout(guard, slice).unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        }
        Ok(guard.exit_code)
    }

    /// Spawns an ACP `terminal/create` child strictly inside a confined [`AgentBox`]
    /// (`AgentNetworkMode::Disabled`) with [`wovra_proxy::SanitizedToolEnv`], attempt PID/descendant
    /// tracking, and non-blocking turn-cancellation & `stop_deadline` monitoring (P0 #2).
    fn sanitized_terminal_create(&mut self, params: &Value) -> std::result::Result<String, (i64, String)> {
        let Some(command) = params.get("command").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
        else {
            return Err((-32602, "terminal/create requires non-empty command".into()));
        };
        let args: Vec<&str> = match params.get("args") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let Some(s) = item.as_str() else {
                        return Err((-32602, "terminal/create args must be strings".into()));
                    };
                    out.push(s);
                }
                out
            }
            Some(_) => return Err((-32602, "terminal/create args must be an array".into())),
        };
        let cwd = match params.get("cwd").and_then(Value::as_str) {
            None => self.work.clone(),
            Some(raw) => {
                let p = Path::new(raw);
                if p.components().any(|c| c == Component::ParentDir) {
                    return Err((-32602, "terminal/create cwd escapes workspace".into()));
                }
                let candidate = if p.is_relative() { self.work.join(p) } else { p.to_path_buf() };
                let canon = fs::canonicalize(&candidate)
                    .map_err(|e| (-32602, format!("invalid terminal/create cwd: {e}")))?;
                if !canon.starts_with(&self.work) {
                    return Err((-32602, "terminal/create cwd outside workspace".into()));
                }
                canon
            }
        };
        let mut extra_env: Vec<(String, String)> = Vec::new();
        if let Some(env_val) = params.get("env") {
            match env_val {
                Value::Null => {}
                Value::Array(items) => {
                    for entry in items {
                        let Some(name) = entry.get("name").and_then(Value::as_str) else {
                            return Err((-32602, "terminal/create env item missing name".into()));
                        };
                        let Some(val) = entry.get("value").and_then(Value::as_str) else {
                            return Err((-32602, "terminal/create env item missing value".into()));
                        };
                        extra_env.push((name.to_owned(), val.to_owned()));
                    }
                }
                Value::Object(map) => {
                    for (k, v) in map {
                        let Some(val) = v.as_str() else {
                            return Err((-32602, "terminal/create env values must be strings".into()));
                        };
                        extra_env.push((k.clone(), val.to_owned()));
                    }
                }
                _ => return Err((-32602, "terminal/create env must be an array or object".into())),
            }
        }
        let remaining =
            self.stop_deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(30));
        if remaining.is_zero() || self.terminal_cancel.load(Ordering::SeqCst) {
            return Err((JSON_RPC_INVALID_REQUEST, "stop_deadline reached or turn cancelled".into()));
        }
        self.next_terminal_seq += 1;
        let term_id = format!("term-{}", self.next_terminal_seq);
        let tool_scratch = self.private_dir.join(format!("term-{}", self.next_terminal_seq));
        crate::util::create_private_dir(&tool_scratch)
            .map_err(|e| (-32001, format!("cannot create terminal scratch dir: {e}")))?;

        let cmd = isolation::build_confined_sanitized_tool_command(
            &cwd,
            &tool_scratch,
            Path::new(command),
            &args,
            &extra_env,
        )
        .map_err(|e| {
            let _ = fs::remove_dir_all(&tool_scratch);
            let code = if e.code() == ErrorCode::PolicyDenied { JSON_RPC_INVALID_REQUEST } else { -32001 };
            (code, redact(e.message(), self.secrets))
        })?;

        let per_term_cancel = std::sync::Arc::new(AtomicBool::new(false));
        let state = std::sync::Arc::new((
            std::sync::Mutex::new(SanitizedTerminalState {
                done: false,
                output: String::new(),
                exit_code: -1,
            }),
            std::sync::Condvar::new(),
        ));
        let per_term_cancel_bg = std::sync::Arc::clone(&per_term_cancel);
        let turn_cancel_bg = std::sync::Arc::clone(&self.terminal_cancel);
        let terminal_pids_bg = std::sync::Arc::clone(&self.terminal_pids);
        let terminal_failures_bg = std::sync::Arc::clone(&self.terminal_exit_failures);
        let state_bg = std::sync::Arc::clone(&state);
        let stop_deadline = self.stop_deadline;
        let secrets_owned: Vec<String> = self.secrets.to_vec();
        let control_bg = self.request.control.clone();
        let term_id_bg = term_id.clone();
        // Use the per-terminal scratch dir as the owner tag (present in this terminal's Seatbelt
        // `-D SCRATCH=...` argv) so verifying this terminal's exit while the parent ACP agent is
        // still running never mistakes the parent agent for an unrecorded terminal descendant!
        let term_owner = fs::canonicalize(&tool_scratch)
            .unwrap_or_else(|_| tool_scratch.clone())
            .to_string_lossy()
            .into_owned();
        let thread = std::thread::spawn(move || {
            // P0 #2: Require positive PID registration BEFORE releasing the terminal start gate!
            let mut on_spawn = |rec| -> Result<()> {
                terminal_pids_bg.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(rec);
                Ok(())
            };
            let mut on_poll = || {
                per_term_cancel_bg.load(Ordering::SeqCst)
                    || turn_cancel_bg.load(Ordering::SeqCst)
                    || control_bg.cancel_requested()
                    || Instant::now() >= stop_deadline
            };
            let limits = Limits::new(
                stop_deadline.saturating_duration_since(Instant::now()).min(remaining),
                64 * 1024,
                64 * 1024,
            );
            let hooks = Hooks {
                cancel: Some(&per_term_cancel_bg),
                on_spawn: Some(&mut on_spawn),
                on_poll: Some(&mut on_poll),
                stop_deadline: Some(stop_deadline),
                ..Hooks::default()
            };
            let (output, exit_code) = match supervisor::run(cmd, limits, hooks) {
                Ok(out) => {
                    // P0 #2: Verify EVERY terminal child's own termination & descendant exit proof
                    // and propagate any unproven outcome as `Indeterminate` on the turn!
                    let recorded = out.root_pid.as_slice();
                    let coverage = if !out.spawned {
                        DescendantCoverage::NeverSpawned
                    } else if recorded.is_empty() || out.reap_unproven {
                        DescendantCoverage::Unproven
                    } else if cfg!(target_os = "macos") {
                        DescendantCoverage::MacOsSeatbeltTreeVerified {
                            pipes_cleanly_drained: !matches!(
                                out.termination,
                                Termination::Undrained | Termination::ReadError
                            ),
                        }
                    } else {
                        DescendantCoverage::ProcessGroupOnly
                    };
                    let tree_proof = process::prove_descendant_tree_exit(
                        &term_owner,
                        recorded,
                        &[],
                        coverage,
                        true,
                        stop_deadline,
                    );
                    let term_proof =
                        ProcessExitProof::from_supervised_termination(out.termination, tree_proof);
                    if let ProcessExitProof::Indeterminate { reason } = term_proof {
                        terminal_failures_bg
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(format!("{term_id_bg}: {reason}"));
                    }
                    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if !stderr.is_empty() {
                        combined.push_str(&stderr);
                    }
                    (redact(&combined, &secrets_owned), out.exit_code.unwrap_or(-1))
                }
                Err(e) => {
                    terminal_failures_bg
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(format!("{term_id_bg}: terminal supervisor/registration failed: {e}"));
                    (redact(&e.to_string(), &secrets_owned), -1)
                }
            };
            let _ = fs::remove_dir_all(&tool_scratch);
            let (lock, cvar) = &*state_bg;
            let mut st = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            st.done = true;
            st.output = output;
            st.exit_code = exit_code;
            cvar.notify_all();
        });
        self.event("terminal.sanitized_exec", command);
        self.terminals.insert(
            term_id.clone(),
            SanitizedTerminalHandle { cancel: per_term_cancel, state, thread: Some(thread) },
        );
        Ok(term_id)
    }

    /// Nobody is there to ask, so work on files of the attempt is allowed, once at a time, and
    /// everything else is not. The sandbox and the check of the tree hold regardless.
    fn permission(&mut self, params: &Value) -> Value {
        let call = params.get("toolCall").unwrap_or(&Value::Null);
        let id = call.get("toolCallId").and_then(Value::as_str).unwrap_or_default().to_owned();
        self.note_tool(&id, call);
        let (kind, places) = self.tools[&id].clone();
        let inside = |p: &String| {
            let path = Path::new(p);
            (path.is_relative() || path.starts_with(&self.work))
                && !path.components().any(|c| c == Component::ParentDir)
        };
        let allowed = matches!(kind.as_str(), "read" | "edit" | "delete" | "move" | "search" | "think")
            && places.iter().all(inside);
        let wanted = if allowed { "allow_once" } else { "reject_once" };
        let shown = redact(&format!("{kind} {}", places.join(" ")), self.secrets);
        let options = params.get("options").and_then(Value::as_array).into_iter().flatten();
        let option = options
            .filter(|o| o.get("kind").is_some_and(|k| k == wanted))
            .find_map(|o| o.get("optionId").and_then(Value::as_str))
            .filter(|_| self.cancel_sent.is_none());
        self.event(
            if allowed && option.is_some() { "permission.allowed" } else { "permission.refused" },
            &shown,
        );
        match option {
            Some(option) => json!({ "outcome": "selected", "optionId": option }),
            None => json!({ "outcome": "cancelled" }),
        }
    }

    // --------------------------------------------------------- events and text

    /// `text` has been redacted, or is ours.
    fn event(&mut self, event_type: &str, text: &str) {
        let event_type = redact(event_type, self.secrets);
        let preview = redact(&text.replace('\n', " "), self.secrets);
        (self.on_event)(&StreamEvent {
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            event_type: clip(&event_type, 80).to_owned(),
            preview: clip(preview.trim(), 160).to_owned(),
        });
    }

    fn hold(&mut self, kind: &str, piece: &str) {
        if self.held.kind != kind {
            self.flush();
            kind.clone_into(&mut self.held.kind);
        }
        if self.held.dropping {
            return;
        }
        self.held.text.push_str(piece);
        if let Some(end) = safe_cut(&self.held.text, self.secrets) {
            let rest = self.held.text.split_off(end);
            let ready = std::mem::replace(&mut self.held.text, rest);
            self.hand_out(&ready);
        }
        if self.held.text.len() > MAX_HELD {
            self.held.text.clear();
            self.held.dropping = true;
            self.hand_out("[text omitted: too long to be checked for credentials]");
        }
    }

    fn flush(&mut self) {
        let text = std::mem::take(&mut self.held.text);
        self.hand_out(&text);
        self.held = Held::default();
    }

    fn hand_out(&mut self, text: &str) {
        if text.trim().is_empty() {
            return;
        }
        let text = redact(text, self.secrets);
        let kind = self.held.kind.clone();
        self.log.line(&json!({ "type": kind, "text": text }).to_string());
        if kind == "agent_message_chunk" && self.answer.len() < MAX_ANSWER {
            self.answer.push_str(&text);
        }
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            self.event(&kind, line);
        }
    }
}

/// Text of an update that belongs to a longer text.
fn text_piece(update: &Value) -> Option<&str> {
    let kind = update.get("sessionUpdate").and_then(Value::as_str)?;
    let text = update.get("content").filter(|c| c.get("type").is_some_and(|t| t == "text"))?;
    kind.ends_with("_chunk").then(|| text.get("text").and_then(Value::as_str))?
}

/// Such a message is logged as part of the whole text instead.
fn is_text_piece(message: &Value) -> bool {
    message.get("method").is_some_and(|m| m == "session/update")
        && message.pointer("/params/update").and_then(text_piece).is_some()
}

/// End of the last line in `text` after which redaction may start afresh. It may not if the
/// next word would be redacted because of what precedes it, or if a key block is still open.
fn safe_cut(text: &str, secrets: &[String]) -> Option<usize> {
    const NEXT: &str = "Zq7Zq7Zq7Zq7";
    let end = text.rfind('\n')? + 1;
    // A secret with several lines could be cut between them.
    let whole = !secrets.iter().any(|s| s.contains('\n'));
    (whole && redact(&format!("{}{NEXT}", &text[..end]), secrets).ends_with(NEXT)).then_some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_come_from_the_agent_and_unknown_demands_are_refused() {
        let flags = |v: Value| {
            let c = negotiate(&v).unwrap();
            [c.resume, c.cancel, c.steer, c.streaming]
        };
        // The standard: cancelling and streaming are part of every agent.
        assert_eq!(flags(json!({ "protocolVersion": 1 })), [false, true, false, true]);
        let standard = json!({ "sessionCapabilities": { "resume": {} } });
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": standard })),
            [true, true, false, true]
        );
        let without = json!({ "sessionCapabilities": { "resume": null } });
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": without })),
            [false, true, false, true]
        );
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": null, "capabilities": {} })),
            [false; 4]
        );
        // Standard ACP `resume` is STRICTLY derived from `agentCapabilities.sessionCapabilities.resume`
        // and is NEVER overridden by legacy `capabilities.resume` in either direction!
        let own = json!({ "resume": false, "steer": true, "new-thing": 7 });
        assert_eq!(
            flags(json!({ "protocolVersion": 1, "agentCapabilities": standard, "capabilities": own })),
            [true, false, true, false]
        );
        let legacy_resume_only = json!({ "resume": true, "cancel": true, "steer": false, "streaming": true });
        assert_eq!(
            flags(
                json!({ "protocolVersion": 1, "agentCapabilities": without, "capabilities": legacy_resume_only })
            ),
            [false, true, false, true]
        );

        let code = |v: Value| negotiate(&v).unwrap_err().code();
        for bad in [
            json!({}),
            json!({ "protocolVersion": 2 }),
            json!({ "protocolVersion": "1" }),
            json!({ "protocolVersion": 1, "capabilities": { "resume": "yes" } }),
            json!({ "protocolVersion": 1, "capabilities": [] }),
            json!({ "protocolVersion": 1, "requiredCapabilities": "steer" }),
        ] {
            assert_eq!(code(bad.clone()), ErrorCode::AcpProtocol, "{bad}");
        }
        negotiate(&json!({ "protocolVersion": 1, "requiredCapabilities": ["steer", "resume"] })).unwrap();
        assert_eq!(
            code(json!({ "protocolVersion": 1, "requiredCapabilities": ["teleport"] })),
            ErrorCode::CapabilityUnsupported
        );
    }

    #[test]
    fn text_is_cut_only_where_redaction_can_start_afresh() {
        let cut = |t: &str| safe_cut(t, &[]);
        assert_eq!(cut("no line end"), None);
        assert_eq!(cut("one\ntwo\nthr"), Some(8));
        assert_eq!(cut("Authorization: Bearer\n"), None);
        assert_eq!(cut("password:\n"), None);
        assert_eq!(cut("-----BEGIN PRIVATE KEY-----\nMII\n"), None);
        assert_eq!(cut("-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n"), Some(58));
        assert_eq!(safe_cut("one\n", &["two\nlines-secret".into()]), None);
    }

    #[test]
    fn a_broken_setting_is_reported_instead_of_ignored() {
        let existing_bin = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let vars = |list: &[(&str, &str)]| {
            let owned: Vec<(String, String)> =
                list.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect();
            move |name: &str| owned.iter().find(|(n, _)| n == name).map(|(_, v)| OsString::from(v))
        };
        let mut c = AcpConfig::from_vars(vars(&[
            ("WOVRA_ACP_BIN", existing_bin.as_str()),
            ("WOVRA_ACP_ARGS", r#"["--stdio","a b"]"#),
            ("WOVRA_ACP_ENV", "AGENT_KEY, MISSING"),
            ("AGENT_KEY", "KEY-VALUE"),
            ("WOVRA_ACP_NETWORK", "1"),
        ]));
        assert_eq!((c.args.len(), c.network, c.env.len()), (2, true, 1));
        assert!(!format!("{c:?}").contains("KEY-VALUE"));
        // Default require_verified_pins == true MUST refuse launching an unpinned adapter binary!
        let adapter = AcpAdapter::new(c.clone());
        assert!(adapter.usable_binary().is_ok());
        assert_eq!(
            adapter.verify_launch_pins(Path::new(&existing_bin)).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
        c.require_verified_pins = false;
        assert!(AcpAdapter::new(c).verify_launch_pins(Path::new(&existing_bin)).is_ok());
        let c = AcpConfig::from_vars(vars(&[
            ("WOVRA_ACP_BIN", existing_bin.as_str()),
            ("WOVRA_ACP_ARGS", "--stdio"),
        ]));
        assert_eq!(AcpAdapter::new(c).info().error_code.as_deref(), Some("ERR_ACP_UNAVAILABLE"));
        assert!(!AcpAdapter::new(AcpConfig::default()).info().available);
    }

    #[test]
    fn lody_meta_negotiation_uses_exact_steering_key_and_independent_resume() {
        let client_lody = LodyCapabilities::wovra_client_default();
        let meta = client_lody.to_client_meta_json();
        let meta_obj = meta.as_object().unwrap();
        // Client declares ONLY fields it actually supports.
        assert_eq!(meta_obj.get("version").and_then(Value::as_str), Some("0.4.0"));
        assert_eq!(meta_obj.get("transport").and_then(Value::as_str), Some("stdio"));
        assert_eq!(meta_obj.get("steering").and_then(Value::as_bool), Some(true));
        assert_eq!(meta_obj.get("usage").and_then(Value::as_bool), Some(true));
        for unsupported in ["upstreamTurn", "configPolicy", "subagentEvents", "forkAtTurn"] {
            assert!(!meta_obj.contains_key(unsupported), "client must not declare unsupported {unsupported}");
        }

        // Exact `_meta.lody.steering` enables Lody steering; `resume` is judged independently via
        // `agentCapabilities.sessionCapabilities.resume`.
        let answer = json!({
            "protocolVersion": 1,
            "agentCapabilities": {
                "sessionCapabilities": { "resume": {} },
                "_meta": {
                    "lody": {
                        "version": "0.4.0",
                        "transport": "stdio",
                        "steering": true,
                        "upstreamTurn": true,
                        "configPolicy": true,
                        "usage": true,
                        "subagentEvents": true,
                        "forkAtTurn": true
                    }
                }
            }
        });
        let negotiated = negotiate_with_lody(&answer, &client_lody).unwrap();
        assert!(negotiated.engine.resume);
        assert!(negotiated.engine.steer);
        assert!(negotiated.uses_lody_steer);
        assert_eq!(negotiated.lody.version.as_deref(), Some("0.4.0"));
        assert_eq!(negotiated.lody.transport.as_deref(), Some("stdio"));
        assert!(negotiated.lody.steering);
        assert!(negotiated.lody.usage);
        // Item-by-item intersection: fields unsupported by client remain false!
        assert!(!negotiated.lody.upstream_turn);
        assert!(!negotiated.lody.config_policy);
        assert!(!negotiated.lody.subagent_events);
        assert!(!negotiated.lody.fork_at_turn);

        // Wrong key `_meta.lody.steer` MUST NOT enable Lody steering; standard resume independent.
        let wrong_key = json!({
            "protocolVersion": 1,
            "agentCapabilities": {
                "sessionCapabilities": { "resume": null },
                "_meta": { "lody": { "version": "0.4.0", "transport": "stdio", "steer": true, "usage": true } }
            }
        });
        let neg2 = negotiate_with_lody(&wrong_key, &client_lody).unwrap();
        assert!(!neg2.engine.resume);
        assert!(!neg2.engine.steer);
        assert!(!neg2.lody.steering);
        assert!(!neg2.uses_lody_steer);
        assert!(neg2.lody.usage);

        // Incompatible major version (e.g. "999.0") or mismatched transport MUST disable ALL Lody extensions!
        let bad_ver = json!({
            "protocolVersion": 1,
            "agentCapabilities": {
                "sessionCapabilities": { "resume": {} },
                "_meta": { "lody": { "version": "999.0.0", "transport": "stdio", "steering": true, "usage": true } }
            }
        });
        let neg_bad_ver = negotiate_with_lody(&bad_ver, &client_lody).unwrap();
        assert!(neg_bad_ver.engine.resume, "standard ACP resume stays independent");
        assert!(!neg_bad_ver.engine.steer);
        assert!(!neg_bad_ver.lody.steering);
        assert!(!neg_bad_ver.lody.usage);
        assert!(!neg_bad_ver.uses_lody_steer);
        assert_eq!(neg_bad_ver.lody, LodyCapabilities::default());

        let bad_transport = json!({
            "protocolVersion": 1,
            "agentCapabilities": {
                "_meta": { "lody": { "version": "0.4.0", "transport": "websocket", "steering": true, "usage": true } }
            }
        });
        let neg_bad_tr = negotiate_with_lody(&bad_transport, &client_lody).unwrap();
        assert!(!neg_bad_tr.engine.steer);
        assert!(!neg_bad_tr.lody.steering);
        assert!(!neg_bad_tr.uses_lody_steer);
        assert_eq!(neg_bad_tr.lody, LodyCapabilities::default());

        // Malformed `_meta.lody` is rejected with AcpProtocol.
        let bad = json!({
            "protocolVersion": 1,
            "agentCapabilities": { "_meta": { "lody": { "steering": "yes" } } }
        });
        assert_eq!(negotiate_with_lody(&bad, &client_lody).unwrap_err().code(), ErrorCode::AcpProtocol);
    }

    #[test]
    fn steer_tracker_enforces_exact_pair_match_minus32600_and_never_auto_retries() {
        let mut tracker = SteerTracker::new();
        tracker
            .register_inflight(
                10,
                SteerRequest {
                    session_id: "sess-1".into(),
                    steer_id: "st-1".into(),
                    logical_input_id: "in-1".into(),
                    text: "focus on tests".into(),
                },
            )
            .unwrap();
        // Mismatched sessionId or steerId MUST NOT promote to Applied.
        assert!(tracker.on_steer_applied("sess-other", "st-1").is_none());
        assert!(tracker.on_steer_applied("sess-1", "st-other").is_none());
        assert_eq!(tracker.inflight_count(), 1);
        // Exact `(sessionId, steerId)` match settles as Applied.
        assert_eq!(
            tracker.on_steer_applied("sess-1", "st-1"),
            Some(SteerOutcome::Applied {
                session_id: "sess-1".into(),
                steer_id: "st-1".into(),
                logical_input_id: "in-1".into(),
            })
        );
        assert_eq!(tracker.inflight_count(), 0);

        // Explicit JSON-RPC -32600 settles as RejectedNotExecuted.
        tracker
            .register_inflight(
                11,
                SteerRequest {
                    session_id: "sess-1".into(),
                    steer_id: "st-2".into(),
                    logical_input_id: "in-2".into(),
                    text: "second".into(),
                },
            )
            .unwrap();
        let rejected = tracker.on_rpc_error(11, JSON_RPC_INVALID_REQUEST, "invalid request").unwrap();
        assert!(matches!(rejected, SteerOutcome::RejectedNotExecuted { code: -32600, .. }));
        assert!(rejected.is_proven_unconsumed());
        assert!(!rejected.may_auto_retry());

        // Non--32600 error, failed status, and disconnect/timeout ALL settle as Uncertain (never auto-retried).
        tracker
            .register_inflight(
                12,
                SteerRequest {
                    session_id: "sess-1".into(),
                    steer_id: "st-3".into(),
                    logical_input_id: "in-3".into(),
                    text: "third".into(),
                },
            )
            .unwrap();
        let err_uncertain = tracker.on_rpc_error(12, -32603, "internal error").unwrap();
        assert!(matches!(err_uncertain, SteerOutcome::Uncertain { .. }));
        assert!(!err_uncertain.is_proven_unconsumed());
        assert!(!err_uncertain.may_auto_retry());

        tracker
            .register_inflight(
                13,
                SteerRequest {
                    session_id: "sess-1".into(),
                    steer_id: "st-4".into(),
                    logical_input_id: "in-4".into(),
                    text: "fourth".into(),
                },
            )
            .unwrap();
        let failed_uncertain = tracker.on_rpc_result(13, &json!({ "status": "failed" })).unwrap();
        assert!(matches!(failed_uncertain, SteerOutcome::Uncertain { .. }));
        assert!(!failed_uncertain.may_auto_retry());

        tracker
            .register_inflight(
                14,
                SteerRequest {
                    session_id: "sess-1".into(),
                    steer_id: "st-5".into(),
                    logical_input_id: "in-5".into(),
                    text: "fifth".into(),
                },
            )
            .unwrap();
        let disconnected = tracker.settle_remaining_uncertain("disconnect");
        assert_eq!(disconnected.len(), 1);
        assert!(matches!(&disconnected[0], SteerOutcome::Uncertain { steer_id, .. } if steer_id == "st-5"));
        assert!(!disconnected[0].may_auto_retry());
    }

    #[test]
    fn adapter_artifact_pin_enforces_ed25519_signature_platform_and_sha256() {
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair},
        };

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("adapter-bin");
        let cli_bin = dir.path().join("codex-cli");
        let sdk_file = dir.path().join("acp-sdk.js");
        fs::write(&bin, b"locked-adapter-payload-v1").unwrap();
        fs::write(&cli_bin, b"locked-cli-binary-v1").unwrap();
        fs::write(&sdk_file, b"locked-sdk-bundle-v1").unwrap();
        let hex_sha =
            |bytes: &[u8]| -> String { Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect() };
        let sha_hex = hex_sha(b"locked-adapter-payload-v1");
        let cli_sha = hex_sha(b"locked-cli-binary-v1");
        let sdk_sha = hex_sha(b"locked-sdk-bundle-v1");

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let trusted_pub: [u8; 32] = key_pair.public_key().as_ref().try_into().unwrap();
        let other_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let other_key_pair = Ed25519KeyPair::from_pkcs8(other_pkcs8.as_ref()).unwrap();
        let untrusted_pub: [u8; 32] = other_key_pair.public_key().as_ref().try_into().unwrap();

        let host_platform = current_artifact_platform();
        let mut valid_pin = AdapterArtifactPin {
            adapter_name: "acp-extension-codex".into(),
            version: "1.12.0".into(),
            platform: host_platform.clone(),
            binary_sha256: sha_hex,
            cli_artifact: Some(BinaryArtifactSpec {
                name: "codex".into(),
                version: "0.1.0".into(),
                sha256: cli_sha,
            }),
            sdk_artifact: Some(BinaryArtifactSpec {
                name: "acp-extension-core".into(),
                version: "0.4.0".into(),
                sha256: sdk_sha,
            }),
            ed25519_signature_hex: String::new(),
        };
        let sig = key_pair.sign(&valid_pin.canonical_signing_bytes());
        valid_pin.ed25519_signature_hex = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        let pinned = PinnedAdapterArtifact {
            pin: valid_pin.clone(),
            trusted_ed25519_pubkey: trusted_pub,
            resolved_cli_binary: Some(cli_bin.clone()),
            resolved_sdk_artifact: Some(sdk_file.clone()),
        };
        verify_pinned_adapter_artifact(&bin, &pinned, &host_platform).unwrap();

        // Missing resolved CLI binary when pin specifies one MUST fail!
        let missing_cli = PinnedAdapterArtifact { resolved_cli_binary: None, ..pinned.clone() };
        assert_eq!(
            verify_pinned_adapter_artifact(&bin, &missing_cli, &host_platform).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // Tampered resolved CLI binary on disk MUST fail SHA-256 verification!
        fs::write(&cli_bin, b"tampered-cli").unwrap();
        assert_eq!(
            verify_pinned_adapter_artifact(&bin, &pinned, &host_platform).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
        fs::write(&cli_bin, b"locked-cli-binary-v1").unwrap();

        // Tampered resolved SDK artifact on disk MUST fail SHA-256 verification!
        fs::write(&sdk_file, b"tampered-sdk").unwrap();
        assert_eq!(
            verify_pinned_adapter_artifact(&bin, &pinned, &host_platform).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
        fs::write(&sdk_file, b"locked-sdk-bundle-v1").unwrap();

        // Wrong trusted public key MUST fail Ed25519 verification!
        assert_eq!(
            verify_adapter_artifact_pin(&bin, &valid_pin, &untrusted_pub, &host_platform).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // Tampered CLI version metadata MUST fail Ed25519 verification!
        let mut tampered_cli = valid_pin.clone();
        tampered_cli.cli_artifact.as_mut().unwrap().version = "9.9.9".into();
        assert_eq!(
            verify_adapter_artifact_pin(&bin, &tampered_cli, &trusted_pub, &host_platform)
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );

        // Wrong running platform MUST fail!
        assert_eq!(
            verify_adapter_artifact_pin(&bin, &valid_pin, &trusted_pub, "wrong-os-arch").unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // Forged/zeroed signature MUST fail!
        let forged = AdapterArtifactPin { ed25519_signature_hex: "00".repeat(64), ..valid_pin.clone() };
        assert_eq!(
            verify_adapter_artifact_pin(&bin, &forged, &trusted_pub, &host_platform).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // Tampering with the binary on disk after signing MUST fail SHA-256 verification!
        fs::write(&bin, b"tampered-payload").unwrap();
        assert_eq!(
            verify_adapter_artifact_pin(&bin, &valid_pin, &trusted_pub, &host_platform).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
    }

    #[test]
    fn m5_forbids_approval_parked_and_bounds_cancel_grace_within_stop_deadline() {
        let policy = TurnParkPolicy::M5CheckpointOrTerminateOnly;
        assert_eq!(
            policy.validate_action(TurnParkAction::ApprovalParked).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
        policy.validate_action(TurnParkAction::CheckpointRelease).unwrap();
        policy.validate_action(TurnParkAction::TerminateAndPersistIntent).unwrap();

        let now = Instant::now();
        assert_eq!(bounded_cancel_grace(now, now + Duration::from_secs(10)), Duration::from_secs(2));
        assert_eq!(bounded_cancel_grace(now, now + Duration::from_millis(350)), Duration::from_millis(350));
        assert_eq!(bounded_cancel_grace(now, now), Duration::ZERO);

        // A turn that runs out of time leaves the agent its whole grace, and ends in time.
        // What counts is the time it had, however long the timeout was that began before it.
        for (window, grace, reserve) in [
            (100, 10, 50),
            (600, 60, 300),
            (1_000, 100, 310),
            (4_000, 400, 310),
            (20_000, 2_000, 310),
            (3_600_000, 2_000, 310),
        ] {
            let window = Duration::from_millis(window);
            let stop_deadline = now + window;
            let asked = stop_deadline - cancel_lead(window);
            assert!(asked - now >= window * 2 / 5, "not at once: {window:?}");
            let cap = stop_deadline - kill_reserve(window);
            assert_eq!(bounded_cancel_grace(asked, cap), Duration::from_millis(grace), "{window:?}");
            assert_eq!(stop_deadline - cap, Duration::from_millis(reserve));
        }
    }
}
