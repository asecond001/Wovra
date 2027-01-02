//! Wovra M1 single-machine workbench engine.
//!
//! One [`M1Engine`] serves one workspace of one account on one device. It holds buddies,
//! three-domain memory, the durable task graph with its crash recovery, and the single
//! integrator. Everything a worker or a test command does happens in directories named by the
//! server, with explicit read and write lists and no access to the user's files.

// The fixtures shared with the integration tests name this crate from outside.
#[cfg(test)]
extern crate self as wovra_m1;

pub mod acp;
pub mod adapter;
pub mod antigravity;
mod binding;
pub mod buddy;
pub mod claude;
pub mod codex;
pub mod config;
mod demo;
pub mod dirfd;
mod engine;
pub mod error;
mod fault;
pub mod git_iso;
pub mod graph;
mod integrate;
pub mod isolation;
pub mod memory;
mod objects;
pub mod process;
#[cfg(all(test, unix))]
mod race_tests;
pub mod sandbox;
mod scheduler;
pub mod session;
mod store;
pub mod supervisor;
pub mod terminal;
pub mod util;
pub mod views;
pub mod workdir;

pub use acp::{
    AcpAdapter, AcpConfig, AdapterArtifactPin, BinaryArtifactSpec, JSON_RPC_INVALID_REQUEST,
    LODY_CAPABILITY_STEERING, LODY_SPEC_REF, LODY_STEER_METHOD, LodyCapabilities, MAX_CANCEL_GRACE,
    NegotiatedCapabilities, PinnedAdapterArtifact, SteerOutcome, SteerRequest, SteerTracker, TurnParkAction,
    TurnParkPolicy, VerifiedPinnedArtifacts, bounded_cancel_grace, current_artifact_platform,
    negotiate_with_lody, verify_adapter_artifact_pin, verify_pinned_adapter_artifact,
};
pub use adapter::{
    ATTACHMENTS_DIR_NAME, AdapterInfo, AdapterSet, AdapterSettings, AgentAdapter, AgentEngineKind,
    AgentStreamEvent, AgentTurnRequest, AgentTurnResult, AttachmentRef, AttemptChannelToken, AttemptIdentity,
    AuthoritativeResumeLaunchState, BrokerEndpoint, BudgetCertainty, ClaudeUsageScope, CutoffGuard,
    EgressLaunchConfig, EgressLaunchRequest, EgressProfile, EgressProvider, EngineCapabilities,
    MonotonicClock, NormalizedUsageRecord, NormalizedUsageSummary, PersistedSessionRecord,
    PersistedSessionRegistry, ProxyCutoffHook, ResumeAuthRecheck, ResumeBoundaryKey, ResumeDecision,
    SanitizedToolEnv, SessionResumeGate, StrictBrokerHandle, StrippedAccessToken, SubscriptionAuthGate,
    SubscriptionProxyHandle, SystemMonotonicClock, TurnControl, UpstreamUsageSource, UsageAccumulator,
    UsageReportMode, VerifiedSubscriptionGrant, append_attachments_manifest, can_access_private_memory,
    discover_all_adapters, ensure_unattended_hard_budget_allowed, format_attachments_manifest,
    normalize_upstream_usage,
};
pub use antigravity::{AntigravityAdapter, AntigravityConfig, PreparedAntigravityEnv};
pub use buddy::{Buddy, Persona};
pub use claude::{ClaudeAdapter, ClaudeConfig, PreparedClaudeEnv};
pub use codex::{
    AdapterCapabilities, CodexAdapter, CodexConfig, CodexLaunchSpec, EngineSpec, FileEdit, StreamEvent,
};
pub use config::{LayoutConfig, PluginManifest, ThemeConfig, ThemeLoadResult};
pub use demo::DemoMode;
pub use engine::{ActiveUpdateBlocker, EngineConfig, M1Engine, NewTask, PluginView, RunLimits, StageHook};
pub use error::{ErrorCode, M1Error, Result};
pub use git_iso::{IntegrationOutcome, RepoIdentity};
pub use graph::{
    ApprovalBinding, GraphOwner, GraphStatus, IntegrationRecord, NodeStatus, TaskGraph, TaskGraphPlan,
    TaskNode, TaskNodeSpec,
};
pub use isolation::CommandOutput;
pub use memory::{
    AuditEvent, MemoryDeletion, MemoryEntry, MemoryProposal, MemoryScope, MemorySource, NewProposal,
    ProposalStatus,
};
pub use process::{
    DescendantCoverage, ProcessExitProof, RecordedProcess, prove_descendant_tree_exit,
    terminate_and_prove_exit,
};
pub use sandbox::WorkspaceGuard;
pub use scheduler::StartReceipt;
pub use session::{AuthenticatedSession, Right, UserSession, WorkerSession};
pub use util::{lock_exclusive, now_wall_ms};
