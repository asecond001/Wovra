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
mod process;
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

pub use acp::{AcpAdapter, AcpConfig};
pub use adapter::{
    AdapterInfo, AdapterSet, AdapterSettings, AgentAdapter, AgentEngineKind, AgentStreamEvent,
    AgentTurnRequest, AgentTurnResult, EngineCapabilities, TurnControl, discover_all_adapters,
};
pub use buddy::{Buddy, Persona};
pub use claude::{ClaudeAdapter, ClaudeConfig};
pub use codex::{AdapterCapabilities, CodexAdapter, CodexConfig, EngineSpec, FileEdit, StreamEvent};
pub use config::{LayoutConfig, PluginManifest, ThemeConfig, ThemeLoadResult};
pub use demo::DemoMode;
pub use engine::{ActiveUpdateBlocker, EngineConfig, M1Engine, NewTask, PluginView, RunLimits, StageHook};
pub use error::{ErrorCode, M1Error, Result};
pub use git_iso::{IntegrationOutcome, RepoIdentity};
pub use graph::{
    ApprovalBinding, GraphStatus, IntegrationRecord, NodeStatus, TaskGraph, TaskGraphPlan, TaskNode,
    TaskNodeSpec,
};
pub use isolation::CommandOutput;
pub use memory::{
    AuditEvent, MemoryDeletion, MemoryEntry, MemoryProposal, MemoryScope, MemorySource, NewProposal,
    ProposalStatus,
};
pub use sandbox::WorkspaceGuard;
pub use scheduler::StartReceipt;
pub use session::{AuthenticatedSession, Right, UserSession, WorkerSession};
pub use util::{lock_exclusive, now_wall_ms};
