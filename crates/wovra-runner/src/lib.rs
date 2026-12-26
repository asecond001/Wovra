//! Standalone outbound Wovra Runner (`wovra-runner`):
//! - Connects outbound over mandatory mTLS 1.3 (0-RTT disabled) to Home `/v1/runner` with
//!   exponential-backoff auto-reconnect and unacked chunk/report retransmission.
//! - Persists attempt claims in local SQLite (`RunnerDb`) before launching execution.
//! - Enforces honest platform isolation probing and conservative stop-line termination proof.
//! - Supports isolated Git incremental bundle handoff, restricted snapshots, sandboxed
//!   independent verification, resumable 1 MiB chunked uploads, and safe CAS branch publish.

pub mod agent;
pub mod handoff;
pub mod isolation;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("unverified platform cannot run arbitrary CLI: {0}")]
    UnverifiedPlatform(String),
    #[error("insufficient isolation level: {0}")]
    InsufficientIsolation(String),
    #[error("git handoff failed: {0}")]
    Git(String),
    #[error("restricted snapshot error: {0}")]
    Snapshot(String),
    #[error("CAS merge conflict: {0}")]
    CasConflict(String),
    #[error("network error: {0}")]
    Net(#[from] wovra_net::NetError),
    #[error("storage error: {0}")]
    Store(#[from] wovra_store::StoreError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid state: {0}")]
    Invalid(String),
    #[error("execution cancelled or stop-line expired: {0}")]
    Cancelled(String),
}

pub type Result<T> = std::result::Result<T, RunnerError>;

pub use agent::{
    BoxFuture, RunnerAgent, RunnerConfig, RunnerHandle, TaskExecutionContext, TaskExecutionOutput,
    TaskExecutor, TaskVerificationContext, TaskVerificationOutput, TaskVerifier,
};
pub use handoff::{
    ArtifactManifest, BundleVerificationResult, ExtractedRestrictedSnapshot, GitHandoffSession,
    HandoffKind, RestrictedSnapshotBundle, create_git_bundle_from_worktree,
    create_git_bundle_from_worktree_scoped, create_git_bundle_from_worktree_scoped_async,
    create_restricted_snapshot, create_restricted_snapshot_from_git_commit,
    create_restricted_snapshot_with_baseline, download_artifact_bytes,
    download_artifact_with_retry, extract_restricted_snapshot, extract_restricted_snapshot_full,
    is_immutable_git_oid, safe_cas_publish_bundle, safe_cas_publish_restricted_snapshot, upload_artifact_bytes,
    upload_artifact_with_resume_retry, verify_git_bundle_in_isolated_repo,
    verify_git_bundle_in_isolated_repo_async, verify_git_bundle_in_isolated_repo_checked,
    verify_restricted_snapshot_in_isolated_dir, verify_restricted_snapshot_in_isolated_dir_async,
    verify_restricted_snapshot_in_isolated_dir_checked,
};
pub use isolation::{
    PlatformIsolation, probe_platform_isolation, run_sandboxed_command,
    run_sandboxed_command_async,
};
