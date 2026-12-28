//! Rows of the unified core (ADR-002 §1): graphs, jobs, budgets, effects and publishing.
//!
//! They travel in [`Decision::unified`](super::Decision), next to the rows older hosts already
//! store. A host that stores both, in one transaction, says so by setting
//! [`HomeState::unified_enabled`]; until then every command that would create such a row is
//! refused, so nothing can exist only in memory.

use super::{
    budget::{BudgetLedger, BudgetRow},
    proto_enum,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wovra_protocol::{
    Digest32,
    v1::{
        self, ApprovalState, EffectState, GraphStatusProto as GraphStatus, ProcessEvidence, ResultKind,
        TaskKind, VerificationTrust,
    },
};

/// One physical machine behind a device certificate. Issued by Home, never self-reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBinding {
    pub device: String,
    pub host_id: String,
    pub binding_gen: u64,
    pub is_mac: bool,
    pub can_verify: bool,
    /// Whether this host has full repository history access (required for BuildCandidate /
    /// IntegrateGraph and any verification template marked `requires_history_access`).
    #[serde(default)]
    pub history_access: bool,
}

/// Authoritative workspace verification template. Plans and tasks must reference a registered
/// template — raw unverified shell strings are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyTemplate {
    pub id: String,
    pub command: String,
    #[serde(default)]
    pub required_needs: BTreeSet<String>,
    #[serde(default)]
    pub requires_history_access: bool,
    #[serde(default)]
    pub mac_only: bool,
}

/// Durable hard bounds per top-level Buddy command (ADR-002 §1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeadBounds {
    pub max_replans: u32,
    pub max_clarifications: u32,
    pub max_subagents: u32,
    pub max_tool_calls: u32,
    pub max_duration_ms: u64,
    pub max_auto_retries: u32,
}

impl Default for LeadBounds {
    fn default() -> Self {
        Self {
            max_replans: 3,
            max_clarifications: 3,
            max_subagents: 8,
            max_tool_calls: 64,
            max_duration_ms: 30 * 60_000,
            max_auto_retries: 1,
        }
    }
}

/// One layer of the policy intersection. `None` adds no restriction of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLayer {
    pub write_roots: Option<BTreeSet<String>>,
    pub read_roots: Option<BTreeSet<String>>,
    pub needs: Option<BTreeSet<String>>,
    pub models: Option<BTreeSet<String>>,
    pub max_budget_units: Option<u64>,
}

/// Trusted policy. It comes from Home's own configuration, never from a plan or a repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorePolicy {
    pub workspace: PolicyLayer,
    pub persona: PolicyLayer,
    /// A device or engine that is not listed gets no graph work.
    pub devices: BTreeMap<String, PolicyLayer>,
    pub engines: BTreeMap<String, PolicyLayer>,
    pub max_depth: Option<u32>,
    pub max_concurrency: Option<u32>,
    /// Plans above this wait for a person.
    pub auto_approve_units: u64,
    pub restricted_paths: BTreeSet<String>,
    pub require_plan_approval: bool,
    /// U4. Only ever used while exactly one capable Mac is online.
    pub allow_single_host_self_verify: bool,
    /// Trusted verify commands that need a toolchain only a Mac has.
    pub mac_only_verify: BTreeSet<String>,
    /// Authoritative workspace verification templates (keyed by template id).
    #[serde(default)]
    pub verify_templates: BTreeMap<String, VerifyTemplate>,
    /// Units reserved from the frozen parent budget for each internal verification/build/integration job.
    /// Zero records an explicit checked zero-cost accounting row under the parent budget.
    #[serde(default)]
    pub verify_job_budget_units: u64,
    /// Durable per-command bounds for lead turns, replans, clarifications, subagents and tools.
    #[serde(default)]
    pub lead_bounds: LeadBounds,
    pub pricing_version: String,
}

/// What every graph and task publishes to. Clients can neither choose nor override it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRoot {
    pub repo_id: String,
    pub publisher_device: String,
    pub base: String,
    pub target_branch: String,
    pub expected_target_sha: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeRef {
    pub graph_id: String,
    pub graph_version: u64,
    pub node_id: String,
    pub execution_generation: u64,
}

/// The validated manifest and expected result commit of one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestBinding {
    pub manifest: String,
    pub expected_result_commit: String,
}

/// The unified core's part of a task. The task itself keeps the execution state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskExt {
    pub task: String,
    #[serde(with = "proto_enum")]
    pub kind: TaskKind,
    #[serde(with = "proto_enum")]
    pub result: ResultKind,
    pub repo_id: String,
    /// Effective, normalised. Empty only for read-only work.
    pub write_paths: Vec<String>,
    pub read_paths: Vec<String>,
    pub verify_cmd: String,
    /// Authoritative resolved verification template id.
    #[serde(default)]
    pub verify_template_id: String,
    #[serde(default)]
    pub requires_history_access: bool,
    #[serde(default)]
    pub mac_only_verify: bool,
    pub engine: String,
    pub model: String,
    pub policy_digest: Digest32,
    pub node: Option<NodeRef>,
    /// Set for work outside any graph, and then the only way to publish it.
    pub publish_key: Option<String>,
    /// Publish root frozen at admission for standalone tasks (never re-read from mutable repo config).
    #[serde(default)]
    pub frozen_root: Option<RepoRoot>,
    /// Attempt ID bound to `bound_manifest` & `expected_result_commit` (R4 P0 #6).
    #[serde(default)]
    pub bound_attempt: String,
    /// Validated artifact manifest bound to `expected_result_commit` (R3/R4 P0 #6).
    #[serde(default)]
    pub bound_manifest: String,
    /// Expected result commit frozen from the task's validated artifact manifest (R3/R4 P0 #6).
    #[serde(default)]
    pub expected_result_commit: String,
    /// Immutable bindings by attempt, including attempts that no longer produce the active result.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attempt_manifest_bindings: BTreeMap<String, ManifestBinding>,
    pub parent_budget: String,
    pub budget_units: u64,
    /// Lead work only: the turn its outcome must name.
    pub turn_id: Option<String>,
}

impl TaskExt {
    pub(super) fn attempt_manifest_binding(&self, attempt: &str) -> Option<(&str, &str)> {
        if let Some(binding) = self.attempt_manifest_bindings.get(attempt) {
            return Some((&binding.manifest, &binding.expected_result_commit));
        }
        // Older records stored only the active binding.
        (self.attempt_manifest_bindings.is_empty()
            && !attempt.is_empty()
            && self.bound_attempt == attempt
            && !self.bound_manifest.is_empty()
            && !self.expected_result_commit.is_empty())
        .then_some((&self.bound_manifest, &self.expected_result_commit))
    }

    pub(super) fn bound_manifest_matches(&self, attempt: &str, manifest: &str, commit: &str) -> bool {
        self.bound_attempt == attempt
            && self.bound_manifest == manifest
            && self.expected_result_commit == commit
            && !manifest.is_empty()
            && !commit.is_empty()
            && self.attempt_manifest_binding(attempt) == Some((manifest, commit))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanApproval {
    pub id: String,
    pub plan_digest: Digest32,
    pub graph_version: u64,
    pub policy_generation: u64,
    pub expires_at_ms: u64,
    #[serde(with = "proto_enum")]
    pub state: ApprovalState,
    pub decided_by: Option<String>,
}

/// Why a graph does not proceed on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GraphWait {
    /// No physical host could check the work without having taken part in it.
    NoIndependentVerifierAvailable,
    PlanApproval,
    PlanApprovalExpired,
    NodeFailed,
    IntegrationFailed,
    StopProof,
    PublishUnknown,
}

impl GraphWait {
    pub fn text(self) -> &'static str {
        match self {
            GraphWait::NoIndependentVerifierAvailable => "no independent verifier is available",
            GraphWait::PlanApproval => "the plan needs approval",
            GraphWait::PlanApprovalExpired => "the plan approval expired",
            GraphWait::NodeFailed => "a node failed",
            GraphWait::IntegrationFailed => "the combined result did not pass",
            GraphWait::StopProof => "waiting for proof that all work stopped",
            GraphWait::PublishUnknown => "an earlier publication is unresolved",
        }
    }
}

/// The exact commit a build produced and an integration tested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub integration_gen: u64,
    /// Authoritative candidate kind (e.g. `"graph_integration"` or `"standalone_task"`).
    #[serde(default)]
    pub candidate_kind: String,
    pub candidate_sha: String,
    pub bundle_sha256: Digest32,
    pub diff_object_sha256: Digest32,
    pub diff_complete: bool,
    pub test_digest: Digest32,
    /// Verified test/verification log object digest bound into publish approval.
    #[serde(default)]
    pub test_log_object_sha256: Digest32,
    /// Distinct target publish ref (e.g. `refs/heads/wovra/<id>`), never equal to `refs/heads/<target_branch>`.
    #[serde(default)]
    pub publish_ref: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    pub id: String,
    pub session: String,
    pub creator: String,
    pub parent_budget: String,
    /// This graph's part of the parent budget, and whether it opened the parent itself.
    pub budget_units: u64,
    pub owns_budget: bool,
    pub version: u64,
    pub rev: u64,
    #[serde(with = "proto_enum")]
    pub status: GraphStatus,
    pub wait: Option<GraphWait>,
    pub reason: String,
    pub plan: v1::GraphPlan,
    pub plan_digest: Digest32,
    pub approval: Option<PlanApproval>,
    pub root: RepoRoot,
    /// Kept free of node work so that somebody independent is left to check the result.
    pub reserved_verifier_host: Option<String>,
    #[serde(with = "proto_enum")]
    pub trust: VerificationTrust,
    pub integration_gen: u64,
    pub candidate: Option<Candidate>,
}

impl Graph {
    pub fn finished(&self) -> bool {
        matches!(self.status, GraphStatus::Cancelled | GraphStatus::Failed | GraphStatus::Published)
    }
}

/// What made a node count as done. Frozen, and carried along when the node is reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAcceptance {
    pub task: String,
    pub manifest: String,
    /// Expected/verified result commit frozen from the validated artifact manifest (R3 P0 #6).
    #[serde(default)]
    pub result_commit: String,
    pub executor_host: String,
    /// Complete set of frozen execution `host_id`s across all attempts of this node and its upstream deps.
    #[serde(default)]
    pub executor_hosts: BTreeSet<String>,
    #[serde(with = "proto_enum")]
    pub trust: VerificationTrust,
}

/// Orchestration data only: whether the node runs is known to its task alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub key: NodeRef,
    pub rev: u64,
    /// The task of this execution generation, once the node was admitted to run.
    pub task: Option<String>,
    pub depth: u32,
    pub write_paths: Vec<String>,
    pub read_paths: Vec<String>,
    pub spec_digest: Digest32,
    /// Known once everything upstream was accepted.
    pub closure_digest: Option<Digest32>,
    pub policy_digest: Digest32,
    pub trust_policy_digest: Digest32,
    pub reused_from_task: Option<String>,
    pub accepted: Option<NodeAcceptance>,
    /// Its inputs are there, but other work holds one of its paths. It holds none itself.
    #[serde(default)]
    pub waiting_path: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobKind {
    NodeVerify,
    ComposeBaseline,
    BuildCandidate,
    IntegrateGraph,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobState {
    /// Waits for a verifier and occupies nothing.
    Queued,
    Assigned,
    Claimed,
    /// Sealed. Whether the instance still runs is unknown, so its slot stays taken.
    StopPending,
    /// Ended without a result that counts.
    Released,
    /// Ended with a receipt, passed or not.
    Settled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobResult {
    pub passed: bool,
    /// Exit status of the verification/build command (must be 0 for `passed == true`).
    #[serde(default)]
    pub exit_code: i32,
    pub result_digest: Digest32,
    /// Content-addressed verification/test log object SHA-256 (must be non-zero when `passed == true`).
    #[serde(default)]
    pub log_object_sha256: Digest32,
    /// Verified or produced commit SHA (required for NodeVerify, ComposeBaseline, IntegrateGraph).
    #[serde(default)]
    pub result_commit: String,
    /// Composed baseline tree/bundle digest (required for ComposeBaseline).
    #[serde(default)]
    pub composed_bundle_sha256: Digest32,
    /// Required from a build that passed.
    pub candidate: Option<Candidate>,
    /// Units consumed by this job against its parent budget allowance.
    #[serde(default)]
    pub cost_units: u64,
}

/// One issue of a job to one machine. A repeat is a new row with a new `assignment_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationJob {
    pub assignment_id: String,
    pub job_id: String,
    pub job_gen: u64,
    pub kind: JobKind,
    pub session: String,
    pub graph: Option<(String, u64)>,
    pub publish_key: Option<String>,
    pub integration_gen: u64,
    /// NodeVerify, and a build outside any graph.
    pub task: Option<String>,
    pub attempt: String,
    pub task_rev: u64,
    pub manifest: String,
    /// Expected result commit frozen from the task's validated artifact manifest (R3 P0 #6).
    #[serde(default)]
    pub expected_result_commit: String,
    pub needs: BTreeSet<String>,
    pub verify_cmd: String,
    /// Authoritative verification template id bound to this job.
    #[serde(default)]
    pub verify_template_id: String,
    #[serde(default)]
    pub requires_history_access: bool,
    #[serde(default)]
    pub mac_only: bool,
    /// Everything that took part in producing the input.
    pub upstream_hosts: BTreeSet<String>,
    #[serde(with = "proto_enum")]
    pub upstream_trust: VerificationTrust,
    /// Paths that stay locked while the instance may still run.
    pub paths: Vec<String>,
    pub repo_id: String,
    pub candidate: Option<Candidate>,
    pub state: JobState,
    pub verifier_device: String,
    pub verifier_host: String,
    /// Verifier host binding generation frozen at assignment time.
    #[serde(default)]
    pub verifier_binding_gen: u64,
    pub self_verify: bool,
    pub home_epoch: u64,
    pub policy_generation: u64,
    pub expires_at: u64,
    #[serde(with = "proto_enum")]
    pub evidence: ProcessEvidence,
    pub operator_isolated: bool,
    /// Set once the verifier has claimed, reported, or emitted an indeterminate release.
    #[serde(default)]
    pub claimed: bool,
    #[serde(default)]
    pub reported: bool,
    #[serde(default)]
    pub had_indeterminate_release: bool,
    /// Frozen parent budget and allowance size reserved when this job is assigned.
    #[serde(default)]
    pub parent_budget: String,
    #[serde(default)]
    pub budget_units: u64,
    pub receipt: Option<JobResult>,
}

impl VerificationJob {
    /// An issued instance holds one slot until it is proven gone.
    pub fn occupies_slot(&self) -> bool {
        matches!(self.state, JobState::Assigned | JobState::Claimed | JobState::StopPending)
    }
    pub fn passed(&self) -> bool {
        self.state == JobState::Settled && self.receipt.as_ref().is_some_and(|r| r.passed)
    }
    pub fn trust(&self) -> VerificationTrust {
        let own = if self.self_verify {
            VerificationTrust::SelfVerifiedSingleHost
        } else {
            VerificationTrust::IndependentVerified
        };
        weaker(own, self.upstream_trust)
    }
}

/// Trust only ever falls: one self-verified ancestor marks everything built on it.
pub fn weaker(a: VerificationTrust, b: VerificationTrust) -> VerificationTrust {
    use VerificationTrust::*;
    match (a, b) {
        (SelfVerifiedSingleHost, _) | (_, SelfVerifiedSingleHost) => SelfVerifiedSingleHost,
        (Unspecified, x) | (x, Unspecified) => x,
        _ => IndependentVerified,
    }
}

/// What a lead decided in one turn. Kept apart from the receipt of the user's command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeadOutcomeRecord {
    pub task: String,
    pub turn_id: String,
    pub attempt: String,
    pub epoch: u64,
    pub fence: u64,
    pub task_rev: u64,
    pub digest: Digest32,
    pub outcome: v1::LeadOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectKind {
    /// Performed by Home's own executor; a runner only sees the result.
    ExternalRemote,
    /// Performed by the one frozen publisher, by compare-and-swap on the repository.
    GitPublish,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EffectSubject {
    /// A running task.
    Task(String),
    /// A completed graph, at one version.
    Graph(String, u64),
    /// A completed task outside any graph, by its publish key.
    TaskPublish(String),
}

/// Everything a publication is bound to. The approval covers its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishBinding {
    pub root: RepoRoot,
    pub candidate: Candidate,
}

/// Authoritative typed canonical effect request stored by Home (ADR-002 §2.5).
/// Home computes `params_digest` and `intent_key` from this record instead of trusting caller digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalEffectRequest {
    pub kind: EffectKind,
    pub target: String,
    pub expected_old: String,
    pub canonical_payload: Vec<u8>,
    pub origin_call_id: String,
    pub durable_call_seq: u64,
}

impl CanonicalEffectRequest {
    /// Authoritative digest of the canonical request parameters computed inside Home.
    pub fn canonical_params_digest(&self) -> Digest32 {
        let kind_num = match self.kind {
            EffectKind::ExternalRemote => 1u64,
            EffectKind::GitPublish => 2u64,
        };
        Canon::new("wovra/effect-params/v2")
            .num(kind_num)
            .str(&self.target)
            .str(&self.expected_old)
            .bytes(&self.canonical_payload)
            .finish()
    }

    /// Durable intent key derived from `(subject, origin_call_id, durable_call_seq, canonical_params_digest)`.
    pub fn intent_key(&self, subject: &EffectSubject) -> String {
        let c = Canon::new("wovra/effect-intent/v2");
        let c = match subject {
            EffectSubject::Task(t) => c.str("task").str(t),
            EffectSubject::Graph(g, v) => c.str("graph").str(g).num(*v),
            EffectSubject::TaskPublish(k) => c.str("task-publish").str(k),
        };
        c.str(&self.origin_call_id)
            .num(self.durable_call_seq)
            .bytes(&self.canonical_params_digest())
            .id("eff")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectV2 {
    pub action_id: String,
    /// Home-derived durable intent key bound to `(origin_call_id, durable_call_seq, canonical_params_digest)`.
    #[serde(default)]
    pub intent_key: String,
    /// Typed canonical request persisted authoritatively by Home for external effects.
    #[serde(default)]
    pub canonical_request: Option<CanonicalEffectRequest>,
    pub kind: EffectKind,
    pub subject: EffectSubject,
    pub session: String,
    pub target: String,
    pub expected_old: String,
    pub params_digest: Digest32,
    #[serde(with = "proto_enum")]
    pub trust: VerificationTrust,
    pub publish: Option<PublishBinding>,
    #[serde(with = "proto_enum")]
    pub state: EffectState,
    pub approval: Option<String>,
    /// Policy generation frozen into the active approval's `binding_digest` (P0 #6).
    #[serde(default)]
    pub bound_policy_generation: u64,
    /// Expiry wall timestamp frozen into the active approval's `binding_digest` (P0 #6).
    #[serde(default)]
    pub bound_expires_at_ms: u64,
    /// Zero until it was sent; every send gets its own number.
    pub send_gen: u64,
    pub receipt: String,
}

/// Explicit command duration status (R4 P1 #10).
/// Never conflates an unknown post-restart deadline (legacy zero wall-clock fields) with `Uncapped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandDurationStatus {
    Uncapped,
    Remaining(u64),
    Expired,
    UnknownAfterRestartPaused,
}

/// Durable control counters for one top-level command (keyed by `parent_budget_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandControlState {
    pub parent_budget: String,
    pub origin_command_id: String,
    pub started_at_mono_ms: u64,
    /// The Home epoch in which the monotonic start timestamp was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_home_epoch: Option<u64>,
    /// Restart-safe wall-clock command start timestamp (R3 P1 #10).
    #[serde(default)]
    pub started_at_wall_ms: u64,
    /// Restart-safe absolute wall-clock deadline (`started_at_wall_ms + max_duration_ms`, 0 = uncapped).
    #[serde(default)]
    pub deadline_wall_ms: u64,
    pub replans: u32,
    pub clarifications: u32,
    pub subagents_spawned: u32,
    pub tool_calls: u32,
    #[serde(default)]
    pub seen_plan_digests: BTreeSet<Digest32>,
    #[serde(default)]
    pub seen_replan_triggers: BTreeSet<(String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalV2 {
    pub id: String,
    pub action_id: String,
    pub binding_digest: Digest32,
    pub policy_generation: u64,
    pub expires_at_ms: u64,
    #[serde(with = "proto_enum")]
    pub state: ApprovalState,
    pub decided_by: Option<String>,
}

/// The publishing identity of a task outside any graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskPublish {
    pub key: String,
    pub task: String,
    pub root: RepoRoot,
    /// Expected/verified result commit frozen from the task's validated artifact manifest (R3 P0 #6).
    #[serde(default)]
    pub expected_result_commit: String,
    pub integration_gen: u64,
    pub candidate: Option<Candidate>,
}

/// Sent to the publisher after the authorisation was consumed. Good for one attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishAuthorization {
    pub action_id: String,
    pub send_gen: u64,
    pub subject: EffectSubject,
    pub binding: PublishBinding,
    pub binding_digest: Digest32,
}

/// Work for the host, under the same rules as [`Action`](super::Action).
#[derive(Debug, Clone, PartialEq)]
pub enum UnifiedAction {
    /// Offer the assignment to its verifier.
    LeaseJob {
        device: String,
        assignment_id: String,
    },
    CancelJob {
        device: String,
        assignment_id: String,
    },
    CallRemote {
        action_id: String,
        send_gen: u64,
    },
    /// Never repeats the write.
    ProbeRemote {
        action_id: String,
        send_gen: u64,
    },
    Publish {
        device: String,
        authorization: Box<PublishAuthorization>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UnifiedChange {
    Policy(CorePolicy),
    Repo(RepoRoot),
    Host(HostBinding),
    TaskExt(TaskExt),
    Graph(Graph),
    Node(GraphNode),
    Job(Box<VerificationJob>),
    LeadOutcome(LeadOutcomeRecord),
    Budget(BudgetRow),
    Effect(EffectV2),
    Approval(ApprovalV2),
    TaskPublish(TaskPublish),
    CommandControl(CommandControlState),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct UnifiedState {
    pub policy: Option<CorePolicy>,
    pub repo: Option<RepoRoot>,
    pub hosts: BTreeMap<String, HostBinding>,
    pub tasks: BTreeMap<String, TaskExt>,
    pub graphs: BTreeMap<String, Graph>,
    pub nodes: BTreeMap<NodeRef, GraphNode>,
    /// By assignment.
    pub jobs: BTreeMap<String, VerificationJob>,
    /// By task and turn.
    pub lead_outcomes: BTreeMap<(String, String), LeadOutcomeRecord>,
    pub budget: BudgetLedger,
    pub effects: BTreeMap<String, EffectV2>,
    pub approvals: BTreeMap<String, ApprovalV2>,
    pub publishes: BTreeMap<String, TaskPublish>,
    /// Durable per-command control counters keyed by `parent_budget`.
    pub command_controls: BTreeMap<String, CommandControlState>,
}

impl UnifiedState {
    pub fn apply(&mut self, change: &UnifiedChange) {
        match change.clone() {
            UnifiedChange::Policy(p) => self.policy = Some(p),
            UnifiedChange::Repo(r) => self.repo = Some(r),
            UnifiedChange::Host(h) => {
                self.hosts.insert(h.device.clone(), h);
            }
            UnifiedChange::TaskExt(t) => {
                self.tasks.insert(t.task.clone(), t);
            }
            UnifiedChange::Graph(g) => {
                self.graphs.insert(g.id.clone(), g);
            }
            UnifiedChange::Node(n) => {
                self.nodes.insert(n.key.clone(), n);
            }
            UnifiedChange::Job(j) => {
                self.jobs.insert(j.assignment_id.clone(), *j);
            }
            UnifiedChange::LeadOutcome(o) => {
                self.lead_outcomes.insert((o.task.clone(), o.turn_id.clone()), o);
            }
            UnifiedChange::Budget(b) => self.budget.apply(&b),
            UnifiedChange::Effect(e) => {
                self.effects.insert(e.action_id.clone(), e);
            }
            UnifiedChange::Approval(a) => {
                self.approvals.insert(a.id.clone(), a);
            }
            UnifiedChange::TaskPublish(p) => {
                self.publishes.insert(p.key.clone(), p);
            }
            UnifiedChange::CommandControl(c) => {
                self.command_controls.insert(c.parent_budget.clone(), c);
            }
        }
    }

    pub fn host_of(&self, device: &str) -> Option<&str> {
        self.hosts.get(device).map(|h| h.host_id.as_str())
    }

    /// The latest execution generation of every node in one plan version.
    pub fn nodes_of(&self, graph: &str, version: u64) -> BTreeMap<String, GraphNode> {
        let from = NodeRef {
            graph_id: graph.to_owned(),
            graph_version: version,
            node_id: String::new(),
            execution_generation: 0,
        };
        self.nodes
            .range(from..)
            .take_while(|(k, _)| k.graph_id == graph && k.graph_version == version)
            .map(|(k, n)| (k.node_id.clone(), n.clone()))
            .collect()
    }

    /// Every task a graph ever started, whatever the plan version.
    pub fn tasks_of(&self, graph: &str) -> Vec<String> {
        self.tasks
            .values()
            .filter(|t| t.node.as_ref().is_some_and(|n| n.graph_id == graph))
            .map(|t| t.task.clone())
            .collect()
    }

    /// Whether the task belongs, or was reused, by any graph at any version.
    pub fn in_graph(&self, task: &str) -> bool {
        self.tasks.get(task).is_some_and(|t| t.node.is_some())
            || self
                .nodes
                .values()
                .any(|n| n.task.as_deref() == Some(task) || n.reused_from_task.as_deref() == Some(task))
    }
}

/// Order-sensitive digest over length-prefixed fields, separated by domain.
pub(super) struct Canon(Vec<u8>);

impl Canon {
    pub fn new(domain: &str) -> Self {
        Self(Vec::new()).str(domain)
    }
    pub fn bytes(mut self, b: &[u8]) -> Self {
        self.0.extend((b.len() as u64).to_be_bytes());
        self.0.extend(b);
        self
    }
    pub fn str(self, s: &str) -> Self {
        self.bytes(s.as_bytes())
    }
    pub fn num(self, n: u64) -> Self {
        self.bytes(&n.to_be_bytes())
    }
    pub fn list<'s>(self, items: impl IntoIterator<Item = &'s String>) -> Self {
        let items: Vec<_> = items.into_iter().collect();
        items.iter().fold(self.num(items.len() as u64), |c, s| c.str(s))
    }
    pub fn finish(self) -> Digest32 {
        wovra_protocol::sha256(&self.0)
    }
    /// A short id that no part of its input can be read back from.
    pub fn id(self, prefix: &str) -> String {
        format!("{prefix}-{}", &wovra_protocol::hex(&self.finish())[..32])
    }
}
