//! Task-graph model: plan validation, scheduling rules and derived states (ADR §5.2–5.3).
//!
//! Everything here is a pure function of its inputs; persistence lives in `store.rs`.

use crate::{
    codex::EngineSpec,
    error::{ErrorCode, Result, fail},
    git_iso::{IntegrationOutcome, MANAGED_PREFIX, RepoIdentity, zero_oid},
    sandbox::{RelPath, parse_patterns, paths_overlap},
    util::validate_id,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_CONCURRENCY: usize = 3;
pub const DEFAULT_MAX_DEPTH: u32 = 2;
/// Ceilings no plan can raise.
pub const MAX_CONCURRENCY: usize = 8;
pub const MAX_DEPTH: u32 = 8;
pub const MAX_NODES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphStatus {
    /// Work is running or can still be started.
    Running,
    ReadyToIntegrate,
    /// An approved merge was recorded in the ledger and is being applied.
    Merging,
    Merged,
    /// Published on its own branch; the user takes it over into the branch they asked for.
    HandedOff,
    Conflict,
    Failed,
    /// Nothing can proceed until the user decides about blocked or uncertain nodes.
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Pending,
    Queued,
    Running,
    Completed,
    Failed,
    Discarded,
    /// An upstream result is missing, failed or was discarded.
    Blocked,
    /// A crash left it unknown what the engine did or charged; needs a user decision.
    Reconciling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskNodeSpec {
    pub id: String,
    pub title: String,
    pub goal: String,
    #[serde(default)]
    pub non_goals: Vec<String>,
    #[serde(default)]
    pub deps: Vec<String>,
    /// Paths the worker may change.
    pub allowed_paths: Vec<String>,
    /// Paths the worker may see in addition. `None`: the whole snapshot minus protected files.
    #[serde(default)]
    pub allowed_read_paths: Option<Vec<String>>,
    #[serde(default)]
    pub verify_cmd: Option<String>,
    pub budget_units: u64,
    pub engine: EngineSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGraphPlan {
    pub id: String,
    pub buddy_id: String,
    pub title: String,
    pub goal: String,
    pub repo_path: String,
    /// Where the user wants the result. `None`: the new branch `wovra/<graph id>`. An existing
    /// branch is used as the base, but is never moved; see [`TaskGraph::publish_branch`].
    pub target_branch: Option<String>,
    pub budget_total: u64,
    pub max_concurrency: Option<usize>,
    pub max_depth: Option<u32>,
    pub combo_test_cmd: Option<String>,
    pub nodes: Vec<TaskNodeSpec>,
}

/// Limits a node actually runs under: plan ∩ persona ∩ engine support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    pub persona_id: String,
    pub persona_version: u32,
    pub tools: Vec<String>,
    pub models: Vec<String>,
    pub max_budget_units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskNode {
    pub id: String,
    pub title: String,
    pub goal: String,
    pub non_goals: Vec<String>,
    pub deps: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub allowed_read_paths: Vec<String>,
    pub verify_cmd: Option<String>,
    pub budget_units: u64,
    /// Longest dependency chain ending here, computed by the server; roots are 1.
    pub depth: u32,
    pub engine: EngineSpec,
    pub policy: EffectivePolicy,
    pub status: NodeStatus,
    pub run_count: u32,
    /// Fencing token of the latest attempt. Results carrying an older one are ignored.
    pub attempt_token: u64,
    pub attempt_id: Option<String>,
    /// Commit the candidate was built on: the frozen base plus all upstream results.
    pub baseline_commit: Option<String>,
    pub candidate_commit: Option<String>,
    pub changed_files: Vec<String>,
    pub diff_total_bytes: u64,
    pub diff_complete: bool,
    pub log_total_bytes: u64,
    pub summary: String,
}

impl TaskNode {
    /// Forgets everything an attempt produced, before another one may show anything.
    pub(crate) fn clear_result(&mut self) {
        self.attempt_id = None;
        self.baseline_commit = None;
        self.candidate_commit = None;
        self.changed_files.clear();
        self.diff_total_bytes = 0;
        self.diff_complete = true;
        self.log_total_bytes = 0;
        self.summary.clear();
    }
}

/// The verified candidate and everything an approval has to be bound to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationRecord {
    pub outcome: IntegrationOutcome,
    /// Graph version this candidate was built from. Never changes afterwards.
    pub version: u64,
    /// The verification run this record belongs to, see [`TaskGraph::integration_generation`].
    /// 0 in records of a version that did not number them; those can never be approved.
    #[serde(default)]
    pub generation: u64,
    /// The engine instance whose combo test for this record is still running. Another value
    /// than the present instance means that the run was interrupted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) running_in: Option<String>,
    pub candidate_sha: Option<String>,
    pub expected_target_sha: Option<String>,
    pub test_digest: Option<String>,
    pub merged_nodes: Vec<String>,
    pub tests_run: bool,
    pub message: String,
    pub test_output: String,
    pub diff_total_bytes: u64,
    pub diff_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalBinding {
    pub candidate_sha: String,
    pub expected_target_sha: String,
    pub test_digest: String,
}

impl IntegrationRecord {
    /// The binding an approval must quote, while one is possible.
    pub fn pending_approval(&self) -> Option<ApprovalBinding> {
        let open = matches!(
            self.outcome,
            IntegrationOutcome::VerifiedCandidate { .. } | IntegrationOutcome::TargetCheckedOut { .. }
        );
        // Without a test or a complete diff there is nothing an approval could rely on, whatever
        // the outcome says.
        (open && self.generation > 0 && self.tests_run && self.diff_complete).then(|| {
            Some(ApprovalBinding {
                candidate_sha: self.candidate_sha.clone()?,
                expected_target_sha: self.expected_target_sha.clone()?,
                test_digest: self.test_digest.clone()?,
            })
        })?
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetView {
    pub total: u64,
    pub reserved: u64,
    pub consumed: u64,
    /// Held after a crash because the real cost cannot be determined.
    pub unknown: u64,
}

impl BudgetView {
    pub fn available(&self) -> u64 {
        self.total.saturating_sub(self.reserved).saturating_sub(self.consumed).saturating_sub(self.unknown)
    }
}

/// The user's project a graph works for and the policy it may run under. The host says so when
/// it creates or starts the graph; a plan cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphOwner {
    pub project_id: String,
    pub policy_version: u64,
    /// Set atomically at graph insertion for TeamOrchestrator-managed graphs so no direct `m1.graph.*`
    /// write RPC or generic startup resume can ever observe or mutate a team graph before `TeamStore`
    /// registration finishes (Round-8 #2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGraph {
    pub id: String,
    pub version: u64,
    pub buddy_id: String,
    pub project_id: String,
    pub title: String,
    pub goal: String,
    /// `None` for graphs from before there were projects, until the user starts them again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<GraphOwner>,
    pub repo_path: String,
    /// Repository the graph was created on; checked before every use of `repo_path`.
    pub repo: RepoIdentity,
    /// Workspace binding the graph was created under.
    pub binding_id: i64,
    /// Head of `target_branch` at creation, or `HEAD` if that branch is new.
    pub base_commit: String,
    pub target_branch: String,
    pub max_concurrency: usize,
    pub max_depth: u32,
    pub combo_test_cmd: Option<String>,
    pub status: GraphStatus,
    /// Set once a start request was durably accepted; only then does recovery resume work.
    pub started_at_ms: Option<u64>,
    pub last_error: Option<String>,
    pub integration: Option<IntegrationRecord>,
    /// Raised when a verification begins, in the transaction that revokes the earlier approval.
    #[serde(default)]
    pub integration_generation: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub budget: BudgetView,
    #[serde(default)]
    pub nodes: Vec<TaskNode>,
}

impl TaskGraph {
    /// The only branch an approval creates.
    pub fn publish_branch(&self) -> String {
        format!("{MANAGED_PREFIX}{}", self.id)
    }

    /// The user named an existing branch, which this engine never moves itself.
    pub fn hands_off(&self) -> bool {
        self.target_branch != self.publish_branch()
    }

    /// Value the target must still have, all zeroes for a branch that does not exist yet.
    pub fn expected_target(&self) -> String {
        if self.hands_off() { self.base_commit.clone() } else { zero_oid(&self.base_commit) }
    }

    /// Nothing can change any more.
    pub fn is_final(&self) -> bool {
        matches!(self.status, GraphStatus::Merged | GraphStatus::HandedOff)
    }

    /// Final, or nothing left that could be integrated.
    pub fn is_finished(&self) -> bool {
        self.is_final() || self.nodes.iter().all(|n| n.status == NodeStatus::Discarded)
    }

    /// Waits for the user: an open approval, an unsettled merge or an uncertain node.
    pub fn needs_attention(&self) -> bool {
        self.status == GraphStatus::Merging
            || self.nodes.iter().any(|n| n.status == NodeStatus::Reconciling)
            || self.integration.as_ref().is_some_and(|r| r.pending_approval().is_some())
    }

    pub fn node(&self, id: &str) -> Result<&TaskNode> {
        match self.nodes.iter().find(|n| n.id == id) {
            Some(n) => Ok(n),
            None => fail(ErrorCode::NotFound, format!("node {id:?} in graph {}", self.id)),
        }
    }

    pub fn node_mut(&mut self, id: &str) -> Result<&mut TaskNode> {
        let graph = self.id.clone();
        match self.nodes.iter_mut().find(|n| n.id == id) {
            Some(n) => Ok(n),
            None => fail(ErrorCode::NotFound, format!("node {id:?} in graph {graph}")),
        }
    }

    /// Nodes whose results `id` builds on, in dependency order.
    pub fn upstream_of(&self, id: &str) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![id.to_owned()];
        while let Some(cur) = stack.pop() {
            if let Some(n) = self.nodes.iter().find(|n| n.id == cur) {
                stack.extend(n.deps.iter().filter(|d| seen.insert((*d).clone())).cloned());
            }
        }
        seen
    }

    pub fn downstream_of(&self, id: &str) -> Vec<String> {
        self.nodes.iter().filter(|n| self.upstream_of(&n.id).contains(id)).map(|n| n.id.clone()).collect()
    }

    /// Node indices ordered by depth, which is a topological order; ties keep the plan's order.
    pub fn topological(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.nodes.len()).collect();
        order.sort_by_key(|&i| self.nodes[i].depth);
        order
    }

    /// Recomputes `Blocked` from the current upstream states.
    pub fn refresh_blocked(&mut self) {
        for i in self.topological() {
            if !matches!(self.nodes[i].status, NodeStatus::Pending | NodeStatus::Queued | NodeStatus::Blocked)
            {
                continue;
            }
            let blocked = self.nodes[i].deps.iter().any(|d| {
                self.nodes.iter().any(|n| {
                    n.id == *d
                        && matches!(
                            n.status,
                            NodeStatus::Failed
                                | NodeStatus::Discarded
                                | NodeStatus::Blocked
                                | NodeStatus::Reconciling
                        )
                })
            });
            if blocked {
                self.nodes[i].status = NodeStatus::Blocked;
            } else if self.nodes[i].status == NodeStatus::Blocked {
                self.nodes[i].status = NodeStatus::Pending;
            }
        }
    }

    /// Derives the graph state from its nodes. Merge states are set by the integrator only.
    pub fn refresh_status(&mut self) {
        if self.is_final() || self.status == GraphStatus::Merging {
            return;
        }
        self.refresh_blocked();
        let any = |s: NodeStatus| self.nodes.iter().any(|n| n.status == s);
        let can_progress = any(NodeStatus::Running)
            || ((any(NodeStatus::Pending) || any(NodeStatus::Queued))
                && (!any(NodeStatus::Reconciling) || !select_ready(self).is_empty()));
        self.status = if can_progress {
            GraphStatus::Running
        } else if any(NodeStatus::Reconciling) {
            GraphStatus::Paused
        } else if any(NodeStatus::Failed) {
            GraphStatus::Failed
        } else if any(NodeStatus::Blocked) {
            GraphStatus::Paused
        } else {
            GraphStatus::ReadyToIntegrate
        };
    }

    /// Every node must be decided; a partial result is never merged.
    pub fn check_integrable(&self) -> Result<()> {
        match self.status {
            GraphStatus::Merged | GraphStatus::HandedOff => {
                return fail(ErrorCode::GraphMerged, "the result of this graph is already published");
            }
            GraphStatus::Merging => return fail(ErrorCode::GraphNotReady, "a merge is already in progress"),
            _ => {}
        }
        let open: Vec<_> = self
            .nodes
            .iter()
            .filter(|n| !matches!(n.status, NodeStatus::Completed | NodeStatus::Discarded))
            .map(|n| n.id.as_str())
            .collect();
        if !open.is_empty() {
            return fail(ErrorCode::GraphNotReady, format!("undecided nodes: {}", open.join(", ")));
        }
        Ok(())
    }
}

/// Result of checking a plan: total reservation and each node's computed depth.
#[derive(Debug, PartialEq, Eq)]
pub struct PlanCheck {
    pub budget: u64,
    pub depths: BTreeMap<String, u32>,
}

pub fn validate_plan(plan: &TaskGraphPlan) -> Result<PlanCheck> {
    validate_id("graph", &plan.id)?;
    if plan.nodes.is_empty() || plan.nodes.len() > MAX_NODES {
        return fail(ErrorCode::InvalidGraph, format!("a graph needs 1..={MAX_NODES} nodes"));
    }
    let mut ids = BTreeSet::new();
    let mut budget = 0u64;
    for n in &plan.nodes {
        validate_id("node", &n.id)?;
        // Compared without case so two nodes can never be confused in logs or references.
        if !ids.insert(n.id.to_ascii_lowercase()) {
            return fail(ErrorCode::InvalidGraph, format!("duplicate node id {:?}", n.id));
        }
        if n.allowed_paths.is_empty() {
            return fail(ErrorCode::InvalidGraph, format!("node {} may not write anywhere", n.id));
        }
        parse_patterns(&n.allowed_paths)?;
        parse_patterns(n.allowed_read_paths.as_deref().unwrap_or_default())?;
        budget = match budget.checked_add(n.budget_units) {
            Some(b) => b,
            None => return fail(ErrorCode::BudgetOverflow, "node budgets overflow"),
        };
    }
    if budget > plan.budget_total {
        return fail(
            ErrorCode::BudgetExceeded,
            format!("nodes request {budget} units, the graph has {}", plan.budget_total),
        );
    }

    let known: BTreeSet<&str> = plan.nodes.iter().map(|n| n.id.as_str()).collect();
    for n in &plan.nodes {
        if let Some(d) = n.deps.iter().find(|d| !known.contains(d.as_str())) {
            return fail(ErrorCode::InvalidGraph, format!("node {} depends on unknown node {d:?}", n.id));
        }
    }
    // Relax until every node has a depth; a round without progress means a cycle.
    let mut depths: BTreeMap<String, u32> = BTreeMap::new();
    while depths.len() < plan.nodes.len() {
        let before = depths.len();
        for n in &plan.nodes {
            let deps: Option<Vec<u32>> = n.deps.iter().map(|d| depths.get(d).copied()).collect();
            if let Some(deps) = deps {
                depths.insert(n.id.clone(), 1 + deps.into_iter().max().unwrap_or(0));
            }
        }
        if depths.len() == before {
            return fail(ErrorCode::InvalidGraph, "task graph contains a cycle");
        }
    }
    let limit = plan.max_depth.unwrap_or(DEFAULT_MAX_DEPTH).min(MAX_DEPTH);
    if let Some((id, d)) = depths.iter().find(|(_, d)| **d > limit) {
        return fail(ErrorCode::DepthExceeded, format!("node {id} has depth {d}, limit {limit}"));
    }
    Ok(PlanCheck { budget, depths })
}

fn write_set(node: &TaskNode) -> Vec<RelPath> {
    // Validated at creation; anything unreadable counts as the whole workspace.
    parse_patterns(&node.allowed_paths).unwrap_or_else(|_| RelPath::parse(".").into_iter().collect())
}

/// Picks nodes to start now. Both `Running` AND `Reconciling` (unproven-stop / unconfirmed cleanup)
/// nodes occupy physical Runner slots and hold path locks until settled (P0 #3).
pub fn select_ready(graph: &TaskGraph) -> Vec<String> {
    let status: BTreeMap<&str, NodeStatus> = graph.nodes.iter().map(|n| (n.id.as_str(), n.status)).collect();
    let mut busy: Vec<Vec<RelPath>> = graph
        .nodes
        .iter()
        .filter(|n| matches!(n.status, NodeStatus::Running | NodeStatus::Reconciling))
        .map(write_set)
        .collect();
    let mut chosen = Vec::new();
    for i in graph.topological() {
        let node = &graph.nodes[i];
        if busy.len() >= graph.max_concurrency {
            break;
        }
        if !matches!(node.status, NodeStatus::Pending | NodeStatus::Queued)
            || !node.deps.iter().all(|d| status.get(d.as_str()) == Some(&NodeStatus::Completed))
        {
            continue;
        }
        let paths = write_set(node);
        if busy.iter().any(|b| paths_overlap(b, &paths)) {
            continue;
        }
        busy.push(paths);
        chosen.push(node.id.clone());
    }
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str, deps: &[&str], path: &str, budget: u64) -> TaskNodeSpec {
        TaskNodeSpec {
            id: id.into(),
            title: id.into(),
            goal: String::new(),
            non_goals: vec![],
            deps: deps.iter().map(|d| (*d).into()).collect(),
            allowed_paths: vec![path.into()],
            allowed_read_paths: None,
            verify_cmd: None,
            budget_units: budget,
            engine: EngineSpec::Scripted { edits: vec![], delay_ms: 0 },
        }
    }

    fn plan(nodes: Vec<TaskNodeSpec>) -> TaskGraphPlan {
        TaskGraphPlan {
            id: "g".into(),
            buddy_id: "b".into(),
            title: "t".into(),
            goal: String::new(),
            repo_path: "/r".into(),
            target_branch: None,
            budget_total: 100,
            max_concurrency: None,
            max_depth: Some(3),
            combo_test_cmd: None,
            nodes,
        }
    }

    fn code(nodes: Vec<TaskNodeSpec>) -> ErrorCode {
        validate_plan(&plan(nodes)).unwrap_err().code()
    }

    fn graph(nodes: Vec<TaskNodeSpec>, max_concurrency: usize) -> TaskGraph {
        let checked = validate_plan(&plan(nodes.clone())).unwrap();
        TaskGraph {
            owner: None,
            id: "g".into(),
            version: 1,
            buddy_id: "b".into(),
            project_id: "p".into(),
            title: String::new(),
            goal: String::new(),
            repo_path: String::new(),
            base_commit: String::new(),
            target_branch: String::new(),
            repo: RepoIdentity {
                root: "/r".into(),
                root_dev: 1,
                root_ino: 2,
                common_dir: "/r/.git".into(),
                common_dev: 1,
                common_ino: 3,
                initial_commit: None,
            },
            binding_id: 1,
            max_concurrency,
            max_depth: 3,
            combo_test_cmd: None,
            status: GraphStatus::Running,
            started_at_ms: None,
            last_error: None,
            integration: None,
            integration_generation: 0,
            created_at_ms: 0,
            updated_at_ms: 0,
            budget: BudgetView::default(),
            nodes: nodes
                .into_iter()
                .map(|n| TaskNode {
                    depth: checked.depths[&n.id],
                    id: n.id,
                    title: n.title,
                    goal: n.goal,
                    non_goals: n.non_goals,
                    deps: n.deps,
                    allowed_paths: n.allowed_paths,
                    allowed_read_paths: vec![],
                    verify_cmd: None,
                    budget_units: n.budget_units,
                    engine: n.engine,
                    policy: EffectivePolicy {
                        persona_id: String::new(),
                        persona_version: 1,
                        tools: vec![],
                        models: vec![],
                        max_budget_units: 0,
                    },
                    status: NodeStatus::Pending,
                    run_count: 0,
                    attempt_token: 0,
                    attempt_id: None,
                    baseline_commit: None,
                    candidate_commit: None,
                    changed_files: vec![],
                    diff_total_bytes: 0,
                    diff_complete: true,
                    log_total_bytes: 0,
                    summary: String::new(),
                })
                .collect(),
        }
    }

    #[test]
    fn depth_is_computed_from_edges_even_for_reversed_input() {
        let nodes = vec![spec("c", &["b"], "c", 1), spec("b", &["a"], "b", 1), spec("a", &[], "a", 1)];
        let checked = validate_plan(&plan(nodes.clone())).unwrap();
        assert_eq!(checked.depths, BTreeMap::from([("a".into(), 1), ("b".into(), 2), ("c".into(), 3)]));
        let mut deeper = nodes;
        deeper.insert(0, spec("d", &["c"], "d", 1));
        assert_eq!(code(deeper), ErrorCode::DepthExceeded);
        assert_eq!(code(vec![spec("a", &["b"], "a", 1), spec("b", &["a"], "b", 1)]), ErrorCode::InvalidGraph);
        assert_eq!(code(vec![spec("a", &["zzz"], "a", 1)]), ErrorCode::InvalidGraph);
    }

    #[test]
    fn hostile_ids_paths_and_budgets_are_rejected() {
        for id in
            ["../x", "a/b", "_integrator", ".hidden", "", "a..b", "CON", "nul.txt", "x\\y", "名字", "end."]
        {
            assert_eq!(code(vec![spec(id, &[], "a", 1)]), ErrorCode::InvalidId, "{id:?}");
        }
        assert_eq!(code(vec![spec("Node", &[], "a", 1), spec("node", &[], "b", 1)]), ErrorCode::InvalidGraph);
        assert_eq!(code(vec![spec("a", &[], "../a", 1)]), ErrorCode::PatternInvalid);
        assert_eq!(
            code(vec![spec("a", &[], "a", u64::MAX), spec("b", &[], "b", 2)]),
            ErrorCode::BudgetOverflow
        );
        assert_eq!(code(vec![spec("a", &[], "a", 101)]), ErrorCode::BudgetExceeded);
    }

    #[test]
    fn running_nodes_count_towards_slots_and_overlap() {
        let mut g = graph(
            vec![
                spec("a", &[], "src/a", 1),
                spec("a2", &[], "SRC/./a/x", 1),
                spec("b", &[], "b", 1),
                spec("c", &[], "c", 1),
            ],
            2,
        );
        assert_eq!(select_ready(&g), ["a", "b"]);
        g.nodes[0].status = NodeStatus::Running;
        assert_eq!(select_ready(&g), ["b"]);
        g.nodes[2].status = NodeStatus::Running;
        assert!(select_ready(&g).is_empty());
    }

    #[test]
    fn discarded_upstream_blocks_successors_until_they_are_decided() {
        let mut g = graph(vec![spec("b", &["a"], "b", 1), spec("a", &[], "a", 1)], 2);
        assert_eq!(select_ready(&g), ["a"]);
        g.nodes[1].status = NodeStatus::Discarded;
        g.refresh_status();
        assert_eq!((g.nodes[0].status, g.status), (NodeStatus::Blocked, GraphStatus::Paused));
        assert!(select_ready(&g).is_empty());
        assert_eq!(g.check_integrable().unwrap_err().code(), ErrorCode::GraphNotReady);
        g.nodes[0].status = NodeStatus::Discarded;
        g.refresh_status();
        assert_eq!(g.status, GraphStatus::ReadyToIntegrate);
    }
}
