//! Persistent Lead DAG TaskGraph, budget reservation, overlapping-path serialization,
//! mailbox messaging, and Lead restart recovery without re-running completed nodes (ADR §5.2–5.3).

use crate::{
    codex::EngineSpec,
    error::{M1Error, Result},
    git_iso::IntegrationOutcome,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const DEFAULT_MAX_CONCURRENCY: usize = 3;
pub const DEFAULT_MAX_DEPTH: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphStatus {
    Running,
    ReadyToIntegrate,
    Merged,
    Conflict,
    Failed,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailMessage {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: String, // "correction" | "question" | "result" | "blocked"
    pub text: String,
    pub consumed: bool,
    pub at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskNodeSpec {
    pub id: String,
    pub title: String,
    pub goal: String,
    pub non_goals: Vec<String>,
    pub deps: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub verify_cmd: Option<String>,
    pub budget_units: u64,
    pub depth: u32,
    pub engine: EngineSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGraphPlan {
    pub id: String,
    pub buddy_id: String,
    pub goal: String,
    pub repo_path: String,
    pub target_branch: String,
    pub budget_total: u64,
    pub max_concurrency: Option<usize>,
    pub max_depth: Option<u32>,
    pub combo_test_cmd: Option<String>,
    pub nodes: Vec<TaskNodeSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskNode {
    pub id: String,
    pub title: String,
    pub goal: String,
    pub non_goals: Vec<String>,
    pub deps: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub verify_cmd: Option<String>,
    pub budget_units: u64,
    pub depth: u32,
    pub engine: EngineSpec,
    pub status: NodeStatus,
    pub run_count: u32,
    pub worktree_path: Option<String>,
    pub candidate_commit: Option<String>,
    pub changed_files: Vec<String>,
    pub diff: String,
    pub summary: String,
    pub output_log: String,
    pub mailbox: Vec<MailMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGraph {
    pub id: String,
    pub buddy_id: String,
    pub goal: String,
    pub repo_path: String,
    pub base_commit: String,
    pub target_branch: String,
    pub budget_total: u64,
    pub budget_reserved: u64,
    pub max_concurrency: usize,
    pub max_depth: u32,
    pub combo_test_cmd: Option<String>,
    pub status: GraphStatus,
    pub nodes: Vec<TaskNode>,
    pub integration: Option<IntegrationOutcome>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates DAG acyclicity, depth cap, budget cap, and allowed_paths safety.
pub fn validate_plan(plan: &TaskGraphPlan) -> Result<u64> {
    if plan.nodes.is_empty() {
        return Err(M1Error::InvalidGraph("task graph must contain at least one node".into()));
    }
    let max_depth = plan.max_depth.unwrap_or(DEFAULT_MAX_DEPTH);
    let mut ids = BTreeSet::new();
    let mut budget_sum: u64 = 0;

    for n in &plan.nodes {
        if n.id.trim().is_empty() {
            return Err(M1Error::InvalidGraph("node id cannot be empty".into()));
        }
        if !ids.insert(n.id.clone()) {
            return Err(M1Error::InvalidGraph(format!("duplicate node id: {}", n.id)));
        }
        if n.depth > max_depth {
            return Err(M1Error::InvalidGraph(format!(
                "node {} depth {} exceeds max_depth {}",
                n.id, n.depth, max_depth
            )));
        }
        budget_sum = budget_sum.saturating_add(n.budget_units);
    }

    if budget_sum > plan.budget_total {
        return Err(M1Error::BudgetExceeded { requested: budget_sum, available: plan.budget_total });
    }

    // Kahn topological sort to reject cycles and missing deps.
    let mut indeg: BTreeMap<&str, usize> = ids.iter().map(|s| (s.as_str(), 0)).collect();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for n in &plan.nodes {
        for dep in &n.deps {
            if !ids.contains(dep) {
                return Err(M1Error::InvalidGraph(format!(
                    "node {} depends on unknown node {}",
                    n.id, dep
                )));
            }
            *indeg.get_mut(n.id.as_str()).unwrap() += 1;
            adj.entry(dep.as_str()).or_default().push(n.id.as_str());
        }
    }

    let mut q: VecDeque<&str> = indeg
        .iter()
        .filter_map(|(&id, &d)| (d == 0).then_some(id))
        .collect();
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        if let Some(nexts) = adj.get(u) {
            for &v in nexts {
                let d = indeg.get_mut(v).unwrap();
                *d -= 1;
                if *d == 0 {
                    q.push_back(v);
                }
            }
        }
    }
    if visited != plan.nodes.len() {
        return Err(M1Error::InvalidGraph("task graph contains a cycle".into()));
    }

    Ok(budget_sum)
}

/// True when two nodes' `allowed_paths` overlap (so they must run serially per ADR §5.5).
pub fn paths_overlap(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    for pa in a {
        let na = pa.trim().trim_matches('/');
        for pb in b {
            let nb = pb.trim().trim_matches('/');
            if na.is_empty()
                || nb.is_empty()
                || na == "."
                || nb == "."
                || na == nb
                || na.starts_with(&format!("{nb}/"))
                || nb.starts_with(&format!("{na}/"))
            {
                return true;
            }
        }
    }
    false
}

/// Selects a runnable wave of nodes whose dependencies are all `Completed` or `Discarded`,
/// bounded by `max_concurrency`, and ensuring no two concurrently scheduled nodes have
/// overlapping write paths.
pub fn select_next_wave(graph: &TaskGraph) -> Vec<String> {
    let done: BTreeSet<&str> = graph
        .nodes
        .iter()
        .filter(|n| matches!(n.status, NodeStatus::Completed | NodeStatus::Discarded))
        .map(|n| n.id.as_str())
        .collect();

    let mut chosen: Vec<&TaskNode> = Vec::new();
    for node in &graph.nodes {
        if chosen.len() >= graph.max_concurrency {
            break;
        }
        if !matches!(node.status, NodeStatus::Pending | NodeStatus::Queued) {
            continue;
        }
        if !node.deps.iter().all(|d| done.contains(d.as_str())) {
            continue;
        }
        if chosen.iter().any(|c| paths_overlap(&c.allowed_paths, &node.allowed_paths)) {
            continue;
        }
        chosen.push(node);
    }
    chosen.into_iter().map(|n| n.id.clone()).collect()
}
