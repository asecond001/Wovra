//! `m1.*` methods: typed parameters in, compact JSON out.
//!
//! Who the caller is comes from the connection. Parameters never carry an identity, a device,
//! a clock or a repository path.

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::sync::Arc;
use wovra_m1::{
    ApprovalBinding, AuthenticatedSession, DemoMode, ErrorCode, GraphOwner, LayoutConfig, M1Engine, M1Error,
    MemoryScope, MemorySource, NewProposal, NewTask, PluginManifest, Result,
    views::{DiffQuery, memory_views},
};

/// Methods that may run processes or wait for workers. Each gets its own task, so it never
/// delays drafts, reads or other work on the same connection.
pub fn is_slow(method: &str) -> bool {
    method.starts_with("m2.")
        || method.starts_with("m3.")
        || matches!(
            method,
            "m1.graph.create"
                | "m1.graph.start"
                | "m1.graph.retry_node"
                | "m1.graph.integrate"
                | "m1.graph.diff"
                | "m1.graph.discard_node"
                | "m1.demo.setup_dual_worker"
                | "m1.terminal.exec"
        )
}

fn args<T: DeserializeOwned>(params: &str) -> Result<T> {
    let text = if params.trim().is_empty() { "{}" } else { params };
    serde_json::from_str(text)
        .map_err(|e| M1Error::new(ErrorCode::InvalidArgument, format!("parameters: {e}")))
}

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(M1Error::new(ErrorCode::InvalidArgument, message))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphId {
    graph_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeId {
    graph_id: String,
    node_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    graph_id: String,
    node_id: String,
    /// One particular attempt. Default: the latest one, named in the reply.
    attempt_id: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_chunk")]
    limit: usize,
}

fn default_chunk() -> usize {
    64 * 1024
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListGraphs {
    cursor: Option<String>,
    limit: Option<usize>,
    /// Only graphs that wait for a decision of the user.
    #[serde(default)]
    pending_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListMemories {
    cursor: Option<String>,
    limit: Option<usize>,
    scope: Option<MemoryScope>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum EngineArg {
    Name(String),
    Spec(EngineChoice),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EngineChoice {
    kind: String,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    effort: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateGraph {
    title: String,
    prompt: String,
    allowed_paths: Vec<String>,
    engine: EngineArg,
    buddy_id: Option<String>,
    target_branch: Option<String>,
    verify_cmd: Option<String>,
    combo_test_cmd: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Integrate {
    graph_id: String,
    /// A strict boolean: `"true"`, `1` or a missing value is an error, not a decision.
    approve_merge: bool,
    approval_binding: Option<ApprovalBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Propose {
    id: String,
    scope: MemoryScope,
    title: String,
    content: String,
    source: MemorySource,
    /// Older clients still send this. Only the true value is accepted and it is not used.
    proposed_by: Option<String>,
    confidence: Option<f32>,
    #[serde(default)]
    allowed_models: Vec<String>,
    expires_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    proposal_id: String,
    expected_version: u64,
    expected_digest: String,
    memory_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reject {
    proposal_id: String,
    expected_version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposalId {
    proposal_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryId {
    memory_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    scope: MemoryScope,
    project_id: Option<String>,
    buddy_id: Option<String>,
    model: Option<String>,
    keyword: Option<String>,
}

impl Query {
    /// The separate IDs repeat what the scope says; a contradiction is refused, not resolved.
    fn check(&self) -> Result<()> {
        let (project, buddy) = match &self.scope {
            MemoryScope::Project { project_id } => (Some(project_id), None),
            MemoryScope::BuddyPrivate { buddy_id, .. } => (None, Some(buddy_id)),
            _ => (None, None),
        };
        let agrees =
            |given: &Option<String>, scope: Option<&String>| given.is_none() || given.as_ref() == scope;
        if agrees(&self.project_id, project) && agrees(&self.buddy_id, buddy) {
            return Ok(());
        }
        invalid("project_id or buddy_id contradicts the scope")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Theme {
    theme_json: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LayoutPreset {
    preset_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Demo {
    mode: DemoMode,
    #[serde(default)]
    delay_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleDiff {
    #[serde(default = "default_lines")]
    lines: usize,
}

fn default_lines() -> usize {
    4000
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exec {
    command: String,
}

/// Runs one method. Blocking; call it from a blocking thread. `may_start` is asked before a
/// graph is started, `owner` whose tasks of the workspace are.
pub fn call(
    engine: &Arc<M1Engine>,
    session: &AuthenticatedSession,
    method: &str,
    params: &str,
    may_start: &dyn Fn(&str) -> Result<()>,
    deny_team_write: &dyn Fn(&str) -> Result<()>,
    owner: &dyn Fn() -> Result<Option<GraphOwner>>,
) -> Result<Value> {
    // Every method here is a user action. Workers have no transport to reach it.
    session.require_user()?;
    match method {
        "m1.overview" => {
            args::<Nothing>(params)?;
            engine.overview(session)
        }

        "m1.theme.set" => json(engine.set_theme_json(&args::<Theme>(params)?.theme_json)?),
        "m1.layout.set" => {
            let layout = match args::<LayoutPreset>(params) {
                Ok(p) => match LayoutConfig::presets().into_iter().find(|l| l.preset_id == p.preset_id) {
                    Some(l) => l,
                    None => return invalid(format!("unknown layout preset {:?}", p.preset_id)),
                },
                Err(_) => args(params)?,
            };
            json(engine.set_layout(&layout)?)
        }
        "m1.plugin.install" => {
            let manifest: PluginManifest = args(params)?;
            engine.install_plugin(&manifest)?;
            Ok(json!({ "plugin_id": manifest.id, "installed": true }))
        }

        "m1.memory.propose" => {
            let a: Propose = args(params)?;
            if a.proposed_by.is_some_and(|p| p != "user") {
                return Err(M1Error::new(
                    ErrorCode::MemoryUnauthorized,
                    "the author of a proposal is taken from the connection",
                ));
            }
            json(engine.propose_memory(
                session,
                NewProposal {
                    id: a.id,
                    scope: a.scope,
                    title: a.title,
                    content: a.content,
                    source: a.source,
                    confidence: a.confidence.unwrap_or(0.9),
                    allowed_models: a.allowed_models,
                    expires_at_ms: a.expires_at_ms,
                },
            )?)
        }
        "m1.memory.approve" => {
            let a: Approve = args(params)?;
            let (memory, proposal) = engine.approve_proposal(
                session,
                &a.proposal_id,
                a.expected_version,
                &a.expected_digest,
                a.memory_id.as_deref(),
            )?;
            Ok(json!({ "memory": memory_views(&[memory])?[0], "proposal": proposal }))
        }
        "m1.memory.reject" => {
            let a: Reject = args(params)?;
            json(engine.reject_proposal(session, &a.proposal_id, a.expected_version)?)
        }
        "m1.memory.proposal" => {
            let revision = engine.memory_revision()?;
            let mut proposal = json(engine.get_proposal(session, &args::<ProposalId>(params)?.proposal_id)?)?;
            proposal["memory_revision"] = json!(revision);
            Ok(proposal)
        }
        "m1.memory.delete" => json(engine.delete_memory(session, &args::<MemoryId>(params)?.memory_id)?),
        "m1.memory.list" => {
            let a: ListMemories = args(params)?;
            engine.list_memory_page(session, a.cursor.as_deref(), a.limit, a.scope.as_ref())
        }
        "m1.memory.query" => {
            let a: Query = args(params)?;
            a.check()?;
            let revision = engine.memory_revision()?;
            let found = engine.query_memory(session, &a.scope, a.model.as_deref(), a.keyword.as_deref())?;
            Ok(json!({ "memories": memory_views(&found)?, "memory_revision": revision }))
        }

        "m1.graph.create" => {
            let a: CreateGraph = args(params)?;
            let (kind, model, effort) = match a.engine {
                EngineArg::Name(kind) => (kind, None, None),
                EngineArg::Spec(s) => (s.kind, s.model, s.effort),
            };
            if kind != "codex" {
                return invalid(format!("engine {kind:?} is not available"));
            }
            let g = engine.create_task(NewTask {
                title: a.title,
                prompt: a.prompt,
                allowed_paths: a.allowed_paths,
                model,
                effort,
                buddy_id: a.buddy_id,
                target_branch: a.target_branch,
                verify_cmd: a.verify_cmd,
                combo_test_cmd: a.combo_test_cmd,
                owner: owner()?,
                attachments: Vec::new(),
            })?;
            engine.detail_of(&g)
        }
        "m1.graph.start" => {
            let a: GraphId = args(params)?;
            deny_team_write(&a.graph_id)?;
            may_start(&a.graph_id)?;
            json(engine.start_graph(&a.graph_id)?)
        }
        "m1.graph.get" => engine.graph_detail(&args::<GraphId>(params)?.graph_id),
        "m1.graph.list" => {
            let a: ListGraphs = args(params)?;
            engine.list_graphs(a.cursor.as_deref(), a.limit, a.pending_only)
        }
        "m1.graph.node_log" => {
            let a: Chunk = args(params)?;
            engine.log_chunk(&a.graph_id, &a.node_id, a.attempt_id.as_deref(), a.offset, a.limit)
        }
        "m1.graph.diff" => engine.diff_chunk(&args::<DiffQuery>(params)?),
        "m1.graph.discard_node" => {
            let a: NodeId = args(params)?;
            deny_team_write(&a.graph_id)?;
            engine.detail_of(&engine.discard_node(&a.graph_id, &a.node_id)?)
        }
        "m1.graph.retry_node" => {
            let a: NodeId = args(params)?;
            deny_team_write(&a.graph_id)?;
            engine.retry_node(&a.graph_id, &a.node_id)?;
            may_start(&a.graph_id)?;
            json(engine.start_graph(&a.graph_id)?)
        }
        "m1.graph.integrate" => {
            let a: Integrate = args(params)?;
            deny_team_write(&a.graph_id)?;
            if !a.approve_merge && a.approval_binding.is_some() {
                return invalid("approval_binding is only valid with approve_merge=true");
            }
            let (g, _) = engine.integrate_graph(&a.graph_id, a.approve_merge, a.approval_binding.as_ref())?;
            let mut detail = engine.detail_of(&g)?;
            let mut reply = detail["integration"].take();
            for (name, field) in
                [("graph_id", "id"), ("graph_status", "status"), ("graph_version", "version")]
            {
                reply[name] = detail[field].take();
            }
            Ok(reply)
        }

        "m1.demo.setup_dual_worker" => {
            let a: Demo = args(params)?;
            engine.detail_of(&engine.create_demo_graph(a.mode, a.delay_ms)?)
        }
        "m1.diff.sample_large" => {
            let diff = sample_diff(args::<SampleDiff>(params)?.lines.min(20_000));
            Ok(json!({ "lines": diff.lines().count(), "bytes": diff.len(), "diff": diff }))
        }
        "m1.terminal.exec" => json(engine.run_terminal(&args::<Exec>(params)?.command)?),

        other => invalid(format!("unknown method {other:?}")),
    }
}

fn json(value: impl serde::Serialize) -> Result<Value> {
    Ok(serde_json::to_value(value)?)
}

fn sample_diff(target_lines: usize) -> String {
    let files = [
        "crates/wovra-m1/src/graph.rs",
        "crates/wovra-m1/src/memory.rs",
        "crates/wovra-m1/src/git_iso.rs",
        "desktop/src/renderer/App.tsx",
    ];
    let per_file = (target_lines / files.len()).max(50);
    let mut out = String::with_capacity(target_lines * 72);
    for (fi, file) in files.iter().enumerate() {
        out.push_str(&format!(
            "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -1,{per_file} +1,{per_file} @@ // 长 diff 渲染样本 #{fi}\n"
        ));
        for i in 1..=per_file {
            out.push_str(&match i % 5 {
                0 => format!("-    // 旧实现行 {i}: 同步阻塞检查（待替换为隔离队列）\n"),
                1 => format!(
                    "+    // 新实现行 {i}: 通过 WriteQueue 与隔离副本提交，支持中文与长 diff 虚拟滚动\n"
                ),
                _ => format!("     let step_{fi}_{i} = verify_invariant({i});\n"),
            });
        }
    }
    out
}
