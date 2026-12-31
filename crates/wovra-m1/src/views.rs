//! JSON shapes sent to the desktop. Lists are compact; long text is fetched in chunks.

use crate::{
    config::{LayoutConfig, ThemeConfig},
    engine::M1Engine,
    error::{ErrorCode, M1Error, Result, fail},
    git_iso::GraphRepo,
    graph::{GraphStatus, IntegrationRecord, NodeStatus, TaskGraph, TaskNode},
    memory::{MemoryEntry, MemoryScope},
    session::AuthenticatedSession,
    store::{self, Artifact},
    util::{clip, normalize_windows_drive_path},
    workdir::WorkdirKind,
};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

/// The overview is polled, so it stays far below the 256 KiB contract limit.
pub const MAX_OVERVIEW_BYTES: usize = 160 * 1024;
const PREVIEW_TOTAL: usize = 512 * 1024;
const PREVIEW_EACH: usize = 64 * 1024;
const MAX_CHUNK: usize = 256 * 1024;
/// Waiting graphs repeated in every overview; the rest is a page of `m1.graph.list`.
const MAX_PENDING: usize = 60;
const MAX_GRAPH_PAGE: usize = 200;
const MAX_MEMORY_PAGE: usize = 100;

/// Which diff to read, and from where. Both IDs name something immutable.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffQuery {
    pub graph_id: String,
    /// Commit of the integrated candidate or of one node's result.
    #[serde(default)]
    pub candidate_id: Option<String>,
    #[serde(default)]
    pub attempt_id: Option<String>,
    /// Latest attempt of a node, for clients that know no attempt ID.
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(default = "default_chunk")]
    pub limit: usize,
}

fn default_chunk() -> usize {
    64 * 1024
}

/// Position in a list ordered by time, newest first: `<milliseconds>.<id>`.
fn parse_cursor(cursor: Option<&str>) -> Result<Option<(u64, String)>> {
    let Some(text) = cursor else { return Ok(None) };
    match text.split_once('.').and_then(|(at, id)| Some((at.parse::<i64>().ok()?, id))) {
        Some((at, id)) if at >= 0 && !id.is_empty() => Ok(Some((at as u64, id.to_owned()))),
        _ => fail(ErrorCode::InvalidArgument, "malformed cursor"),
    }
}

/// Cuts the extra item that shows there is a next page and returns the cursor to it.
fn next_cursor<T>(items: &mut Vec<T>, limit: usize, at: impl Fn(&T) -> (u64, &str)) -> Option<String> {
    let more = items.len() > limit;
    items.truncate(limit);
    items.last().filter(|_| more).map(|last| {
        let (ms, id) = at(last);
        format!("{ms}.{id}")
    })
}

/// Up to `limit` bytes around `offset`, starting and ending between characters. `read` fills
/// at most the requested number of bytes from a position.
fn piece(offset: u64, limit: usize, read: impl Fn(u64, usize) -> Result<Vec<u8>>) -> Result<(u64, String)> {
    let mut start = offset.saturating_sub(3);
    // At least four bytes, so every request makes progress past any character.
    let bytes = read(start, limit.clamp(4, MAX_CHUNK) + (offset - start) as usize)?;
    let boundary = |i: &usize| bytes.get(*i).is_none_or(|b| b & 0xC0 != 0x80);
    let skip = (0..=((offset - start) as usize).min(bytes.len())).rev().find(boundary).unwrap_or(0);
    start += skip as u64;
    let rest = &bytes[skip..];
    let valid = match std::str::from_utf8(rest) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&rest[..e.valid_up_to()]).unwrap_or(""),
    };
    Ok((start, valid.to_owned()))
}

/// The result of the last verification that ended, or `None` while `instance` runs one.
fn settled<'a>(g: &'a TaskGraph, instance: &str) -> Option<&'a IntegrationRecord> {
    g.integration.as_ref().filter(|r| r.running_in.as_deref() != Some(instance))
}

fn summary(g: &TaskGraph, bound: bool, instance: &str) -> Value {
    let result = settled(g, instance);
    let count = |s: NodeStatus| g.nodes.iter().filter(|n| n.status == s).count();
    let pending = g.integration.as_ref().and_then(IntegrationRecord::pending_approval);
    json!({
        "id": g.id,
        "version": g.version,
        "title": g.title,
        "status": g.status,
        "buddy_id": g.buddy_id,
        // The team that runs this graph. It is steered there and is no task of its own.
        "team_id": g.owner.as_ref().and_then(|o| o.team_id.as_deref()),
        // Spelled as the projects are, which it is compared with.
        "repo_path": normalize_windows_drive_path(Path::new(&g.repo_path)),
        "repo_identity": g.repo.id(),
        // Whether the graph belongs to the directory this workspace is bound to now.
        "workspace_bound": bound,
        "target_branch": g.target_branch,
        // The only reference an approval creates.
        "target_ref": format!("refs/heads/{}", g.publish_branch()),
        "base_commit": g.base_commit,
        "started_at_ms": g.started_at_ms,
        "budget_limit": g.budget.total,
        "budget_reserved": g.budget.reserved,
        "budget_spent": g.budget.consumed,
        "budget_unknown": g.budget.unknown,
        "created_at_ms": g.created_at_ms,
        "updated_at_ms": g.updated_at_ms,
        "node_count": g.nodes.len(),
        "completed_count": count(NodeStatus::Completed),
        "failed_count": count(NodeStatus::Failed),
        "running_count": count(NodeStatus::Running),
        "attention_count": count(NodeStatus::Reconciling) + count(NodeStatus::Blocked),
        "pending_approval_candidate_sha": pending.as_ref().map(|p| &p.candidate_sha),
        "pending_approval_expected_target_sha": pending.as_ref().map(|p| &p.expected_target_sha),
        "pending_approval_test_digest": pending.as_ref().map(|p| &p.test_digest),
        "integration_generation": g.integration_generation,
        // Its combo test is running right now; there is no result to show yet.
        "verifying": g.integration.is_some() && result.is_none(),
        "integration_status": result.map(outcome_name),
        "last_error": g.last_error.as_deref().map(|e| clip(e, 300)),
    })
}

fn outcome_name(r: &IntegrationRecord) -> Value {
    serde_json::to_value(&r.outcome).map(|v| v["status"].clone()).unwrap_or(Value::Null)
}

/// Memories as the desktop reads them.
pub fn memory_views(entries: &[MemoryEntry]) -> Result<Value> {
    let mut v = serde_json::to_value(entries)?;
    for m in v.as_array_mut().into_iter().flatten() {
        m["deleted"] = m["logical_deleted"].clone();
    }
    Ok(v)
}

/// `made` is what the node's latest attempt left, once it has ended.
fn node_view(n: &TaskNode, made: Option<&Artifact>, cap: usize) -> Value {
    let diff = made.map_or("", |a| a.diff.as_str());
    json!({
        "ready": made.is_some(),
        "id": n.id,
        "title": n.title,
        "goal": n.goal,
        "non_goals": n.non_goals,
        "deps": n.deps,
        "allowed_paths": n.allowed_paths,
        "allowed_read_paths": n.allowed_read_paths,
        "verify_cmd": n.verify_cmd,
        "budget_units": n.budget_units,
        "depth": n.depth,
        "policy": n.policy,
        "status": n.status,
        "run_count": n.run_count,
        "attempt_id": n.attempt_id,
        "candidate_sha": n.candidate_commit,
        "changed_files": n.changed_files,
        "diff": clip(diff, cap),
        "diff_total_bytes": n.diff_total_bytes,
        "diff_truncated": diff.len() > cap || !n.diff_complete,
        "log_total_bytes": n.log_total_bytes,
        "summary": n.summary,
    })
}

impl M1Engine {
    /// Compact state for polling. `scale` shrinks the lists until the reply fits.
    pub fn overview(&self, session: &AuthenticatedSession) -> Result<Value> {
        session.require_user()?;
        let mut scale = 40usize;
        loop {
            let v = self.overview_scaled(session, scale)?;
            if scale <= 1 || serde_json::to_vec(&v)?.len() <= MAX_OVERVIEW_BYTES {
                return Ok(v);
            }
            scale /= 2;
        }
    }

    fn overview_scaled(&self, session: &AuthenticatedSession, limit: usize) -> Result<Value> {
        let shorten = |v: &mut Value| {
            let content = v["content"].as_str().unwrap_or("").to_owned();
            v["content_truncated"] = (content.len() > 1000).into();
            v["content"] = clip(&content, 1000).into();
        };
        let pending: Vec<Value> = self.summaries(&self.page_graphs(None, MAX_PENDING, true)?);
        // Before the lists, see [`M1Engine::memory_revision`].
        let memory_revision = self.memory_revision()?;
        let mut memories = memory_views(&self.list_memories(session, limit)?)?;
        let mut proposals = serde_json::to_value(self.list_proposals(session, limit)?)?;
        memories.as_array_mut().into_iter().flatten().for_each(|m| {
            shorten(m);
        });
        proposals.as_array_mut().into_iter().flatten().for_each(shorten);
        Ok(json!({
            "account_id": self.account_id(),
            "local_device_id": self.local_device_id(),
            "workspace_id": self.workspace_id(),
            "workspace_dir": self.workspace_dir().map(normalize_windows_drive_path),
            "db_path": self.replica_path().display().to_string(),
            "repo_identity": self.repo_identity(),
            "buddies": self.list_buddies()?,
            "personas": self.list_personas()?,
            "theme": self.get_theme()?,
            "theme_presets": ThemeConfig::builtins(),
            "layout": self.get_layout()?,
            "layout_presets": LayoutConfig::presets(),
            "plugins": self.list_plugins()?,
            "codex": self.codex_capabilities(),
            "graphs": self.summaries(&self.recent_graphs(limit)?),
            "pending_graphs": pending,
            "pending_graph_total": self.pending_graph_count()?,
            "pending_proposal_total": self.pending_proposal_count(session)?,
            "memory_revision": memory_revision,
            "memories": memories,
            "proposals": proposals,
            "audit_log": self.audit_log(limit)?,
        }))
    }

    fn summaries(&self, graphs: &[TaskGraph]) -> Vec<Value> {
        graphs.iter().map(|g| summary(g, self.is_bound(g), &self.instance)).collect()
    }

    /// One page of all graphs, or of those waiting for the user, newest first.
    pub fn list_graphs(
        &self,
        cursor: Option<&str>,
        limit: Option<usize>,
        pending_only: bool,
    ) -> Result<Value> {
        let limit = limit.unwrap_or(50).clamp(1, MAX_GRAPH_PAGE);
        let mut graphs = self.page_graphs(parse_cursor(cursor)?.as_ref(), limit + 1, pending_only)?;
        let next = next_cursor(&mut graphs, limit, |g| (g.created_at_ms, &g.id));
        Ok(json!({ "graphs": self.summaries(&graphs), "next_cursor": next }))
    }

    /// One page of live memories the user may see on this device, newest first.
    pub fn list_memory_page(
        &self,
        session: &AuthenticatedSession,
        cursor: Option<&str>,
        limit: Option<usize>,
        scope: Option<&MemoryScope>,
    ) -> Result<Value> {
        let limit = limit.unwrap_or(50).clamp(1, MAX_MEMORY_PAGE);
        let revision = self.memory_revision()?;
        let mut entries = self.page_memories(session, parse_cursor(cursor)?.as_ref(), limit + 1, scope)?;
        let next = next_cursor(&mut entries, limit, |m| (m.updated_at_ms, &m.id));
        Ok(json!({ "memories": memory_views(&entries)?, "next_cursor": next, "memory_revision": revision }))
    }

    /// Everything about one graph, with diffs cut to a preview. All of it, the texts included,
    /// is read at one moment.
    pub fn graph_detail(&self, graph_id: &str) -> Result<Value> {
        let binding = self.binding_id();
        let mut conn = self.db();
        let tx = conn.transaction()?;
        let g = store::load(&tx, graph_id)?;
        self.render(&tx, &g, g.binding_id == binding)
    }

    /// Like [`M1Engine::graph_detail`] for the state a change has just returned, even if the
    /// graph has moved on since. Texts belong to an attempt or candidate and never to another.
    pub fn detail_of(&self, g: &TaskGraph) -> Result<Value> {
        let bound = self.is_bound(g);
        self.render(&self.db(), g, bound)
    }

    fn render(&self, conn: &Connection, g: &TaskGraph, bound: bool) -> Result<Value> {
        let cap = PREVIEW_EACH.min(PREVIEW_TOTAL / (g.nodes.len() + 1));
        let mut v = summary(g, bound, &self.instance);
        let mut nodes = Vec::new();
        for n in &g.nodes {
            let made =
                n.attempt_id.as_deref().map(|a| store::artifact(conn, &g.id, a)).transpose()?.flatten();
            nodes.push(node_view(n, made.as_ref(), cap));
        }
        v["goal"] = json!(g.goal);
        v["project_id"] = json!(g.project_id);
        v["combo_test_cmd"] = json!(g.combo_test_cmd);
        v["max_concurrency"] = json!(g.max_concurrency);
        v["max_depth"] = json!(g.max_depth);
        v["nodes"] = nodes.into();
        v["integration"] = match settled(g, &self.instance) {
            None => Value::Null,
            Some(r) => {
                let made = r
                    .candidate_sha
                    .as_deref()
                    .map(|c| store::artifact(conn, &g.id, c))
                    .transpose()?
                    .flatten();
                let diff = made.map_or(String::new(), |a| a.diff);
                json!({
                    "status": outcome_name(r),
                    "outcome": r.outcome,
                    "candidate_id": r.candidate_sha,
                    "candidate_sha": r.candidate_sha,
                    "version": r.version,
                    "generation": r.generation,
                    "expected_target_sha": r.expected_target_sha,
                    "test_digest": r.test_digest,
                    "merged_nodes": r.merged_nodes,
                    "tests_run": r.tests_run,
                    "message": r.message,
                    "output": clip(&r.test_output, PREVIEW_EACH),
                    "output_truncated": r.test_output.len() > PREVIEW_EACH,
                    "diff": clip(&diff, cap),
                    "diff_total_bytes": r.diff_total_bytes,
                    "diff_truncated": diff.len() > cap || !r.diff_complete || (diff.len() as u64) < r.diff_total_bytes,
                    "merge_in_progress": g.status == GraphStatus::Merging,
                })
            }
        };
        Ok(v)
    }

    /// One piece of a diff between two fixed commits, computed in the graph's own repository.
    ///
    /// All pieces of one source carry the same `version` and `total_bytes`, the size of the
    /// whole diff. `complete` says whether reading on leads to its end. After the repository
    /// was removed, a stored beginning is served, and `complete` only if it is everything.
    ///
    /// `ready` is false for an attempt without a stored result, whether it is still running or
    /// will never have one; `attempt_status` tells which. Nothing of another attempt is shown.
    pub fn diff_chunk(&self, q: &DiffQuery) -> Result<Value> {
        let conn = self.db();
        let g = store::load(&conn, &q.graph_id)?;
        let not_here = |what: &str, id: &str| {
            M1Error::new(ErrorCode::NotFound, format!("{what} {:?} in graph {}", clip(id, 80), g.id))
        };
        let record = g.integration.as_ref();
        let latest = record.and_then(|r| r.candidate_sha.as_ref());
        let mut attempt = q.attempt_id.clone();
        let mut candidate = q.candidate_id.clone();
        match (&attempt, &candidate) {
            (Some(_), Some(_)) => {
                return fail(ErrorCode::InvalidArgument, "name a candidate or an attempt, not both");
            }
            (None, None) if q.node_id.is_empty() => candidate = latest.cloned(),
            (None, None) => attempt = g.node(&q.node_id)?.attempt_id.clone(),
            (None, Some(c)) if latest != Some(c) => {
                let node = g.nodes.iter().find(|n| n.candidate_commit.as_ref() == Some(c));
                attempt =
                    Some(node.and_then(|n| n.attempt_id.clone()).ok_or_else(|| not_here("candidate", c))?);
            }
            _ => {}
        }
        let run = attempt
            .as_deref()
            .map(|id| store::attempt(&conn, &g.id, id)?.ok_or_else(|| not_here("attempt", id)))
            .transpose()?;
        if attempt.is_none() && candidate.is_none() && q.node_id.is_empty() {
            return Err(not_here("candidate", ""));
        }
        let owner = attempt.as_ref().or(candidate.as_ref());
        let made = owner.map(|o| store::artifact(&conn, &g.id, o)).transpose()?.flatten();
        drop(conn);
        let status = run.as_ref().map(|a| a.status.as_str());
        let version = run.as_ref().map(|a| a.token).or(record.map(|r| r.version));
        let Some(made) = made else {
            return Ok(json!({
                "graph_id": g.id, "node_id": q.node_id, "candidate_id": candidate, "attempt_id": attempt,
                "attempt_status": status, "ready": false, "version": version, "offset": 0, "next_offset": 0,
                "total_bytes": 0, "complete": false, "truncated": false, "eof": true, "chunk": "",
            }));
        };

        let repo = match self.work.find(&self.db(), WorkdirKind::GraphRepo, &g.id) {
            Ok(dir) => dir.map(|d| GraphRepo::open(&d.path)),
            Err(_) => None,
        };
        let ends = match (&repo, &attempt, &candidate) {
            (Some(r), Some(id), _) => r.attempt(id)?,
            (Some(_), None, Some(c)) => Some((g.base_commit.clone(), c.clone())),
            _ => None,
        };
        if let (Some(_), Some((_, commit))) = (&attempt, &ends) {
            candidate = Some(commit.clone());
        }

        let file = match (&repo, &ends) {
            (Some(repo), Some((from, to))) => match repo.diff_file(from, to).and_then(|p| Ok(File::open(p)?))
            {
                Ok(f) => Some(f),
                // Removed a moment ago, because the graph was finished meanwhile.
                Err(_) if !repo.exists() => None,
                Err(e) => return Err(e),
            },
            _ => None,
        };
        let (total, available, (start, text)) = if let Some(file) = file {
            let total = file.metadata()?.len();
            let available = total.min(self.limits.max_diff_bytes);
            let read = |at: u64, len: usize| {
                let mut out = Vec::new();
                (&file).seek(SeekFrom::Start(at))?;
                (&file).take((available.saturating_sub(at)).min(len as u64)).read_to_end(&mut out)?;
                Ok(out)
            };
            (total, available, piece(q.offset.min(available), q.limit, read)?)
        } else {
            let (body, total) = (&made.diff, made.diff_total);
            let available = (body.len() as u64).min(self.limits.max_diff_bytes);
            let read = |at: u64, len: usize| {
                let bytes = &body.as_bytes()[(at as usize).min(body.len())..available as usize];
                Ok(bytes[..len.min(bytes.len())].to_vec())
            };
            (total, available, piece(q.offset.min(available), q.limit, read)?)
        };
        let complete = available == total;
        let end = start + text.len() as u64;
        // Without more to come, an incomplete diff ends here for the reader as well.
        let at_end = end >= available || text.is_empty();
        Ok(json!({
            "graph_id": g.id,
            "node_id": q.node_id,
            "candidate_id": candidate,
            "attempt_id": attempt,
            "attempt_status": status,
            "ready": true,
            "version": version,
            "offset": start,
            "next_offset": if at_end { total } else { end },
            "total_bytes": total,
            "complete": complete,
            "truncated": !complete,
            "eof": at_end,
            "chunk": text,
        }))
    }

    /// One chunk of an attempt's log, cut at character boundaries. Without an attempt ID it is
    /// that of the node's latest one, whose ID the reply names. `ready` as in
    /// [`M1Engine::diff_chunk`].
    pub fn log_chunk(
        &self,
        graph_id: &str,
        node_id: &str,
        attempt_id: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Value> {
        let conn = self.db();
        let g = store::load(&conn, graph_id)?;
        let node = g.node(node_id)?;
        let attempt = attempt_id.or(node.attempt_id.as_deref());
        let run = attempt.map(|id| store::attempt(&conn, graph_id, id)).transpose()?.flatten();
        if attempt_id.is_some() && run.as_ref().is_none_or(|r| r.node_id != node_id) {
            return fail(
                ErrorCode::NotFound,
                format!("attempt {:?} of node {node_id}", attempt.map(|a| clip(a, 80))),
            );
        }
        let made = attempt.map(|id| store::artifact(&conn, graph_id, id)).transpose()?.flatten();
        let ready = made.is_some();
        let body = made.map_or(String::new(), |a| a.log);
        let start = body.floor_char_boundary(offset);
        // At least four bytes, so every request makes progress past any character.
        let end = body.floor_char_boundary(start.saturating_add(limit.clamp(4, MAX_CHUNK)));
        Ok(json!({
            "graph_id": graph_id,
            "node_id": node_id,
            "attempt_id": attempt,
            "attempt_status": run.map(|r| r.status),
            "ready": ready,
            "offset": start,
            "next_offset": end,
            "total_bytes": body.len(),
            "eof": end >= body.len(),
            "text": &body[start..end],
        }))
    }
}
