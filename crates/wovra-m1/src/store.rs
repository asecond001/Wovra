//! Durable task graphs, attempts, logs, the budget ledger and the merge ledger.
//!
//! All graph changes go through [`mutate`]: one immediate transaction that loads the current
//! rows, applies a closure and writes only what changed, each row conditioned on the version
//! it was read at. There is no operation that overwrites a whole graph from an older copy.

use crate::{
    error::{ErrorCode, Result, fail},
    graph::{BudgetView, TaskGraph, TaskNode},
    process::Recorded,
    util::now_wall_ms,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

pub(crate) const SCHEMA: &str = "
CREATE TABLE m1_graph (
  id TEXT PRIMARY KEY, version INTEGER NOT NULL, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
  -- Copies of facts in the body, so lists and recovery can select on them.
  status TEXT NOT NULL, started INTEGER NOT NULL, attention INTEGER NOT NULL, body TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX m1_graph_created ON m1_graph (created_at_ms, id);
CREATE INDEX m1_graph_updated ON m1_graph (updated_at_ms, id);
CREATE INDEX m1_graph_attention ON m1_graph (created_at_ms, id) WHERE attention = 1;
CREATE INDEX m1_graph_resumable ON m1_graph (created_at_ms, id) WHERE status = 'running' AND started = 1;
CREATE TABLE m1_node (
  graph_id TEXT NOT NULL REFERENCES m1_graph(id), node_id TEXT NOT NULL, position INTEGER NOT NULL,
  version INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (graph_id, node_id)
) WITHOUT ROWID;
CREATE TABLE m1_attempt (
  id TEXT PRIMARY KEY, graph_id TEXT NOT NULL, node_id TEXT NOT NULL, token INTEGER NOT NULL,
  phase TEXT NOT NULL, engine TEXT NOT NULL, status TEXT NOT NULL,
  started_at_ms INTEGER NOT NULL, finished_at_ms INTEGER, detail TEXT NOT NULL DEFAULT '',
  UNIQUE (graph_id, node_id, token)
) WITHOUT ROWID;
CREATE INDEX m1_attempt_status ON m1_attempt (status);
CREATE TABLE m1_process (
  owner TEXT NOT NULL, pid INTEGER NOT NULL, start TEXT NOT NULL, PRIMARY KEY (owner, pid)
) WITHOUT ROWID;
CREATE TABLE m1_budget_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT, graph_id TEXT NOT NULL, node_id TEXT NOT NULL,
  reservation INTEGER NOT NULL, kind TEXT NOT NULL, units INTEGER NOT NULL, at_ms INTEGER NOT NULL,
  UNIQUE (graph_id, node_id, reservation, kind)
);
CREATE TABLE m1_merge_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT, graph_id TEXT NOT NULL, repo_key TEXT NOT NULL,
  target_ref TEXT NOT NULL, base_sha TEXT NOT NULL, expected_target_sha TEXT NOT NULL,
  candidate_sha TEXT NOT NULL, test_digest TEXT NOT NULL, status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '', created_at_ms INTEGER NOT NULL, finished_at_ms INTEGER
);
CREATE UNIQUE INDEX m1_merge_pending ON m1_merge_ledger (repo_key, target_ref) WHERE status = 'pending';
";

/// What an attempt or an integrated candidate produced. `owner` is the attempt ID or the
/// candidate commit, never the node, so a later attempt cannot be shown an earlier one's work.
pub(crate) const ARTIFACT_SCHEMA: &str = "
CREATE TABLE m1_artifact (
  graph_id TEXT NOT NULL REFERENCES m1_graph(id), owner TEXT NOT NULL, changed_files TEXT NOT NULL,
  diff TEXT NOT NULL, diff_total INTEGER NOT NULL, diff_complete INTEGER NOT NULL, log TEXT NOT NULL,
  PRIMARY KEY (graph_id, owner)
) WITHOUT ROWID;
";

/// Moves the texts that version 3 kept per node to the attempt they came from.
///
/// Version 3 replaced a node's texts in the transaction that ended an attempt as `completed`
/// or `failed`. They are that attempt's if the node still names it; after any other end they
/// are from an earlier one. Then nobody can tell which, so they are dropped, together with
/// what the node shows about them.
pub(crate) const MIGRATE_BLOBS: &str = "
CREATE TEMP TABLE m1_produced AS
  SELECT n.graph_id, n.node_id FROM m1_node n JOIN m1_attempt a
    ON a.id = json_extract(n.body, '$.attempt_id') AND a.graph_id = n.graph_id AND a.node_id = n.node_id
       AND a.token = json_extract(n.body, '$.attempt_token')
  WHERE a.status IN ('completed', 'failed') AND json_extract(n.body, '$.status') NOT IN ('running', 'queued');
INSERT INTO m1_artifact
  SELECT n.graph_id, json_extract(n.body, '$.attempt_id'), COALESCE(json_extract(n.body, '$.changed_files'), '[]'),
         COALESCE(d.body, ''), COALESCE(json_extract(n.body, '$.diff_total_bytes'), 0),
         COALESCE(json_extract(n.body, '$.diff_complete'), 0),
         COALESCE(l.body, '')
  FROM m1_node n JOIN m1_produced p ON p.graph_id = n.graph_id AND p.node_id = n.node_id
  LEFT JOIN m1_blob d ON d.graph_id = n.graph_id AND d.node_id = n.node_id AND d.kind = 'diff'
  LEFT JOIN m1_blob l ON l.graph_id = n.graph_id AND l.node_id = n.node_id AND l.kind = 'log'
  WHERE d.body IS NOT NULL OR l.body IS NOT NULL;
UPDATE m1_node SET version = version + 1, body = json_set(body,
    '$.changed_files', json('[]'), '$.diff_total_bytes', 0, '$.diff_complete', json('true'), '$.log_total_bytes', 0)
  WHERE (graph_id, node_id) NOT IN (SELECT graph_id, node_id FROM m1_produced);
UPDATE m1_node SET body = json_set(body, '$.baseline_commit', NULL, '$.candidate_commit', NULL)
  WHERE (graph_id, node_id) NOT IN (SELECT graph_id, node_id FROM m1_produced)
    AND json_extract(body, '$.status') <> 'completed';
DROP TABLE m1_produced;
INSERT INTO m1_artifact
  SELECT g.id, json_extract(g.body, '$.integration.candidate_sha'), '[]', b.body,
         COALESCE(json_extract(g.body, '$.integration.diff_total_bytes'), 0),
         COALESCE(json_extract(g.body, '$.integration.diff_complete'), 0), ''
  FROM m1_graph g JOIN m1_blob b ON b.graph_id = g.id AND b.node_id = '' AND b.kind = 'diff'
  WHERE json_extract(g.body, '$.integration.candidate_sha') IS NOT NULL;
DROP TABLE m1_blob;
";

/// Takes back every open approval of version 3, which did not record the verification it came
/// from: a later one may have been interrupted since, and the approval survived it. The
/// candidate stays visible but has to be verified again, and that verification has a number of
/// its own. Published graphs and those with an
/// unsettled merge are left as they are.
pub(crate) const REVOKE_APPROVALS: &str = "
UPDATE m1_graph SET version = version + 1,
    attention = EXISTS (SELECT 1 FROM m1_node n WHERE n.graph_id = m1_graph.id
                        AND json_extract(n.body, '$.status') = 'reconciling'),
    body = json_set(body, '$.integration_generation', 1, '$.integration.test_digest', NULL, '$.integration.tests_run', json('false'),
      '$.integration.message',
      'verified by an earlier version, which did not record enough to rely on it; verify it again',
      '$.integration.outcome', json_object('status', 'unverified',
        'candidate_sha', json_extract(body, '$.integration.candidate_sha'),
        'merged_nodes', json_extract(body, '$.integration.merged_nodes')))
  WHERE status NOT IN ('merged', 'handed_off', 'merging')
    AND id NOT IN (SELECT graph_id FROM m1_merge_ledger WHERE status = 'pending')
    AND json_extract(body, '$.integration.outcome.status') IN ('verified_candidate', 'target_checked_out');
";

struct Loaded {
    graph: TaskGraph,
    graph_body: String,
    /// Version and stored body per node, in `graph.nodes` order.
    nodes: Vec<(i64, String)>,
}

/// Node rows are stored separately and the budget is derived, so neither is in the body.
fn graph_body(graph: &TaskGraph) -> Result<String> {
    let mut v = serde_json::to_value(graph)?;
    if let Some(o) = v.as_object_mut() {
        for key in ["nodes", "budget", "version", "updated_at_ms"] {
            o.remove(key);
        }
    }
    Ok(v.to_string())
}

fn load_row(conn: &Connection, id: &str) -> Result<Loaded> {
    let row: Option<(i64, i64, String)> = conn
        .query_row("SELECT version, updated_at_ms, body FROM m1_graph WHERE id = ?1", [id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((version, updated, body)) = row else {
        return fail(ErrorCode::NotFound, format!("task graph {:?}", crate::util::clip(id, 80)));
    };
    let mut value: serde_json::Value = serde_json::from_str(&body)?;
    value["version"] = version.into();
    value["updated_at_ms"] = updated.into();
    let mut graph: TaskGraph = serde_json::from_value(value)?;
    let mut st =
        conn.prepare_cached("SELECT version, body FROM m1_node WHERE graph_id = ?1 ORDER BY position")?;
    let nodes: Vec<(i64, String)> =
        st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
    graph.nodes =
        nodes.iter().map(|(_, b)| Ok(serde_json::from_str::<TaskNode>(b)?)).collect::<Result<_>>()?;
    graph.budget = budget(conn, id, graph.budget_total(conn)?)?;
    Ok(Loaded { graph_body: graph_body(&graph)?, graph, nodes })
}

impl TaskGraph {
    fn budget_total(&self, conn: &Connection) -> Result<u64> {
        let total: i64 = conn.query_row(
            "SELECT units FROM m1_budget_ledger WHERE graph_id = ?1 AND node_id = '' AND kind = 'total'",
            [&self.id],
            |r| r.get(0),
        )?;
        Ok(total as u64)
    }
}

pub(crate) fn load(conn: &Connection, id: &str) -> Result<TaskGraph> {
    Ok(load_row(conn, id)?.graph)
}

fn ids(conn: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<Vec<String>> {
    let mut st = conn.prepare_cached(sql)?;
    let ids = st.query_map(args, |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    Ok(ids)
}

pub(crate) fn recent_ids(conn: &Connection, limit: usize) -> Result<Vec<String>> {
    ids(conn, "SELECT id FROM m1_graph ORDER BY updated_at_ms DESC, id DESC LIMIT ?1", [limit as i64])
}

/// Newest first. Creation order never changes, so pages neither repeat nor skip a graph.
pub(crate) fn page_ids(
    conn: &Connection,
    before: Option<&(u64, String)>,
    limit: usize,
    pending_only: bool,
) -> Result<Vec<String>> {
    let (at, id) = before.map_or((i64::MAX, ""), |(at, id)| (*at as i64, id.as_str()));
    ids(
        conn,
        "SELECT id FROM m1_graph WHERE (created_at_ms, id) < (?1, ?2) AND (?4 = 0 OR attention = 1)
         ORDER BY created_at_ms DESC, id DESC LIMIT ?3",
        params![at, id, limit as i64, pending_only],
    )
}

pub(crate) fn attention_count(conn: &Connection) -> Result<u64> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM m1_graph WHERE attention = 1", [], |r| r.get(0))?;
    Ok(n as u64)
}

/// Every graph whose start was accepted and that is not finished, however many there are.
pub(crate) fn resumable_ids(conn: &Connection) -> Result<Vec<String>> {
    ids(
        conn,
        "SELECT id FROM m1_graph WHERE status = 'running' AND started = 1 ORDER BY created_at_ms, id",
        [],
    )
}

/// Durable table of trusted prior session resume records (ADR-002 §2.1 #2).
/// Additive (`IF NOT EXISTS`) so existing v4 databases upgrade cleanly without breaking schema checks.
pub(crate) const RESUME_SESSIONS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS m1_resume_sessions (
  session_id TEXT PRIMARY KEY,
  body TEXT NOT NULL
) WITHOUT ROWID;
";

pub(crate) fn ensure_resume_sessions_table(conn: &Connection) -> Result<()> {
    conn.execute_batch(RESUME_SESSIONS_SCHEMA)?;
    Ok(())
}

/// Durable table of unresolved `Indeterminate` / unproven stop records (ADR-002 §2.4, P0 #3).
/// Persists across engine restarts even if attempt workdirs disappear or `m1_process` reads 0,
/// keeping slots/path locks held and blocking retry/reclaim until positive proof or explicit
/// operator isolation.
pub(crate) const PENDING_STOP_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS m1_pending_stop (
  attempt_id TEXT PRIMARY KEY,
  graph_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  requires_isolation INTEGER NOT NULL DEFAULT 1,
  recorded_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingStopRecord {
    pub reason: String,
    pub requires_isolation: bool,
}

pub(crate) fn ensure_pending_stop_table(conn: &Connection) -> Result<()> {
    conn.execute_batch(PENDING_STOP_SCHEMA)?;
    // Upgrade earlier databases created before `requires_isolation` column existed.
    let has_col: bool = conn
        .prepare("PRAGMA table_info(m1_pending_stop)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(std::result::Result::ok)
        .any(|name| name == "requires_isolation");
    if !has_col {
        conn.execute(
            "ALTER TABLE m1_pending_stop ADD COLUMN requires_isolation INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    Ok(())
}

pub(crate) fn put_pending_stop(
    conn: &Connection,
    attempt_id: &str,
    graph_id: &str,
    node_id: &str,
    reason: &str,
    requires_isolation: bool,
) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO m1_pending_stop
         (attempt_id, graph_id, node_id, reason, requires_isolation, recorded_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![attempt_id, graph_id, node_id, reason, i64::from(requires_isolation), now_wall_ms() as i64],
    )?;
    Ok(())
}

pub(crate) fn get_pending_stop(conn: &Connection, attempt_id: &str) -> Result<Option<PendingStopRecord>> {
    Ok(conn
        .query_row(
            "SELECT reason, requires_isolation FROM m1_pending_stop WHERE attempt_id = ?1",
            [attempt_id],
            |r| Ok(PendingStopRecord { reason: r.get(0)?, requires_isolation: r.get::<_, i64>(1)? != 0 }),
        )
        .optional()?)
}

pub(crate) fn delete_pending_stop(conn: &Connection, attempt_id: &str) -> Result<()> {
    conn.execute("DELETE FROM m1_pending_stop WHERE attempt_id = ?1", [attempt_id])?;
    Ok(())
}

pub(crate) fn load_all_pending_stops(conn: &Connection) -> Result<Vec<(String, PendingStopRecord)>> {
    let mut st = conn.prepare("SELECT attempt_id, reason, requires_isolation FROM m1_pending_stop")?;
    let rows = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                PendingStopRecord { reason: r.get(1)?, requires_isolation: r.get::<_, i64>(2)? != 0 },
            ))
        })?
        .collect::<std::result::Result<_, _>>()?;
    Ok(rows)
}

pub(crate) fn put_resume_session(
    conn: &Connection,
    session_id: &str,
    record: &crate::adapter::PersistedSessionRecord,
) -> Result<()> {
    let body = serde_json::to_string(record)?;
    conn.execute(
        "INSERT OR REPLACE INTO m1_resume_sessions (session_id, body) VALUES (?1, ?2)",
        params![session_id, body],
    )?;
    Ok(())
}

pub(crate) fn delete_resume_session(conn: &Connection, session_id: &str) -> Result<()> {
    conn.execute("DELETE FROM m1_resume_sessions WHERE session_id = ?1", [session_id])?;
    Ok(())
}

pub(crate) fn load_all_resume_sessions(
    conn: &Connection,
) -> Result<Vec<(String, crate::adapter::PersistedSessionRecord)>> {
    let mut st = conn.prepare("SELECT session_id, body FROM m1_resume_sessions")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (sid, body) = row?;
        if let Ok(rec) = serde_json::from_str(&body) {
            out.push((sid, rec));
        }
    }
    Ok(out)
}

pub(crate) fn any_graph(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row("SELECT EXISTS (SELECT 1 FROM m1_graph)", [], |r| r.get(0))?)
}

fn status_name(graph: &TaskGraph) -> Result<String> {
    Ok(serde_json::to_value(graph.status)?.as_str().unwrap_or_default().to_owned())
}

/// Inserts a new graph with its budget reservations. An existing ID is never reused.
pub(crate) fn insert(conn: &mut Connection, graph: &TaskGraph, budget_total: u64) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let taken: bool =
        tx.query_row("SELECT EXISTS (SELECT 1 FROM m1_graph WHERE id = ?1)", [&graph.id], |r| r.get(0))?;
    if taken {
        return fail(ErrorCode::GraphExists, format!("graph {} already exists", graph.id));
    }
    tx.execute(
        "INSERT INTO m1_graph (id, version, created_at_ms, updated_at_ms, status, started, attention, body)
         VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            graph.id,
            graph.created_at_ms as i64,
            graph.updated_at_ms as i64,
            status_name(graph)?,
            graph.started_at_ms.is_some(),
            graph.needs_attention(),
            graph_body(graph)?
        ],
    )?;
    ledger(&tx, &graph.id, "", 0, "total", budget_total)?;
    for (i, n) in graph.nodes.iter().enumerate() {
        tx.execute(
            "INSERT INTO m1_node (graph_id, node_id, position, version, body) VALUES (?1, ?2, ?3, 1, ?4)",
            params![graph.id, n.id, i as i64, serde_json::to_string(n)?],
        )?;
        ledger(&tx, &graph.id, &n.id, 1, "reserve", n.budget_units)?;
    }
    tx.commit()?;
    Ok(())
}

/// Applies `change` to the current state of a graph and persists the result atomically.
pub(crate) fn mutate<T>(
    conn: &mut Connection,
    id: &str,
    change: impl FnOnce(&Transaction<'_>, &mut TaskGraph) -> Result<T>,
) -> Result<(TaskGraph, T)> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Loaded { mut graph, graph_body: old_body, nodes } = load_row(&tx, id)?;
    let out = change(&tx, &mut graph)?;
    let mut changed = false;
    for (node, (version, old)) in graph.nodes.iter().zip(&nodes) {
        let body = serde_json::to_string(node)?;
        if body == *old {
            continue;
        }
        changed = true;
        let rows = tx.execute(
            "UPDATE m1_node SET version = version + 1, body = ?4 WHERE graph_id = ?1 AND node_id = ?2 AND version = ?3",
            params![id, node.id, version, body],
        )?;
        if rows != 1 {
            return fail(ErrorCode::VersionConflict, format!("node {} changed concurrently", node.id));
        }
    }
    let body = graph_body(&graph)?;
    if changed || body != old_body {
        graph.updated_at_ms = now_wall_ms();
        let rows = tx.execute(
            "UPDATE m1_graph SET version = version + 1, updated_at_ms = ?3, body = ?4, status = ?5, started = ?6,
                                 attention = ?7 WHERE id = ?1 AND version = ?2",
            params![
                id,
                graph.version as i64,
                graph.updated_at_ms as i64,
                body,
                status_name(&graph)?,
                graph.started_at_ms.is_some(),
                graph.needs_attention()
            ],
        )?;
        if rows != 1 {
            return fail(ErrorCode::VersionConflict, format!("graph {id} changed concurrently"));
        }
        graph.version += 1;
    }
    graph.budget = budget(&tx, id, graph.budget.total)?;
    tx.commit()?;
    Ok((graph, out))
}

// --------------------------------------------------------------------- artifacts

/// Beginning of a diff with the size and completeness of the whole, plus the log.
#[derive(Debug, Clone, Default)]
pub(crate) struct Artifact {
    pub changed_files: Vec<String>,
    pub diff: String,
    pub diff_total: u64,
    pub diff_complete: bool,
    pub log: String,
}

/// Stored once per owner; the same candidate always has the same diff.
pub(crate) fn put_artifact(conn: &Connection, graph: &str, owner: &str, a: &Artifact) -> Result<()> {
    let files = serde_json::to_string(&a.changed_files)?;
    conn.execute(
        "INSERT INTO m1_artifact VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT DO NOTHING",
        params![graph, owner, files, a.diff, a.diff_total as i64, a.diff_complete, a.log],
    )?;
    Ok(())
}

pub(crate) fn delete_artifact(conn: &Connection, graph: &str, owner: &str) -> Result<()> {
    conn.execute("DELETE FROM m1_artifact WHERE graph_id = ?1 AND owner = ?2", [graph, owner])?;
    Ok(())
}

/// `None` while the owner has not produced anything that was stored.
pub(crate) fn artifact(conn: &Connection, graph: &str, owner: &str) -> Result<Option<Artifact>> {
    let row = conn
        .prepare_cached(
            "SELECT changed_files, diff, diff_total, diff_complete, log FROM m1_artifact WHERE graph_id = ?1 AND owner = ?2",
        )?
        .query_row([graph, owner], |r| {
            Ok((
                r.get::<_, String>(0)?,
                Artifact {
                    changed_files: vec![],
                    diff: r.get(1)?,
                    diff_total: r.get::<_, i64>(2)? as u64,
                    diff_complete: r.get(3)?,
                    log: r.get(4)?,
                },
            ))
        })
        .optional()?;
    row.map(|(files, a)| Ok(Artifact { changed_files: serde_json::from_str(&files)?, ..a })).transpose()
}

// ----------------------------------------------------------------------- attempts

pub(crate) struct RunningAttempt {
    pub id: String,
    pub graph_id: String,
    pub node_id: String,
    pub token: u64,
    pub phase: String,
    pub engine: String,
}

pub(crate) fn insert_attempt(
    tx: &Connection,
    id: &str,
    graph: &str,
    node: &str,
    token: u64,
    engine: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO m1_attempt (id, graph_id, node_id, token, phase, engine, status, started_at_ms)
         VALUES (?1, ?2, ?3, ?4, 'preparing', ?5, 'running', ?6)",
        params![id, graph, node, token as i64, engine, now_wall_ms() as i64],
    )?;
    Ok(())
}

pub(crate) fn attempt_phase(conn: &Connection, id: &str, phase: &str) -> Result<()> {
    conn.execute("UPDATE m1_attempt SET phase = ?2 WHERE id = ?1", [id, phase])?;
    Ok(())
}

/// An attempt of a graph, running or finished.
pub(crate) struct AttemptInfo {
    pub node_id: String,
    pub token: u64,
    pub status: String,
}

pub(crate) fn attempt(conn: &Connection, graph: &str, id: &str) -> Result<Option<AttemptInfo>> {
    let sql = "SELECT node_id, token, status FROM m1_attempt WHERE id = ?1 AND graph_id = ?2";
    let row = |r: &rusqlite::Row<'_>| {
        Ok(AttemptInfo { node_id: r.get(0)?, token: r.get::<_, i64>(1)? as u64, status: r.get(2)? })
    };
    Ok(conn.query_row(sql, [id, graph], row).optional()?)
}

/// Records a child before it may run. `owner` is the attempt or work directory it serves.
pub(crate) fn add_process(conn: &Connection, owner: &str, p: &Recorded) -> Result<()> {
    conn.execute("INSERT OR REPLACE INTO m1_process VALUES (?1, ?2, ?3)", params![owner, p.pid, p.start])?;
    Ok(())
}

pub(crate) fn processes(conn: &Connection, owner: &str) -> Result<Vec<Recorded>> {
    let mut st = conn.prepare_cached("SELECT pid, start FROM m1_process WHERE owner = ?1")?;
    let rows = st.query_map([owner], |r| Ok(Recorded { pid: r.get(0)?, start: r.get(1)? }))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Only after the processes are known to have ended.
pub(crate) fn clear_processes(conn: &Connection, owner: &str) -> Result<()> {
    conn.execute("DELETE FROM m1_process WHERE owner = ?1", [owner])?;
    Ok(())
}

pub(crate) fn finish_attempt(conn: &Connection, id: &str, status: &str, detail: &str) -> Result<()> {
    conn.execute(
        "UPDATE m1_attempt SET status = ?2, detail = ?3, finished_at_ms = ?4 WHERE id = ?1 AND status = 'running'",
        params![id, status, crate::util::clip(detail, 400), now_wall_ms() as i64],
    )?;
    Ok(())
}

pub(crate) fn running_attempts(conn: &Connection) -> Result<Vec<RunningAttempt>> {
    let mut st = conn.prepare(
        "SELECT id, graph_id, node_id, token, phase, engine FROM m1_attempt WHERE status = 'running'",
    )?;
    let rows = st.query_map([], |r| {
        Ok(RunningAttempt {
            id: r.get(0)?,
            graph_id: r.get(1)?,
            node_id: r.get(2)?,
            token: r.get::<_, i64>(3)? as u64,
            phase: r.get(4)?,
            engine: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

// ------------------------------------------------------------------------- budget

/// Appends one entry. Repeating it is a no-op, so recovery may settle twice.
fn ledger(
    conn: &Connection,
    graph: &str,
    node: &str,
    reservation: u64,
    kind: &str,
    units: u64,
) -> Result<()> {
    let Ok(units) = i64::try_from(units) else {
        return fail(ErrorCode::BudgetOverflow, "budget exceeds the supported range");
    };
    conn.execute(
        "INSERT OR IGNORE INTO m1_budget_ledger (graph_id, node_id, reservation, kind, units, at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![graph, node, reservation as i64, kind, units, now_wall_ms() as i64],
    )?;
    Ok(())
}

/// How an open reservation ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settlement {
    Consume,
    Release,
    Unknown,
}

fn open_reservation(conn: &Connection, graph: &str, node: &str) -> Result<Option<(u64, u64)>> {
    Ok(conn
        .query_row(
            "SELECT reservation, units FROM m1_budget_ledger r WHERE graph_id = ?1 AND node_id = ?2 AND kind = 'reserve'
             AND NOT EXISTS (SELECT 1 FROM m1_budget_ledger s WHERE s.graph_id = r.graph_id AND s.node_id = r.node_id
                             AND s.reservation = r.reservation AND s.kind IN ('consume', 'release', 'unknown'))
             ORDER BY reservation DESC LIMIT 1",
            params![graph, node],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
        )
        .optional()?)
}

/// Ends the node's open reservation, if it has one. Each reservation settles exactly once.
pub(crate) fn settle(conn: &Connection, graph: &str, node: &str, how: Settlement) -> Result<()> {
    if let Some((reservation, units)) = open_reservation(conn, graph, node)? {
        let kind = match how {
            Settlement::Consume => "consume",
            Settlement::Release => "release",
            Settlement::Unknown => "unknown",
        };
        ledger(conn, graph, node, reservation, kind, units)?;
    }
    Ok(())
}

/// Makes sure the node has an open reservation, taking new units if the last one settled.
pub(crate) fn reserve(conn: &Connection, graph: &TaskGraph, node: &TaskNode) -> Result<()> {
    if open_reservation(conn, &graph.id, &node.id)?.is_some() {
        return Ok(());
    }
    let view = budget(conn, &graph.id, graph.budget.total)?;
    if node.budget_units > view.available() {
        return fail(
            ErrorCode::BudgetExceeded,
            format!("node {} needs {} units, {} are left", node.id, node.budget_units, view.available()),
        );
    }
    let next: i64 = conn.query_row(
        "SELECT COALESCE(MAX(reservation), 0) + 1 FROM m1_budget_ledger WHERE graph_id = ?1 AND node_id = ?2",
        params![graph.id, node.id],
        |r| r.get(0),
    )?;
    ledger(conn, &graph.id, &node.id, next as u64, "reserve", node.budget_units)
}

fn budget(conn: &Connection, graph: &str, total: u64) -> Result<BudgetView> {
    let sum = |kind: &str| -> Result<u64> {
        let units: i64 = conn.query_row(
            "SELECT COALESCE(SUM(units), 0) FROM m1_budget_ledger WHERE graph_id = ?1 AND kind = ?2",
            params![graph, kind],
            |r| r.get(0),
        )?;
        Ok(units as u64)
    };
    let (consumed, unknown) = (sum("consume")?, sum("unknown")?);
    let reserved =
        sum("reserve")?.saturating_sub(sum("release")?).saturating_sub(consumed).saturating_sub(unknown);
    Ok(BudgetView { total, reserved, consumed, unknown })
}

// ------------------------------------------------------------------- merge ledger

#[derive(Debug, Clone)]
pub(crate) struct MergeIntent {
    pub id: i64,
    pub graph_id: String,
    /// Identity of the repository the merge was approved for.
    pub repo_key: String,
    pub target_ref: String,
    pub expected: String,
    pub candidate: String,
}

pub(crate) struct NewMerge<'a> {
    pub graph_id: &'a str,
    pub repo_key: &'a str,
    pub target_ref: &'a str,
    pub base: &'a str,
    pub expected: &'a str,
    pub candidate: &'a str,
    pub test_digest: &'a str,
}

pub(crate) fn begin_merge(conn: &Connection, m: &NewMerge<'_>) -> Result<i64> {
    conn.execute(
        "INSERT INTO m1_merge_ledger (graph_id, repo_key, target_ref, base_sha, expected_target_sha, candidate_sha,
                                      test_digest, status, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
        params![m.graph_id, m.repo_key, m.target_ref, m.base, m.expected, m.candidate, m.test_digest, now_wall_ms() as i64],
    )?;
    Ok(conn.last_insert_rowid())
}

pub(crate) fn finish_merge(conn: &Connection, id: i64, status: &str, detail: &str) -> Result<()> {
    conn.execute(
        "UPDATE m1_merge_ledger SET status = ?2, detail = ?3, finished_at_ms = ?4 WHERE id = ?1 AND status = 'pending'",
        params![id, status, crate::util::clip(detail, 400), now_wall_ms() as i64],
    )?;
    Ok(())
}

pub(crate) fn pending_merges(conn: &Connection) -> Result<Vec<MergeIntent>> {
    let mut st = conn.prepare(
        "SELECT id, graph_id, repo_key, target_ref, expected_target_sha, candidate_sha
         FROM m1_merge_ledger WHERE status = 'pending' ORDER BY id",
    )?;
    let rows = st.query_map([], |r| {
        Ok(MergeIntent {
            id: r.get(0)?,
            graph_id: r.get(1)?,
            repo_key: r.get(2)?,
            target_ref: r.get(3)?,
            expected: r.get(4)?,
            candidate: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// `(status, candidate_sha)` of every ledger row of a graph, oldest first.
pub(crate) fn merge_history(conn: &Connection, graph: &str) -> Result<Vec<(String, String)>> {
    let mut st =
        conn.prepare("SELECT status, candidate_sha FROM m1_merge_ledger WHERE graph_id = ?1 ORDER BY id")?;
    let rows = st.query_map([graph], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}
