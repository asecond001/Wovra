//! Full-text index over shared memory, used by Home and by the replica.
//!
//! With `secure-delete` FTS5 removes the tokens of a deleted row from the index itself; without
//! it they stay readable in the segment files until a later merge happens to drop them.

use crate::Result;
use rusqlite::{Connection, params};

pub(crate) const SCHEMA: &str = "
CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(memory_id UNINDEXED, title, content);
INSERT INTO memory_fts (memory_fts, rank) VALUES ('secure-delete', 1);
";

pub(crate) fn put(conn: &Connection, id: &str, title: &str, content: &str) -> Result<()> {
    remove(conn, id)?;
    conn.prepare_cached("INSERT INTO memory_fts (memory_id, title, content) VALUES (?1, ?2, ?3)")?
        .execute([id, title, content])?;
    Ok(())
}

pub(crate) fn remove(conn: &Connection, id: &str) -> Result<()> {
    conn.prepare_cached("DELETE FROM memory_fts WHERE memory_id = ?1")?.execute([id])?;
    Ok(())
}

/// Ids whose title or content contains every word of `words`, best match first. The words are
/// quoted, so nothing in them is taken for query syntax.
pub(crate) fn search(conn: &Connection, words: &str, limit: usize) -> Result<Vec<String>> {
    let query: Vec<String> =
        words.split_whitespace().map(|w| format!("\"{}\"", w.replace('"', "\"\""))).collect();
    if query.is_empty() {
        return Ok(vec![]);
    }
    let mut st = conn.prepare_cached(
        "SELECT memory_id FROM memory_fts WHERE memory_fts MATCH ?1 ORDER BY rank LIMIT ?2",
    )?;
    let rows = st.query_map(params![query.join(" "), limit as i64], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Home-side FTS5 search that also filters out tombstoned rows and any scope isolated due to
/// missing post-backup deletion watermarks (defense-in-depth alongside removing isolated rows
/// from `memory_fts`).
pub(crate) fn search_home_live(conn: &Connection, words: &str, limit: usize) -> Result<Vec<String>> {
    let query: Vec<String> =
        words.split_whitespace().map(|w| format!("\"{}\"", w.replace('"', "\"\""))).collect();
    if query.is_empty() {
        return Ok(vec![]);
    }
    let mut st = conn.prepare_cached(
        "SELECT f.memory_id
         FROM memory_fts f
         JOIN memory m ON m.memory_id = f.memory_id
         WHERE memory_fts MATCH ?1
           AND m.tombstoned = 0
           AND m.isolated = 0
           AND NOT EXISTS (
             SELECT 1 FROM isolated_memory_scope s
             WHERE s.scope_kind = m.scope_kind AND s.scope_id = m.scope_id
           )
         ORDER BY f.rank
         LIMIT ?2",
    )?;
    let rows = st.query_map(params![query.join(" "), limit as i64], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Writes the whole index anew. Heals an index that was filled while `secure-delete` was off.
pub(crate) fn rebuild(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "INSERT INTO memory_fts (memory_fts, rank) VALUES ('secure-delete', 1);
         INSERT INTO memory_fts (memory_fts) VALUES ('rebuild');
         INSERT INTO memory_fts (memory_fts) VALUES ('optimize');",
    )?;
    Ok(())
}

/// Rebuilds `HomeDb`'s FTS5 index strictly from live, non-isolated rows of `memory`.
pub(crate) fn rebuild_home_live(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM memory_fts", [])?;
    let rows: Vec<(String, String)> = {
        let mut st = conn.prepare(
            "SELECT m.memory_id, m.body
             FROM memory m
             WHERE m.tombstoned = 0
               AND m.isolated = 0
               AND NOT EXISTS (
                 SELECT 1 FROM isolated_memory_scope s
                 WHERE s.scope_kind = m.scope_kind AND s.scope_id = m.scope_id
               )",
        )?;
        let iter = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        iter.collect::<std::result::Result<_, _>>()?
    };
    for (id, body) in rows {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
            let title = v.get("title").and_then(|x| x.as_str()).unwrap_or("");
            let content = v.get("content").and_then(|x| x.as_str()).unwrap_or("");
            put(conn, &id, title, content)?;
        }
    }
    rebuild(conn)
}
