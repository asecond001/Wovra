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

/// Writes the whole index anew. Heals an index that was filled while `secure-delete` was off.
pub(crate) fn rebuild(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "INSERT INTO memory_fts (memory_fts, rank) VALUES ('secure-delete', 1);
         INSERT INTO memory_fts (memory_fts) VALUES ('rebuild');
         INSERT INTO memory_fts (memory_fts) VALUES ('optimize');",
    )?;
    Ok(())
}
