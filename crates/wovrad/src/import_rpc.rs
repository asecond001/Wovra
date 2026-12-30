//! `v2.import.*`: conversations of other tools, brought into the workbench of this binding.
//!
//! Scanning and previewing only read. An import finds a session it already brought in by its
//! `import_idempotency_key` and adds the turns that are new. What is here is only ever added to:
//! a source that says something else now is reported and changes nothing. What an imported
//! session says is part of every handoff, so any engine can go on with it (see `handoff.rs`).
//!
//! - Preview and import use one [`Selection`] and one [`Targets`], so what was shown is what is
//!   done.
//! - `import_revision` of a session grows with everything that is imported to it. Approvals are
//!   valid for the one they were asked under.
//! - No answer is larger than [`MAX_ANSWER`]. What does not fit is counted, and says how to go on.
//! - Everything that goes out is redacted once more, errors as well.

mod target;

use self::target::{Owner, Target, Targets, Wish};
use crate::{
    EventBus, MAX_LOCAL_FRAME,
    handoff::{HandoffTurn, ImportedHistory},
    v2_store::{
        GitWorkspaceSnapshot, ProjectSeed, V2Store, VALID_HARNESSES, claim_session_id,
        default_model_for_harness, dir_name, has_column, insert_project, new_session_id, now_wall_ms,
        project_id_at, project_in,
    },
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    io,
    path::PathBuf,
};
use wovra_import::{
    HostEnv, ImportedBlock, ImportedSession, ImportedTurn, Selection, SourceApp, SourceRequest, clip, read,
    redact::{scrub_path, scrub_shown},
    scan, summary_of,
};
use wovra_m1::{
    ErrorCode, M1Error,
    util::{canonical_path, sha256_hex},
};
use wovra_proxy::{SubscriptionMode, WorkspaceSensitivity};

/// Sessions written in one transaction, and bytes of them as they are stored, after which it is
/// not waited for more. Each session is there completely or not at all: one that is larger than
/// this is not divided, but has a transaction for itself. How large that can get is up to the
/// limits of the source.
const BATCH: usize = 16;
const BATCH_BYTES: u64 = 4 * 1024 * 1024;
/// What a row takes besides its text: its key, and that once more in the index.
const ROW_BYTES: u64 = 128;
/// Characters shown of a text in a preview.
const SAMPLE_CHARS: usize = 2_000;
const SAMPLE_BLOCKS: usize = 40;
/// Bytes of an answer, with much room left in the frame it is sent in.
const MAX_ANSWER: usize = 3 * 1024 * 1024;
const _: () = assert!(MAX_ANSWER + 512 * 1024 < MAX_LOCAL_FRAME);
/// Bytes of a list in a receipt twice over, of what is said about all sources of an answer, and
/// of the notes in it.
const MAX_ENTRY: usize = 1024 * 1024;
const MAX_HEADS: usize = 1024 * 1024;
const MAX_NOTES: usize = 128 * 1024;
/// Kept free in an answer for what is around its lists.
const MARGIN: usize = 16 * 1024;
/// Sessions an import names one by one.
const MAX_RECEIPT: usize = 500;
const MAX_SOURCES: usize = 8;
/// Read of a history before the database is let go for others.
const PAGE_BYTES: usize = 1024 * 1024;
const PAGE_BLOCKS: i64 = 2_000;
/// Of one page of a history that is read backwards, to be shown at once.
const BACK_BYTES: usize = 512 * 1024;

/// Adds what imports need. Nothing that exists is changed, and everything may be there already,
/// so this does not count as a version of its own.
pub fn ensure_schema(tx: &Transaction<'_>) -> Result<(), M1Error> {
    if !has_column(tx, "v2_sessions", "import_idempotency_key")? {
        tx.execute_batch("ALTER TABLE v2_sessions ADD COLUMN import_idempotency_key TEXT")?;
    }
    if !has_column(tx, "v2_sessions", "import_revision")? {
        tx.execute_batch(
            "ALTER TABLE v2_sessions ADD COLUMN import_revision INTEGER NOT NULL DEFAULT 0;
             UPDATE v2_sessions SET import_revision = 1 WHERE import_idempotency_key IS NOT NULL;",
        )?;
    }
    if !has_column(tx, "v2_approvals", "import_revision")? {
        tx.execute_batch("ALTER TABLE v2_approvals ADD COLUMN import_revision INTEGER NOT NULL DEFAULT 0")?;
    }
    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_v2_sessions_import
             ON v2_sessions(import_idempotency_key) WHERE import_idempotency_key IS NOT NULL;
         -- What was said before a session was imported. Redacted before it gets here.
         CREATE TABLE IF NOT EXISTS v2_imported_turns (
             session_id TEXT NOT NULL REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
             ordinal INTEGER NOT NULL,
             turn_key TEXT NOT NULL,
             content_hash TEXT NOT NULL,
             model TEXT,
             created_at_ms INTEGER,
             imported_at_ms INTEGER NOT NULL,
             PRIMARY KEY (session_id, ordinal),
             UNIQUE (session_id, turn_key)
         );
         -- Block by block: a turn may be very long, and is read in parts.
         CREATE TABLE IF NOT EXISTS v2_imported_blocks (
             session_id TEXT NOT NULL REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
             turn_ordinal INTEGER NOT NULL,
             block_ordinal INTEGER NOT NULL,
             block_json TEXT NOT NULL,
             PRIMARY KEY (session_id, turn_ordinal, block_ordinal)
         );
         -- The same condensed for handoffs. Made from it at `revision` and void for any other.
         CREATE TABLE IF NOT EXISTS v2_imported_history (
             session_id TEXT PRIMARY KEY REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
             revision INTEGER NOT NULL,
             history_json TEXT NOT NULL
         );",
    )?;
    if has_column(tx, "v2_imported_turns", "blocks_json")? {
        tx.execute_batch(
            "INSERT OR IGNORE INTO v2_imported_blocks (session_id, turn_ordinal, block_ordinal, block_json)
             SELECT t.session_id, t.ordinal, b.key, b.value
             FROM v2_imported_turns t, json_each(CASE WHEN json_valid(t.blocks_json) THEN t.blocks_json ELSE '[]' END) b;
             ALTER TABLE v2_imported_turns DROP COLUMN blocks_json;",
        )?;
    }
    // Asked by a version that did not know how far the conversation went: nobody could say yes.
    ask_again(tx, None, now_wall_ms() as i64)
}

/// Voids approvals of turns that have not started, if the conversation has more in it now than
/// the user was asked about. They are asked again when it is the turn's turn. One that is
/// starting looks at the revision itself.
fn ask_again(tx: &Transaction<'_>, session_id: Option<&str>, now: i64) -> Result<(), M1Error> {
    tx.execute(
        "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
         WHERE (?1 IS NULL OR session_id = ?1) AND state IN ('pending', 'approved')
           AND turn_id IN (SELECT turn_id FROM v2_session_turns WHERE status IN ('queued', 'awaiting_approval'))
           AND import_revision <> (SELECT import_revision FROM v2_sessions s
                                   WHERE s.session_id = v2_approvals.session_id)",
        params![session_id, now],
    )?;
    tx.execute(
        "UPDATE v2_session_turns SET status = 'queued'
         WHERE (?1 IS NULL OR session_id = ?1) AND status = 'awaiting_approval' AND NOT EXISTS
           (SELECT 1 FROM v2_approvals a WHERE a.turn_id = v2_session_turns.turn_id AND a.state = 'pending')",
        [session_id],
    )?;
    tx.execute(
        "UPDATE v2_sessions SET status = 'idle'
         WHERE (?1 IS NULL OR session_id = ?1) AND status = 'waiting_approval' AND NOT EXISTS
           (SELECT 1 FROM v2_session_turns t
            WHERE t.session_id = v2_sessions.session_id AND t.status = 'awaiting_approval')",
        [session_id],
    )?;
    Ok(())
}

// ------------------------------------------------------------------ Storage

struct Placed {
    session: ImportedSession,
    to: Target,
    /// Of the directory of a new project.
    git: Option<GitWorkspaceSnapshot>,
    /// The user has agreed to just this: also what was imported before has to be the same.
    is_bound: bool,
}

/// Names what a source says about a session: everything that is imported or decides where to.
fn source_version(s: &ImportedSession) -> String {
    let turns: Vec<_> =
        s.turns.iter().map(|t| (t.key(), &t.content_hash, &t.model, t.created_at_ms)).collect();
    let path = s.local_path.as_ref().map(|p| p.as_path().display().to_string());
    let about =
        (&s.title, &s.project_name, &s.project_path, path, &s.branch, &s.origin_harness, &s.origin_model);
    // Shown with it, and what the conversation is sorted by here.
    let times = (s.created_at_ms, s.updated_at_ms);
    sha256_hex(json!([about, times, turns]).to_string().as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ImportedInto {
    source: SourceApp,
    external_id: String,
    session_id: String,
    project_id: String,
    /// `created`, `updated` or `unchanged`.
    action: &'static str,
    appended_turns: u64,
}

/// What an import did.
#[derive(Debug, Default)]
struct Outcome {
    created_projects: BTreeSet<String>,
    reused_projects: BTreeSet<String>,
    created_sessions: u64,
    updated_sessions: u64,
    appended_turns: u64,
    /// Turns that were there and went on in the source since.
    extended_turns: u64,
    /// Turns of which the source says something else now, or less. They stay as they are.
    conflicting_turns: u64,
    skipped_turns: u64,
    redacted_secrets: u64,
    sessions: Vec<ImportedInto>,
    warnings: BTreeSet<String>,
}

/// What a turn of the source is to those already imported.
#[derive(Debug, PartialEq, Eq)]
enum Change {
    Known,
    /// The source has less of it than is here: it was cut short, or was read earlier.
    Older,
    /// The source says something else.
    Conflict,
    Append {
        key: String,
    },
    Extend {
        ordinal: i64,
        /// The blocks that are new or went on.
        blocks: Vec<usize>,
    },
}

/// Whether `new` is `old` with something added. Only the last block may still grow; before it, a
/// tool may still get its result.
fn grows(old: &[ImportedBlock], new: &[ImportedBlock]) -> bool {
    use ImportedBlock::{Assistant, Thinking, ToolCallSummary};
    let block = |old: &ImportedBlock, new: &ImportedBlock, last: bool| match (old, new) {
        (a, b) if a == b => true,
        (Assistant { text: a }, Assistant { text: b }) | (Thinking { text: a }, Thinking { text: b }) => {
            last && b.starts_with(a.as_str())
        }
        (
            ToolCallSummary { tool: a, input: a_in, output: a_out, is_error: a_err },
            ToolCallSummary { tool: b, input: b_in, output: b_out, is_error: b_err },
        ) if (a, a_in) == (b, b_in) => {
            let more_output = match (a_out, b_out) {
                (None, _) => true,
                (Some(a), Some(b)) => b.starts_with(a.as_str()),
                (Some(_), None) => false,
            };
            (a_out.is_none() && a_err.is_none()) || last && more_output && (a_err.is_none() || a_err == b_err)
        }
        _ => false,
    };
    old.len() <= new.len()
        && old.iter().zip(new).enumerate().all(|(i, (a, b))| block(a, b, i + 1 == old.len()))
}

struct Stored {
    ordinal: i64,
    hash: String,
}

/// Turns of a session that are stored, by their keys.
type StoredTurns = HashMap<String, Stored>;

fn stored_turns(conn: &Connection, session_id: &str) -> Result<StoredTurns, M1Error> {
    let mut stmt =
        conn.prepare("SELECT turn_key, ordinal, content_hash FROM v2_imported_turns WHERE session_id = ?1")?;
    let rows =
        stmt.query_map([session_id], |r| Ok((r.get(0)?, Stored { ordinal: r.get(1)?, hash: r.get(2)? })))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// A block as it is stored, with the turn it is in and its place there.
struct RawBlock {
    turn: i64,
    block: i64,
    json: String,
}

/// What was read and written, so that tests can tell.
#[cfg(test)]
#[derive(Debug, Default, Clone)]
struct Traffic {
    /// Bytes read at once while others wait, for each time.
    read: Vec<usize>,
    /// Sessions and bytes of each transaction.
    written: Vec<(usize, u64)>,
    /// Bytes of the rows of blocks each has written.
    stored: Vec<u64>,
}

#[cfg(test)]
thread_local! {
    static TRAFFIC: std::cell::RefCell<Traffic> = std::cell::RefCell::default();
}

/// Blocks from `from` on, up to the end of turn `last`: as many as fit `room`, but one at least.
/// How large a block is is known before it is read.
fn read_blocks(
    conn: &Connection,
    session_id: &str,
    from: (i64, i64),
    last: i64,
    room: usize,
) -> Result<Vec<RawBlock>, M1Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT turn_ordinal, block_ordinal, octet_length(block_json), block_json FROM v2_imported_blocks
         WHERE session_id = ?1 AND (turn_ordinal, block_ordinal) >= (?2, ?3) AND turn_ordinal <= ?4
         ORDER BY turn_ordinal, block_ordinal LIMIT ?5",
    )?;
    let mut rows = stmt.query(params![session_id, from.0, from.1, last, PAGE_BLOCKS])?;
    let (mut out, mut size) = (vec![], 0_usize);
    while let Some(r) = rows.next()? {
        size = size.saturating_add(r.get::<_, i64>(2)?.max(0) as usize);
        if size > room && !out.is_empty() {
            break;
        }
        out.push(RawBlock { turn: r.get(0)?, block: r.get(1)?, json: r.get(3)? });
    }
    #[cfg(test)]
    TRAFFIC.with_borrow_mut(|t| t.read.push(out.iter().map(|b| b.json.len()).sum()));
    Ok(out)
}

/// Blocks of a turn before `end`, the last one first: as many as fit `room`, but one at least.
fn read_blocks_back(
    conn: &Connection,
    session_id: &str,
    turn: i64,
    end: usize,
    room: usize,
) -> Result<Vec<RawBlock>, M1Error> {
    let mut stmt = conn.prepare_cached(
        "SELECT block_ordinal, octet_length(block_json), block_json FROM v2_imported_blocks
         WHERE session_id = ?1 AND turn_ordinal = ?2 AND block_ordinal < ?3
         ORDER BY block_ordinal DESC LIMIT ?4",
    )?;
    let mut rows = stmt.query(params![session_id, turn, end as i64, PAGE_BLOCKS])?;
    let (mut out, mut size) = (vec![], 0_usize);
    while let Some(r) = rows.next()? {
        size = size.saturating_add(r.get::<_, i64>(1)?.max(0) as usize);
        if size > room && !out.is_empty() {
            break;
        }
        out.push(RawBlock { turn, block: r.get(0)?, json: r.get(2)? });
    }
    Ok(out)
}

/// All blocks of a turn. `read` gets a part of them, from a place on.
fn whole_turn(
    ordinal: i64,
    mut read: impl FnMut((i64, i64)) -> Result<Vec<RawBlock>, M1Error>,
) -> Result<Vec<ImportedBlock>, M1Error> {
    let mut out = vec![];
    loop {
        let part = read((ordinal, out.len() as i64))?;
        if part.is_empty() {
            return Ok(out);
        }
        for b in part {
            out.push(serde_json::from_str(&b.json)?);
        }
    }
}

fn blocks_at(conn: &Connection, session_id: &str, ordinal: i64) -> Result<Vec<ImportedBlock>, M1Error> {
    whole_turn(ordinal, |from| read_blocks(conn, session_id, from, ordinal, PAGE_BYTES))
}

/// Compares the turns of a source with those stored, whose blocks `read` gets. What is stored is
/// only added to: nothing is dropped or replaced, also when the user took another branch in the
/// source since, and also when this was read before what is stored.
fn compare(
    stored: &StoredTurns,
    turns: &[ImportedTurn],
    read: &mut dyn FnMut(i64) -> Result<Vec<ImportedBlock>, M1Error>,
) -> Result<Vec<Change>, M1Error> {
    let known = |old: &[ImportedBlock], t: &ImportedTurn, ordinal: i64| {
        if grows(old, &t.blocks) {
            let blocks = (0..t.blocks.len()).filter(|i| old.get(*i) != Some(&t.blocks[*i])).collect();
            Some(Change::Extend { ordinal, blocks })
        } else {
            grows(&t.blocks, old).then_some(Change::Older)
        }
    };
    let mut seen = HashSet::new();
    turns
        .iter()
        .map(|t| {
            let mut key = t.key();
            if !seen.insert(key.clone()) {
                // The source uses a name twice.
                key = format!("{key}~{}", t.ordinal);
            }
            let Some(first) = stored.get(&key) else { return Ok(Change::Append { key }) };
            if first.hash == t.content_hash {
                return Ok(Change::Known);
            }
            if t.external_id.is_some() {
                let old = read(first.ordinal)?;
                return Ok(known(&old, t, first.ordinal).unwrap_or(Change::Conflict));
            }
            // Without a name of its own a turn is known by its place only, and there may have
            // been several in that place, one after the other. It is the one it goes on with, if
            // there is just one. A branch is numbered, as what it says may still grow.
            let branch = format!("{key}~");
            let mut here: Vec<&Stored> =
                stored.iter().filter(|(k, _)| k.starts_with(&branch)).map(|(_, s)| s).collect();
            if here.iter().any(|s| s.hash == t.content_hash) {
                return Ok(Change::Known);
            }
            here.push(first);
            let (mut found, mut begins_the_same) = (vec![], false);
            for s in &here {
                let old = read(s.ordinal)?;
                let (a, b) = (&old[..old.len().min(1)], &t.blocks[..t.blocks.len().min(1)]);
                begins_the_same |= grows(a, b) || grows(b, a);
                found.extend(known(&old, t, s.ordinal));
            }
            Ok(match (found.len(), begins_the_same) {
                (1, _) => found.remove(0),
                (0, false) => {
                    let free = (1..).map(|n| format!("{branch}{n}")).find(|k| !stored.contains_key(k));
                    Change::Append { key: free.unwrap_or(branch) }
                }
                _ => Change::Conflict,
            })
        })
        .collect()
}

/// How far the imported part of a session goes. 0 without one, or without the session.
pub(crate) fn revision_in(conn: &Connection, session_id: &str) -> Result<u64, M1Error> {
    let found: Option<i64> = conn
        .query_row("SELECT import_revision FROM v2_sessions WHERE session_id = ?1", [session_id], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(found.unwrap_or(0).max(0) as u64)
}

/// Where a session is that was imported before.
struct Imported {
    session_id: String,
    project_id: String,
    worktree: Option<String>,
    revision: u64,
}

fn find_imported(conn: &Connection, key: &str) -> Result<Option<Imported>, M1Error> {
    let sql = "SELECT session_id, project_id, worktree_path, import_revision FROM v2_sessions
               WHERE import_idempotency_key = ?1";
    let one = |r: &rusqlite::Row<'_>| {
        Ok(Imported {
            session_id: r.get(0)?,
            project_id: r.get(1)?,
            worktree: r.get(2)?,
            revision: r.get::<_, i64>(3)?.max(0) as u64,
        })
    };
    Ok(conn.query_row(sql, [key], one).optional()?)
}

/// Something is not as it was when it was decided where a session goes.
fn outdated(why: &str) -> M1Error {
    let why = format!("ERR_IMPORT_OUTDATED: {why}; look at the preview again");
    M1Error::new(ErrorCode::VersionConflict, why)
}

impl V2Store {
    /// How a session of a source relates to what is here already.
    fn import_state(&self, s: &ImportedSession) -> Result<Value, M1Error> {
        // Nobody waits while turns are compared: the database is let go after every part of one.
        let Some(Imported { session_id, project_id, .. }) = find_imported(&self.db(), &s.idempotency_key)?
        else {
            return Ok(json!({ "status": "new", "new_turns": s.turns.len() }));
        };
        let stored = stored_turns(&self.db(), &session_id)?;
        let changes = compare(&stored, &s.turns, &mut |ordinal| {
            whole_turn(ordinal, |from| read_blocks(&self.db(), &session_id, from, ordinal, PAGE_BYTES))
        })?;
        let count = |is: fn(&Change) -> bool| changes.iter().filter(|c| is(c)).count();
        let appended = count(|c| matches!(c, Change::Append { .. }));
        let extended = count(|c| matches!(c, Change::Extend { .. }));
        Ok(json!({
            "status": if appended + extended > 0 { "has_updates" } else { "imported" },
            "session_id": session_id,
            "project_id": project_id,
            "stored_turns": stored.len(),
            "new_turns": appended,
            "extended_turns": extended,
            "conflicting_turns": count(|c| matches!(c, Change::Conflict | Change::Older)),
        }))
    }

    /// Writes sessions in one transaction and adds to `out` once they are there.
    fn import_batch(&self, batch: &[Placed], out: &mut Outcome) -> Result<(), M1Error> {
        #[cfg(test)]
        TRAFFIC.with_borrow_mut(|t| {
            t.written.push((batch.len(), batch.iter().map(|p| stored_size(&p.session)).sum()));
            t.stored.push(0);
        });
        let done = self.write(|tx| {
            // The user was shown a project and its security level, and what is part of what
            // depends on all of them. Nothing of that may be different now, in any direction.
            let ids = tx
                .prepare("SELECT project_id FROM v2_projects")?
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            let now = ids.iter().map(|id| project_in(tx, id)).collect::<Result<Vec<_>, _>>()?;
            let now = target::known(&now);
            if batch.iter().any(|p| *p.to.projects != now) {
                return Err(outdated("a project or its security level was changed meanwhile"));
            }
            batch
                .iter()
                .map(|p| import_one(tx, p, now_wall_ms() as i64))
                .collect::<Result<Vec<Done>, M1Error>>()
        })?;
        for (d, p) in done.into_iter().zip(batch) {
            if d.new_project {
                out.created_projects.insert(d.into.project_id.clone());
            } else if !out.created_projects.contains(&d.into.project_id) {
                out.reused_projects.insert(d.into.project_id.clone());
            }
            out.created_sessions += u64::from(d.into.action == "created");
            out.updated_sessions += u64::from(d.into.action == "updated");
            out.appended_turns += d.into.appended_turns;
            out.extended_turns += d.extended;
            out.conflicting_turns += d.older + d.conflicts;
            for (n, what) in [(d.older, "less"), (d.conflicts, "something else")] {
                if n > 0 {
                    out.warnings.insert(format!(
                        "{}: of {n} turns the source says {what} now; what was imported before stays",
                        p.session.title
                    ));
                }
            }
            out.skipped_turns += d.skipped;
            out.redacted_secrets += p.session.redacted_secrets;
            out.sessions.push(d.into);
        }
        Ok(())
    }

    pub fn import_revision(&self, session_id: &str) -> Result<u64, M1Error> {
        revision_in(&self.db(), session_id)
    }

    /// The next part of what was said in a session before it was imported, as question and answer
    /// of the turns that end in it. `None` after the last. Only so much is read at once that
    /// nobody has to wait long for the database, however long a turn is.
    pub fn next_imported(
        &self,
        session_id: &str,
        reader: &mut ImportedReader,
    ) -> Result<Option<Vec<HandoffTurn>>, M1Error> {
        if reader.is_done {
            return Ok(None);
        }
        let part = read_blocks(&self.db(), session_id, reader.at, i64::MAX, PAGE_BYTES)?;
        reader.is_done = part.is_empty();
        let mut out = vec![];
        for b in part {
            if reader.open.as_ref().is_none_or(|t| t.ordinal != b.turn) {
                out.extend(reader.open.take().into_iter().flat_map(Said::finish));
                reader.open = Some(Said { ordinal: b.turn, ..Said::default() });
            }
            reader.at = (b.turn, b.block + 1);
            if let Some(t) = &mut reader.open {
                t.add(serde_json::from_str(&b.json)?);
            }
        }
        if reader.is_done {
            out.extend(reader.open.take().into_iter().flat_map(Said::finish));
        }
        Ok(Some(out))
    }

    /// The condensed history made from an import, if it was made from this one.
    pub fn condensed_import(
        &self,
        session_id: &str,
        revision: u64,
    ) -> Result<Option<ImportedHistory>, M1Error> {
        let raw: Option<String> = self
            .db()
            .query_row(
                "SELECT history_json FROM v2_imported_history WHERE session_id = ?1 AND revision = ?2",
                params![session_id, revision as i64],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|r| serde_json::from_str(&r).ok()))
    }

    /// Keeps it for the next handoffs. `false` if more was imported while it was made.
    pub fn keep_condensed_import(
        &self,
        session_id: &str,
        revision: u64,
        history: &ImportedHistory,
    ) -> Result<bool, M1Error> {
        let raw = serde_json::to_string(history)?;
        self.write(|tx| {
            if revision_in(tx, session_id)? != revision {
                return Ok(false);
            }
            tx.execute(
                "INSERT OR REPLACE INTO v2_imported_history (session_id, revision, history_json)
                 VALUES (?1, ?2, ?3)",
                params![session_id, revision as i64, raw],
            )?;
            Ok(true)
        })
    }

    /// The database, if the history of a session is still `revision`.
    fn history_at(
        &self,
        session_id: &str,
        revision: u64,
    ) -> Result<std::sync::MutexGuard<'_, Connection>, M1Error> {
        let conn = self.db();
        if revision_in(&conn, session_id)? != revision {
            let why = "ERR_HISTORY_CHANGED: more was imported meanwhile; read it from the beginning";
            return Err(M1Error::new(ErrorCode::VersionConflict, why));
        }
        Ok(conn)
    }

    /// The imported turns right before `before`, or the last ones, in their order: as many as
    /// fit [`BACK_BYTES`], but one block at least. With where the ones before them end, and how
    /// many turns there are in all.
    #[allow(clippy::type_complexity)]
    fn imported_before(
        &self,
        session_id: &str,
        revision: u64,
        before: Option<(u64, usize)>,
        limit: usize,
    ) -> Result<(Vec<Value>, Option<Value>, u64), M1Error> {
        let (last, end) = before.map_or((i64::MAX, 0), |(o, b)| (i64::try_from(o).unwrap_or(i64::MAX), b));
        let (turns, total) = {
            let conn = self.history_at(session_id, revision)?;
            let turns = conn
                .prepare(
                    "SELECT ordinal, model, created_at_ms,
                       (SELECT COALESCE(MAX(block_ordinal) + 1, 0) FROM v2_imported_blocks b
                        WHERE b.session_id = t.session_id AND b.turn_ordinal = t.ordinal)
                     FROM v2_imported_turns t
                     WHERE session_id = ?1 AND (ordinal < ?2 OR ordinal = ?2 AND ?3 > 0)
                     ORDER BY ordinal DESC LIMIT ?4",
                )?
                .query_map(params![session_id, last, end as i64, limit as i64 + 1], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<Vec<(i64, Option<String>, Option<i64>, i64)>, _>>()?;
            let sql = "SELECT COUNT(*) FROM v2_imported_turns WHERE session_id = ?1";
            (turns, conn.query_row(sql, [session_id], |r| r.get::<_, i64>(0))?.max(0) as u64)
        };
        let mut out: VecDeque<Value> = VecDeque::new();
        // What is returned begins here.
        let mut at = None;
        let (mut room, mut is_full) = (BACK_BYTES, false);
        let count_of_turns = turns.len();
        for (ordinal, model, created_at_ms, count) in turns {
            if out.len() == limit || is_full {
                break;
            }
            let count = count.max(0) as usize;
            let end = if ordinal == last { end.min(count) } else { count };
            let (mut blocks, mut from): (VecDeque<Value>, usize) = (VecDeque::new(), end);
            while from > 0 && !is_full {
                let conn = self.history_at(session_id, revision)?;
                let part = read_blocks_back(&conn, session_id, ordinal, from, room.min(PAGE_BYTES))?;
                drop(conn);
                if part.is_empty() {
                    from = 0;
                }
                for b in part {
                    let (v, size) = shown(serde_json::from_str(&b.json)?);
                    let is_first = out.is_empty() && blocks.is_empty();
                    if size > room && !is_first {
                        is_full = true;
                        break;
                    }
                    room = room.saturating_sub(size);
                    blocks.push_front(v);
                    from = b.block.max(0) as usize;
                }
            }
            if is_full && blocks.is_empty() {
                break;
            }
            let (mut turn, size) = shown(json!({
                "ordinal": ordinal, "model": model, "created_at_ms": created_at_ms,
                "block_offset": from, "omitted_blocks": count - end,
            }));
            room = room.saturating_sub(size);
            turn["blocks"] = json!(blocks);
            out.push_front(turn);
            at = Some((ordinal, from));
        }
        let is_more = at.is_some_and(|(_, from)| from > 0) || out.len() < count_of_turns;
        let previous = at.filter(|_| is_more).map(|(ordinal, block)| {
            json!({ "before_ordinal": ordinal, "before_block": block, "import_revision": revision })
        });
        Ok((out.into(), previous, total))
    }

    /// Imported turns after `after`, the first of them from its block `from` on: as many as fit
    /// `room`, and where to go on. A turn that is too long for one answer is spread over several.
    /// The database is let go after every part, and what is there has to be `revision` each time.
    fn imported_turns(
        &self,
        session_id: &str,
        revision: u64,
        after: Option<u64>,
        mut from: usize,
        limit: usize,
        mut room: usize,
    ) -> Result<(Vec<Value>, Option<Value>), M1Error> {
        let locked = || self.history_at(session_id, revision);
        let turns = locked()?
            .prepare(
                "SELECT ordinal, model, created_at_ms,
                   (SELECT COALESCE(MAX(block_ordinal) + 1, 0) FROM v2_imported_blocks b
                    WHERE b.session_id = t.session_id AND b.turn_ordinal = t.ordinal)
                 FROM v2_imported_turns t WHERE session_id = ?1 AND ordinal > ?2 ORDER BY ordinal LIMIT ?3",
            )?
            .query_map(params![session_id, position(after), limit as i64 + 1], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<Result<Vec<(i64, Option<String>, Option<i64>, i64)>, _>>()?;
        let mut out: Vec<Value> = vec![];
        let mut last = after;
        let on = |last: Option<u64>, block: usize| {
            Some(json!({ "after_ordinal": last, "block_offset": block, "import_revision": revision }))
        };
        for (ordinal, model, created_at_ms, count) in turns {
            if out.len() == limit {
                return Ok((out, on(last, 0)));
            }
            let count = count.max(0) as usize;
            let mut turn = json!({
                "ordinal": ordinal, "model": model, "created_at_ms": created_at_ms,
                "block_offset": from, "omitted_blocks": 0,
            });
            scrub_shown(&mut turn);
            let around = size_of(&turn) + 64;
            if around > room {
                return Ok((out, on(last, from)));
            }
            room -= around;
            let (mut shown, mut next, mut is_full) = (vec![], from, false);
            while next < count && !is_full {
                let place = (ordinal, i64::try_from(next).unwrap_or(i64::MAX));
                let part = read_blocks(&*locked()?, session_id, place, ordinal, room.min(PAGE_BYTES))?;
                if part.is_empty() {
                    break;
                }
                for b in part {
                    let mut b: Value = serde_json::from_str(&b.json)?;
                    scrub_shown(&mut b);
                    let size = size_of(&b);
                    if size > room {
                        is_full = true;
                        break;
                    }
                    room -= size;
                    shown.push(b);
                    next += 1;
                }
            }
            if is_full && shown.is_empty() {
                if out.is_empty() {
                    return Err(M1Error::new(ErrorCode::Internal, "a block is larger than an answer may be"));
                }
                return Ok((out, on(last, from)));
            }
            turn["blocks"] = json!(shown);
            turn["omitted_blocks"] = json!(count.saturating_sub(next));
            out.push(turn);
            if is_full {
                return Ok((out, on(last, next)));
            }
            last = Some(ordinal.max(0) as u64);
            from = 0;
        }
        Ok((out, None))
    }
}

fn position(after: Option<u64>) -> i64 {
    after.map_or(-1, |a| i64::try_from(a).unwrap_or(i64::MAX))
}

/// How far the history of a session was read.
#[derive(Default)]
pub struct ImportedReader {
    at: (i64, i64),
    /// A turn of which there may be more.
    open: Option<Said>,
    is_done: bool,
}

struct Done {
    into: ImportedInto,
    new_project: bool,
    extended: u64,
    skipped: u64,
    older: u64,
    conflicts: u64,
}

/// Bytes a session takes when all of it is written. For one that is here already that is the
/// most it can be, and also what has to be compared.
fn stored_size(s: &ImportedSession) -> u64 {
    let block = |b: &ImportedBlock| ROW_BYTES + size_of(b) as u64;
    let turn =
        |t: &ImportedTurn| ROW_BYTES + t.content_hash.len() as u64 + t.blocks.iter().map(block).sum::<u64>();
    s.turns.iter().map(turn).sum()
}

fn import_one(tx: &Transaction<'_>, p: &Placed, now: i64) -> Result<Done, M1Error> {
    let s = &p.session;
    // Whether it is new or has more now: it has to be as it was when this was decided.
    let existing = find_imported(tx, &s.idempotency_key)?;
    let is_new = existing.is_none();
    let (session_id, project_id, new_project) = match (existing, &p.to.session_id) {
        (Some(e), Some(id)) if e.session_id == *id && e.project_id == p.to.project_id() => {
            if e.worktree.map(PathBuf::from) != p.to.worktree {
                return Err(outdated("a session was moved to another worktree meanwhile"));
            }
            if p.is_bound && e.revision != p.to.revision {
                return Err(outdated("more was imported to a session meanwhile"));
            }
            (e.session_id, e.project_id, false)
        }
        (None, None) => create(tx, p, now)?,
        (None, Some(_)) => return Err(outdated("a session was deleted meanwhile")),
        (Some(_), _) => return Err(outdated("a session was imported by somebody else meanwhile")),
    };
    let stored = stored_turns(tx, &session_id)?;
    let mut next = stored.values().map(|s| s.ordinal + 1).max().unwrap_or(0);
    let changes = compare(&stored, &s.turns, &mut |ordinal| blocks_at(tx, &session_id, ordinal))?;
    let write = |ordinal: i64, t: &ImportedTurn, blocks: &mut dyn Iterator<Item = usize>| {
        let mut stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO v2_imported_blocks (session_id, turn_ordinal, block_ordinal, block_json)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        for i in blocks {
            let json = serde_json::to_string(&t.blocks[i])?;
            #[cfg(test)]
            TRAFFIC.with_borrow_mut(|t| *t.stored.last_mut().unwrap() += ROW_BYTES + json.len() as u64);
            stmt.execute(params![session_id, ordinal, i as i64, json])?;
        }
        Ok::<_, M1Error>(())
    };
    let (mut appended, mut extended, mut skipped, mut older, mut conflicts) = (0, 0, 0, 0, 0);
    for (t, change) in s.turns.iter().zip(changes) {
        let at = t.created_at_ms.map(|v| v as i64);
        match change {
            Change::Known => skipped += 1,
            Change::Older => older += 1,
            Change::Conflict => conflicts += 1,
            Change::Append { key } => {
                tx.execute(
                    "INSERT INTO v2_imported_turns (session_id, ordinal, turn_key, content_hash, model,
                        created_at_ms, imported_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![session_id, next, key, t.content_hash, t.model, at, now],
                )?;
                write(next, t, &mut (0..t.blocks.len()))?;
                next += 1;
                appended += 1;
            }
            Change::Extend { ordinal, blocks } => {
                tx.execute(
                    "UPDATE v2_imported_turns SET content_hash = ?3, model = COALESCE(?4, model),
                        imported_at_ms = ?5 WHERE session_id = ?1 AND ordinal = ?2",
                    params![session_id, ordinal, t.content_hash, t.model, now],
                )?;
                write(ordinal, t, &mut blocks.into_iter())?;
                extended += 1;
            }
        }
    }
    let changed = appended + extended > 0;
    if changed && !is_new {
        // Its title and runtime may have been changed here; they stay.
        tx.execute(
            "UPDATE v2_sessions SET updated_at_ms = MAX(updated_at_ms, ?2),
                last_turn_at_ms = MAX(COALESCE(last_turn_at_ms, 0), ?2), version = version + 1
             WHERE session_id = ?1",
            params![session_id, s.updated_at_ms as i64],
        )?;
    }
    if changed {
        tx.execute(
            "UPDATE v2_sessions SET import_revision = import_revision + 1 WHERE session_id = ?1",
            [&session_id],
        )?;
        ask_again(tx, Some(&session_id), now)?;
    }
    let action = match (is_new, changed) {
        (true, _) => "created",
        (false, true) => "updated",
        (false, false) => "unchanged",
    };
    Ok(Done {
        into: ImportedInto {
            source: s.source_app,
            external_id: s.external_id.clone(),
            session_id,
            project_id,
            action,
            appended_turns: appended,
        },
        new_project,
        extended,
        skipped,
        older,
        conflicts,
    })
}

/// Creates a session, and its project if there is none in that directory. Returns the IDs of
/// both and whether the project is new.
fn create(tx: &Transaction<'_>, p: &Placed, now: i64) -> Result<(String, String, bool), M1Error> {
    let s = &p.session;
    let to = &p.to;
    let harness =
        if VALID_HARNESSES.contains(&s.origin_harness.as_str()) { s.origin_harness.as_str() } else { "acp" };
    let model = s.origin_model.clone().or_else(|| default_model_for_harness(harness));
    let session_id = new_session_id();
    let existing: Option<String> = match &to.owner {
        Owner::Existing(project) => Some(
            project_in(tx, &project.project_id).map_err(|_| outdated("the project was removed"))?.project_id,
        ),
        // An earlier session of this import may have made it.
        Owner::New(dir) => project_id_at(tx, dir)?,
    };
    let is_new = existing.is_none();
    let project_id = match (existing, &to.owner) {
        (None, Owner::New(dir)) => {
            let id = target::new_project_id(dir);
            let seed = ProjectSeed {
                project_id: id.clone(),
                name: dir_name(dir, "Project"),
                repo_path: dir.display().to_string(),
                sensitivity: WorkspaceSensitivity::Standard,
                subscription_mode: SubscriptionMode::SmoothAttended,
                harness: harness.into(),
                model: model.clone(),
                effort: Some("high".into()),
            };
            let git = p.git.as_ref().ok_or_else(|| outdated("its directory was not looked at"))?;
            // The imported session is the first conversation of the new project.
            insert_project(tx, &seed, git, &session_id, &s.title)?;
            id
        }
        (existing, _) => {
            let id = existing.unwrap_or_default();
            // The same as adding its directory once more.
            tx.execute(
                "UPDATE v2_projects SET archived = 0, updated_at_ms = ?2, version = version + 1
                 WHERE project_id = ?1 AND archived = 1",
                params![id, now],
            )?;
            claim_session_id(tx, &session_id)?;
            tx.execute(
                "INSERT INTO v2_sessions (session_id, project_id, title, created_at_ms, updated_at_ms,
                    runtime_version) VALUES (?1, ?2, ?3, ?4, ?4, 1)",
                params![session_id, id, s.title, now],
            )?;
            id
        }
    };
    let project = project_in(tx, &project_id)?;
    tx.execute(
        "UPDATE v2_sessions SET harness = ?2, model = ?3, effort = ?4, branch_name = ?5, worktree_path = ?6,
            imported_from = ?7, external_session_id = ?8, import_idempotency_key = ?9,
            created_at_ms = ?10, updated_at_ms = ?11, last_turn_at_ms = ?11
         WHERE session_id = ?1",
        params![
            session_id,
            harness,
            model,
            project.default_effort,
            s.branch.clone().or(project.default_branch),
            to.worktree.as_ref().map(|w| w.display().to_string()),
            s.source_app.as_str(),
            s.external_id,
            s.idempotency_key,
            s.created_at_ms as i64,
            s.updated_at_ms as i64,
        ],
    )?;
    Ok((session_id, project_id, is_new))
}

// ------------------------------------------------------------------ For a handoff

/// What a handoff says of a turn, put together block by block.
#[derive(Default)]
struct Said {
    ordinal: i64,
    question: String,
    /// The last parts of the answer.
    answer: VecDeque<String>,
    files: BTreeSet<String>,
    tools: BTreeMap<String, usize>,
}

impl Said {
    /// Characters of a question; a handoff cuts it shorter still.
    const QUESTION: usize = 4_000;
    /// The same of an answer. A handoff keeps the beginning of a message, while the end of a long
    /// answer says the most, so only its last parts are passed on.
    const ANSWER: usize = 1_500;

    fn add(&mut self, block: ImportedBlock) {
        match block {
            ImportedBlock::User { text } => {
                let room = Self::QUESTION.saturating_sub(self.question.chars().count());
                if room > 0 {
                    let between = if self.question.is_empty() { "" } else { "\n" };
                    self.question = format!("{}{between}{}", self.question, clip(&text, room));
                }
            }
            ImportedBlock::Assistant { text } => {
                self.answer.push_back(clip(&text, Self::ANSWER));
                let size = |a: &VecDeque<String>| a.iter().map(|t| t.chars().count()).sum::<usize>();
                while self.answer.len() > 1 && size(&self.answer) > Self::ANSWER {
                    self.answer.pop_front();
                }
            }
            ImportedBlock::DiffSummary { path, .. } => _ = self.files.insert(path),
            ImportedBlock::ToolCallSummary { tool, .. } => *self.tools.entry(tool).or_default() += 1,
            ImportedBlock::Thinking { .. } => {}
        }
    }

    /// What the user asked, and what the engine answered and did.
    fn finish(self) -> Vec<HandoffTurn> {
        let mut said = Vec::from(self.answer);
        let mut note = |what: &str, all: Vec<String>| {
            if !all.is_empty() {
                let more =
                    if all.len() > 12 { format!(" and {} more", all.len() - 12) } else { String::new() };
                said.push(format!("({what}: {}{more})", all[..all.len().min(12)].join(", ")));
            }
        };
        note("files changed", self.files.into_iter().collect());
        note("tools used", self.tools.into_iter().map(|(t, n)| format!("{t} ×{n}")).collect());
        let ord = self.ordinal.max(0) as u64;
        [("user", self.question), ("assistant", said.join("\n"))]
            .into_iter()
            .filter(|(_, text)| !text.is_empty())
            .map(|(who, text)| HandoffTurn { author: who.into(), ord, text })
            .collect()
    }
}

// ------------------------------------------------------------------ Calls

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceArgs {
    source: SourceApp,
    /// A directory or file to read instead of the usual places.
    #[serde(default)]
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanArgs {
    /// All sources at their usual places, if empty.
    #[serde(default)]
    sources: Vec<SourceArgs>,
    /// Sessions to pass over, and the list this counts in: `next_offset` and `snapshot` of the
    /// answer before.
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    snapshot: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewArgs {
    source: SourceApp,
    #[serde(default)]
    path: Option<String>,
    /// What is shown, chosen in the same way as for an import. Everything without any of them.
    #[serde(default)]
    external_id: Option<String>,
    #[serde(default)]
    project_path: Option<String>,
    #[serde(default)]
    idempotency_keys: Vec<String>,
    /// Where it would go, given in the same way as for an import.
    #[serde(default)]
    project_dir: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    keep_project: bool,
    /// Sessions in one answer, and how many to pass over.
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: usize,
    /// The list `offset` counts in, from the answer before.
    #[serde(default)]
    snapshot: Option<String>,
    /// Turns shown of each session, and how many to pass over.
    #[serde(default)]
    sample_turns: Option<usize>,
    #[serde(default)]
    turn_offset: usize,
}

/// Sessions of one source. All conditions that are given have to be true for a session.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chosen {
    source: SourceApp,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    external_ids: Vec<String>,
    #[serde(default)]
    project_paths: Vec<String>,
    /// The very sessions the user has seen, as named by scan and preview.
    #[serde(default)]
    idempotency_keys: Vec<String>,
    /// For each of these keys the `binding` the preview has given. What is not that any more is
    /// left out as `import_outdated`. Without any, sessions go where they belong at this moment.
    #[serde(default)]
    bindings: HashMap<String, String>,
    /// Everything the source has. Not together with any condition.
    #[serde(default)]
    all: bool,
    /// Where the sessions go instead of the directory they name: a directory or a project.
    #[serde(default)]
    project_dir: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    /// Those that are in another project already stay there and are updated.
    #[serde(default)]
    keep_project: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecuteArgs {
    selections: Vec<Chosen>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnsArgs {
    session_id: String,
    /// These three from `next_cursor` of the answer before, all of them together. With
    /// `import_revision` every page is of the same history, also from one turn to the next: if
    /// that has changed, the answer is `ERR_HISTORY_CHANGED`. Without it `after_ordinal` only
    /// finds a place in the history as it is now, which may not go with what was read before.
    #[serde(default)]
    after_ordinal: Option<u64>,
    #[serde(default)]
    block_offset: usize,
    #[serde(default)]
    import_revision: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
    /// From the end to the beginning instead, in pages of moderate size. The next one is what is
    /// before `previous_cursor` of the answer before; without it this is the end.
    #[serde(default)]
    backwards: bool,
    #[serde(default)]
    before_ordinal: Option<u64>,
    #[serde(default)]
    before_block: usize,
}

/// The one way in which sessions are chosen, for a preview and for an import.
fn selection(
    all: bool,
    external_ids: impl IntoIterator<Item = String>,
    project_paths: impl IntoIterator<Item = String>,
    idempotency_keys: &[String],
) -> Result<Selection, M1Error> {
    if idempotency_keys.iter().any(|k| k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(invalid("idempotency_keys has something in it that is no such key"));
    }
    let wanted = Selection {
        all,
        external_ids: external_ids.into_iter().collect(),
        project_paths: project_paths.into_iter().collect(),
        idempotency_keys: idempotency_keys.iter().cloned().collect(),
    };
    wanted.check().map_err(invalid)?;
    Ok(wanted)
}

fn wish(
    dir: Option<&str>,
    project_id: Option<&String>,
    keep_project: bool,
    env: &HostEnv,
    targets: &Targets<'_>,
) -> Result<Wish, M1Error> {
    let dir = dir.map(|d| user_path(d, env)).transpose()?.map(canonical_path).transpose()?;
    let wish = Wish { dir, project_id: project_id.cloned(), keep_project };
    targets.check(&wish)?;
    Ok(wish)
}

/// Bytes of `v` as it is sent.
fn size_of(v: &impl Serialize) -> usize {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut n = Count(1);
    serde_json::to_writer(&mut n, v).map_or(usize::MAX, |()| n.0)
}

/// `v` as it is shown, and its size then.
fn shown(mut v: Value) -> (Value, usize) {
    scrub_shown(&mut v);
    let size = size_of(&v);
    (v, size)
}

/// What is said about a source as a whole, in `max` bytes at most. What is said of fields that
/// are not taken over goes first, then all of its fields and its warnings.
fn head(v: Value, max: usize) -> (Value, usize) {
    let (mut v, mut size) = shown(v);
    for part in ["/field_mapping/ignored", "/field_mapping", "/warnings", "/roots"] {
        if size > max
            && let Some(part) = v.pointer_mut(part)
        {
            *part = if part.is_array() { json!([]) } else { json!({}) };
            v["is_shortened"] = json!(true);
            size = size_of(&v);
        }
    }
    (v, size)
}

/// Names a list by what is in it, in that order.
#[derive(Default)]
struct Snapshot(String);

impl Snapshot {
    fn add(&mut self, what: &str) {
        self.0 = sha256_hex(format!("{}\0{what}", self.0).as_bytes());
    }

    /// The name, if `offset` counts in this list. In another one something would be left out or
    /// come twice.
    fn check(&self, offset: usize, expected: Option<&str>) -> Result<&str, M1Error> {
        let name = self.0.get(..32).unwrap_or("empty");
        match expected {
            None if offset > 0 => Err(invalid("offset needs the snapshot of the answer it is from")),
            Some(e) if e != name => Err(M1Error::new(
                ErrorCode::VersionConflict,
                "ERR_SCAN_OUTDATED: the source has other sessions now, or in another order; read it from the beginning",
            )),
            _ => Ok(name),
        }
    }
}

fn no_room() -> M1Error {
    M1Error::new(ErrorCode::Internal, "one session is larger than an answer may be")
}

/// The last look at an answer: nothing is sent that is larger than allowed. What was done is
/// said still, without its details.
fn bounded(mut answer: Value) -> Result<Value, M1Error> {
    if size_of(&answer) <= MAX_ANSWER {
        return Ok(answer);
    }
    if answer.get("created_sessions").is_some() {
        for (list, omitted) in
            [("sessions", "omitted_sessions"), ("skipped_sessions", "omitted_skipped_sessions")]
        {
            let more = answer[list].as_array().map_or(0, Vec::len) as u64;
            answer[omitted] = json!(answer[omitted].as_u64().unwrap_or(0) + more);
            answer[list] = json!([]);
        }
        answer["projects"] = json!([]);
        answer["warnings"] = json!(["there was no room for the details"]);
        return Ok(answer);
    }
    Err(M1Error::new(ErrorCode::Internal, "the answer is larger than allowed; ask for less at once"))
}

/// As many notes as fit `room`, and how many do not.
fn notes(all: impl IntoIterator<Item = String>, mut room: usize) -> Vec<String> {
    let (mut out, mut more) = (vec![], 0);
    for note in all {
        let note = clip(&note, 400);
        // As JSON a character takes six bytes at most.
        match room.checked_sub(note.chars().map(|c| if c.is_control() { 6 } else { c.len_utf8() + 1 }).sum())
        {
            Some(left) if more == 0 => {
                room = left;
                out.push(note);
            }
            _ => more += 1,
        }
    }
    if more > 0 {
        out.push(format!("{more} more warnings are not listed"));
    }
    out
}

fn invalid(why: impl Into<String>) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, why.into())
}

/// A path the user gave. It has to say where it begins.
fn user_path(raw: &str, env: &HostEnv) -> Result<PathBuf, M1Error> {
    let raw = raw.trim();
    let path = match (raw.strip_prefix("~/"), &env.home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(raw),
    };
    if !path.is_absolute() {
        return Err(invalid(format!("{raw:?} is not an absolute path")));
    }
    if !path.exists() {
        return Err(invalid(format!("{raw:?} does not exist")));
    }
    Ok(path)
}

fn request(app: SourceApp, path: Option<&str>, env: &HostEnv) -> Result<SourceRequest, M1Error> {
    Ok(SourceRequest { app, path: path.map(|p| user_path(p, env)).transpose()? })
}

/// The beginning of some blocks, how many are left out and how many texts are cut short.
fn sample(blocks: &[ImportedBlock], chars: usize, count: usize) -> (Value, usize, usize) {
    let mut cut = 0;
    let mut short = |s: &String| {
        let out = clip(s, chars);
        cut += usize::from(out.len() != s.len());
        out
    };
    let shown: Vec<ImportedBlock> = blocks
        .iter()
        .take(count)
        .map(|b| match b {
            ImportedBlock::User { text } => ImportedBlock::User { text: short(text) },
            ImportedBlock::Assistant { text } => ImportedBlock::Assistant { text: short(text) },
            ImportedBlock::Thinking { text } => ImportedBlock::Thinking { text: short(text) },
            ImportedBlock::ToolCallSummary { tool, input, output, is_error } => {
                ImportedBlock::ToolCallSummary {
                    tool: tool.clone(),
                    input: short(input),
                    output: output.as_ref().map(&mut short),
                    is_error: *is_error,
                }
            }
            ImportedBlock::DiffSummary { path, added, removed, excerpt } => ImportedBlock::DiffSummary {
                path: short(path),
                added: *added,
                removed: *removed,
                excerpt: short(excerpt),
            },
        })
        .collect();
    (json!(shown), blocks.len().saturating_sub(count), cut)
}

/// Answers the `v2.import.*` calls. `grown` gets the sessions that were here before and have more
/// in them now, also if the call fails after that.
pub fn call(
    store: &V2Store,
    events: &EventBus,
    env: &HostEnv,
    method: &str,
    params: &str,
    grown: &mut Vec<String>,
) -> Result<Value, M1Error> {
    use crate::v2_rpc::parse_args;
    let answer = match method {
        "v2.import.scan" => parse_args(params).and_then(|a| scan_sources(store, env, a)),
        "v2.import.preview" => parse_args(params).and_then(|a| preview(store, env, &a)),
        "v2.import.execute" => parse_args(params).and_then(|a| execute(store, events, env, &a, grown)),
        // The history of a session that was imported.
        "v2.import.turns" => parse_args(params).and_then(|a| turns(store, &a)),
        other => Err(M1Error::new(ErrorCode::NotFound, format!("unknown v2 method {other:?}"))),
    };
    // Whatever a source or the caller has put into a name, a path or a message.
    let mut answer =
        answer.map_err(|e| M1Error::new(e.code(), clip(&scrub_path(&clip(e.message(), 8_000)).0, 2_000)))?;
    scrub_shown(&mut answer);
    bounded(answer)
}

fn turns(store: &V2Store, a: &TurnsArgs) -> Result<Value, M1Error> {
    store.get_session(&a.session_id)?;
    let limit = a.limit.unwrap_or(50).clamp(1, 200);
    if a.block_offset > 0 && a.import_revision.is_none() {
        return Err(invalid("block_offset needs the import_revision of the answer it is from"));
    }
    let is_before = a.before_ordinal.is_some() || a.before_block > 0;
    if a.backwards && (a.after_ordinal.is_some() || a.block_offset > 0) || !a.backwards && is_before {
        return Err(invalid("a history is read either forwards or backwards"));
    }
    if is_before && (a.before_ordinal.is_none() || a.import_revision.is_none()) {
        return Err(invalid("before_ordinal, before_block and import_revision belong together"));
    }
    let revision = a.import_revision.map_or_else(|| store.import_revision(&a.session_id), Ok)?;
    if a.backwards {
        let before = a.before_ordinal.map(|o| (o, a.before_block));
        let (turns, previous, total) = store.imported_before(&a.session_id, revision, before, limit)?;
        return Ok(json!({
            "session_id": a.session_id, "import_revision": revision, "turns": turns, "total_turns": total,
            "has_more": previous.is_some(), "previous_cursor": previous,
        }));
    }
    let room = MAX_ANSWER - MARGIN;
    let (turns, next) =
        store.imported_turns(&a.session_id, revision, a.after_ordinal, a.block_offset, limit, room)?;
    Ok(json!({
        "session_id": a.session_id, "import_revision": revision, "turns": turns,
        "has_more": next.is_some(), "next_cursor": next,
    }))
}

fn scan_sources(store: &V2Store, env: &HostEnv, mut a: ScanArgs) -> Result<Value, M1Error> {
    if a.sources.is_empty() {
        a.sources = SourceApp::ALL.map(|source| SourceArgs { source, path: None }).into();
    }
    if a.sources.len() > MAX_SOURCES {
        return Err(invalid(format!("at most {MAX_SOURCES} sources can be scanned at once")));
    }
    let requests: Vec<_> =
        a.sources.iter().map(|s| request(s.source, s.path.as_deref(), env)).collect::<Result<_, _>>()?;
    let (mut found, mut list) = (vec![], Snapshot::default());
    let each = MAX_HEADS / requests.len();
    for r in &requests {
        let mut states = HashMap::new();
        let mut failed = None;
        let summary = scan(r, env, &mut |s| match store.import_state(s) {
            Ok(state) => _ = states.insert(s.idempotency_key.clone(), state),
            Err(e) => failed = Some(e),
        });
        if let Some(e) = failed {
            return Err(e);
        }
        for p in &summary.projects {
            list.add(&json!([summary.source_app, p.project_path, p.name]).to_string());
            p.sessions.iter().for_each(|s| list.add(&s.idempotency_key));
        }
        // What is known about the source itself comes first, so that there is room for it.
        let about = json!({
            "source_app": summary.source_app,
            "path": r.path.as_ref().map(|p| p.display().to_string()),
            "roots": summary.roots,
            "detected": summary.detected,
            "session_count": summary.session_count,
            "redacted_secrets": summary.redacted_secrets,
            "field_mapping": summary.field_mapping,
            "warnings": notes(summary.warnings, MAX_NOTES.min(each / 2)),
            "projects": [],
        });
        found.push((head(about, each), summary.projects, states));
    }
    let snapshot = list.check(a.offset, a.snapshot.as_deref())?;
    let heads: usize = found.iter().map(|((_, size), ..)| size).sum();
    let mut room = (MAX_ANSWER - MARGIN).saturating_sub(heads);
    let (mut at, mut full, mut out, mut count) = (0_usize, false, vec![], 0);
    for ((mut head, _), projects, mut states) in found {
        let mut listed = vec![];
        for p in projects {
            let (mut project, around) = shown(json!({
                "project_path": p.project_path,
                "name": p.name,
                "session_count": p.session_count,
                "first_activity_ms": p.first_activity_ms,
                "last_activity_ms": p.last_activity_ms,
                "estimated_bytes": p.estimated_bytes,
            }));
            let mut sessions: Vec<Value> = vec![];
            for s in p.sessions {
                if full || at < a.offset {
                    at += usize::from(!full);
                    continue;
                }
                let state = states.remove(&s.idempotency_key).unwrap_or_default();
                let mut s = serde_json::to_value(s)?;
                s["import_state"] = state;
                let (s, size) = shown(s);
                let size = size + if sessions.is_empty() { around + 32 } else { 0 };
                match room.checked_sub(size) {
                    Some(left) => {
                        room = left;
                        at += 1;
                        count += 1;
                        sessions.push(s);
                    }
                    // Every answer gets further than the one before.
                    None if count == 0 => return Err(no_room()),
                    None => full = true,
                }
            }
            if !sessions.is_empty() {
                project["sessions"] = json!(sessions);
                listed.push(project);
            }
        }
        head["projects"] = json!(listed);
        out.push(head);
    }
    Ok(json!({ "sources": out, "has_more": full, "next_offset": full.then_some(at), "snapshot": snapshot }))
}

fn preview(store: &V2Store, env: &HostEnv, a: &PreviewArgs) -> Result<Value, M1Error> {
    let request = request(a.source, a.path.as_deref(), env)?;
    let all = a.external_id.is_none() && a.project_path.is_none() && a.idempotency_keys.is_empty();
    let wanted = selection(all, a.external_id.clone(), a.project_path.clone(), &a.idempotency_keys)?;
    let mut targets = Targets::new(store, env)?;
    let wish = wish(a.project_dir.as_deref(), a.project_id.as_ref(), a.keep_project, env, &targets)?;
    let limit = a.limit.unwrap_or(10).clamp(1, 20);
    let turns = a.sample_turns.unwrap_or(3).clamp(1, 10);
    let mut room = MAX_ANSWER - MAX_HEADS - MARGIN;
    let mut list = Snapshot::default();
    let (mut total, mut redacted, mut entries, mut failed) = (0_usize, 0, vec![], None);
    let mut full = false;
    let report = read(&request, env, &wanted, &mut |s| {
        total += 1;
        list.add(&s.idempotency_key);
        redacted += s.redacted_secrets;
        if total <= a.offset || entries.len() == limit || full || failed.is_some() {
            return;
        }
        let entry = store.import_state(&s).and_then(|state| Ok((state, targets.of(&s, &wish)?)));
        let (state, target) = match entry {
            Ok(entry) => entry,
            Err(e) => return failed = Some(e),
        };
        let version = source_version(&s);
        let from = a.turn_offset.min(s.turns.len());
        let until = from.saturating_add(turns).min(s.turns.len());
        let mut v = json!({
            "session": summary_of(&s),
            "project_path": s.project_path,
            "project_name": s.project_name,
            "project_dir": target.as_ref().ok().map(|t| t.shown()["project_path"].clone()),
            "target": target.as_ref().ok().map(Target::shown),
            // Of the source alone, and of all that is agreed to by importing it.
            "source_version": version,
            "binding": target.as_ref().ok().map(|t| t.binding(&version)),
            "target_problem": target.err().map(|e| json!({ "code": e.code, "reason": e.reason })),
            "import_state": state,
            "next_turn_offset": (until < s.turns.len()).then_some(until),
        });
        // Long ones are shown shorter, so that there is something of each.
        for (chars, blocks) in [(SAMPLE_CHARS, SAMPLE_BLOCKS), (400, 20), (60, 5)] {
            let samples = s.turns[from..until].iter().map(|t| {
                let (blocks, omitted, cut) = sample(&t.blocks, chars, blocks);
                json!({
                    "ordinal": t.ordinal,
                    "created_at_ms": t.created_at_ms,
                    "model": t.model,
                    "blocks": blocks,
                    "omitted_blocks": omitted,
                    "truncated_texts": cut,
                })
            });
            v["sample_turns"] = samples.collect();
            if size_of(&v) <= MAX_ENTRY / 4 {
                break;
            }
        }
        let (v, size) = shown(v);
        match room.checked_sub(size) {
            Some(left) => {
                room = left;
                entries.push(v);
            }
            None if entries.is_empty() => failed = Some(no_room()),
            None => full = true,
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    if total == 0 && !all {
        return Err(M1Error::new(ErrorCode::NotFound, "no session of the source is what was asked for"));
    }
    let snapshot = list.check(a.offset, a.snapshot.as_deref())?;
    let next = a.offset.checked_add(entries.len()).filter(|n| *n < total);
    let about = json!({
        "source": a.source,
        "roots": report.roots,
        "total_sessions": total,
        "has_more": next.is_some(),
        "next_offset": next,
        "snapshot": snapshot,
        "redacted_secrets": redacted,
        "field_mapping": report.field_mapping,
        "warnings": notes(report.warnings, MAX_NOTES),
    });
    let (mut answer, _) = head(about, MAX_HEADS);
    answer["sessions"] = json!(entries);
    Ok(answer)
}

fn execute(
    store: &V2Store,
    events: &EventBus,
    env: &HostEnv,
    a: &ExecuteArgs,
    grown: &mut Vec<String>,
) -> Result<Value, M1Error> {
    if a.selections.is_empty() {
        return Err(invalid("nothing is selected"));
    }
    // Everything the user said is checked before anything is written.
    let mut targets = Targets::new(store, env)?;
    let mut requests = vec![];
    for c in &a.selections {
        let wanted = selection(c.all, c.external_ids.clone(), c.project_paths.clone(), &c.idempotency_keys)?;
        let wish = wish(c.project_dir.as_deref(), c.project_id.as_ref(), c.keep_project, env, &targets)?;
        if !c.bindings.is_empty() {
            let is_named = !c.all && c.external_ids.is_empty() && c.project_paths.is_empty();
            let keys: HashSet<&String> = c.idempotency_keys.iter().collect();
            if !is_named
                || keys.len() != c.bindings.len()
                || !keys.iter().all(|k| c.bindings.contains_key(*k))
            {
                return Err(invalid("bindings has to name just the sessions of idempotency_keys"));
            }
        }
        requests.push((request(c.source, c.path.as_deref(), env)?, wanted, wish, &c.bindings));
    }

    let mut out = Outcome::default();
    let mut skipped = vec![];
    let mut failed: Option<M1Error> = None;
    for (request, wanted, wish, bindings) in &requests {
        let (mut batch, mut bytes): (Vec<Placed>, u64) = (vec![], 0);
        let mut found = HashSet::new();
        let report = read(request, env, wanted, &mut |s| {
            if failed.is_some() {
                return;
            }
            found.insert(s.external_id.clone());
            found.insert(s.idempotency_key.clone());
            let size = stored_size(&s);
            // One that is very large does not make the others wait with it. What it goes to is
            // decided after those are written.
            if bytes + size > BATCH_BYTES && !batch.is_empty() {
                bytes = 0;
                let done = store.import_batch(&std::mem::take(&mut batch), &mut out);
                if let Err(e) = done.and_then(|()| targets.reload()) {
                    return failed = Some(e);
                }
            }
            let mut skip = |code: &str, reason: &str| {
                skipped.push(json!({
                    "source": s.source_app, "external_id": s.external_id, "idempotency_key": s.idempotency_key,
                    "title": s.title, "code": code, "reason": clip(reason, 1_000),
                }));
            };
            let agreed = bindings.get(&s.idempotency_key);
            match targets.of(&s, wish) {
                Ok(Ok(to)) if agreed.is_some_and(|b| *b != to.binding(&source_version(&s))) => skip(
                    "import_outdated",
                    "ERR_IMPORT_OUTDATED: the source, or where this goes, is not what the preview has shown; look at it again",
                ),
                Ok(Ok(to)) => {
                    let title = &s.title;
                    out.warnings.extend(to.note.iter().chain(&s.warnings).map(|w| format!("{title}: {w}")));
                    let git = match &to.owner {
                        Owner::New(dir) => Some(targets.snapshot(dir)),
                        Owner::Existing(_) => None,
                    };
                    bytes += size;
                    batch.push(Placed { session: s, to, git, is_bound: agreed.is_some() });
                }
                Ok(Err(e)) => skip(e.code, &e.reason),
                Err(e) => failed = Some(e),
            }
            if (batch.len() == BATCH || bytes >= BATCH_BYTES) && failed.is_none() {
                bytes = 0;
                let done = store.import_batch(&std::mem::take(&mut batch), &mut out);
                failed = done.and_then(|()| targets.reload()).err();
            }
        });
        if failed.is_none() {
            failed = store.import_batch(&batch, &mut out).and_then(|()| targets.reload()).err();
        }
        out.warnings.extend(report.warnings);
        let missing = |all: &HashSet<String>| -> Vec<String> {
            all.iter().filter(|id| !found.contains(*id)).map(|id| clip(id, 200)).collect()
        };
        let why = "the source has no such session that is what was asked for";
        for id in missing(&wanted.external_ids) {
            skipped.push(
                json!({ "source": request.app, "external_id": id, "title": null, "code": "not_found", "reason": why }),
            );
        }
        for key in missing(&wanted.idempotency_keys) {
            skipped.push(
                json!({ "source": request.app, "idempotency_key": key, "title": null, "code": "not_found", "reason": why }),
            );
        }
        if failed.is_some() {
            break;
        }
    }
    // Also after a failure: what was written before it is there.
    announce(events, &out);
    grown.extend(out.sessions.iter().filter(|s| s.action == "updated").map(|s| s.session_id.clone()));
    if let Some(e) = failed {
        return Err(e);
    }
    receipt(store, out, skipped)
}

/// What an import did, short enough to be sent whatever it did. Sessions that are not named can
/// be looked up: a scan says of each where it is, and `v2.session.list` has them all.
fn receipt(store: &V2Store, out: Outcome, skipped: Vec<Value>) -> Result<Value, M1Error> {
    let mut projects = vec![];
    for p in store.list_projects(true)? {
        let created = out.created_projects.contains(&p.project_id);
        if (created || out.reused_projects.contains(&p.project_id)) && projects.len() < MAX_RECEIPT {
            projects.push(json!({
                "project_id": p.project_id, "created": created,
                "sensitivity": p.sensitivity, "subscription_mode": p.subscription_mode,
            }));
        }
    }
    let part = |all: Vec<Value>| {
        let (mut room, count) = (MAX_ENTRY / 2, all.len());
        let fits = |v: &Value| match room.checked_sub(size_of(v)) {
            Some(left) => {
                room = left;
                true
            }
            None => false,
        };
        let shown: Vec<Value> = all.into_iter().take(MAX_RECEIPT).take_while(fits).collect();
        let omitted = count - shown.len();
        (shown, omitted)
    };
    // Those that something was done to come first.
    let (same, changed): (Vec<_>, Vec<_>) = out.sessions.iter().partition(|s| s.action == "unchanged");
    let (sessions, omitted_sessions) = part(changed.into_iter().chain(same).map(|s| json!(s)).collect());
    let (skipped, omitted_skipped) = part(skipped);
    Ok(json!({
        "created_projects": out.created_projects.len(),
        "reused_projects": out.reused_projects.len(),
        "projects": projects,
        "created_sessions": out.created_sessions,
        "updated_sessions": out.updated_sessions,
        "appended_turns": out.appended_turns,
        "extended_turns": out.extended_turns,
        "conflicting_turns": out.conflicting_turns,
        "skipped_turns": out.skipped_turns,
        "redacted_secrets": out.redacted_secrets,
        "sessions": sessions,
        "omitted_sessions": omitted_sessions,
        "skipped_sessions": skipped,
        "omitted_skipped_sessions": omitted_skipped,
        "warnings": notes(out.warnings, MAX_NOTES),
    }))
}

/// Tells every window, once for each project.
fn announce(events: &EventBus, out: &Outcome) {
    for id in &out.created_projects {
        events.emit("project.changed", json!({ "action": "added", "project_id": id, "imported": true }));
    }
    let mut by_project: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for s in out.sessions.iter().filter(|s| s.action != "unchanged") {
        by_project.entry(&s.project_id).or_default().push(&s.session_id);
    }
    for (project, all) in by_project {
        for sessions in all.chunks(MAX_RECEIPT) {
            events.emit(
                "session.changed",
                json!({ "action": "imported", "project_id": project, "session_id": sessions[0], "session_ids": sessions }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::role::{DaemonRoleMode, RoleBinding, RoleGuard};
    use std::{fmt::Write as _, fs, path::Path, process::Command};
    use wovra_m1::util::normalize_windows_drive_path;

    struct World {
        tmp: tempfile::TempDir,
        store: V2Store,
        events: EventBus,
    }

    fn git(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(ok.status.success(), "{args:?}: {}", String::from_utf8_lossy(&ok.stderr));
    }

    fn world() -> World {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["home", "app"] {
            fs::create_dir(tmp.path().join(name)).unwrap();
        }
        let store = V2Store::open(&tmp.path().join("db"), Some(&tmp.path().join("home"))).unwrap();
        World { tmp, store, events: EventBus::new() }
    }

    impl World {
        fn path(&self, name: &str) -> PathBuf {
            normalize_windows_drive_path(&fs::canonicalize(self.tmp.path()).unwrap().join(name))
        }

        /// Writes a Claude Code session of `turns` questions and answers in `cwd`.
        fn talk(&self, id: &str, cwd: &Path, turns: std::ops::Range<usize>) {
            self.talk_at(id, cwd, turns, |n| n as u64);
        }

        /// The same, each turn so many milliseconds after the usual time.
        fn talk_at(&self, id: &str, cwd: &Path, turns: std::ops::Range<usize>, at: fn(usize) -> u64) {
            let mut log = String::new();
            for n in turns {
                for (kind, text) in [("user", format!("question {n}")), ("assistant", format!("answer {n}"))]
                {
                    let parent = if kind == "user" {
                        n.checked_sub(1).map(|n| format!("assistant{n}"))
                    } else {
                        Some(format!("user{n}"))
                    };
                    let row = json!({
                        "type": kind, "uuid": format!("{kind}{n}"), "parentUuid": parent, "cwd": cwd,
                        "timestamp": 1_798_607_341_000_u64 + at(n), "message": { "content": text, "model": "claude-opus-5-6" },
                    });
                    writeln!(log, "{row}").unwrap();
                }
            }
            let dir = self.path("source/projects/-x");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("{id}.jsonl")), log).unwrap();
        }

        fn call(&self, method: &str, params: Value) -> Result<Value, M1Error> {
            call(&self.store, &self.events, &HostEnv::default(), method, &params.to_string(), &mut vec![])
        }

        /// What a handoff can say of an imported conversation.
        fn said(&self, id: &str) -> Vec<HandoffTurn> {
            let (mut out, mut reader) = (vec![], ImportedReader::default());
            while let Some(part) = self.store.next_imported(id, &mut reader).unwrap() {
                out.extend(part);
            }
            out
        }

        fn import_all(&self) -> Value {
            let all = json!({ "source": "claude_code", "path": self.path("source"), "all": true });
            self.call("v2.import.execute", json!({ "selections": [all] })).unwrap()
        }
    }

    fn counts(v: &Value) -> [u64; 6] {
        [
            "created_projects",
            "reused_projects",
            "created_sessions",
            "updated_sessions",
            "appended_turns",
            "skipped_turns",
        ]
        .map(|k| v[k].as_u64().unwrap())
    }

    #[test]
    fn importing_again_adds_what_is_new_and_nothing_else() {
        let w = world();
        let app = w.path("app");
        w.talk("s1", &app, 0..3);
        w.talk("s2", &app, 0..1);
        assert_eq!(counts(&w.import_all()), [1, 0, 2, 0, 4, 0]);
        // The project has the imported sessions and no empty one besides.
        let project = w
            .store
            .list_projects(true)
            .unwrap()
            .into_iter()
            .find(|p| Path::new(&p.repo_path) == app)
            .unwrap();
        let sessions = w.store.list_sessions(Some(&project.project_id), true).unwrap();
        assert_eq!(sessions.len(), 2);
        assert_eq!(counts(&w.import_all()), [0, 1, 0, 0, 0, 4]);
        assert_eq!(
            w.store.list_sessions(Some(&project.project_id), true).unwrap(),
            sessions,
            "nothing was touched"
        );

        w.talk("s1", &app, 0..5);
        assert_eq!(counts(&w.import_all()), [0, 1, 0, 1, 2, 4]);
        let id =
            &sessions.iter().find(|s| s.external_session_id.as_deref() == Some("s1")).unwrap().session_id;
        let said = w.said(id);
        assert_eq!(said.len(), 10);
        assert_eq!((said[0].text.as_str(), said[9].text.as_str()), ("question 0", "answer 4"));
        // Shorter than before: a log that was cut takes nothing back.
        w.talk("s1", &app, 0..1);
        assert_eq!(counts(&w.import_all())[4..], [0, 2]);
        assert_eq!(w.said(id).len(), 10);

        // Deleting takes the history along, and the source can be imported anew.
        assert!(w.store.delete_session(id).unwrap());
        let left: i64 =
            w.store.db().query_row("SELECT COUNT(*) FROM v2_imported_turns", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 1);
        assert_eq!(counts(&w.import_all()), [0, 1, 1, 0, 1, 1]);
    }

    #[test]
    fn a_turn_that_went_on_is_completed_in_its_place() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..2);
        let file = w.path("source/projects/-x/s1.jsonl");
        let log = fs::read_to_string(&file).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        fs::write(&file, lines[..3].join("\n")).unwrap();
        w.import_all();
        fs::write(&file, &log).unwrap();
        let out = w.import_all();
        assert_eq!((counts(&out), &out["extended_turns"]), ([0, 1, 0, 1, 0, 1], &json!(1)));
        let id = out["sessions"][0]["session_id"].as_str().unwrap();
        let texts: Vec<_> = w.said(id).into_iter().map(|m| m.text).collect();
        assert_eq!(texts, ["question 0", "answer 0", "question 1", "answer 1"]);
    }

    #[test]
    fn a_session_goes_to_the_repository_it_belongs_to() {
        let w = world();
        let app = w.path("app");
        git(&app, &["init", "-q", "-b", "main"]);
        git(&app, &["commit", "-q", "--allow-empty", "-m", "one"]);
        let tree = w.path("tree");
        git(&app, &["worktree", "add", "-q", tree.to_str().unwrap()]);
        w.talk("in-tree", &tree, 0..1);
        w.talk("tree-gone", &app.join(".worktrees/old"), 0..1);
        w.talk("nowhere", &w.path("gone"), 0..1);
        let out = w.import_all();
        assert_eq!(counts(&out)[..3], [1, 0, 2]);
        assert_eq!(out["skipped_sessions"][0]["external_id"], "nowhere");
        assert!(out["warnings"].to_string().contains("does not exist any more"), "{out}");
        for s in out["sessions"].as_array().unwrap() {
            let (session, project) = w.store.session_and_project(s["session_id"].as_str().unwrap()).unwrap();
            assert_eq!(Path::new(&project.repo_path), app);
            let expected = if s["external_id"] == "in-tree" { &tree } else { &app };
            assert_eq!(&session.work_dir(&project), expected);
        }
        // The user can say where it belongs.
        let chosen = json!({ "source": "claude_code", "path": w.path("source"), "external_ids": ["nowhere", "never"], "project_dir": w.path("home") });
        let out = w.call("v2.import.execute", json!({ "selections": [chosen] })).unwrap();
        assert_eq!(
            (counts(&out)[..3].to_vec(), &out["sessions"][0]["project_id"]),
            (vec![0, 1, 1], &json!("proj-default"))
        );
        assert_eq!(out["skipped_sessions"][0]["external_id"], "never");
    }

    #[test]
    fn unclear_requests_change_nothing() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..1);
        let source = w.path("source");
        for params in [
            json!({ "selections": [] }),
            json!({ "selections": [{ "source": "claude_code", "path": source }] }),
            json!({ "selections": [{ "source": "claude_code", "path": "relative", "all": true }] }),
            json!({ "selections": [{ "source": "claude_code", "path": source, "all": true, "project_dir": "/no/such/dir" }] }),
            json!({ "selections": [{ "source": "word", "all": true }] }),
            json!({ "selections": [], "extra": 1 }),
        ] {
            let e = w.call("v2.import.execute", params.clone()).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{params}");
        }
        assert_eq!(w.store.list_projects(true).unwrap().len(), 1);
    }

    #[test]
    fn a_long_history_is_paged_and_listed_with_what_is_new() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..7);
        let scan = || {
            w.call(
                "v2.import.scan",
                json!({ "sources": [{ "source": "claude_code", "path": w.path("source") }] }),
            )
            .unwrap()
        };
        let state = |v: &Value| v["sources"][0]["projects"][0]["sessions"][0]["import_state"].clone();
        assert_eq!(state(&scan())["status"], "new");
        let id = w.import_all()["sessions"][0]["session_id"].clone();
        assert_eq!(state(&scan())["status"], "imported");
        w.talk("s1", &w.path("app"), 0..9);
        assert_eq!(
            (&state(&scan())["status"], &state(&scan())["new_turns"]),
            (&json!("has_updates"), &json!(2))
        );
        let (mut cursor, mut seen) = (json!({}), vec![]);
        while !cursor.is_null() {
            cursor["session_id"] = id.clone();
            cursor["limit"] = json!(3);
            let page = w.call("v2.import.turns", cursor).unwrap();
            seen.extend(page["turns"].as_array().unwrap().iter().map(|t| t["ordinal"].as_u64().unwrap()));
            assert_eq!(page["has_more"], !page["next_cursor"].is_null());
            cursor = page["next_cursor"].clone();
        }
        assert_eq!(seen, (0..7).collect::<Vec<_>>());
    }

    #[test]
    fn bindings_under_one_state_root_import_for_themselves() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..2);
        let root = w.path("state");
        wovra_m1::util::ensure_private_dir(&root).unwrap();
        let open = |account: &str, workspace: &str| {
            let db = w.path(&format!("{account}-{workspace}.db"));
            let binding = RoleBinding { account, workspace, replica_path: &db, remote_identity: None };
            RoleGuard::claim(&root, &binding, Some(DaemonRoleMode::EmbeddedHome)).unwrap().keep().unwrap();
            V2Store::open_bound(&root, &binding, Some(&w.path("home"))).unwrap()
        };
        let stores = [open("alice", "w1"), open("alice", "w2"), open("bob", "w1")];
        let all =
            json!({ "selections": [{ "source": "claude_code", "path": w.path("source"), "all": true }] })
                .to_string();
        for (n, store) in stores.iter().enumerate() {
            for other in &stores[n..] {
                assert_eq!(other.list_projects(true).unwrap().len(), 1);
            }
            let out =
                call(store, &w.events, &HostEnv::default(), "v2.import.execute", &all, &mut vec![]).unwrap();
            assert_eq!(counts(&out), [1, 0, 1, 0, 2, 0]);
        }
        let ids: HashSet<_> = stores
            .iter()
            .flat_map(|s| s.list_sessions(None, true).unwrap())
            .filter(|s| s.imported_from.is_some())
            .map(|s| s.session_id)
            .collect();
        assert_eq!(ids.len(), 3);
    }

    fn assistant(text: &str) -> ImportedBlock {
        ImportedBlock::Assistant { text: text.into() }
    }

    fn tool(input: &str, output: Option<&str>, is_error: Option<bool>) -> ImportedBlock {
        let output = output.map(str::to_owned);
        ImportedBlock::ToolCallSummary { tool: "Bash".into(), input: input.into(), output, is_error }
    }

    #[test]
    fn a_turn_only_ever_grows_at_its_end() {
        let q = || ImportedBlock::User { text: "q".into() };
        let (a, ab, x) = (assistant("a"), assistant("ab"), assistant("x"));
        let (open, done) = (tool("ls", None, None), tool("ls", Some("f"), Some(false)));
        for (old, new, expected) in [
            (vec![q()], vec![q(), a.clone()], true),
            (vec![q(), a.clone()], vec![q(), ab.clone()], true),
            (vec![q(), a.clone()], vec![q(), ab.clone(), x.clone()], true),
            // As many blocks, or more, but not the same ones.
            (vec![q(), ab.clone()], vec![q(), a.clone()], false),
            (vec![q(), a.clone()], vec![q(), x.clone()], false),
            (vec![q(), a.clone(), x.clone()], vec![q(), ab.clone(), x.clone()], false),
            (vec![q(), a.clone()], vec![q(), x.clone(), ab.clone()], false),
            (vec![q(), a.clone()], vec![q()], false),
            // A result may come late, but only once.
            (vec![q(), open.clone(), a.clone()], vec![q(), done.clone(), a.clone()], true),
            (vec![q(), done.clone(), a.clone()], vec![q(), open.clone(), a.clone()], false),
            (vec![q(), open.clone()], vec![q(), tool("rm", None, None)], false),
            (vec![q(), done.clone(), a.clone()], vec![q(), tool("ls", Some("f g"), Some(false)), a], false),
            (vec![q(), done], vec![q(), tool("ls", Some("f g"), Some(false))], true),
        ] {
            assert_eq!(grows(&old, &new), expected, "{old:?}\n{new:?}");
        }
    }

    impl World {
        /// One question with these answers.
        fn answers(&self, texts: &[&str]) {
            let mut rows = vec![
                json!({ "type": "user", "uuid": "q", "cwd": self.path("app"), "message": { "content": "question" } }),
            ];
            let mut parent = "q".to_owned();
            for (n, text) in texts.iter().enumerate() {
                rows.push(json!({
                    "type": "assistant", "uuid": format!("a{n}"), "parentUuid": parent, "message": { "content": [{ "type": "text", "text": text }] },
                }));
                parent = format!("a{n}");
            }
            let dir = self.path("source/projects/-x");
            fs::create_dir_all(&dir).unwrap();
            let rows: Vec<_> = rows.iter().map(Value::to_string).collect();
            fs::write(dir.join("s1.jsonl"), rows.join("\n")).unwrap();
        }

        /// Reads the source now, to be written later.
        fn scanned(&self) -> Vec<Placed> {
            let env = HostEnv::default();
            let mut targets = Targets::new(&self.store, &env).unwrap();
            let mut all = vec![];
            let request = SourceRequest { app: SourceApp::ClaudeCode, path: Some(self.path("source")) };
            read(&request, &env, &Selection::everything(), &mut |s| {
                let to = targets.of(&s, &Wish::default()).unwrap().unwrap();
                let git = match &to.owner {
                    Owner::New(dir) => Some(targets.snapshot(dir)),
                    Owner::Existing(_) => None,
                };
                all.push(Placed { session: s, to, git, is_bound: false });
            });
            all
        }

        fn texts(&self, id: &str) -> Vec<String> {
            self.said(id).into_iter().map(|m| m.text).collect()
        }
    }

    #[test]
    fn what_is_here_is_never_taken_back() {
        let w = world();
        w.answers(&["a long answer", "and its end"]);
        let id = w.import_all()["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let whole = ["question", "a long answer\nand its end"];
        let revision = w.store.import_revision(&id).unwrap();
        // As many parts but shorter, and as many but others.
        for (texts, what) in [
            (["a long answer", "and"], "less"),
            (["a long answer", "something else"], "something else"),
            (["another answer", "and its end"], "something else"),
        ] {
            w.answers(&texts);
            let out = w.import_all();
            assert_eq!((&out["conflicting_turns"], &out["extended_turns"]), (&json!(1), &json!(0)), "{out}");
            assert!(out["warnings"].to_string().contains(&format!("the source says {what} now")), "{out}");
            assert_eq!(w.texts(&id), whole);
        }
        assert_eq!(w.store.import_revision(&id).unwrap(), revision);

        // Two scans that are written in the other order.
        w.answers(&["a long answer", "and its end, or"]);
        let early = w.scanned();
        w.answers(&["a long answer", "and its end, or so", "said twice"]);
        let late = w.scanned();
        let mut out = Outcome::default();
        w.store.import_batch(&late, &mut out).unwrap();
        w.store.import_batch(&early, &mut out).unwrap();
        assert_eq!((out.extended_turns, out.conflicting_turns), (1, 1));
        assert_eq!(w.texts(&id)[1], "a long answer\nand its end, or so\nsaid twice");
    }

    #[test]
    fn a_turn_without_a_name_that_was_replaced_is_added_once_and_grows() {
        let w = world();
        let meta = json!({ "timestamp": 1, "type": "session_meta", "payload": { "id": "c1", "cwd": w.path("app") } });
        let import = |rows: &[(&str, &str)]| {
            let rows = rows.iter().map(|(kind, text)| {
                json!({ "timestamp": 1, "type": "event_msg", "payload": { "type": kind, "message": text } })
            });
            let log: Vec<_> = std::iter::once(meta.clone()).chain(rows).map(|r| r.to_string()).collect();
            fs::create_dir_all(w.path("codex")).unwrap();
            fs::write(w.path("codex/rollout-x.jsonl"), log.join("\n")).unwrap();
            let all = json!({ "source": "codex", "path": w.path("codex"), "all": true });
            w.call("v2.import.execute", json!({ "selections": [all] })).unwrap()
        };
        let (u, a) = ("user_message", "agent_message");
        let id = import(&[(u, "one"), (a, "1")])["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let out = import(&[(u, "other"), (a, "2")]);
        assert_eq!((&out["appended_turns"], &out["conflicting_turns"]), (&json!(1), &json!(0)));
        let out = import(&[(u, "other"), (a, "2"), (a, "3")]);
        assert_eq!((&out["appended_turns"], &out["extended_turns"]), (&json!(0), &json!(1)), "{out}");
        assert_eq!(w.texts(&id), ["one", "1", "other", "2\n3"]);
    }

    #[test]
    fn a_preview_shows_exactly_what_the_same_choice_imports() {
        let w = world();
        fs::create_dir(w.path("other")).unwrap();
        for (id, dir) in [("s1", "app"), ("s2", "app"), ("s3", "other")] {
            w.talk(id, &w.path(dir), 0..1);
        }
        let source = w.path("source");
        let key = |id: &str| wovra_import::idempotency_key(SourceApp::ClaudeCode, id);
        let ids = |v: &Value, at: &str| -> Vec<String> {
            let id = |s: &Value| s.pointer(at).unwrap().as_str().unwrap().to_owned();
            let mut ids: Vec<_> = v["sessions"].as_array().unwrap().iter().map(id).collect();
            ids.sort();
            ids
        };
        let choices = [
            (json!({ "external_id": "s1" }), json!({ "external_ids": ["s1"] }), vec!["s1"]),
            (
                json!({ "external_id": "s1", "project_path": w.path("app") }),
                json!({ "external_ids": ["s1"], "project_paths": [w.path("app")] }),
                vec!["s1"],
            ),
            (
                json!({ "external_id": "s1", "project_path": w.path("other") }),
                json!({ "external_ids": ["s1"], "project_paths": [w.path("other")] }),
                vec![],
            ),
            (
                json!({ "project_path": w.path("app"), "idempotency_keys": [key("s2"), key("s3")] }),
                json!({ "project_paths": [w.path("app")], "idempotency_keys": [key("s2"), key("s3")] }),
                vec!["s2"],
            ),
            (json!({}), json!({ "all": true }), vec!["s1", "s2", "s3"]),
        ];
        for (mut shown, mut chosen, expected) in choices {
            for v in [&mut shown, &mut chosen] {
                v["source"] = json!("claude_code");
                v["path"] = json!(source);
            }
            match w.call("v2.import.preview", shown.clone()) {
                Ok(v) => assert_eq!(ids(&v, "/session/external_id"), expected, "{shown}"),
                Err(e) => assert!(e.code() == ErrorCode::NotFound && expected.is_empty(), "{shown}: {e}"),
            }
            let out = w.call("v2.import.execute", json!({ "selections": [chosen] })).unwrap();
            assert_eq!(ids(&out, "/external_id"), expected, "{chosen}");
        }
        // Nothing that can be meant in two ways, and no key that is none.
        for more in [
            json!({ "all": true, "external_ids": ["s1"] }),
            json!({ "all": true, "project_paths": ["/x"] }),
            json!({ "all": true, "idempotency_keys": [key("s1")] }),
            json!({ "idempotency_keys": ["s1"] }),
            json!({ "external_ids": ["s1"], "project_dir": source, "project_id": "proj-default" }),
        ] {
            let mut chosen = more.clone();
            chosen["source"] = json!("claude_code");
            chosen["path"] = json!(source);
            let e = w.call("v2.import.execute", json!({ "selections": [chosen] })).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{more}");
        }
    }

    fn strict() -> crate::v2_store::UpdateProjectInput {
        crate::v2_store::UpdateProjectInput {
            sensitivity: Some(WorkspaceSensitivity::HighSensitivity),
            ..Default::default()
        }
    }

    impl World {
        fn add(&self, dir: &Path, is_strict: bool) -> String {
            let id = self
                .store
                .add_project(crate::v2_store::NewProjectInput {
                    name: None,
                    repo_path: dir.to_owned(),
                    sensitivity: WorkspaceSensitivity::Standard,
                    subscription_mode: None,
                    default_harness: None,
                    default_model: None,
                    default_effort: None,
                })
                .unwrap()
                .project_id;
            if is_strict {
                self.store.update_project(&id, strict()).unwrap();
            }
            id
        }

        /// Previews one session and imports it, and checks that both say the same. The project
        /// and the worktree it went to, or the code of what stands against it.
        fn place(&self, id: &str, more: Value) -> Result<(String, Option<String>), String> {
            let with = |mut v: Value| {
                v["source"] = json!("claude_code");
                v["path"] = json!(self.path("source"));
                v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
                v
            };
            let shown = self.call("v2.import.preview", with(json!({ "external_id": id }))).unwrap();
            let shown = &shown["sessions"][0];
            let chosen = with(json!({ "external_ids": [id] }));
            let out = self.call("v2.import.execute", json!({ "selections": [chosen] })).unwrap();
            if let Some(skipped) = out["skipped_sessions"].get(0) {
                assert_eq!(shown["target_problem"]["code"], skipped["code"], "{shown}");
                assert_eq!(shown["target"], Value::Null);
                return Err(skipped["code"].as_str().unwrap().to_owned());
            }
            let session = out["sessions"][0]["session_id"].as_str().unwrap();
            let (session, project) = self.store.session_and_project(session).unwrap();
            let target = &shown["target"];
            assert_eq!(target["project_id"], json!(project.project_id));
            assert_eq!(target["project_path"], json!(project.repo_path));
            assert_eq!(target["sensitivity"], json!(project.sensitivity));
            assert_eq!(target["subscription_mode"], json!(project.subscription_mode));
            assert_eq!(target["policy_version"], json!(project.policy_version));
            assert_eq!(target["action"] == "new", out["created_projects"] == 1);
            if out["created_sessions"] == 1 {
                assert_eq!(target["worktree_path"], json!(session.worktree_path));
            }
            assert_eq!(out["projects"][0]["sensitivity"], json!(project.sensitivity));
            Ok((project.project_id, session.worktree_path))
        }
    }

    #[test]
    fn no_part_of_a_strict_repository_gets_into_an_open_project() {
        let w = world();
        let app = w.path("app");
        fs::create_dir_all(app.join("src/deep")).unwrap();
        fs::write(app.join("src/deep/f"), "x").unwrap();
        git(&app, &["init", "-q", "-b", "main"]);
        git(&app, &["add", "."]);
        git(&app, &["commit", "-q", "-m", "one"]);
        let tree = w.path("tree");
        git(&app, &["worktree", "add", "-q", tree.to_str().unwrap()]);
        let owner = w.add(&app, true);
        let in_tree = Some(tree.display().to_string());
        for (id, dir, worktree) in [
            ("sub", app.join("src/deep"), None),
            ("tree", tree.clone(), in_tree.clone()),
            ("tree-sub", tree.join("src/deep"), in_tree),
            ("gone", app.join("src/removed"), None),
        ] {
            w.talk(id, &dir, 0..1);
            assert_eq!(w.place(id, json!({})), Ok((owner.clone(), worktree)), "{id}");
        }
        // Also if the user names that directory.
        fs::create_dir(w.path("plain")).unwrap();
        w.talk("named", &w.path("plain"), 0..1);
        assert_eq!(w.place("named", json!({ "project_dir": app.join("src") })), Ok((owner, None)));
        assert_eq!(w.store.list_projects(true).unwrap().len(), 2);

        // Only a part of a repository is strict: the rest is not decided silently.
        let big = w.path("big");
        fs::create_dir_all(big.join("secret/keys")).unwrap();
        fs::create_dir_all(big.join("open")).unwrap();
        git(&big, &["init", "-q", "-b", "main"]);
        let part = w.add(&big.join("secret"), true);
        w.talk("in-part", &big.join("secret/keys"), 0..1);
        assert_eq!(w.place("in-part", json!({})), Ok((part.clone(), None)));
        w.talk("beside", &big.join("open"), 0..1);
        assert_eq!(w.place("beside", json!({})), Err("project_conflict".into()));
        assert_eq!(w.place("beside", json!({ "project_id": part })), Ok((part, None)));

        // A repository inside of a strict directory, and a directory that is in none.
        let vault = w.path("vault");
        fs::create_dir_all(vault.join("repo")).unwrap();
        fs::create_dir_all(vault.join("notes")).unwrap();
        git(&vault.join("repo"), &["init", "-q", "-b", "main"]);
        let outer = w.add(&vault, true);
        w.talk("inner", &vault.join("repo"), 0..1);
        assert_eq!(w.place("inner", json!({})), Err("project_conflict".into()));
        w.talk("notes", &vault.join("notes"), 0..1);
        assert_eq!(w.place("notes", json!({})), Ok((outer, None)));
    }

    #[test]
    fn a_session_changes_its_project_only_if_the_user_says_so() {
        let w = world();
        let (app, home) = (w.path("app"), w.path("home"));
        w.talk("s1", &app, 0..1);
        let (first, _) = w.place("s1", json!({ "project_dir": home })).unwrap();
        assert_eq!(first, "proj-default");
        w.talk("s1", &app, 0..2);
        // Another directory than before is not passed over.
        assert_eq!(w.place("s1", json!({ "project_dir": app })), Err("project_conflict".into()));
        let id = w.store.list_sessions(None, true).unwrap();
        let id = &id.iter().find(|s| s.imported_from.is_some()).unwrap().session_id;
        assert_eq!(w.said(id).len(), 2);
        assert_eq!(w.place("s1", json!({ "project_dir": app, "keep_project": true })).unwrap().0, first);
        assert_eq!(w.said(id).len(), 4);
        // Its directory is strict by now: nothing more gets out of it without a word.
        w.add(&app, true);
        w.talk("s1", &app, 0..3);
        assert_eq!(w.place("s1", json!({})), Err("project_conflict".into()));
        assert_eq!(w.said(id).len(), 4);
    }

    #[test]
    fn a_directory_stored_in_two_spellings_is_not_chosen_for_the_user() {
        let (old, now) = (r"\\?\C:\foo", r"C:\foo");
        for order in [[old, now], [now, old]] {
            let w = world();
            w.talk("s1", &w.path("app"), 0..1);
            let session = &w.scanned()[0].session;
            for path in order {
                let sql =
                    "INSERT INTO v2_projects (project_id, name, repo_path, created_at_ms, updated_at_ms)
                           VALUES (?1, ?1, ?1, 1, 1)";
                w.store.db().execute(sql, [path]).unwrap();
            }
            let wish = Wish { dir: Some(now.into()), ..Wish::default() };
            let to =
                |w: &World| Targets::new(&w.store, &HostEnv::default()).unwrap().of(session, &wish).unwrap();
            assert_eq!(to(&w).unwrap_err().code, "project_conflict");
            assert!(w.store.write(|tx| project_id_at(tx, Path::new(now))).is_err());
            // One alone is found, however it is spelled.
            w.store.remove_project(now).unwrap();
            assert_eq!(to(&w).unwrap().project_id(), old);
            assert_eq!(w.store.write(|tx| project_id_at(tx, Path::new(now))).unwrap().unwrap(), old);
        }
    }

    /// A strict project and what is in it need not be spelled alike: a long name keeps its prefix.
    #[test]
    fn a_strict_project_is_found_around_a_directory_in_any_spelling() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..1);
        let session = &w.scanned()[0].session;
        let (long, edge) = ("x".repeat(260), "x".repeat(239));
        assert_eq!(r"C:\vault\".len() + edge.len(), 248);
        for vault in [r"C:\vault", r"\\?\C:\vault"] {
            w.store.db().execute("DELETE FROM v2_projects WHERE project_id = 'vault'", []).unwrap();
            let sql = "INSERT INTO v2_projects
                         (project_id, name, repo_path, sensitivity, created_at_ms, updated_at_ms)
                       VALUES ('vault', 'vault', ?1, 'high_sensitivity', 1, 1)";
            w.store.db().execute(sql, [vault]).unwrap();
            for (dir, inside) in [
                (r"C:\vault".to_owned(), true),
                (r"C:\vault\sub".into(), true),
                (format!(r"C:\vault\{}", &edge[1..]), true),
                (format!(r"\\?\C:\vault\{edge}"), true),
                (format!(r"\\?\C:\vault\{long}\sub"), true),
                (r"\\?\C:\vault\sub.".into(), true),
                (r"\\?\C:\vault\sub \a".into(), true),
                (r"\\?\C:\vault.".into(), false),
                (format!(r"\\?\C:\vault{long}"), false),
            ] {
                let wish = Wish { dir: Some(dir.clone().into()), ..Wish::default() };
                let mut targets = Targets::new(&w.store, &HostEnv::default()).unwrap();
                let to = targets.of(session, &wish).unwrap().unwrap();
                assert_eq!(to.project_id() == "vault", inside, "{dir} in {vault}");
                assert_eq!(matches!(to.owner, Owner::New(_)), !inside, "{dir} in {vault}");
            }
        }
    }

    /// The same with real directories, from the preview to what is written.
    #[cfg(windows)]
    #[test]
    fn long_and_odd_names_do_not_lead_out_of_a_strict_project() {
        let w = world();
        let vault = w.path("vault");
        fs::create_dir_all(&vault).unwrap();
        let vault = fs::canonicalize(&vault).unwrap();
        let id = w.add(&vault, true);
        let width = vault.to_str().unwrap().encode_utf16().count() - 4;
        let fill = |to: usize| {
            let mut dir = vault.clone();
            let mut left = to - width;
            while left > 0 {
                let n = if left > 200 { 100 } else { left - 1 };
                dir.push("x".repeat(n));
                left -= n + 1;
            }
            dir
        };
        let dirs = [fill(247), fill(248), fill(259), fill(400), vault.join("sub."), vault.join("sub ")];
        for (n, dir) in dirs.iter().enumerate() {
            fs::create_dir_all(dir).unwrap();
            let session = format!("there{n}");
            w.talk(&session, dir, 0..1);
            assert_eq!(w.place(&session, json!({})).unwrap().0, id, "{}", dir.display());
        }
        for (n, dir) in dirs.iter().enumerate().rev() {
            fs::remove_dir_all(dir).unwrap();
            let session = format!("gone{n}");
            w.talk(&session, dir, 0..1);
            assert_eq!(w.place(&session, json!({})).unwrap_err(), "project_conflict", "{}", dir.display());
        }
        assert_eq!(w.store.list_projects(true).unwrap().iter().filter(|p| !p.is_strict()).count(), 1);
    }

    #[test]
    fn a_repository_git_cannot_read_is_not_taken_for_none() {
        let w = world();
        let (app, vault) = (w.path("app"), w.path("vault"));
        for dir in [&app, &vault] {
            fs::create_dir_all(dir).unwrap();
        }
        // It might be a worktree of the strict one.
        fs::write(app.join(".git"), "gitdir: /no/such/place\n").unwrap();
        w.talk("s1", &app, 0..1);
        w.add(&vault, true);
        assert_eq!(w.place("s1", json!({})).unwrap_err(), "project_conflict");
        let open = w.add(&app, false);
        assert_eq!(w.place("s1", json!({})).unwrap_err(), "project_conflict");
        assert_eq!(w.place("s1", json!({ "project_id": open })).unwrap().0, open);
    }

    /// An open project that is a worktree of a strict one gets nothing on its own, whether Git can
    /// say that or not.
    #[test]
    fn a_worktree_of_a_strict_project_is_not_taken_for_its_own_if_git_fails() {
        let w = world();
        let (main, tree, other) = (w.path("main"), w.path("tree"), w.path("other"));
        for dir in [&main, &other] {
            fs::create_dir_all(dir).unwrap();
            git(dir, &["init", "-q"]);
            git(dir, &["commit", "-q", "--allow-empty", "-m", "one"]);
        }
        git(&main, &["worktree", "add", "-q", tree.to_str().unwrap()]);
        w.add(&main, true);
        let (open, unrelated) = (w.add(&tree, false), w.add(&other, false));
        w.talk("other", &other, 0..1);
        let refused = |id: &str| {
            w.talk(id, &tree, 0..1);
            assert_eq!(w.place(id, json!({})).unwrap_err(), "project_conflict", "{id}");
            assert_eq!(w.place(id, json!({ "project_dir": tree })).unwrap_err(), "project_conflict", "{id}");
        };
        refused("healthy");
        // Git does not find what the worktree belongs to.
        let link = fs::read(tree.join(".git")).unwrap();
        fs::write(tree.join(".git"), "gitdir: /no/such/place\n").unwrap();
        refused("worktree");
        assert_eq!(w.place("worktree", json!({ "project_id": open })).unwrap().0, open);
        fs::write(tree.join(".git"), link).unwrap();
        // Nor what the strict one is. That is no reason to refuse what cannot be of it.
        let head = fs::read(main.join(".git/HEAD")).unwrap();
        fs::write(main.join(".git/HEAD"), "broken").unwrap();
        refused("main");
        assert_eq!(w.place("other", json!({})).unwrap().0, unrelated);
        fs::write(main.join(".git/HEAD"), head).unwrap();
    }

    #[test]
    fn a_level_that_changed_since_it_was_looked_at_stops_an_import() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..1);
        let decided = w.scanned();
        let id = w.add(&w.path("app"), true);
        let e = w.store.import_batch(&decided, &mut Outcome::default()).unwrap_err();
        assert!(e.message().contains("ERR_IMPORT_OUTDATED"), "{e}");
        assert_eq!(w.store.list_sessions(Some(&id), true).unwrap().len(), 1, "nothing was written");
    }

    #[test]
    fn an_approval_is_for_the_conversation_as_it_was_shown() {
        use crate::v2_store::{ApprovalDecision, ApprovalRecord, NextTurn};
        let w = world();
        let app = w.path("app");
        w.add(&app, true);
        w.talk("s1", &app, 0..1);
        let id = w.import_all()["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let s = &w.store;
        let queue = |turn: &str| {
            s.stage_turn(&id, turn, "go on").unwrap();
            s.activate_turn(turn).unwrap();
        };
        let ask = || match s.begin_next_turn(&id).unwrap() {
            NextTurn::AwaitingApproval(t, a) => (t.turn_id, *a),
            other => panic!("{other:?}"),
        };
        let decide = |a: &ApprovalRecord| {
            s.decide_approval(&ApprovalDecision {
                approval_id: a.approval_id.clone(),
                approve: true,
                policy_version: a.policy_version,
                model: a.model.clone(),
                budget_usd: a.budget_usd,
            })
        };
        queue("t1");
        let (_, a) = ask();
        // While the user is being asked.
        w.talk("s1", &app, 0..2);
        let mut grown = vec![];
        let all =
            json!({ "selections": [{ "source": "claude_code", "path": w.path("source"), "all": true }] });
        call(s, &w.events, &HostEnv::default(), "v2.import.execute", &all.to_string(), &mut grown).unwrap();
        assert_eq!(grown, std::slice::from_ref(&id));
        assert!(decide(&a).unwrap_err().message().contains("ERR_APPROVAL_OUTDATED"));
        let (turn, b) = ask();
        assert_eq!((turn.as_str(), b.import_revision), ("t1", a.import_revision + 1));
        // After they said yes, and before anything started: by a turn that goes on this time.
        decide(&b).unwrap();
        let file = w.path("source/projects/-x/s1.jsonl");
        let more = json!({ "type": "assistant", "uuid": "late", "parentUuid": "assistant1", "message": { "content": "more" } });
        fs::write(&file, format!("{}{more}\n", fs::read_to_string(&file).unwrap())).unwrap();
        assert_eq!(w.import_all()["extended_turns"], 1);
        let (_, c) = ask();
        assert_eq!(s.approval_body(&b.approval_id).unwrap().0.state, "invalidated");
        // Importing what is here already takes nothing back.
        assert_eq!(w.import_all()["extended_turns"], 0);
        decide(&c).unwrap();
        // While the engine is being prepared.
        assert!(matches!(s.begin_next_turn(&id).unwrap(), NextTurn::Launch(_)));
        assert!(s.ask_again_after_import("t1").unwrap().is_none(), "nothing has changed");
        w.talk("s1", &app, 0..4);
        w.import_all();
        assert_eq!(s.ask_again_after_import("t1").unwrap().unwrap().status, "queued");
        let (_, d) = ask();
        decide(&d).unwrap();
        // Once it has a graph, what it is told is fixed and was approved.
        assert!(matches!(s.begin_next_turn(&id).unwrap(), NextTurn::Launch(_)));
        assert!(s.bind_turn_graph("t1", "g1", "{}").unwrap());
        w.talk("s1", &app, 0..5);
        w.import_all();
        assert!(s.ask_again_after_import("t1").unwrap().is_none());
        assert_eq!(
            s.use_approval(&d.project_id, "g1", &d.harness, &d.model, "x", None).unwrap().state,
            "used"
        );
    }

    #[test]
    fn a_long_history_is_condensed_once_until_it_grows() {
        use crate::handoff::imported_history;
        let w = world();
        let n = PAGE_BLOCKS as usize + 30;
        w.talk("s1", &w.path("app"), 0..n);
        let id = w.import_all()["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let first = imported_history(&w.store, &id).unwrap();
        assert_eq!((first.messages, first.latest.len()), (2 * n as u64, 8));
        assert_eq!(first.latest[7].text, format!("answer {}", n - 1));
        assert!(first.condensed.contains("question 0") && first.condensed.contains("not listed"));
        // What is kept is used: the turns themselves are not looked at again.
        let kept = |sql: &str| w.store.db().execute(sql, []).unwrap();
        kept("UPDATE v2_imported_blocks SET block_json = 'unreadable' WHERE turn_ordinal = 0");
        assert_eq!(imported_history(&w.store, &id).unwrap(), first);
        w.talk("s1", &w.path("app"), 0..n + 1);
        kept("DELETE FROM v2_imported_blocks WHERE turn_ordinal = 0");
        w.import_all();
        let second = imported_history(&w.store, &id).unwrap();
        assert_eq!(
            (second.messages, second.latest[7].text.as_str()),
            (2 * n as u64, format!("answer {n}").as_str())
        );
        assert!(!second.condensed.contains("question 0\n"));
        // One made from what was there before is not kept.
        let revision = w.store.import_revision(&id).unwrap();
        assert!(!w.store.keep_condensed_import(&id, revision - 1, &first).unwrap());
        assert_eq!(imported_history(&w.store, &id).unwrap(), second);
        w.store.delete_session(&id).unwrap();
        assert_eq!(kept("DELETE FROM v2_imported_history"), 0);
    }

    #[test]
    fn no_answer_is_too_large_and_all_of_it_can_be_had() {
        let w = world();
        let dir = w.path("source/projects/-x");
        fs::create_dir_all(&dir).unwrap();
        // Texts that take as many bytes as any.
        let long = "语\u{1}".repeat(40_000);
        let row = |id: &str, parent: Option<&str>, kind: &str, text: &str| json!({ "type": kind, "uuid": id, "parentUuid": parent, "cwd": w.path("app"), "message": { "content": text } });
        let mut log = vec![];
        for n in 0..12 {
            log.push(
                row(&format!("q{n}"), (n > 0).then(|| format!("a{}-29", n - 1)).as_deref(), "user", "q")
                    .to_string(),
            );
            for k in 0..30 {
                let parent = if k == 0 { format!("q{n}") } else { format!("a{n}-{}", k - 1) };
                let text = if n == 3 { &long } else { &long[..12_000] };
                log.push(row(&format!("a{n}-{k}"), Some(&parent), "assistant", text).to_string());
            }
        }
        for n in 0..20 {
            fs::write(
                dir.join(format!("big{n}.jsonl")),
                if n < 6 { log.join("\n") } else { log[..31].join("\n") },
            )
            .unwrap();
        }
        // Very many small ones with long names.
        for n in 0..6_000 {
            let title = json!({ "type": "custom-title", "customTitle": format!("{n} {}", "长".repeat(100)) });
            let id = format!("{n:05}-{}", "x".repeat(150));
            fs::write(dir.join(format!("{id}.jsonl")), format!("{}\n{title}", row("q", None, "user", "q")))
                .unwrap();
        }
        let source = json!({ "source": "claude_code", "path": w.path("source") });
        let call = |method: &str, params: Value| {
            let v = w.call(method, params).unwrap();
            let size = v.to_string().len();
            assert!(size <= MAX_ANSWER, "{method}: {size}");
            v
        };
        let (mut offset, mut seen, mut pages) = (json!(0), HashSet::new(), 0);
        let mut snapshot = Value::Null;
        while !offset.is_null() {
            let v = call(
                "v2.import.scan",
                json!({ "sources": [source], "offset": offset, "snapshot": snapshot }),
            );
            snapshot = v["snapshot"].clone();
            for s in v["sources"][0]["projects"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|p| p["sessions"].as_array().unwrap())
            {
                assert!(seen.insert(s["external_id"].clone()), "listed twice");
            }
            assert_eq!(v["sources"][0]["session_count"], 6_020);
            offset = v["next_offset"].clone();
            pages += 1;
        }
        assert!(seen.len() == 6_020 && pages > 1, "{} in {pages}", seen.len());

        let mut params = source.clone();
        params["limit"] = json!(20);
        params["sample_turns"] = json!(10);
        let v = call("v2.import.preview", params.clone());
        let first = &v["sessions"][0];
        assert!(v["total_sessions"] == 6_020 && !first["session"].is_null());
        params["external_id"] = json!("big0");
        let v = call("v2.import.preview", params.clone());
        let s = &v["sessions"][0];
        assert_eq!((s["sample_turns"].as_array().unwrap().len(), &s["next_turn_offset"]), (10, &json!(10)));
        assert!(s["sample_turns"][3]["truncated_texts"].as_u64().unwrap() > 0);
        params["turn_offset"] = json!(10);
        let v = call("v2.import.preview", params.clone());
        assert_eq!(v["sessions"][0]["sample_turns"].as_array().unwrap().len(), 2);
        assert_eq!(v["sessions"][0]["next_turn_offset"], Value::Null);
        params["snapshot"] = v["snapshot"].clone();
        for (offset, turn_offset) in [(u64::MAX, 0), (0, u64::MAX)] {
            params["offset"] = json!(offset);
            params["turn_offset"] = json!(turn_offset);
            call("v2.import.preview", params.clone());
        }
        call("v2.import.scan", json!({ "sources": [source], "offset": u64::MAX, "snapshot": snapshot }));

        let mut all = source.clone();
        all["all"] = json!(true);
        let out = call("v2.import.execute", json!({ "selections": [all] }));
        assert!(out.to_string().len() < 1024 * 1024 + MAX_NOTES + 4096);
        let named = out["sessions"].as_array().unwrap().len();
        assert_eq!(out["created_sessions"], 6_020);
        assert_eq!(out["omitted_sessions"], 6_020 - named);

        // Every block of the longest one, over several answers.
        let sessions = w.store.list_sessions(None, true).unwrap();
        let id =
            &sessions.iter().find(|s| s.external_session_id.as_deref() == Some("big0")).unwrap().session_id;
        let (mut cursor, mut blocks, mut pages) =
            (json!({ "after_ordinal": null, "block_offset": 0 }), HashMap::new(), 0);
        while !cursor.is_null() {
            cursor["session_id"] = json!(id);
            let v = call("v2.import.turns", cursor);
            for t in v["turns"].as_array().unwrap() {
                blocks
                    .entry(t["ordinal"].as_u64().unwrap())
                    .or_insert_with(Vec::new)
                    .extend(t["blocks"].as_array().unwrap().clone());
            }
            assert_eq!(v["has_more"], !v["next_cursor"].is_null());
            cursor = v["next_cursor"].clone();
            pages += 1;
        }
        assert!(pages > 2, "{pages}");
        for n in 0..12_u64 {
            assert_eq!(json!(blocks[&n]), json!(blocks_at(&w.store.db(), id, n as i64).unwrap()));
        }
        call(
            "v2.import.turns",
            json!({ "session_id": id, "after_ordinal": u64::MAX, "block_offset": u64::MAX, "import_revision": 1 }),
        );
    }

    #[test]
    fn no_credential_gets_out_of_any_answer() {
        let w = world();
        let key = "sk-ant-api03-LEAKLEAKLEAKLEAKLEAK";
        let odd = w.path(&format!("app/password=LEAKpassword1/{key}"));
        fs::create_dir_all(&odd).unwrap();
        w.talk("s1", &odd, 0..1);
        w.talk("s2", &w.path("Bearer LEAKLEAKLEAK/gone"), 0..1);
        let renamed = w.path(&format!("source-{key}"));
        fs::rename(w.path("source"), &renamed).unwrap();
        let source = json!({ "source": "claude_code", "path": renamed });
        let mut all = source.clone();
        all["all"] = json!(true);
        let mut out = vec![
            w.call("v2.import.scan", json!({ "sources": [source] })).unwrap(),
            w.call("v2.import.preview", source.clone()).unwrap(),
            w.call("v2.import.execute", json!({ "selections": [all] })).unwrap(),
        ];
        for s in out[2]["skipped_sessions"].as_array().unwrap() {
            assert_eq!(s["code"], "unsafe_path", "{s}");
        }
        assert_eq!(out[1]["sessions"][0]["target"], Value::Null);
        // It is imported once the user has said where to, and a path like that is refused there.
        all["project_dir"] = json!(w.path("home"));
        out.push(w.call("v2.import.execute", json!({ "selections": [all] })).unwrap());
        assert_eq!(out[3]["created_sessions"], 2, "{}", out[3]);
        let mut errors = vec![];
        for (method, params) in [
            (
                "v2.import.execute",
                json!({ "selections": [{ "source": "claude_code", "all": true, "project_dir": odd }] }),
            ),
            (
                "v2.import.execute",
                json!({ "selections": [{ "source": "claude_code", "all": true, "path": format!("/no/{key}") }] }),
            ),
            (
                "v2.import.execute",
                json!({ "selections": [{ "source": "claude_code", "all": true, "project_id": key }] }),
            ),
            ("v2.import.scan", json!({ "sources": [{ "source": key }] })),
            ("v2.import.scan", json!({ key: 1 })),
            ("v2.import.turns", json!({ "session_id": key })),
            (key, json!({})),
        ] {
            errors.push(w.call(method, params).unwrap_err().to_string());
        }
        let shown = format!("{out:?}{errors:?}");
        assert!(!shown.contains("LEAK"), "{shown}");
        // Nor is it anywhere in what is stored.
        for table in ["v2_projects", "v2_sessions", "v2_imported_turns", "v2_imported_blocks"] {
            let db = w.store.db();
            let mut stmt = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let n = stmt.column_count();
            let mut rows = stmt.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                for i in 0..n {
                    assert!(!format!("{:?}", r.get_ref(i).unwrap().as_str()).contains("LEAK"), "{table}");
                }
            }
        }
    }

    #[test]
    fn a_repository_inside_of_a_strict_directory_gets_nothing_out_of_it_later_either() {
        let w = world();
        let (vault, app) = (w.path("vault"), w.path("app"));
        let repo = vault.join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        fs::create_dir(vault.join("notes")).unwrap();
        let id_of = |external: &str| {
            let all = w.store.list_sessions(None, true).unwrap();
            all.into_iter().find(|s| s.external_session_id.as_deref() == Some(external)).unwrap().session_id
        };
        // Imported while all of it was open.
        for (id, dir) in [("inner", &repo), ("notes", &vault.join("notes")), ("free", &app)] {
            w.talk(id, dir, 0..1);
            w.place(id, json!({})).unwrap();
        }
        let outer = w.add(&vault, true);
        fs::remove_dir(vault.join("notes")).unwrap();
        for (id, dir) in [("inner", &repo), ("notes", &vault.join("notes")), ("free", &app)] {
            w.talk(id, dir, 0..2);
        }
        for id in ["inner", "notes"] {
            assert_eq!(w.place(id, json!({})), Err("project_conflict".into()), "{id}");
            assert_eq!(w.said(&id_of(id)).len(), 2, "{id} has nothing more in it");
        }
        w.place("free", json!({})).unwrap();
        assert_eq!(w.said(&id_of("free")).len(), 4);
        // Only by a word of the user.
        w.place("inner", json!({ "keep_project": true })).unwrap();
        assert_eq!(w.said(&id_of("inner")).len(), 4);

        // One the user has put into the strict project stays there without being asked for again.
        w.store.delete_session(&id_of("inner")).unwrap();
        assert_eq!(w.place("inner", json!({ "project_id": outer })).unwrap().0, outer);
        w.talk("inner", &repo, 0..3);
        assert_eq!(w.place("inner", json!({})).unwrap().0, outer);
        assert_eq!(w.said(&id_of("inner")).len(), 6);
    }

    #[test]
    fn a_preview_names_the_worktree_a_session_is_in() {
        let w = world();
        let app = w.path("app");
        git(&app, &["init", "-q", "-b", "main"]);
        git(&app, &["commit", "-q", "--allow-empty", "-m", "one"]);
        let tree = w.path("tree");
        git(&app, &["worktree", "add", "-q", tree.to_str().unwrap()]);
        w.talk("s1", &tree, 0..1);
        let shown = || {
            let v = json!({ "source": "claude_code", "path": w.path("source") });
            w.call("v2.import.preview", v).unwrap()["sessions"][0]["target"]["worktree_path"].clone()
        };
        assert_eq!(shown(), json!(tree));
        w.import_all();
        assert_eq!(shown(), json!(tree));
        // It is that of the session, wherever the source has gone since.
        w.talk("s1", &app, 0..2);
        assert_eq!(shown(), json!(tree));
        assert_eq!(w.place("s1", json!({})).unwrap().1, Some(tree.display().to_string()));
    }

    #[test]
    fn nothing_is_written_by_a_decision_that_is_outdated() {
        let set = |w: &World, id: &str, sensitivity| {
            let input =
                crate::v2_store::UpdateProjectInput { sensitivity: Some(sensitivity), ..Default::default() };
            w.store.update_project(id, input).unwrap();
        };
        use WorkspaceSensitivity::{HighSensitivity, Standard};
        // For a session that is new and for one that is here.
        for is_here in [false, true] {
            type Drift<'a> = (&'a str, &'a dyn Fn(&World, &str));
            let drifts: [Drift<'_>; 6] = [
                ("nothing", &|_, _| {}),
                ("stricter", &|w, id| set(w, id, HighSensitivity)),
                ("stricter and back", &|w, id| {
                    set(w, id, HighSensitivity);
                    set(w, id, Standard);
                }),
                ("a project below it", &|w, _| {
                    fs::create_dir(w.path("app/sub")).unwrap();
                    w.add(&w.path("app/sub"), false);
                }),
                ("imported elsewhere", &|w, _| {
                    let here = w.store.list_sessions(None, true).unwrap();
                    if let Some(s) = here.iter().find(|s| s.imported_from.is_some()) {
                        w.store.delete_session(&s.session_id).unwrap();
                    }
                    w.place("s1", json!({ "project_dir": w.path("home") })).unwrap();
                }),
                ("the same project again", &|w, _| {
                    let here = w.store.list_sessions(None, true).unwrap();
                    if let Some(s) = here.iter().find(|s| s.imported_from.is_some()) {
                        w.store.delete_session(&s.session_id).unwrap();
                    }
                    w.import_all();
                }),
            ];
            for (what, drift) in drifts {
                let w = world();
                let app = w.path("app");
                let id = w.add(&app, false);
                w.talk("s1", &app, 0..1);
                if is_here {
                    w.import_all();
                }
                w.talk("s1", &app, 0..2);
                let decided = w.scanned();
                w.talk("s1", &app, 0..1);
                drift(&w, &id);
                let stored = || {
                    let sql = "SELECT COUNT(*) FROM v2_imported_turns";
                    w.store.db().query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap()
                };
                let before = stored();
                match w.store.import_batch(&decided, &mut Outcome::default()) {
                    Ok(()) => assert_eq!((what, stored()), ("nothing", 2), "{is_here}"),
                    Err(e) => {
                        assert!(e.message().contains("ERR_IMPORT_OUTDATED"), "{what}: {e}");
                        assert!(what != "nothing" && stored() == before, "{what}, {is_here}");
                    }
                }
            }
            // From strict to standard: the approval that was needed is not any more.
            let w = world();
            let id = w.add(&w.path("app"), true);
            w.talk("s1", &w.path("app"), 0..1);
            if is_here {
                w.import_all();
            }
            w.talk("s1", &w.path("app"), 0..2);
            let decided = w.scanned();
            set(&w, &id, Standard);
            let e = w.store.import_batch(&decided, &mut Outcome::default()).unwrap_err();
            assert!(e.message().contains("ERR_IMPORT_OUTDATED"), "{e}");
        }
    }

    impl World {
        /// A log of Codex, in which turns have no names. Imports it.
        fn codex(&self, rows: &[Value]) -> Value {
            let meta = json!({ "type": "session_meta", "payload": { "id": "c1", "cwd": self.path("app") } });
            let log: Vec<_> = std::iter::once(&meta).chain(rows).map(Value::to_string).collect();
            fs::create_dir_all(self.path("codex")).unwrap();
            fs::write(self.path("codex/rollout-x.jsonl"), log.join("\n")).unwrap();
            let all = json!({ "source": "codex", "path": self.path("codex"), "all": true });
            self.call("v2.import.execute", json!({ "selections": [all] })).unwrap()
        }
    }

    #[test]
    fn a_branch_without_a_name_is_the_same_one_while_it_grows() {
        let w = world();
        let import = |texts: &[&str]| {
            let one = |t: &&str| json!({ "type": "event_msg", "payload": { "type": "agent_message", "message": t } });
            let out = w.codex(&texts.iter().map(one).collect::<Vec<_>>());
            let id = out["sessions"][0]["session_id"].as_str().unwrap().to_owned();
            let n = |k: &str| out[k].as_u64().unwrap();
            ((n("appended_turns"), n("extended_turns"), n("conflicting_turns"), n("skipped_turns")), id)
        };
        // The very first thing in it is an answer that is still being written.
        let (_, id) = import(&["old"]);
        assert_eq!(import(&["new"]).0, (1, 0, 0, 0));
        assert_eq!(import(&["new and"]).0, (0, 1, 0, 0));
        assert_eq!(import(&["new and more", "end"]).0, (0, 1, 0, 0));
        assert_eq!(import(&["new and more", "end"]).0, (0, 0, 0, 1));
        assert_eq!(import(&["new"]).0, (0, 0, 1, 0), "read before");
        assert_eq!(import(&["old one"]).0, (0, 1, 0, 0), "back on the first");
        assert_eq!(import(&["third"]).0, (1, 0, 0, 0));
        assert_eq!(import(&["third!"]).0, (0, 1, 0, 0));
        assert_eq!(w.texts(&id), ["old one", "new and more\nend", "third!"]);
        // It could be any of them.
        w.store
            .db()
            .execute(
                "UPDATE v2_imported_blocks SET block_json = '{\"kind\":\"assistant\",\"text\":\"t\"}'",
                [],
            )
            .unwrap();
        assert_eq!(import(&["two"]).0, (0, 0, 1, 0));
    }

    #[test]
    fn a_handoff_names_no_file_a_failed_patch_would_have_changed() {
        let w = world();
        let response = |v: Value| json!({ "type": "response_item", "payload": v });
        let patch = |id: &str, file: &str| {
            let patch = format!("*** Begin Patch\n*** Update File: {file}\n@@\n-old\n+new\n*** End Patch\n");
            let input = json!({ "command": ["apply_patch", patch] }).to_string();
            response(json!({ "type": "function_call", "call_id": id, "name": "shell", "arguments": input }))
        };
        let output = |id: &str, code: i64| {
            let output = json!({ "output": "x", "metadata": { "exit_code": code } }).to_string();
            response(json!({ "type": "function_call_output", "call_id": id, "output": output }))
        };
        let said = |role: &str, text: &str| {
            response(
                json!({ "type": "message", "role": role, "content": [{ "type": "text", "text": text }] }),
            )
        };
        let out = w.codex(&[
            said("user", "change it"),
            patch("c1", "refused.rs"),
            output("c1", 1),
            patch("c2", "done.rs"),
            output("c2", 0),
            said("assistant", "done"),
        ]);
        let id = out["sessions"][0]["session_id"].as_str().unwrap();
        assert_eq!(w.texts(id), ["change it", "done\n(files changed: done.rs)"]);
        let history = crate::handoff::imported_history(&w.store, id).unwrap();
        assert!(!json!(history).to_string().contains("refused.rs"));

        // One without an ID, and one that is known to have failed only when its ID is used again.
        let w = world();
        let turn =
            |id: &str| json!({ "type": "event_msg", "payload": { "type": "task_started", "turn_id": id } });
        let mut nameless = patch("", "nameless.rs");
        nameless["payload"].as_object_mut().unwrap().remove("call_id");
        let of = |turn: &str, mut v: Value| {
            v["payload"]["internal_chat_message_metadata_passthrough"] = json!({ "turn_id": turn });
            v
        };
        let out = w.codex(&[
            turn("T1"),
            said("user", "first"),
            nameless,
            patch("c1", "late.rs"),
            said("assistant", "one"),
            turn("T2"),
            said("user", "second"),
            patch("c1", "done.rs"),
            of("T1", output("c1", 1)),
            of("T2", output("c1", 0)),
            said("assistant", "two"),
        ]);
        let id = out["sessions"][0]["session_id"].as_str().unwrap();
        assert_eq!(w.texts(id), ["first", "one", "second", "two\n(files changed: done.rs)"]);
        let history = json!(crate::handoff::imported_history(&w.store, id).unwrap()).to_string();
        assert!(!history.contains("late.rs") && !history.contains("nameless.rs"), "{history}");

        // What is only said to be done in the next turn is of the turn it was done in.
        let event = json!({ "type": "patch_apply_end", "turn_id": "T1", "call_id": "c1", "success": true, "changes": { "one.rs": { "content": "x" } } });
        let item = json!({ "type": "item_completed", "turn_id": "T1", "item": { "type": "FileChange", "id": "c1", "status": "completed", "changes": [{ "path": "one.rs", "kind": { "type": "add" }, "diff": "x" }] } });
        for late in [event.clone(), item.clone()] {
            let w = world();
            let out = w.codex(&[
                turn("T1"),
                said("user", "first"),
                patch("c1", "one.rs"),
                said("assistant", "one"),
                turn("T2"),
                said("user", "second"),
                patch("c1", "two.rs"),
                json!({ "type": "event_msg", "payload": late }),
                of("T2", output("c1", 1)),
                said("assistant", "two"),
            ]);
            let id = out["sessions"][0]["session_id"].as_str().unwrap();
            assert_eq!(w.texts(id), ["first", "one\n(files changed: one.rs)", "second", "two"]);
            let history = json!(crate::handoff::imported_history(&w.store, id).unwrap()).to_string();
            assert!(history.contains("one.rs") && !history.contains("two.rs"), "{history}");
        }
        // The same if the second turn begins with nothing but what the user says. One of a turn
        // that nobody knows is of neither.
        for (late, name, files) in [
            (&event, Some("T1"), "\n(files changed: one.rs)"),
            (&item, Some("T1"), "\n(files changed: one.rs)"),
            (&event, None, ""),
            (&item, None, ""),
        ] {
            let w = world();
            let first = said("user", "first");
            let mut begin = turn("");
            begin["payload"]["turn_id"] = Value::Null;
            let mut late = late.clone();
            late["turn_id"] = json!(name.unwrap_or("T0"));
            let out = w.codex(&[
                begin,
                name.map_or(first.clone(), |t| of(t, first)),
                said("assistant", "one"),
                said("user", "second"),
                json!({ "type": "event_msg", "payload": late }),
                said("assistant", "two"),
            ]);
            let id = out["sessions"][0]["session_id"].as_str().unwrap();
            assert_eq!(w.texts(id), ["first", format!("one{files}").as_str(), "second", "two"]);
            let warned = out["warnings"].to_string().contains("belong to no call");
            assert_eq!(warned, name.is_none(), "{out}");
        }
        let (change_event, change_item) = (event.clone(), item.clone());
        // The same words once more from another place are another turn, with nothing in it that
        // nobody knows the turn of.
        for late in [&event, &item] {
            let w = world();
            let mut late = late.clone();
            late["turn_id"] = json!("T0");
            let event = |v: Value| json!({ "type": "event_msg", "payload": v });
            let out = w.codex(&[
                said("user", "go on"),
                said("assistant", "one"),
                event(json!({ "type": "user_message", "message": "go on" })),
                event(late),
                said("assistant", "two"),
            ]);
            let id = out["sessions"][0]["session_id"].as_str().unwrap();
            assert_eq!(w.texts(id), ["go on", "one", "go on", "two"]);
            assert!(out["warnings"].to_string().contains("belong to no call"), "{out}");
        }
        // The same words again after a turn without an answer are a turn of their own too.
        let of_event = |v: Value| json!({ "type": "event_msg", "payload": v });
        let typed = of_event(json!({ "type": "user_message", "message": "go on" }));
        for (one, two) in [(said("user", "go on"), typed.clone()), (typed.clone(), said("user", "go on"))] {
            for late in [&change_event, &change_item] {
                for (is_marked, is_aborted) in [(true, true), (true, false), (false, true), (false, false)] {
                    let w = world();
                    let mut late = late.clone();
                    late["turn_id"] = json!("T2");
                    let mut rows = if is_marked {
                        vec![turn("T1"), one.clone()]
                    } else {
                        // Only the messages say which turn they are of.
                        let context =
                            json!({ "type": "turn_context", "payload": { "model": "gpt-6.3-astra" } });
                        vec![of("T1", one.clone()), context]
                    };
                    rows.extend(
                        is_aborted.then(|| of_event(json!({ "type": "turn_aborted", "turn_id": "T1" }))),
                    );
                    rows.extend(is_marked.then(|| turn("T2")));
                    let two = if is_marked { two.clone() } else { of("T2", two.clone()) };
                    rows.extend([two, of_event(late), said("assistant", "two")]);
                    let out = w.codex(&rows);
                    let id = out["sessions"][0]["session_id"].as_str().unwrap();
                    let history = crate::handoff::imported_history(&w.store, id).unwrap();
                    let got: Vec<_> =
                        history.latest.iter().map(|m| (m.ord, m.author.as_str(), m.text.as_str())).collect();
                    let done = "two\n(files changed: one.rs)";
                    assert_eq!(got, [(0, "user", "go on"), (1, "user", "go on"), (1, "assistant", done)]);
                }
            }
        }
        // The same if only a message has said which turn it was, with the call and without it.
        for (late, has_call) in [(&event, true), (&event, false), (&item, true), (&item, false)] {
            let w = world();
            let mut rows = vec![turn(""), of("T1", said("user", "first"))];
            rows[0]["payload"]["turn_id"] = Value::Null;
            rows.extend(has_call.then(|| patch("c1", "one.rs")));
            rows.extend([
                said("assistant", "one"),
                turn("T2"),
                said("user", "second"),
                json!({ "type": "event_msg", "payload": late }),
                said("assistant", "two"),
            ]);
            let out = w.codex(&rows);
            let id = out["sessions"][0]["session_id"].as_str().unwrap();
            assert_eq!(w.texts(id), ["first", "one\n(files changed: one.rs)", "second", "two"]);
        }
    }

    #[test]
    fn a_very_long_turn_is_read_in_parts_and_nobody_waits_for_it() {
        let w = world();
        let text = "x".repeat(60_000);
        let one = |n: usize| json!({ "type": "event_msg", "payload": { "type": "agent_message", "message": format!("{n} {text}") } });
        let user = json!({ "type": "event_msg", "payload": { "type": "user_message", "message": "q" } });
        let rows: Vec<_> = std::iter::once(user).chain((0..150).map(one)).collect();
        let id = w.codex(&rows)["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let all: usize = {
            let sql = "SELECT SUM(octet_length(block_json)) FROM v2_imported_blocks";
            w.store.db().query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap() as usize
        };
        assert!(all > 8 * PAGE_BYTES);
        let traffic = || TRAFFIC.with_borrow_mut(std::mem::take);
        traffic();

        // Another conversation goes on while this one is read.
        let stop = std::sync::atomic::AtomicBool::new(false);
        let (pages, others) = std::thread::scope(|scope| {
            let other = scope.spawn(|| {
                let mut n = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let input = crate::v2_store::UpdateSessionInput {
                        title: Some(format!("t{n}")),
                        ..Default::default()
                    };
                    w.store.update_session("main", input).unwrap();
                    assert_eq!(w.store.get_session("main").unwrap().title, format!("t{n}"));
                    n += 1;
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                n
            });
            let (mut cursor, mut pages, mut blocks) = (json!({}), 0, 0);
            while !cursor.is_null() {
                cursor["session_id"] = json!(id);
                let v = w.call("v2.import.turns", cursor).unwrap();
                assert!(v.to_string().len() <= MAX_ANSWER);
                blocks += v["turns"][0]["blocks"].as_array().unwrap().len();
                cursor = v["next_cursor"].clone();
                pages += 1;
            }
            assert_eq!(blocks, 151);
            let t = traffic();
            assert!(t.read.iter().all(|n| *n <= PAGE_BYTES), "{:?}", t.read);
            // Hardly anything is read twice, although it takes several answers.
            let read: usize = t.read.iter().sum();
            assert!(read >= all && read < all + pages * PAGE_BYTES, "{read} of {all}");

            let history = crate::handoff::imported_history(&w.store, &id).unwrap();
            assert_eq!(history.messages, 2);
            assert!(history.latest[1].text.starts_with("149 xxx"));
            let t = traffic();
            assert!(t.read.iter().all(|n| *n <= PAGE_BYTES) && t.read.len() > 8, "{:?}", t.read);
            assert_eq!(t.read.iter().sum::<usize>(), all);
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            (pages, other.join().unwrap())
        });
        assert!(pages > 2 && others > 0, "{pages}, {others}");
        // Growing by a word does not write all of it again, nor does looking read it at once.
        w.codex(&[&rows[..], &[one(150)]].concat());
        assert!(traffic().read.iter().all(|n| *n <= PAGE_BYTES));
    }

    #[test]
    fn large_conversations_are_written_in_smaller_batches() {
        let w = world();
        w.answers(&["x".repeat(60_000).as_str(); 40]);
        let dir = w.path("source/projects/-x");
        for n in 2..8 {
            fs::copy(dir.join("s1.jsonl"), dir.join(format!("s{n}.jsonl"))).unwrap();
        }
        TRAFFIC.with_borrow_mut(std::mem::take);
        let out = w.import_all();
        assert_eq!((&out["created_sessions"], &out["created_projects"]), (&json!(7), &json!(1)));
        let Traffic { written, stored, .. } = TRAFFIC.with_borrow_mut(std::mem::take);
        assert!(written.iter().zip(&stored).all(|((_, planned), real)| real <= planned && *real > 0));
        assert_eq!(written.iter().map(|(n, _)| n).sum::<usize>(), 7);
        assert!(written.len() >= 5 && written.iter().all(|(_, bytes)| *bytes <= BATCH_BYTES), "{written:?}");
    }

    #[test]
    fn batches_are_measured_by_what_is_stored() {
        // Hardly any text, but very many rows.
        let w = world();
        w.answers(&["x"; 9_000]);
        let dir = w.path("source/projects/-x");
        for n in 2..8 {
            fs::copy(dir.join("s1.jsonl"), dir.join(format!("s{n}.jsonl"))).unwrap();
        }
        let traffic = || TRAFFIC.with_borrow_mut(std::mem::take);
        traffic();
        assert_eq!(w.import_all()["created_sessions"], 7);
        let Traffic { written, stored, .. } = traffic();
        assert!(written.len() > 2 && stored.iter().all(|n| *n <= BATCH_BYTES), "{written:?} {stored:?}");

        // One that is larger than a batch is written at once, and is alone.
        let w = world();
        for id in ["a", "z"] {
            w.talk(id, &w.path("app"), 0..1);
        }
        w.answers(&["x".repeat(60_000).as_str(); 100]);
        traffic();
        assert_eq!(w.import_all()["created_sessions"], 3);
        let Traffic { written, stored, .. } = traffic();
        let large = stored.iter().position(|n| *n > BATCH_BYTES).unwrap();
        assert_eq!(written[large].0, 1, "{written:?}");
        assert_eq!(written.iter().map(|(n, _)| n).sum::<usize>(), 3);
        // If it cannot be written, nothing of it is there.
        let mut decided = w.scanned();
        w.answers(&["y"]);
        decided.retain(|p| p.session.external_id == "s1");
        w.store.db().execute_batch("DELETE FROM v2_sessions WHERE external_session_id = 's1'").unwrap();
        decided[0].to.session_id = None;
        w.store
            .db()
            .execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON v2_imported_blocks WHEN NEW.block_ordinal = 90
                 BEGIN SELECT RAISE(ABORT, 'full'); END",
            )
            .unwrap();
        w.store.import_batch(&decided, &mut Outcome::default()).unwrap_err();
        let sql = "SELECT COUNT(*) FROM v2_sessions WHERE external_session_id = 's1'";
        assert_eq!(w.store.db().query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    }

    #[test]
    fn a_session_that_was_moved_to_another_worktree_is_not_written_to() {
        use crate::v2_store::{NextTurn, PatchField, UpdateSessionInput};
        let w = world();
        let app = w.path("app");
        git(&app, &["init", "-q", "-b", "main"]);
        git(&app, &["commit", "-q", "--allow-empty", "-m", "one"]);
        let trees = [w.path("tree-a"), w.path("tree-b")];
        for t in &trees {
            git(&app, &["worktree", "add", "-q", t.to_str().unwrap()]);
        }
        w.add(&app, true);
        let [a, b] = [0, 1].map(|n| Some(trees[n].display().to_string()));
        for (n, (from, to)) in [(&a, &b), (&a, &None), (&None, &a), (&a, &a)].into_iter().enumerate() {
            let external = format!("s{n}");
            let cwd = from.as_ref().map_or(app.clone(), PathBuf::from);
            w.talk(&external, &cwd, 0..1);
            w.place(&external, json!({})).unwrap();
            let all = w.store.list_sessions(None, true).unwrap();
            let s = all.iter().find(|s| s.external_session_id.as_ref() == Some(&external)).unwrap();
            assert_eq!(&s.worktree_path, from);
            let id = s.session_id.clone();
            w.talk(&external, &cwd, 0..2);
            let mut decided = w.scanned();
            decided.retain(|p| p.session.external_id == external);
            let worktree_path = to.clone().map_or(PatchField::Null, PatchField::Value);
            if from != to {
                w.store
                    .update_session(&id, UpdateSessionInput { worktree_path, ..Default::default() })
                    .unwrap();
            }
            // Somebody was asked about it as it is now.
            let turn = format!("t{n}");
            w.store.stage_turn(&id, &turn, "go on").unwrap();
            w.store.activate_turn(&turn).unwrap();
            let NextTurn::AwaitingApproval(_, asked) = w.store.begin_next_turn(&id).unwrap() else {
                panic!()
            };
            let state = || {
                let approval = w.store.approval_body(&asked.approval_id).unwrap().0.state;
                (w.said(&id).len(), w.store.import_revision(&id).unwrap(), approval)
            };
            let before = state();
            assert_eq!(before, (2, 1, "pending".into()));
            let done = w.store.import_batch(&decided, &mut Outcome::default());
            if from == to {
                done.unwrap();
                assert_eq!(state(), (4, 2, "invalidated".into()));
            } else {
                let e = done.unwrap_err();
                assert!(e.message().contains("ERR_IMPORT_OUTDATED"), "{e}");
                assert_eq!(state(), before);
                assert_eq!(&w.store.get_session(&id).unwrap().worktree_path, to);
            }
        }
    }

    #[test]
    fn pages_of_different_states_are_not_put_together() {
        let w = world();
        for n in 0..12 {
            w.talk(&format!("s{n}"), &w.path("app"), 0..n + 1);
        }
        let said =
            |t: &str| json!({ "type": "event_msg", "payload": { "type": "user_message", "message": t } });
        let outdated = |r: Result<Value, M1Error>, what: &str| {
            let e = r.unwrap_err();
            assert!(e.code() == ErrorCode::VersionConflict && e.message().starts_with(what), "{e}");
        };
        let source = json!({ "source": "claude_code", "path": w.path("source") });
        let scan = |offset: usize, snapshot: &Value| {
            w.call("v2.import.scan", json!({ "sources": [source], "offset": offset, "snapshot": snapshot }))
        };
        let preview = |offset: usize, snapshot: &Value| {
            let mut v = source.clone();
            v["limit"] = json!(5);
            v["offset"] = json!(offset);
            v["snapshot"] = snapshot.clone();
            w.call("v2.import.preview", v)
        };
        let (a, b) = (scan(0, &Value::Null).unwrap(), preview(0, &Value::Null).unwrap());
        assert_eq!(b["next_offset"], 5);
        assert_eq!(scan(5, &a["snapshot"]).unwrap()["snapshot"], a["snapshot"]);
        assert_eq!(preview(5, &b["snapshot"]).unwrap()["next_offset"], 10);
        for r in [scan(5, &Value::Null), preview(5, &Value::Null)] {
            assert_eq!(r.unwrap_err().code(), ErrorCode::InvalidArgument);
        }
        // One has got older ones behind it, so the others have moved.
        w.talk("s0", &w.path("app"), 0..20);
        outdated(scan(5, &a["snapshot"]), "ERR_SCAN_OUTDATED");
        // The preview goes by the files. They are the same ones still, until there is another.
        assert!(preview(5, &b["snapshot"]).is_ok());
        w.talk("a-new-one", &w.path("app"), 0..1);
        outdated(preview(5, &b["snapshot"]), "ERR_SCAN_OUTDATED");

        w.import_all();
        let all = w.store.list_sessions(None, true).unwrap();
        let id = &all.iter().find(|s| s.external_session_id.as_deref() == Some("s11")).unwrap().session_id;
        let page = |cursor: &Value| {
            let mut v = cursor.clone();
            v["session_id"] = json!(id);
            v["limit"] = json!(4);
            w.call("v2.import.turns", v)
        };
        let first = page(&json!({})).unwrap();
        assert_eq!(first["next_cursor"]["import_revision"], first["import_revision"]);
        let second = page(&first["next_cursor"]).unwrap();
        assert_eq!(second["turns"][0]["ordinal"], 4);
        w.talk("s11", &w.path("app"), 0..13);
        w.import_all();
        outdated(page(&first["next_cursor"]), "ERR_HISTORY_CHANGED");
        assert_eq!(page(&json!({ "block_offset": 1 })).unwrap_err().code(), ErrorCode::InvalidArgument);
        assert_eq!(page(&json!({})).unwrap()["import_revision"], 2);

        // Nothing new at the end, but the turn that was just read has more in it now.
        let w = world();
        w.codex(&[said("one"), said("two")]);
        let id = w.store.list_sessions(None, true).unwrap();
        let id = &id.iter().find(|s| s.imported_from.is_some()).unwrap().session_id;
        let first = w.call("v2.import.turns", json!({ "session_id": id, "limit": 1 })).unwrap();
        let mut cursor = first["next_cursor"].clone();
        assert_eq!(cursor, json!({ "after_ordinal": 0, "block_offset": 0, "import_revision": 1 }));
        let more = json!({ "type": "event_msg", "payload": { "type": "agent_message", "message": "more" } });
        let out = w.codex(&[said("one"), more, said("two")]);
        assert_eq!((&out["extended_turns"], &out["appended_turns"]), (&json!(1), &json!(0)));
        cursor["session_id"] = json!(id);
        outdated(w.call("v2.import.turns", cursor.clone()), "ERR_HISTORY_CHANGED");
        // Also at the very end, and never for one that only asks for a place.
        cursor["after_ordinal"] = json!(1);
        outdated(w.call("v2.import.turns", cursor), "ERR_HISTORY_CHANGED");
        let v = w.call("v2.import.turns", json!({ "session_id": id, "after_ordinal": 0 })).unwrap();
        assert_eq!((&v["import_revision"], &v["turns"][0]["ordinal"]), (&json!(2), &json!(1)));
    }

    #[test]
    fn what_is_said_about_a_source_leaves_room_for_its_sessions() {
        let long = |n: usize| (0..n).map(|i| format!("{i}{}", "\u{1}".repeat(400))).collect::<Vec<_>>();
        let ignored: BTreeMap<_, _> = long(300).into_iter().map(|k| (k, 1)).collect();
        let about = json!({
            "roots": long(50), "warnings": long(100), "field_mapping": { "mapped": {}, "ignored": ignored }, "projects": [],
        });
        let (v, size) = head(about.clone(), MAX_HEADS);
        assert!(size <= MAX_HEADS && size == size_of(&v) && v["is_shortened"] == true);
        assert_eq!(v["field_mapping"]["ignored"], json!({}));
        let (v, size) = head(about, 2_000);
        assert!(size <= 2_000 && v["projects"] == json!([]), "{size}");
        // The last look: an error, or what was done without its details.
        let huge = json!("x".repeat(MAX_ANSWER));
        assert_eq!(bounded(json!({ "turns": [huge] })).unwrap_err().code(), ErrorCode::Internal);
        let done = json!({ "created_sessions": 3, "sessions": [huge], "omitted_sessions": 2, "skipped_sessions": [], "omitted_skipped_sessions": 0 });
        let v = bounded(done).unwrap();
        assert!(size_of(&v) < 1_000 && v["omitted_sessions"] == 3 && v["created_sessions"] == 3, "{v}");
    }

    #[test]
    fn a_source_with_very_many_places_and_fields_is_paged_to_its_end() {
        let w = world();
        let dir = w.path("data");
        // Every place has a database with fields nobody knows, whose names take six times their
        // length in an answer. So do the directories the sessions were in, for which one answer is
        // not enough. Those that are made have short names, as Windows allows 260 characters.
        for n in 0..60 {
            let place = dir.join(format!("Cindy{n:02}"));
            fs::create_dir_all(&place).unwrap();
            let conn = Connection::open(place.join("cindy-x.db")).unwrap();
            let odd: Vec<_> = (0..20).map(|k| format!("\"{n}_{k}{}\" TEXT", "\u{1}".repeat(90))).collect();
            conn.execute_batch(&format!(
                "CREATE TABLE sessions (id TEXT, title TEXT, cwd TEXT, {});
                 CREATE TABLE messages (id TEXT, session_id TEXT, role TEXT, content TEXT);
                 INSERT INTO sessions (id, title, cwd) VALUES ('s{n}', 't', '/gone/{n}{gone}');
                 INSERT INTO messages VALUES ('m', 's{n}', 'user', 'q');",
                odd.join(", "),
                gone = "\u{1}".repeat(900),
            ))
            .unwrap();
        }
        let env = HostEnv { app_data: Some(dir), ..HostEnv::default() };
        let sources = vec![json!({ "source": "cindy" }); 8];
        let (mut offset, mut snapshot, mut pages, mut shortened) = (json!(0), Value::Null, 0, false);
        let mut seen = vec![vec![]; sources.len()];
        while !offset.is_null() {
            let params = json!({ "sources": sources, "offset": offset, "snapshot": snapshot }).to_string();
            let v = call(&w.store, &w.events, &env, "v2.import.scan", &params, &mut vec![]).unwrap();
            assert!(v.to_string().len() <= MAX_ANSWER);
            assert!(v["sources"][0]["roots"].as_array().unwrap().len() <= 21);
            shortened |= v["sources"][0]["is_shortened"] == true;
            assert_eq!(v["sources"].as_array().unwrap().len(), seen.len());
            for (seen, source) in seen.iter_mut().zip(v["sources"].as_array().unwrap()) {
                let sessions = source["projects"].as_array().unwrap().iter().flat_map(|p| {
                    p["sessions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|s| s["external_id"].as_str().unwrap().to_owned())
                });
                seen.extend(sessions);
            }
            pages += 1;
            assert!(snapshot.is_null() || snapshot == v["snapshot"], "all pages are of one state");
            assert!(v["snapshot"].is_string());
            // The next one begins behind everything there was until now.
            let so_far = seen.iter().map(Vec::len).sum::<usize>();
            let next = v["next_offset"].as_u64();
            assert!(next.is_none_or(|n| n > offset.as_u64().unwrap() && n == so_far as u64), "{next:?}");
            assert_eq!(v["has_more"], next.is_some());
            (offset, snapshot) = (v["next_offset"].clone(), v["snapshot"].clone());
        }
        assert!(pages > 1, "one answer was enough");
        let all: BTreeSet<_> = (0..60).map(|n| format!("s{n}")).collect();
        for of_source in seen {
            assert_eq!(of_source.len(), 60, "nothing comes twice");
            assert_eq!(BTreeSet::from_iter(of_source), all);
        }
        assert!(shortened, "there was more to say than fits");
    }

    #[test]
    fn a_database_of_the_first_import_is_brought_up_to_date() {
        use crate::v2_store::{ApprovalDecision, NextTurn};
        let w = world();
        let app = w.path("app");
        w.add(&app, true);
        w.talk("s1", &app, 0..3);
        let id = w.import_all()["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let texts = w.texts(&id);
        for turn in ["t1", "t2"] {
            w.store.stage_turn(&id, turn, "go on").unwrap();
            w.store.activate_turn(turn).unwrap();
        }
        let NextTurn::AwaitingApproval(_, old) = w.store.begin_next_turn(&id).unwrap() else { panic!() };
        // As it was then: turns in one piece, and nothing about how far a conversation went.
        w.store
            .db()
            .execute_batch(
                "ALTER TABLE v2_imported_turns ADD COLUMN blocks_json TEXT NOT NULL DEFAULT '';
                 UPDATE v2_imported_turns SET blocks_json =
                   (SELECT json_group_array(json(block_json)) FROM (SELECT block_json FROM v2_imported_blocks b
                    WHERE b.session_id = v2_imported_turns.session_id AND b.turn_ordinal = v2_imported_turns.ordinal
                    ORDER BY block_ordinal));
                 DROP TABLE v2_imported_blocks;
                 DROP TABLE v2_imported_history;
                 ALTER TABLE v2_sessions DROP COLUMN import_revision;
                 ALTER TABLE v2_approvals DROP COLUMN import_revision;",
            )
            .unwrap();
        let World { tmp, store, events } = w;
        drop(store);
        let open = || V2Store::open(&tmp.path().join("db"), Some(&tmp.path().join("home"))).unwrap();
        let store = open();
        assert_eq!(store.import_revision(&id).unwrap(), 1);
        assert_eq!(store.approval_body(&old.approval_id).unwrap().0.state, "invalidated");
        assert_eq!(store.get_session(&id).unwrap().status, "idle");
        // The first of them asks again, and can be answered.
        let NextTurn::AwaitingApproval(t, new) = store.begin_next_turn(&id).unwrap() else { panic!() };
        assert_eq!((t.turn_id.as_str(), new.import_revision), ("t1", 1));
        // Opening it once more takes back nothing that is right.
        drop(store);
        let w = World { store: open(), tmp, events };
        let decided = w.store.decide_approval(&ApprovalDecision {
            approval_id: new.approval_id.clone(),
            approve: true,
            policy_version: new.policy_version,
            model: new.model.clone(),
            budget_usd: new.budget_usd,
        });
        decided.unwrap();
        assert!(matches!(w.store.begin_next_turn(&id).unwrap(), NextTurn::Launch(_)));
        assert_eq!(w.texts(&id), texts);
        let out = w.import_all();
        assert_eq!((&out["skipped_turns"], &out["conflicting_turns"]), (&json!(3), &json!(0)), "{out}");
    }

    impl World {
        fn previewed(&self, wish: Value) -> Value {
            let mut ask =
                json!({ "source": "claude_code", "path": self.path("source"), "external_id": "s1" });
            ask.as_object_mut().unwrap().extend(wish.as_object().unwrap().clone());
            self.call("v2.import.preview", ask).unwrap()["sessions"][0].clone()
        }

        /// Imports `s1` as it was agreed to in a preview.
        fn import_bound(&self, shown: &Value, wish: Value) -> Result<Value, M1Error> {
            let key = shown["session"]["idempotency_key"].as_str().unwrap();
            let mut one = json!({
                "source": "claude_code", "path": self.path("source"),
                "idempotency_keys": [key], "bindings": { key: shown["binding"] },
            });
            one.as_object_mut().unwrap().extend(wish.as_object().unwrap().clone());
            self.call("v2.import.execute", json!({ "selections": [one] }))
        }

        fn everything(&self) -> Value {
            let turns: i64 = self
                .store
                .db()
                .query_row("SELECT COUNT(*) FROM v2_imported_turns", [], |r| r.get(0))
                .unwrap();
            json!([
                self.store.list_projects(true).unwrap(),
                self.store.list_sessions(None, true).unwrap(),
                turns
            ])
        }
    }

    #[test]
    fn only_what_was_shown_is_imported() {
        use WorkspaceSensitivity::{HighSensitivity, Standard};
        let set = |w: &World, sensitivity| {
            let app = w.path("app").display().to_string();
            let p = w.store.list_projects(true).unwrap().into_iter().find(|p| p.repo_path == app).unwrap();
            let input =
                crate::v2_store::UpdateProjectInput { sensitivity: Some(sensitivity), ..Default::default() };
            w.store.update_project(&p.project_id, input).unwrap();
        };
        let session = |w: &World| {
            let all = w.store.list_sessions(None, true).unwrap();
            all.into_iter().find(|s| s.imported_from.is_some())
        };
        type Drift<'a> = (&'a str, &'a dyn Fn(&World));
        let drifts: [Drift<'_>; 9] = [
            // The same words, of another time.
            ("all of it later", &|w| w.talk_at("s1", &w.path("app"), 0..2, |n| n as u64 + 60_000)),
            // The session begins and ends as before.
            ("one turn at another time", &|w| w.talk_at("s1", &w.path("app"), 0..2, |n| 1 - n as u64)),
            ("it worked somewhere else", &|w| w.talk("s1", &w.path("other"), 0..2)),
            ("it says more", &|w| w.talk("s1", &w.path("app"), 0..3)),
            ("it says less", &|w| w.talk("s1", &w.path("app"), 0..1)),
            ("stricter", &|w| set(w, HighSensitivity)),
            ("less strict", &|w| {
                set(w, HighSensitivity);
                set(w, Standard);
            }),
            ("another worktree", &|w| {
                let Some(s) = session(w) else { return w.talk("s1", &w.path("other"), 0..2) };
                let sql = "UPDATE v2_sessions SET worktree_path = '/elsewhere' WHERE session_id = ?1";
                w.store.db().execute(sql, [&s.session_id]).unwrap();
            }),
            ("imported meanwhile", &|w| {
                w.import_all();
                w.talk("s1", &w.path("app"), 0..2);
            }),
        ];
        for is_here in [false, true] {
            for (what, drift) in drifts {
                let w = world();
                fs::create_dir(w.path("other")).unwrap();
                w.add(&w.path("app"), false);
                w.talk("s1", &w.path("app"), 0..1);
                if is_here {
                    w.import_all();
                }
                w.talk("s1", &w.path("app"), 0..2);
                let shown = w.previewed(json!({}));
                drift(&w);
                let before = w.everything();
                let out = w.import_bound(&shown, json!({})).unwrap();
                let left = &out["skipped_sessions"][0];
                assert_eq!(left["code"], "import_outdated", "{what}, {is_here}: {out}");
                assert!(left["reason"].as_str().unwrap().contains("ERR_IMPORT_OUTDATED"));
                assert_eq!(out["sessions"], json!([]));
                assert_eq!(w.everything(), before, "{what}, {is_here}");
                // Looked at again it is what is shown now.
                assert_ne!(w.previewed(json!({}))["binding"], shown["binding"], "{what}");
            }
        }
        // As it was shown it is imported, once.
        let w = world();
        w.talk("s1", &w.path("app"), 0..2);
        let shown = w.previewed(json!({}));
        assert_eq!(shown["target"]["action"], "new");
        assert_eq!(w.previewed(json!({}))["binding"], shown["binding"]);
        assert_eq!(w.import_bound(&shown, json!({})).unwrap()["created_sessions"], 1);
        assert_eq!(
            w.import_bound(&shown, json!({})).unwrap()["skipped_sessions"][0]["code"],
            "import_outdated"
        );
        // Another wish is another target, whatever the preview was of.
        let w = world();
        w.talk("s1", &w.path("app"), 0..2);
        let shown = w.previewed(json!({}));
        let to_home = json!({ "project_dir": w.path("home") });
        let out = w.import_bound(&shown, to_home).unwrap();
        assert_eq!(out["skipped_sessions"][0]["code"], "import_outdated");
        // Bindings are for the sessions that are named, each one of them.
        let key = shown["session"]["idempotency_key"].clone();
        for bad in [
            json!({ "source": "claude_code", "path": w.path("source"), "all": true, "bindings": { "x": "y" } }),
            json!({ "source": "claude_code", "path": w.path("source"), "idempotency_keys": [key], "bindings": { "x": "y" } }),
        ] {
            let e = w.call("v2.import.execute", json!({ "selections": [bad] })).unwrap_err();
            assert!(e.message().contains("bindings"), "{e}");
        }
    }

    #[test]
    fn sessions_of_one_new_project_are_all_as_they_were_shown() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..1);
        for n in 2..=(BATCH + 4) {
            w.talk(&format!("s{n}"), &w.path("app"), 0..1);
        }
        let ask = json!({ "source": "claude_code", "path": w.path("source"), "limit": 20 });
        let v = w.call("v2.import.preview", ask).unwrap();
        let of =
            |s: &Value| (s["session"]["idempotency_key"].as_str().unwrap().to_owned(), s["binding"].clone());
        let bindings: serde_json::Map<String, Value> =
            v["sessions"].as_array().unwrap().iter().map(of).collect();
        assert!(bindings.len() > BATCH);
        let keys: Vec<_> = bindings.keys().collect();
        let one = json!({ "source": "claude_code", "path": w.path("source"), "idempotency_keys": keys, "bindings": bindings });
        let out = w.call("v2.import.execute", json!({ "selections": [one] })).unwrap();
        // The later ones go to the project the first ones have made.
        assert_eq!(
            (&out["created_projects"], &out["created_sessions"]),
            (&json!(1), &json!(BATCH + 4)),
            "{out}"
        );
    }

    #[test]
    fn a_history_is_read_from_its_end_in_small_pages() {
        let w = world();
        let text = "x".repeat(60_000);
        let one = |kind: &str, n: usize| json!({ "type": "event_msg", "payload": { "type": kind, "message": format!("{n} {text}") } });
        // A short turn, a very long one, and some after it.
        let mut rows = vec![one("user_message", 0), one("agent_message", 1), one("user_message", 2)];
        rows.extend((3..60).map(|n| one("agent_message", n)));
        for n in 60..64 {
            rows.extend([one("user_message", 2 * n), one("agent_message", 2 * n + 1)]);
        }
        let id = w.codex(&rows)["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let forwards = {
            let (mut cursor, mut out) = (json!({}), vec![]);
            while !cursor.is_null() {
                cursor["session_id"] = json!(id);
                let v = w.call("v2.import.turns", cursor).unwrap();
                for t in v["turns"].as_array().unwrap() {
                    out.extend(t["blocks"].as_array().unwrap().clone());
                }
                cursor = v["next_cursor"].clone();
            }
            out
        };
        assert_eq!(forwards.len(), 68);
        for limit in [1, 2, 50] {
            let (mut cursor, mut pages) = (json!({}), 0);
            let mut out: Vec<Value> = vec![];
            while !cursor.is_null() {
                cursor["session_id"] = json!(id);
                cursor["backwards"] = json!(true);
                cursor["limit"] = json!(limit);
                let v = w.call("v2.import.turns", cursor).unwrap();
                assert!(v.to_string().len() <= BACK_BYTES + 4_096);
                assert_eq!(
                    (&v["total_turns"], v["has_more"].as_bool()),
                    (&json!(6), Some(!v["previous_cursor"].is_null()))
                );
                let turns = v["turns"].as_array().unwrap();
                assert!(!turns.is_empty() && turns.len() <= limit);
                assert_eq!(
                    turns[0]["block_offset"],
                    v["previous_cursor"].get("before_block").cloned().unwrap_or(json!(0))
                );
                let blocks = turns.iter().flat_map(|t| t["blocks"].as_array().unwrap().clone());
                out = blocks.chain(out).collect();
                cursor = v["previous_cursor"].clone();
                pages += 1;
            }
            assert_eq!(out, forwards, "{limit}");
            assert!(pages > 7);
        }
        // Not mixed with the other direction, and not of another state.
        let end =
            w.call("v2.import.turns", json!({ "session_id": id, "backwards": true, "limit": 1 })).unwrap();
        let mut cursor = end["previous_cursor"].clone();
        cursor["session_id"] = json!(id);
        for bad in [
            json!({ "session_id": id, "before_ordinal": 1, "import_revision": 1 }),
            json!({ "session_id": id, "backwards": true, "after_ordinal": 1, "import_revision": 1 }),
            json!({ "session_id": id, "backwards": true, "before_ordinal": 1 }),
        ] {
            assert_eq!(w.call("v2.import.turns", bad).unwrap_err().code(), ErrorCode::InvalidArgument);
        }
        cursor["backwards"] = json!(true);
        rows.push(one("agent_message", 999));
        w.codex(&rows);
        assert!(w.call("v2.import.turns", cursor).unwrap_err().message().contains("ERR_HISTORY_CHANGED"));
    }

    #[test]
    fn a_block_larger_than_a_page_is_a_page() {
        let w = world();
        w.talk("s1", &w.path("app"), 0..3);
        let id = w.import_all()["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        let large = json!({ "kind": "assistant", "text": "y ".repeat(BACK_BYTES) }).to_string();
        let sql =
            "UPDATE v2_imported_blocks SET block_json = ?1 WHERE turn_ordinal = 1 AND block_ordinal = 1";
        w.store.db().execute(sql, [large]).unwrap();
        let (mut cursor, mut out) = (json!({}), vec![]);
        while !cursor.is_null() {
            cursor["session_id"] = json!(id);
            cursor["backwards"] = json!(true);
            let v = w.call("v2.import.turns", cursor).unwrap();
            out.push(
                v["turns"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["blocks"].as_array().unwrap().len())
                    .sum::<usize>(),
            );
            cursor = v["previous_cursor"].clone();
        }
        assert_eq!(out, [2, 1, 3]);
    }
}
