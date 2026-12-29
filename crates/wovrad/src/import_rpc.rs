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
        project_in,
    },
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs, io,
    path::PathBuf,
};
use wovra_import::{
    HostEnv, ImportedBlock, ImportedSession, ImportedTurn, Selection, SourceApp, SourceRequest, clip, read,
    redact::{scrub_path, scrub_shown},
    scan, summary_of,
};
use wovra_m1::{ErrorCode, M1Error, util::sha256_hex};
use wovra_proxy::{SubscriptionMode, WorkspaceSensitivity};

/// Sessions written in one transaction. Each is there completely or not at all.
const BATCH: usize = 16;
/// Characters shown of a text in a preview.
const SAMPLE_CHARS: usize = 2_000;
const SAMPLE_BLOCKS: usize = 40;
/// Bytes of an answer, with much room left in the frame it is sent in.
const MAX_ANSWER: usize = 3 * 1024 * 1024;
const _: () = assert!(MAX_ANSWER + 512 * 1024 < MAX_LOCAL_FRAME);
/// Bytes of one session in a preview, and of the notes in any answer.
const MAX_ENTRY: usize = 1024 * 1024;
const MAX_NOTES: usize = 128 * 1024;
/// Sessions an import names one by one.
const MAX_RECEIPT: usize = 500;
const MAX_SOURCES: usize = 8;
/// Read of a history before the database is let go for others.
const PAGE_BYTES: usize = 1024 * 1024;
const PAGE_TURNS: i64 = 100;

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
             blocks_json TEXT NOT NULL,
             imported_at_ms INTEGER NOT NULL,
             PRIMARY KEY (session_id, ordinal),
             UNIQUE (session_id, turn_key)
         );
         -- The same condensed for handoffs. Made from it at `revision` and void for any other.
         CREATE TABLE IF NOT EXISTS v2_imported_history (
             session_id TEXT PRIMARY KEY REFERENCES v2_sessions(session_id) ON DELETE CASCADE,
             revision INTEGER NOT NULL,
             history_json TEXT NOT NULL
         );",
    )?;
    Ok(())
}

// ------------------------------------------------------------------ Storage

struct Placed {
    session: ImportedSession,
    to: Target,
    /// Of the directory of a new project.
    git: Option<GitWorkspaceSnapshot>,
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

fn blocks_at(conn: &Connection, session_id: &str, ordinal: i64) -> Result<Vec<ImportedBlock>, M1Error> {
    let raw: String = conn.query_row(
        "SELECT blocks_json FROM v2_imported_turns WHERE session_id = ?1 AND ordinal = ?2",
        params![session_id, ordinal],
        |r| r.get(0),
    )?;
    Ok(serde_json::from_str(&raw)?)
}

/// Compares the turns of a source with those stored. What is stored is only added to: nothing is
/// dropped or replaced, also when the user took another branch in the source since, and also when
/// this was read before what is stored.
fn compare(
    conn: &Connection,
    session_id: &str,
    stored: &StoredTurns,
    turns: &[ImportedTurn],
) -> Result<Vec<Change>, M1Error> {
    let mut seen = HashSet::new();
    turns
        .iter()
        .map(|t| {
            let mut key = t.key();
            if !seen.insert(key.clone()) {
                // The source uses a name twice.
                key = format!("{key}~{}", t.ordinal);
            }
            let Some(mut old) = stored.get(&key) else { return Ok(Change::Append { key }) };
            if old.hash == t.content_hash {
                return Ok(Change::Known);
            }
            let mut before = blocks_at(conn, session_id, old.ordinal)?;
            // Without a name of its own a turn is known by its place only. Another message in
            // that place is another turn, known by its place and how it begins.
            if t.external_id.is_none() {
                let (a, b) = (&before[..before.len().min(1)], &t.blocks[..t.blocks.len().min(1)]);
                if !grows(a, b) && !grows(b, a) {
                    key = format!("{key}~{}", &sha256_hex(&serde_json::to_vec(b)?)[..16]);
                    match stored.get(&key) {
                        None => return Ok(Change::Append { key }),
                        Some(other) if other.hash == t.content_hash => return Ok(Change::Known),
                        Some(other) => old = other,
                    }
                    before = blocks_at(conn, session_id, old.ordinal)?;
                }
            }
            Ok(if grows(&before, &t.blocks) {
                Change::Extend { ordinal: old.ordinal }
            } else if grows(&t.blocks, &before) {
                Change::Older
            } else {
                Change::Conflict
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

fn find_imported(conn: &Connection, key: &str) -> Result<Option<(String, String)>, M1Error> {
    Ok(conn
        .query_row(
            "SELECT session_id, project_id FROM v2_sessions WHERE import_idempotency_key = ?1",
            [key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

impl V2Store {
    /// How a session of a source relates to what is here already.
    fn import_state(&self, s: &ImportedSession) -> Result<Value, M1Error> {
        let conn = self.db();
        let Some((session_id, project_id)) = find_imported(&conn, &s.idempotency_key)? else {
            return Ok(json!({ "status": "new", "new_turns": s.turns.len() }));
        };
        let stored = stored_turns(&conn, &session_id)?;
        let changes = compare(&conn, &session_id, &stored, &s.turns)?;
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
        let done = self.write(|tx| {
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

    /// Some of what was said in a session before it was imported, turn by turn as question and
    /// answer. Only so much at once that nobody has to wait long for the database.
    pub fn imported_page(
        &self,
        session_id: &str,
        after: Option<u64>,
    ) -> Result<Vec<(u64, Vec<HandoffTurn>)>, M1Error> {
        let mut raw: Vec<(u64, String)> = vec![];
        {
            let conn = self.db();
            let mut stmt = conn.prepare(
                "SELECT ordinal, blocks_json FROM v2_imported_turns
                 WHERE session_id = ?1 AND ordinal > ?2 ORDER BY ordinal LIMIT ?3",
            )?;
            let mut rows = stmt.query(params![session_id, position(after), PAGE_TURNS])?;
            let mut size = 0;
            while size < PAGE_BYTES
                && let Some(r) = rows.next()?
            {
                let text: String = r.get(1)?;
                size += text.len();
                raw.push((r.get::<_, i64>(0)?.max(0) as u64, text));
            }
        }
        raw.into_iter()
            .map(|(ord, raw)| {
                let blocks: Vec<ImportedBlock> = serde_json::from_str(&raw)?;
                let said = [("user", question(&blocks)), ("assistant", answer(&blocks))];
                let said = said.into_iter().filter(|(_, text)| !text.is_empty());
                Ok((ord, said.map(|(who, text)| HandoffTurn { author: who.into(), ord, text }).collect()))
            })
            .collect()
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

    /// Imported turns after `after`, the first of them from its block `from` on: as many as fit
    /// `room`, and where to go on. A turn that is too long for one answer is spread over several.
    fn imported_turns(
        &self,
        session_id: &str,
        after: Option<u64>,
        mut from: usize,
        limit: usize,
        mut room: usize,
    ) -> Result<(Vec<Value>, Option<Value>), M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT ordinal, model, created_at_ms, blocks_json FROM v2_imported_turns
             WHERE session_id = ?1 AND ordinal > ?2 ORDER BY ordinal LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![session_id, position(after), limit as i64 + 1])?;
        let mut out: Vec<Value> = vec![];
        let mut last = after;
        while let Some(r) = rows.next()? {
            let on =
                |last: Option<u64>, block: usize| json!({ "after_ordinal": last, "block_offset": block });
            if out.len() == limit {
                return Ok((out, Some(on(last, 0))));
            }
            let ordinal = r.get::<_, i64>(0)?.max(0) as u64;
            let mut turn = json!({
                "ordinal": ordinal,
                "model": r.get::<_, Option<String>>(1)?,
                "created_at_ms": r.get::<_, Option<i64>>(2)?,
                "block_offset": from,
                "omitted_blocks": 0,
            });
            let blocks: Vec<ImportedBlock> = serde_json::from_str(&r.get::<_, String>(3)?)?;
            room = room.saturating_sub(size_of(&turn) + 64);
            let mut shown = vec![];
            for b in blocks.iter().skip(from) {
                let b = json!(b);
                let size = size_of(&b);
                // One block always fits an answer of its own.
                if size > room && !(out.is_empty() && shown.is_empty()) {
                    break;
                }
                room = room.saturating_sub(size);
                shown.push(b);
            }
            let next = from.saturating_add(shown.len());
            let left = blocks.len().saturating_sub(next);
            if left > 0 && shown.is_empty() {
                return Ok((out, Some(on(last, from))));
            }
            turn["blocks"] = json!(shown);
            turn["omitted_blocks"] = json!(left);
            out.push(turn);
            if left > 0 {
                return Ok((out, Some(on(last, next))));
            }
            last = Some(ordinal);
            from = 0;
        }
        Ok((out, None))
    }
}

fn position(after: Option<u64>) -> i64 {
    after.map_or(-1, |a| i64::try_from(a).unwrap_or(i64::MAX))
}

struct Done {
    into: ImportedInto,
    new_project: bool,
    extended: u64,
    skipped: u64,
    older: u64,
    conflicts: u64,
}

fn import_one(tx: &Transaction<'_>, p: &Placed, now: i64) -> Result<Done, M1Error> {
    let s = &p.session;
    let existing = find_imported(tx, &s.idempotency_key)?;
    let is_new = existing.is_none();
    let (session_id, project_id, new_project) = match existing {
        // Somebody else imported it since this was decided, and to another project.
        Some((_, project)) if p.to.session_id.is_none() && project != p.to.project_id() => {
            let why = "ERR_IMPORT_OUTDATED: a session was imported to another project meanwhile; look at the preview again";
            return Err(M1Error::new(ErrorCode::VersionConflict, why));
        }
        // It stays where it is, whatever the source says about its directory now.
        Some((session, project)) => (session, project, false),
        None => create(tx, p, now)?,
    };
    let stored = stored_turns(tx, &session_id)?;
    let mut next = stored.values().map(|s| s.ordinal + 1).max().unwrap_or(0);
    let (mut appended, mut extended, mut skipped, mut older, mut conflicts) = (0, 0, 0, 0, 0);
    for (t, change) in s.turns.iter().zip(compare(tx, &session_id, &stored, &s.turns)?) {
        let blocks = serde_json::to_string(&t.blocks)?;
        let at = t.created_at_ms.map(|v| v as i64);
        match change {
            Change::Known => skipped += 1,
            Change::Older => older += 1,
            Change::Conflict => conflicts += 1,
            Change::Append { key } => {
                tx.execute(
                    "INSERT INTO v2_imported_turns (session_id, ordinal, turn_key, content_hash, model,
                        created_at_ms, blocks_json, imported_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![session_id, next, key, t.content_hash, t.model, at, blocks, now],
                )?;
                next += 1;
                appended += 1;
            }
            Change::Extend { ordinal } => {
                tx.execute(
                    "UPDATE v2_imported_turns SET content_hash = ?3, model = COALESCE(?4, model), blocks_json = ?5,
                        imported_at_ms = ?6 WHERE session_id = ?1 AND ordinal = ?2",
                    params![session_id, ordinal, t.content_hash, t.model, blocks, now],
                )?;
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
        // The user was asked about a conversation that ended earlier. A turn that is starting
        // looks at the revision itself.
        tx.execute(
            "UPDATE v2_approvals SET state = 'invalidated', decided_at_ms = ?2
             WHERE session_id = ?1 AND state IN ('pending', 'approved') AND turn_id IN
               (SELECT turn_id FROM v2_session_turns
                WHERE session_id = ?1 AND status IN ('queued', 'awaiting_approval'))",
            params![session_id, now],
        )?;
        let asked = tx.execute(
            "UPDATE v2_session_turns SET status = 'queued'
             WHERE session_id = ?1 AND status = 'awaiting_approval'",
            [&session_id],
        )?;
        if asked > 0 {
            tx.execute(
                "UPDATE v2_sessions SET status = 'idle' WHERE session_id = ?1 AND status = 'waiting_approval'",
                [&session_id],
            )?;
        }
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
    let conflict =
        |why: &str| M1Error::new(ErrorCode::VersionConflict, format!("ERR_IMPORT_OUTDATED: {why}"));
    if to.session_id.is_some() {
        return Err(conflict("a session was deleted while it was imported again; import it once more"));
    }
    // The user was shown a project and its security level. Both have to be so still.
    let mut stmt = tx.prepare(
        "SELECT project_id FROM v2_projects
         WHERE sensitivity = 'high_sensitivity' OR subscription_mode = 'strict_per_task'",
    )?;
    let strict = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    if strict.iter().any(|id| !to.strict.contains(id)) {
        return Err(conflict("the security level of a project was changed; look at the preview again"));
    }
    let harness =
        if VALID_HARNESSES.contains(&s.origin_harness.as_str()) { s.origin_harness.as_str() } else { "acp" };
    let model = s.origin_model.clone().or_else(|| default_model_for_harness(harness));
    let session_id = new_session_id();
    let existing: Option<String> = match &to.owner {
        Owner::Existing(project) => Some(
            project_in(tx, &project.project_id)
                .map_err(|_| conflict("the project was removed; look at the preview again"))?
                .project_id,
        ),
        // An earlier session of this import may have made it.
        Owner::New(dir) => tx
            .query_row(
                "SELECT project_id FROM v2_projects WHERE repo_path = ?1",
                [dir.display().to_string()],
                |r| r.get(0),
            )
            .optional()?,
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
            let git = p.git.as_ref().ok_or_else(|| conflict("its directory was not looked at"))?;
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

fn question(blocks: &[ImportedBlock]) -> String {
    let said = blocks.iter().filter_map(|b| match b {
        ImportedBlock::User { text } => Some(text.as_str()),
        _ => None,
    });
    said.collect::<Vec<_>>().join("\n")
}

/// What the engine answered and did. A handoff keeps the beginning of a message, while the end of
/// a long answer says the most, so only its last parts are passed on.
fn answer(blocks: &[ImportedBlock]) -> String {
    const ROOM: usize = 1_500;
    let mut said: Vec<String> = vec![];
    let mut size = 0;
    let texts = blocks.iter().rev().filter_map(|b| match b {
        ImportedBlock::Assistant { text } => Some(text),
        _ => None,
    });
    for text in texts {
        let text = clip(text, ROOM);
        size += text.chars().count();
        if size > ROOM && !said.is_empty() {
            break;
        }
        said.push(text);
    }
    said.reverse();
    let (mut files, mut tools) = (BTreeSet::new(), BTreeMap::<&str, usize>::new());
    for b in blocks {
        match b {
            ImportedBlock::DiffSummary { path, .. } => _ = files.insert(path.as_str()),
            ImportedBlock::ToolCallSummary { tool, .. } => *tools.entry(tool).or_default() += 1,
            _ => {}
        }
    }
    let mut note = |what: &str, all: Vec<String>| {
        if !all.is_empty() {
            let more = if all.len() > 12 { format!(" and {} more", all.len() - 12) } else { String::new() };
            said.push(format!("({what}: {}{more})", all[..all.len().min(12)].join(", ")));
        }
    };
    note("files changed", files.into_iter().map(str::to_owned).collect());
    note("tools used", tools.into_iter().map(|(t, n)| format!("{t} ×{n}")).collect());
    said.join("\n")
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
    /// Sessions to pass over: `next_offset` of the answer before.
    #[serde(default)]
    offset: usize,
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
    /// Both from `next_cursor` of the answer before.
    #[serde(default)]
    after_ordinal: Option<u64>,
    #[serde(default)]
    block_offset: usize,
    #[serde(default)]
    limit: Option<usize>,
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
    let dir = dir.map(|d| user_path(d, env)).transpose()?.map(fs::canonicalize).transpose()?;
    let wish = Wish { dir, project_id: project_id.cloned(), keep_project };
    targets.check(&wish)?;
    Ok(wish)
}

/// Bytes of `v` as it is sent.
fn size_of(v: &Value) -> usize {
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

/// As many notes as fit, and how many do not.
fn notes(all: impl IntoIterator<Item = String>) -> Vec<String> {
    let (mut out, mut room, mut more) = (vec![], MAX_NOTES, 0);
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
    Ok(answer)
}

fn turns(store: &V2Store, a: &TurnsArgs) -> Result<Value, M1Error> {
    store.get_session(&a.session_id)?;
    let limit = a.limit.unwrap_or(50).clamp(1, 200);
    let (turns, next) =
        store.imported_turns(&a.session_id, a.after_ordinal, a.block_offset, limit, MAX_ANSWER)?;
    Ok(json!({
        "session_id": a.session_id, "turns": turns, "has_more": next.is_some(), "next_cursor": next,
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
    let mut found = vec![];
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
        // What is known about the source itself comes first, so that there is room for it.
        let head = json!({
            "source_app": summary.source_app,
            "path": r.path.as_ref().map(|p| p.display().to_string()),
            "roots": summary.roots,
            "detected": summary.detected,
            "session_count": summary.session_count,
            "redacted_secrets": summary.redacted_secrets,
            "field_mapping": summary.field_mapping,
            "warnings": notes(summary.warnings),
            "projects": [],
        });
        found.push((head, summary.projects, states));
    }
    let mut room = MAX_ANSWER.saturating_sub(found.iter().map(|(head, ..)| size_of(head)).sum());
    let (mut at, mut full, mut out) = (0_usize, false, vec![]);
    for (mut head, projects, mut states) in found {
        let mut listed = vec![];
        for p in projects {
            let mut project = json!({
                "project_path": p.project_path,
                "name": p.name,
                "session_count": p.session_count,
                "first_activity_ms": p.first_activity_ms,
                "last_activity_ms": p.last_activity_ms,
                "estimated_bytes": p.estimated_bytes,
            });
            let around = size_of(&project) + 32;
            let mut sessions: Vec<Value> = vec![];
            for s in p.sessions {
                if full || at < a.offset {
                    at += usize::from(!full);
                    continue;
                }
                let state = states.remove(&s.idempotency_key).unwrap_or_default();
                let mut s = serde_json::to_value(s)?;
                s["import_state"] = state;
                let size = size_of(&s) + if sessions.is_empty() { around } else { 0 };
                match room.checked_sub(size) {
                    Some(left) => {
                        room = left;
                        at += 1;
                        sessions.push(s);
                    }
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
    Ok(json!({ "sources": out, "has_more": full, "next_offset": full.then_some(at) }))
}

fn preview(store: &V2Store, env: &HostEnv, a: &PreviewArgs) -> Result<Value, M1Error> {
    let request = request(a.source, a.path.as_deref(), env)?;
    let all = a.external_id.is_none() && a.project_path.is_none() && a.idempotency_keys.is_empty();
    let wanted = selection(all, a.external_id.clone(), a.project_path.clone(), &a.idempotency_keys)?;
    let mut targets = Targets::new(store, env)?;
    let wish = wish(a.project_dir.as_deref(), a.project_id.as_ref(), a.keep_project, env, &targets)?;
    let limit = a.limit.unwrap_or(10).clamp(1, 20);
    let turns = a.sample_turns.unwrap_or(3).clamp(1, 10);
    let mut room = MAX_ANSWER - MAX_ENTRY;
    let (mut total, mut redacted, mut shown, mut failed) = (0_usize, 0, vec![], None);
    let mut full = false;
    let report = read(&request, env, &wanted, &mut |s| {
        total += 1;
        redacted += s.redacted_secrets;
        if total <= a.offset || shown.len() == limit || full || failed.is_some() {
            return;
        }
        let entry = store.import_state(&s).and_then(|state| Ok((state, targets.of(&s, &wish)?)));
        let (state, target) = match entry {
            Ok(entry) => entry,
            Err(e) => return failed = Some(e),
        };
        let from = a.turn_offset.min(s.turns.len());
        let until = from.saturating_add(turns).min(s.turns.len());
        let mut v = json!({
            "session": summary_of(&s),
            "project_path": s.project_path,
            "project_name": s.project_name,
            "project_dir": target.as_ref().ok().map(|t| t.shown()["project_path"].clone()),
            "target": target.as_ref().ok().map(Target::shown),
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
        match room.checked_sub(size_of(&v)) {
            Some(left) => {
                room = left;
                shown.push(v);
            }
            None => full = true,
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    if total == 0 && !all {
        return Err(M1Error::new(ErrorCode::NotFound, "no session of the source is what was asked for"));
    }
    let next = a.offset.checked_add(shown.len()).filter(|n| *n < total);
    Ok(json!({
        "source": a.source,
        "roots": report.roots,
        "total_sessions": total,
        "sessions": shown,
        "has_more": next.is_some(),
        "next_offset": next,
        "redacted_secrets": redacted,
        "field_mapping": report.field_mapping,
        "warnings": notes(report.warnings),
    }))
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
        requests.push((request(c.source, c.path.as_deref(), env)?, wanted, wish));
    }

    let mut out = Outcome::default();
    let mut skipped = vec![];
    let mut failed: Option<M1Error> = None;
    for (request, wanted, wish) in &requests {
        let mut batch: Vec<Placed> = vec![];
        let mut found = HashSet::new();
        let report = read(request, env, wanted, &mut |s| {
            if failed.is_some() {
                return;
            }
            found.insert(s.external_id.clone());
            found.insert(s.idempotency_key.clone());
            match targets.of(&s, wish) {
                Ok(Ok(to)) => {
                    let title = &s.title;
                    out.warnings.extend(to.note.iter().chain(&s.warnings).map(|w| format!("{title}: {w}")));
                    let git = match &to.owner {
                        Owner::New(dir) => Some(targets.snapshot(dir)),
                        Owner::Existing(_) => None,
                    };
                    batch.push(Placed { session: s, to, git });
                }
                Ok(Err(e)) => skipped.push(json!({
                    "source": s.source_app, "external_id": s.external_id, "idempotency_key": s.idempotency_key,
                    "title": s.title, "code": e.code, "reason": clip(&e.reason, 1_000),
                })),
                Err(e) => failed = Some(e),
            }
            if batch.len() == BATCH && failed.is_none() {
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
        "warnings": notes(out.warnings),
    }))
}

/// Tells every window, once for each project.
fn announce(events: &EventBus, out: &Outcome) {
    for id in &out.created_projects {
        events.emit("project.changed", json!({ "action": "added", "project_id": id }));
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
    use std::{fmt::Write as _, path::Path, process::Command};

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
            fs::canonicalize(self.tmp.path()).unwrap().join(name)
        }

        /// Writes a Claude Code session of `turns` questions and answers in `cwd`.
        fn talk(&self, id: &str, cwd: &Path, turns: std::ops::Range<usize>) {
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
                        "timestamp": 1_798_607_341_000_u64 + n as u64, "message": { "content": text, "model": "claude-opus-5-6" },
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
            let (mut out, mut after) = (vec![], None);
            loop {
                let page = self.store.imported_page(id, after).unwrap();
                let Some((last, _)) = page.last() else { return out };
                after = Some(*last);
                out.extend(page.into_iter().flat_map(|(_, m)| m));
            }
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
        let (mut after, mut seen) = (Value::Null, vec![]);
        loop {
            let page = w
                .call("v2.import.turns", json!({ "session_id": id, "after_ordinal": after, "limit": 3 }))
                .unwrap();
            seen.extend(page["turns"].as_array().unwrap().iter().map(|t| t["ordinal"].as_u64().unwrap()));
            after = json!(seen.last());
            if page["has_more"] == false {
                break;
            }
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
            RoleGuard::claim(&root, &binding, Some(DaemonRoleMode::EmbeddedHome)).unwrap().keep();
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
                all.push(Placed { session: s, to, git });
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
        assert_eq!(s.use_approval(&d.project_id, "g1", &d.harness, &d.model, "x").unwrap().state, "used");
    }

    #[test]
    fn a_long_history_is_condensed_once_until_it_grows() {
        use crate::handoff::imported_history;
        let w = world();
        let n = 2 * PAGE_TURNS as usize + 30;
        w.talk("s1", &w.path("app"), 0..n);
        let id = w.import_all()["sessions"][0]["session_id"].as_str().unwrap().to_owned();
        assert_eq!(w.store.imported_page(&id, None).unwrap().len(), PAGE_TURNS as usize);
        let first = imported_history(&w.store, &id).unwrap();
        assert_eq!((first.messages, first.latest.len()), (2 * n as u64, 8));
        assert_eq!(first.latest[7].text, format!("answer {}", n - 1));
        assert!(first.condensed.contains("question 0") && first.condensed.contains("not listed"));
        // What is kept is used: the turns themselves are not looked at again.
        let kept = |sql: &str| w.store.db().execute(sql, []).unwrap();
        kept("UPDATE v2_imported_turns SET blocks_json = 'unreadable' WHERE ordinal = 0");
        assert_eq!(imported_history(&w.store, &id).unwrap(), first);
        w.talk("s1", &w.path("app"), 0..n + 1);
        kept("UPDATE v2_imported_turns SET blocks_json = '[]' WHERE ordinal = 0");
        w.import_all();
        let second = imported_history(&w.store, &id).unwrap();
        assert_eq!((second.messages, second.latest[7].text.as_str()), (2 * n as u64, "answer 230"));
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
            assert!(size < MAX_LOCAL_FRAME - 256 * 1024, "{method}: {size}");
            v
        };
        let (mut offset, mut seen, mut pages) = (json!(0), HashSet::new(), 0);
        while !offset.is_null() {
            let v = call("v2.import.scan", json!({ "sources": [source], "offset": offset }));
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
        for (offset, turn_offset) in [(u64::MAX, 0), (0, u64::MAX)] {
            params["offset"] = json!(offset);
            params["turn_offset"] = json!(turn_offset);
            call("v2.import.preview", params.clone());
        }
        call("v2.import.scan", json!({ "sources": [source], "offset": u64::MAX }));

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
            json!({ "session_id": id, "after_ordinal": u64::MAX, "block_offset": u64::MAX }),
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
        for table in ["v2_projects", "v2_sessions", "v2_imported_turns"] {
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
}
