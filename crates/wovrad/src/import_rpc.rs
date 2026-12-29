//! `v2.import.*`: conversations of other tools, brought into the workbench of this binding.
//!
//! Scanning and previewing only read. An import finds a session it already brought in by its
//! `import_idempotency_key` and adds the turns that are new. What an imported session says is
//! part of every handoff, so any engine can go on with it (see `handoff.rs`).

use crate::{
    EventBus,
    handoff::HandoffTurn,
    v2_store::{
        GitWorkspaceSnapshot, ProjectSeed, V2Store, VALID_HARNESSES, claim_session_id,
        default_model_for_harness, dir_name, git_common_dir, has_column, insert_project,
        inspect_git_snapshot, new_session_id, now_wall_ms, project_in,
    },
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};
use wovra_import::{
    HostEnv, ImportedBlock, ImportedSession, ImportedTurn, Selection, SourceApp, SourceRequest, clip, read,
    scan, summary_of,
};
use wovra_m1::{ErrorCode, M1Error, util::sha256_hex};
use wovra_proxy::{SubscriptionMode, WorkspaceSensitivity};

/// Sessions written in one transaction. Each is there completely or not at all.
const BATCH: usize = 16;
/// Characters shown of a text in a preview.
const SAMPLE_CHARS: usize = 2_000;
const SAMPLE_BLOCKS: usize = 40;
/// Sessions one answer has room for.
const MAX_LISTED: usize = 4_000;
const MAX_NOTES: usize = 200;

/// Adds what imports need. Nothing that exists is changed, and everything may be there already,
/// so this does not count as a version of its own.
pub fn ensure_schema(tx: &Transaction<'_>) -> Result<(), M1Error> {
    if !has_column(tx, "v2_sessions", "import_idempotency_key")? {
        tx.execute_batch("ALTER TABLE v2_sessions ADD COLUMN import_idempotency_key TEXT")?;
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
         );",
    )?;
    Ok(())
}

// ------------------------------------------------------------------ Storage

/// Where an imported session is to go.
struct Destination {
    /// The directory of the project.
    dir: PathBuf,
    /// The worktree of that project the session worked in, if it was one.
    worktree: Option<PathBuf>,
    git: GitWorkspaceSnapshot,
}

struct Placed {
    session: ImportedSession,
    /// `None` for one that is here already.
    to: Option<Destination>,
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
    skipped_turns: u64,
    redacted_secrets: u64,
    sessions: Vec<ImportedInto>,
}

/// What a turn of the source is to those already imported.
enum Change {
    Known,
    Append { key: String },
    Extend { ordinal: i64 },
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

/// Compares the turns of a source with those stored. Stored ones are never dropped, also when
/// the user took another branch in the source since.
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
            let Some(old) = stored.get(&key) else { return Ok(Change::Append { key }) };
            if old.hash == t.content_hash {
                return Ok(Change::Known);
            }
            let before = blocks_at(conn, session_id, old.ordinal)?;
            // Without a name of its own a turn is known by its place only. Another message in
            // that place is another turn.
            if t.external_id.is_none() && before.first() != t.blocks.first() {
                let key = format!("{key}~{}", &t.content_hash[..16]);
                return Ok(if stored.contains_key(&key) { Change::Known } else { Change::Append { key } });
            }
            // A log that was cut short takes nothing back.
            let grew = t.blocks.len() >= before.len();
            Ok(if grew { Change::Extend { ordinal: old.ordinal } } else { Change::Known })
        })
        .collect()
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
        let appended = changes.iter().filter(|c| matches!(c, Change::Append { .. })).count();
        let extended = changes.iter().filter(|c| matches!(c, Change::Extend { .. })).count();
        Ok(json!({
            "status": if appended + extended > 0 { "has_updates" } else { "imported" },
            "session_id": session_id,
            "project_id": project_id,
            "stored_turns": stored.len(),
            "new_turns": appended,
            "extended_turns": extended,
        }))
    }

    /// Whether `dir` itself is a project already.
    fn is_project_dir(&self, dir: &Path) -> Result<bool, M1Error> {
        Ok(self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM v2_projects WHERE repo_path = ?1)",
            [dir.display().to_string()],
            |r| r.get(0),
        )?)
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
            out.skipped_turns += d.skipped;
            out.redacted_secrets += p.session.redacted_secrets;
            out.sessions.push(d.into);
        }
        Ok(())
    }

    /// What was said in a session before it was imported, as question and answer.
    pub fn imported_messages(&self, session_id: &str) -> Result<Vec<HandoffTurn>, M1Error> {
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT ordinal, blocks_json FROM v2_imported_turns WHERE session_id = ?1 ORDER BY ordinal",
        )?;
        let rows = stmt.query_map([session_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = vec![];
        for row in rows {
            let (ordinal, raw) = row?;
            let blocks: Vec<ImportedBlock> = serde_json::from_str(&raw)?;
            for (author, text) in [("user", question(&blocks)), ("assistant", answer(&blocks))] {
                if !text.is_empty() {
                    out.push(HandoffTurn { author: author.into(), ord: ordinal.max(0) as u64, text });
                }
            }
        }
        Ok(out)
    }

    /// Imported turns from `after` on, as many as fit an answer, and whether there are more.
    fn imported_turns(
        &self,
        session_id: &str,
        after: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<Value>, bool), M1Error> {
        const MAX_BYTES: usize = 2 * 1024 * 1024;
        let conn = self.db();
        let mut stmt = conn.prepare(
            "SELECT ordinal, model, created_at_ms, blocks_json FROM v2_imported_turns
             WHERE session_id = ?1 AND ordinal > ?2 ORDER BY ordinal LIMIT ?3",
        )?;
        let after = after.map_or(-1, |a| i64::try_from(a).unwrap_or(i64::MAX));
        let mut rows = stmt.query(params![session_id, after, limit as i64 + 1])?;
        let (mut out, mut size) = (vec![], 0);
        while let Some(r) = rows.next()? {
            let raw: String = r.get(3)?;
            size += raw.len();
            if out.len() == limit || (size > MAX_BYTES && !out.is_empty()) {
                return Ok((out, true));
            }
            let blocks: Vec<ImportedBlock> = serde_json::from_str(&raw)?;
            // A turn too long for any answer is shown shortened.
            let (blocks, left_out) = if raw.len() > MAX_BYTES { sample(&blocks) } else { (json!(blocks), 0) };
            out.push(json!({
                "ordinal": r.get::<_, i64>(0)?,
                "model": r.get::<_, Option<String>>(1)?,
                "created_at_ms": r.get::<_, Option<i64>>(2)?,
                "blocks": blocks,
                "omitted_blocks": left_out,
            }));
        }
        Ok((out, false))
    }
}

struct Done {
    into: ImportedInto,
    new_project: bool,
    extended: u64,
    skipped: u64,
}

fn import_one(tx: &Transaction<'_>, p: &Placed, now: i64) -> Result<Done, M1Error> {
    let s = &p.session;
    let existing = find_imported(tx, &s.idempotency_key)?;
    let is_new = existing.is_none();
    let (session_id, project_id, new_project) = match existing {
        // It stays where it is, whatever the source says about its directory now.
        Some((session, project)) => (session, project, false),
        None => create(tx, p, now)?,
    };
    let stored = stored_turns(tx, &session_id)?;
    let mut next = stored.values().map(|s| s.ordinal + 1).max().unwrap_or(0);
    let (mut appended, mut extended, mut skipped) = (0, 0, 0);
    for (t, change) in s.turns.iter().zip(compare(tx, &session_id, &stored, &s.turns)?) {
        let blocks = serde_json::to_string(&t.blocks)?;
        let at = t.created_at_ms.map(|v| v as i64);
        match change {
            Change::Known => skipped += 1,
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
                    "UPDATE v2_imported_turns SET content_hash = ?3, model = ?4, blocks_json = ?5,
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
    })
}

/// Creates a session, and its project if there is none in that directory. Returns the IDs of
/// both and whether the project is new.
fn create(tx: &Transaction<'_>, p: &Placed, now: i64) -> Result<(String, String, bool), M1Error> {
    let s = &p.session;
    let to = p.to.as_ref().ok_or_else(|| {
        let why =
            "ERR_IMPORT_DELETED: a session was deleted while it was imported again; import it once more";
        M1Error::new(ErrorCode::VersionConflict, why)
    })?;
    let repo_path = to.dir.display().to_string();
    let harness =
        if VALID_HARNESSES.contains(&s.origin_harness.as_str()) { s.origin_harness.as_str() } else { "acp" };
    let model = s.origin_model.clone().or_else(|| default_model_for_harness(harness));
    let session_id = new_session_id();
    let existing: Option<String> = tx
        .query_row("SELECT project_id FROM v2_projects WHERE repo_path = ?1", [&repo_path], |r| r.get(0))
        .optional()?;
    let is_new = existing.is_none();
    let project_id = match existing {
        Some(id) => {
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
        None => {
            let id = format!("proj-{}", &sha256_hex(repo_path.as_bytes())[..12]);
            let seed = ProjectSeed {
                project_id: id.clone(),
                name: dir_name(&to.dir, "Project"),
                repo_path,
                sensitivity: WorkspaceSensitivity::Standard,
                subscription_mode: SubscriptionMode::SmoothAttended,
                harness: harness.into(),
                model: model.clone(),
                effort: Some("high".into()),
            };
            // The imported session is the first conversation of the new project.
            insert_project(tx, &seed, &to.git, &session_id, &s.title)?;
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewArgs {
    source: SourceApp,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    external_id: Option<String>,
    #[serde(default)]
    project_path: Option<String>,
    /// Sessions in one answer, and how many to pass over.
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: usize,
    /// Turns shown of each session.
    #[serde(default)]
    sample_turns: Option<usize>,
}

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
    /// Everything the source has.
    #[serde(default)]
    all: bool,
    /// Where the new sessions go instead of the directory they name.
    #[serde(default)]
    project_dir: Option<String>,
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
    #[serde(default)]
    after_ordinal: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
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

/// The beginning of some blocks, and how many are left out.
fn sample(blocks: &[ImportedBlock]) -> (Value, usize) {
    let short = |s: &String| clip(s, SAMPLE_CHARS);
    let shown: Vec<ImportedBlock> = blocks
        .iter()
        .take(SAMPLE_BLOCKS)
        .map(|b| match b {
            ImportedBlock::User { text } => ImportedBlock::User { text: short(text) },
            ImportedBlock::Assistant { text } => ImportedBlock::Assistant { text: short(text) },
            ImportedBlock::Thinking { text } => ImportedBlock::Thinking { text: short(text) },
            other => other.clone(),
        })
        .collect();
    (json!(shown), blocks.len() - blocks.len().min(SAMPLE_BLOCKS))
}

/// Answers the `v2.import.*` calls.
pub fn call(
    store: &V2Store,
    events: &EventBus,
    env: &HostEnv,
    method: &str,
    params: &str,
) -> Result<Value, M1Error> {
    match method {
        "v2.import.scan" => scan_sources(store, env, crate::v2_rpc::parse_args(params)?),
        "v2.import.preview" => preview(store, env, &crate::v2_rpc::parse_args(params)?),
        "v2.import.execute" => execute(store, events, env, &crate::v2_rpc::parse_args(params)?),
        // The history of a session that was imported.
        "v2.import.turns" => {
            let a: TurnsArgs = crate::v2_rpc::parse_args(params)?;
            store.get_session(&a.session_id)?;
            let limit = a.limit.unwrap_or(50).clamp(1, 200);
            let (turns, has_more) = store.imported_turns(&a.session_id, a.after_ordinal, limit)?;
            Ok(json!({ "session_id": a.session_id, "turns": turns, "has_more": has_more }))
        }
        other => Err(M1Error::new(ErrorCode::NotFound, format!("unknown v2 method {other:?}"))),
    }
}

fn scan_sources(store: &V2Store, env: &HostEnv, mut a: ScanArgs) -> Result<Value, M1Error> {
    if a.sources.is_empty() {
        a.sources = SourceApp::ALL.map(|source| SourceArgs { source, path: None }).into();
    }
    let requests: Vec<_> =
        a.sources.iter().map(|s| request(s.source, s.path.as_deref(), env)).collect::<Result<_, _>>()?;
    let mut room = MAX_LISTED;
    let mut out = vec![];
    for r in &requests {
        let mut states = HashMap::new();
        let mut failed = None;
        let mut summary = scan(r, env, &mut |s| match store.import_state(s) {
            Ok(state) => _ = states.insert(s.idempotency_key.clone(), state),
            Err(e) => failed = Some(e),
        });
        if let Some(e) = failed {
            return Err(e);
        }
        // The latest are listed if there is no room for all; the numbers count all of them.
        let mut left_out = 0;
        for p in &mut summary.projects {
            left_out += p.sessions.len().saturating_sub(room);
            p.sessions.truncate(room);
            room -= p.sessions.len();
        }
        if left_out > 0 {
            summary.warnings.push(format!("{left_out} older sessions are not listed"));
        }
        let mut v = serde_json::to_value(&summary)?;
        for s in v["projects"].as_array_mut().into_iter().flatten().flat_map(|p| p["sessions"].as_array_mut())
        {
            for s in s {
                let state = s["idempotency_key"].as_str().and_then(|k| states.remove(k));
                s["import_state"] = state.unwrap_or_default();
            }
        }
        v["path"] = json!(r.path.as_ref().map(|p| p.display().to_string()));
        out.push(v);
    }
    Ok(json!({ "sources": out }))
}

fn preview(store: &V2Store, env: &HostEnv, a: &PreviewArgs) -> Result<Value, M1Error> {
    let request = request(a.source, a.path.as_deref(), env)?;
    let wanted = Selection {
        all: a.external_id.is_none() && a.project_path.is_none(),
        external_ids: a.external_id.iter().cloned().collect(),
        project_paths: a.project_path.iter().filter(|_| a.external_id.is_none()).cloned().collect(),
    };
    let limit = a.limit.unwrap_or(10).clamp(1, 20);
    let turns = a.sample_turns.unwrap_or(3).clamp(1, 10);
    let (mut total, mut redacted, mut shown, mut failed) = (0, 0, vec![], None);
    let report = read(&request, env, &wanted, &mut |s| {
        total += 1;
        redacted += s.redacted_secrets;
        if total <= a.offset || shown.len() == limit {
            return;
        }
        let state = match store.import_state(&s) {
            Ok(state) => state,
            Err(e) => return failed = Some(e),
        };
        let samples: Vec<Value> = s
            .turns
            .iter()
            .take(turns)
            .map(|t| {
                let (blocks, left_out) = sample(&t.blocks);
                json!({
                    "ordinal": t.ordinal,
                    "created_at_ms": t.created_at_ms,
                    "model": t.model,
                    "blocks": blocks,
                    "omitted_blocks": left_out,
                })
            })
            .collect();
        shown.push(json!({
            "session": summary_of(&s),
            "project_path": s.project_path,
            "project_name": s.project_name,
            "project_dir": resolve(None, s.project_path.as_deref(), env).map(|(dir, _)| dir).ok(),
            "import_state": state,
            "sample_turns": samples,
        }));
    });
    if let Some(e) = failed {
        return Err(e);
    }
    if total == 0 && a.external_id.is_some() {
        return Err(M1Error::new(ErrorCode::NotFound, "this session is not in the source"));
    }
    Ok(json!({
        "source": a.source,
        "roots": report.roots,
        "total_sessions": total,
        "sessions": shown,
        "has_more": total > a.offset + limit,
        "redacted_secrets": redacted,
        "field_mapping": report.field_mapping,
        "warnings": report.warnings,
    }))
}

/// The directory a session is imported to and, if that is not where it says it worked, a note.
fn resolve(
    chosen: Option<&Path>,
    named: Option<&str>,
    env: &HostEnv,
) -> Result<(PathBuf, Option<String>), String> {
    if let Some(dir) = chosen {
        return Ok((dir.to_owned(), None));
    }
    let named = named.ok_or("the source does not say where it worked; choose a project directory for it")?;
    let path = Path::new(named);
    if !path.is_absolute() {
        return Err(format!("{named:?} is no directory on this computer; choose a project directory for it"));
    }
    if path.is_dir() {
        return Ok((fs::canonicalize(path).map_err(|e| e.to_string())?, None));
    }
    // A worktree that is gone, or a directory below: the repository around it may still exist.
    let repository = path.ancestors().skip(1).find(|a| a.join(".git").exists());
    // Some keep all of their home directory in one. That is no project.
    let repository = repository.filter(|r| env.home.as_deref() != Some(*r));
    match repository.and_then(|r| fs::canonicalize(r).ok()) {
        Some(r) => {
            let note = format!("{named} does not exist any more; imported to {}", r.display());
            Ok((r, Some(note)))
        }
        None => Err(format!("{named} does not exist on this computer; choose a project directory for it")),
    }
}

/// What is written for sessions that worked in `dir`. A worktree belongs to its repository,
/// unless it is a project itself.
fn destination(store: &V2Store, dir: &Path) -> Result<(PathBuf, Option<PathBuf>), M1Error> {
    if dir.join(".git").is_file()
        && !store.is_project_dir(dir)?
        && let Some(main) =
            git_common_dir(dir).filter(|c| c.ends_with(".git")).and_then(|c| c.parent().map(Path::to_owned))
        && main.is_dir()
    {
        return Ok((main, Some(dir.to_owned())));
    }
    Ok((dir.to_owned(), None))
}

fn execute(store: &V2Store, events: &EventBus, env: &HostEnv, a: &ExecuteArgs) -> Result<Value, M1Error> {
    if a.selections.is_empty() {
        return Err(invalid("nothing is selected"));
    }
    // Everything the user said is checked before anything is written.
    let mut requests = vec![];
    for c in &a.selections {
        if !c.all && c.external_ids.is_empty() && c.project_paths.is_empty() {
            return Err(invalid("a selection needs external_ids, project_paths or all"));
        }
        let dir = c.project_dir.as_deref().map(|d| user_path(d, env)).transpose()?;
        if let Some(d) = dir.as_ref().filter(|d| !d.is_dir()) {
            return Err(invalid(format!("{} is not a directory", d.display())));
        }
        let wanted = Selection {
            all: c.all,
            external_ids: c.external_ids.iter().cloned().collect(),
            project_paths: c.project_paths.iter().cloned().collect(),
        };
        let dir = dir.map(fs::canonicalize).transpose()?;
        requests.push((request(c.source, c.path.as_deref(), env)?, wanted, dir));
    }

    let mut out = Outcome::default();
    let (mut warnings, mut skipped) = (BTreeSet::new(), vec![]);
    let mut git: HashMap<PathBuf, GitWorkspaceSnapshot> = HashMap::new();
    let mut failed: Option<M1Error> = None;
    for (request, wanted, dir) in &requests {
        let mut batch: Vec<Placed> = vec![];
        let mut found = HashSet::new();
        let report = read(request, env, wanted, &mut |s| {
            if failed.is_some() {
                return;
            }
            found.insert(s.external_id.clone());
            // Where it goes, or why it goes nowhere.
            let mut place = || -> Result<Result<Option<Destination>, String>, M1Error> {
                // A session that is here already needs no directory any more.
                if find_imported(&store.db(), &s.idempotency_key)?.is_some() {
                    return Ok(Ok(None));
                }
                let (dir, note) = match resolve(dir.as_deref(), s.project_path.as_deref(), env) {
                    Ok(found) => found,
                    Err(why) => return Ok(Err(why)),
                };
                warnings.extend(note);
                let (dir, worktree) = destination(store, &dir)?;
                // Git is asked before the database is locked, and once for each directory.
                let git = git.entry(dir.clone()).or_insert_with(|| inspect_git_snapshot(&dir)).clone();
                Ok(Ok(Some(Destination { dir, worktree, git })))
            };
            match place() {
                Ok(Ok(to)) => {
                    warnings.extend(s.warnings.iter().map(|w| format!("{}: {w}", s.title)));
                    batch.push(Placed { session: s, to });
                }
                Ok(Err(why)) => skipped.push(json!({
                    "source": s.source_app, "external_id": s.external_id, "title": s.title, "reason": why,
                })),
                Err(e) => failed = Some(e),
            }
            if batch.len() == BATCH && failed.is_none() {
                failed = store.import_batch(&std::mem::take(&mut batch), &mut out).err();
            }
        });
        if failed.is_none() {
            failed = store.import_batch(&batch, &mut out).err();
        }
        warnings.extend(report.warnings);
        for id in wanted.external_ids.iter().filter(|id| !found.contains(*id)) {
            let why = "it is not in the source any more";
            skipped.push(
                json!({ "source": request.app, "external_id": clip(id, 200), "title": null, "reason": why }),
            );
        }
        if failed.is_some() {
            break;
        }
    }
    // Also after a failure: what was written before it is there.
    announce(events, &out);
    if let Some(e) = failed {
        return Err(e);
    }
    let more = warnings.len().saturating_sub(MAX_NOTES);
    let mut warnings: Vec<String> = warnings.into_iter().take(MAX_NOTES).collect();
    if more > 0 {
        warnings.push(format!("{more} more warnings are not listed"));
    }
    Ok(json!({
        "created_projects": out.created_projects.len(),
        "reused_projects": out.reused_projects.len(),
        "created_sessions": out.created_sessions,
        "updated_sessions": out.updated_sessions,
        "appended_turns": out.appended_turns,
        "extended_turns": out.extended_turns,
        "skipped_turns": out.skipped_turns,
        "redacted_secrets": out.redacted_secrets,
        "sessions": out.sessions,
        "skipped_sessions": skipped,
        "warnings": warnings,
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
    for (project, sessions) in by_project {
        events.emit(
            "session.changed",
            json!({ "action": "imported", "project_id": project, "session_id": sessions[0], "session_ids": sessions }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::role::{DaemonRoleMode, RoleBinding, RoleGuard};
    use std::{fmt::Write as _, process::Command};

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
            call(&self.store, &self.events, &HostEnv::default(), method, &params.to_string())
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
        let said = w.store.imported_messages(id).unwrap();
        assert_eq!(said.len(), 10);
        assert_eq!((said[0].text.as_str(), said[9].text.as_str()), ("question 0", "answer 4"));
        // Shorter than before: a log that was cut takes nothing back.
        w.talk("s1", &app, 0..1);
        assert_eq!(counts(&w.import_all())[4..], [0, 2]);
        assert_eq!(w.store.imported_messages(id).unwrap().len(), 10);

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
        let texts: Vec<_> = w.store.imported_messages(id).unwrap().into_iter().map(|m| m.text).collect();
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
            let out = call(store, &w.events, &HostEnv::default(), "v2.import.execute", &all).unwrap();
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
}
