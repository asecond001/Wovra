//! The session database that all accounts and workspaces of a state directory shared in the first
//! builds.
//!
//! Nothing in it says whose it is, and role records do not either: they and the databases of their
//! own came with the same version. So a daemon never uses it. Only `--adopt-shared-sessions` copies
//! it to a binding, because the user says so. Role records that may be from then do speak against
//! that if they are all of others. Later launches change them, so they are noted when the shared
//! database is first found.
//!
//! The conversations are added to the database the binding has, in one transaction. No file is
//! replaced or renamed: whatever another program writes there comes before that and is respected, or
//! comes after it, and an interruption leaves nothing to repair.

use crate::{
    role::{RoleBinding, early_bindings, recorded_bindings, try_lock_briefly, write_json},
    v2_store::{DEFAULT_ALIASES, FILE_NAME, V2Store},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use wovra_m1::{
    ErrorCode, M1Error,
    util::{canonical_path, ensure_private_dir, is_respelled},
};

fn refuse(message: String) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_SHARED_SESSIONS: {message}"))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Reads a record of version 1. Any other proves nothing and is not guessed.
fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, M1Error> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let unreadable =
        |why: String| refuse(format!("{} is unreadable: {why}; move it away to go on", path.display()));
    let value: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| unreadable(e.to_string()))?;
    if value["schema_version"] != 1 {
        return Err(unreadable(format!("unknown version {}", value["schema_version"])));
    }
    serde_json::from_value(value).map(Some).map_err(|e| unreadable(e.to_string()))
}

// ---------------------------------------------------------------- Whose it may be

/// Who may have used the shared database, as far as could be told when it was first found.
/// Bindings are named like their role records.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum Early {
    Listed(Listed),
    Decided(Decided),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listed {
    schema_version: u32,
    /// Everybody whose role may be from then. If empty, there certainly was none.
    bindings: Vec<String>,
}

/// Written by a build that was never released.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decided {
    schema_version: u32,
    /// `None` also if there were several, or too little was known.
    owner: Option<String>,
}

fn early_path(root: &Path) -> PathBuf {
    root.join("roles").join("shared-database.json")
}

/// Who has taken the shared database over, or was about to.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Taken {
    schema_version: u32,
    binding: String,
}

fn taken_path(root: &Path) -> PathBuf {
    root.join("roles").join("shared-database-taken.json")
}

/// Held by whoever notes who was here before, or takes the shared database over.
fn lock(root: &Path) -> Result<File, M1Error> {
    ensure_private_dir(&root.join("roles"))?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("roles").join("shared-database.lock"))?;
    match try_lock_briefly(&lock) {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => {
            Err(M1Error::new(ErrorCode::StateLocked, "the shared session database is being taken over"))
        }
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Notes who was here before, unless that is done. The lock is held.
fn note_early(root: &Path) -> Result<(), M1Error> {
    let path = early_path(root);
    if !path.try_exists()? {
        write_json(&path, &Listed { schema_version: 1, bindings: early_bindings(root)? })?;
    }
    Ok(())
}

/// Refuses a binding if the shared database rather belongs to another one. The lock is held.
fn check_owner(root: &Path, binding: &RoleBinding<'_>) -> Result<(), M1Error> {
    let me = binding.file_stem();
    if let Some(taken) = read_json::<Taken>(&taken_path(root))?
        && taken.binding != me
    {
        return Err(refuse(format!(
            "another account or workspace has taken the shared sessions over, see {}",
            taken_path(root).display()
        )));
    }
    note_early(root)?;
    let others = match read_json::<Early>(&early_path(root))? {
        Some(Early::Listed(l)) if l.bindings.contains(&me) => vec![],
        Some(Early::Listed(l)) => l.bindings,
        Some(Early::Decided(Decided { owner: Some(owner), .. })) => vec![owner],
        // Not knowing it is not the same as nobody. Launches since then may have changed the
        // records, so each of another binding counts.
        Some(Early::Decided(_)) | None => recorded_bindings(root)?,
    };
    let others: Vec<_> = others.into_iter().filter(|b| *b != me).map(|b| format!("{b}.role.json")).collect();
    if others.is_empty() {
        return Ok(());
    }
    Err(refuse(format!(
        "{} may belong to another account or workspace, which was used here before: {}. If it certainly does not, move these files and {} away and try again",
        root.join(FILE_NAME).display(),
        others.join(", "),
        early_path(root).display(),
    )))
}

// ---------------------------------------------------------------- At every launch

/// Prepares the directory of a binding for its database and returns it. The shared database is not
/// even opened.
pub(crate) fn prepare(root: &Path, binding: &RoleBinding<'_>) -> Result<PathBuf, M1Error> {
    let shared = root.join(FILE_NAME);
    // Before this launch leaves a role that would look like one from then.
    if shared.is_file() && !early_path(root).try_exists()? {
        let _lock = lock(root)?;
        note_early(root)?;
    }
    let target = binding.workbench_dir(root).join(FILE_NAME);
    check_leftovers(&shared, &target)?;
    ensure_private_dir(&root.join("workbench"))?;
    let dir = ensure_private_dir(&binding.workbench_dir(root))?;
    if shared.is_file() && !taken_path(root).try_exists()? {
        eprintln!(
            "wovrad: {} was shared by all accounts and workspaces, and nothing proves whose it is. It is left untouched and not used. If it belongs to workspace {:?} of account {:?}, stop wovrad and run it once with the same options and --adopt-shared-sessions",
            shared.display(),
            binding.workspace,
            binding.account,
        );
    }
    Ok(dir)
}

/// Unreleased builds replaced the database of a binding by a copy of the shared one, and left one of
/// two files if they were interrupted. Neither proves what the database is now, nor whether another
/// program has it open. So it is not used, and nothing is moved or removed. To be called before
/// anything is opened.
fn check_leftovers(shared: &Path, target: &Path) -> Result<(), M1Error> {
    let plan = target.with_file_name("adopting.json");
    if plan.try_exists()? {
        return Err(refuse(format!(
            "an unreleased version was interrupted while it replaced {}. Nothing was changed now. Make sure that the right database has this name: files with .before- in their names are what it was, those with .copy- are copies of the shared one. Then remove {}",
            target.display(),
            plan.display()
        )));
    }
    let mark = with_suffix(target, ".adopting");
    if mark.try_exists()? {
        return Err(refuse(format!(
            "an unreleased version was interrupted while it copied {} to {}. Nothing was changed now. Stop every program that uses them. If the first one is still there, the copy never became final: move it away together with the files of the same name that end in -wal, -shm or -journal. If the first one was renamed to end in .migrated, the copy is the right database and stays. Then remove {}",
            shared.display(),
            target.display(),
            mark.display()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------- Taking it over

/// What `--adopt-shared-sessions` did.
#[derive(Debug, Serialize)]
pub struct AdoptedSessions {
    pub projects: i64,
    pub sessions: i64,
    /// The database they are in now.
    pub database: PathBuf,
    /// The shared database, which stays where it was and is not used any more.
    pub original: PathBuf,
    /// Aliases that mean something else in the shared database. The workspace keeps its own.
    pub aliases_kept: Vec<String>,
}

/// The tables that make up the projects and conversations, each after those it refers to.
const TABLES: [&str; 12] = [
    "v2_projects",
    "v2_sessions",
    "v2_session_switches",
    "v2_session_turns",
    "v2_attachments",
    "v2_approvals",
    "v2_session_history",
    "v2_handoff_packets",
    "v2_imported_turns",
    "v2_imported_blocks",
    "v2_imported_history",
    "v2_team_worktrees",
];

/// A database nobody else has open, until this is dropped.
struct Alone(Connection);

impl Alone {
    /// Leaves everything it holds in one file. Fails if any other program has it open.
    fn open(path: &Path) -> Result<Self, M1Error> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let alone = || -> rusqlite::Result<bool> {
            conn.query_row("PRAGMA locking_mode = EXCLUSIVE", [], |_| Ok(()))?;
            // Leaving WAL mode is only possible for the last connection.
            let mode: String = conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
            // In this locking mode, the lock outlives the transaction.
            conn.execute_batch("BEGIN EXCLUSIVE; COMMIT;")?;
            Ok(mode == "delete")
        };
        match alone() {
            Ok(true) => Ok(Self(conn)),
            Err(e) if !matches!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy)) => {
                Err(e.into())
            }
            _ => Err(M1Error::new(
                ErrorCode::StateLocked,
                format!("{} is in use by another program; nothing was changed", path.display()),
            )),
        }
    }
}

/// Makes a checked copy of the shared database in `dir`, in the form this version writes.
fn copy(source: &Alone, dir: &Path) -> Result<tempfile::TempDir, M1Error> {
    let tmp = tempfile::Builder::new().prefix("adopting-").tempdir_in(dir)?;
    source.0.execute("VACUUM INTO ?1", [tmp.path().join(FILE_NAME).display().to_string()])?;
    let store = V2Store::open(tmp.path(), None)?;
    let check: String = store.db().query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(M1Error::new(ErrorCode::Io, format!("the shared database is damaged: {check}")));
    }
    for table in &TABLES[..2] {
        if count(&source.0, "main", table)? != count(&store.db(), "main", table)? {
            return Err(M1Error::new(ErrorCode::Io, format!("{table} could not be copied completely")));
        }
    }
    Ok(tmp)
}

fn count(conn: &Connection, schema: &str, table: &str) -> Result<i64, M1Error> {
    Ok(conn.query_row(&format!("SELECT COUNT(*) FROM {schema}.{table}"), [], |r| r.get(0))?)
}

/// Written with the conversations. They may look like those of a new database, and are not to be
/// replaced a second time.
const DONE_TABLE: &str = "v2_shared_sessions_added";

/// Adds everything in the attached `copy` to a database that has no conversations of its own yet.
/// What else a binding has set up stays: its accounts, its devices, its aliases.
fn import(tx: &Transaction<'_>, dir: &Path, workspace: &Path) -> Result<(), M1Error> {
    let sql = "SELECT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name = ?1)";
    if tx.query_row(sql, [DONE_TABLE], |r| r.get(0))? {
        return Err(refuse("this workspace has the shared sessions already".into()));
    }
    let deleted: Option<String> = tx
        .query_row(
            "SELECT session_id FROM copy.v2_sessions
             WHERE session_id IN (SELECT session_id FROM main.v2_used_session_ids)
               AND session_id NOT IN (SELECT session_id FROM main.v2_sessions) LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = deleted {
        return Err(refuse(format!(
            "session {id:?} was deleted in this workspace, and the shared database has one of that name; it would continue what was deleted"
        )));
    }
    if !V2Store::is_untouched(tx, workspace)? {
        return Err(refuse(format!(
            "this workspace already has projects or conversations of its own, which are not replaced; to use the shared ones instead, move {} away first",
            dir.display()
        )));
    }
    tx.execute_batch(&format!(
        "PRAGMA defer_foreign_keys = ON;
         DELETE FROM main.v2_projects;
         CREATE TABLE main.{DONE_TABLE} (id INTEGER PRIMARY KEY);"
    ))?;
    for table in TABLES {
        // By name: a table that was brought up to date has its columns in another order.
        let columns: String = tx.query_row(
            "SELECT group_concat(name, ', ') FROM pragma_table_info(?1, 'main')",
            [table],
            |r| r.get(0),
        )?;
        tx.execute(&format!("INSERT INTO main.{table} ({columns}) SELECT {columns} FROM copy.{table}"), [])?;
        if count(tx, "main", table)? != count(tx, "copy", table)? {
            return Err(M1Error::new(ErrorCode::Io, format!("{table} could not be added completely")));
        }
    }
    tx.execute(
        "INSERT OR IGNORE INTO main.v2_used_session_ids SELECT session_id FROM copy.v2_used_session_ids",
        [],
    )?;
    Ok(())
}

#[derive(PartialEq)]
struct Alias {
    name: String,
    harness: String,
    model: String,
    effort: Option<String>,
    description: String,
}

impl Alias {
    fn all(tx: &Transaction<'_>, schema: &str) -> Result<Vec<Self>, M1Error> {
        let sql = "SELECT alias, harness, model_id, effort, description FROM";
        let mut q = tx.prepare(&format!("{sql} {schema}.v2_model_aliases ORDER BY alias"))?;
        let rows = q.query_map([], |r| {
            Ok(Self {
                name: r.get(0)?,
                harness: r.get(1)?,
                model: r.get(2)?,
                effort: r.get(3)?,
                description: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Whether every database has it like this. The mark `builtin` stays when one is changed.
    fn is_default(&self) -> bool {
        DEFAULT_ALIASES.iter().any(|(name, harness, model, effort, description)| {
            (*name, *harness, *model, *effort, *description)
                == (&*self.name, &*self.harness, &*self.model, self.effort.as_deref(), &*self.description)
        })
    }
}

/// Adds the aliases somebody made or changed in the attached `copy`. Those of the binding win, and
/// are returned if they mean something else.
fn import_aliases(tx: &Transaction<'_>) -> Result<Vec<String>, M1Error> {
    let (own, mut kept) = (Alias::all(tx, "main")?, vec![]);
    for alias in Alias::all(tx, "copy")?.into_iter().filter(|a| !a.is_default()) {
        if own.iter().any(|o| o.name == alias.name && *o != alias && !o.is_default()) {
            kept.push(alias.name);
            continue;
        }
        tx.execute(
            "INSERT OR REPLACE INTO main.v2_model_aliases
               (alias, harness, model_id, effort, description, builtin, updated_at_ms)
             SELECT alias, harness, model_id, effort, description, builtin, updated_at_ms
             FROM copy.v2_model_aliases WHERE alias = ?1",
            params![alias.name],
        )?;
    }
    Ok(kept)
}

/// Takes over the shared database because the user says that it is this binding's. Its daemon must
/// not run, which is so while the caller holds its role.
pub(crate) fn adopt(
    root: &Path,
    binding: &RoleBinding<'_>,
    workspace_dir: Option<&Path>,
) -> Result<AdoptedSessions, M1Error> {
    adopt_stepwise(root, binding, workspace_dir, &mut |_| Ok(()))
}

/// Where a takeover is. For tests, which interfere there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Copied,
    Opened,
    Imported,
    Done,
}

fn adopt_stepwise(
    root: &Path,
    binding: &RoleBinding<'_>,
    workspace_dir: Option<&Path>,
    step: &mut dyn FnMut(Step) -> Result<(), M1Error>,
) -> Result<AdoptedSessions, M1Error> {
    let shared = root.join(FILE_NAME);
    let _lock = lock(root)?;
    if !shared.is_file() {
        return Err(refuse(format!("there is no {} to take over", shared.display())));
    }
    check_owner(root, binding)?;
    // Not created before it is certain that something is written there: a workspace that has it
    // counts as used.
    let dir = binding.workbench_dir(root);
    check_leftovers(&shared, &dir.join(FILE_NAME))?;

    // Until the end nobody else can write there, so nothing is left out.
    let source = Alone::open(&shared)?;
    let project = source
        .0
        .query_row("SELECT repo_path FROM v2_projects WHERE project_id = 'proj-default'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    let here = workspace_dir.map(|d| canonical_path(d).unwrap_or_else(|_| d.to_path_buf()));
    let here = match project {
        // Earlier versions spelled it in another way on Windows.
        Some(p) => match here.filter(|h| is_respelled(Path::new(&p), h)) {
            Some(here) => here,
            None => {
                return Err(refuse(format!("the sessions belong to {p}; name it with --workspace-dir")));
            }
        },
        None => return Err(refuse(format!("{} holds no project", shared.display()))),
    };
    let copy = copy(&source, &ensure_private_dir(&root.join("workbench"))?)?;
    step(Step::Copied)?;

    // The database the binding has, or a new one, as at any launch.
    let store = V2Store::open(&ensure_private_dir(&dir)?, None)?;
    let mut conn = store.db();
    conn.execute("ATTACH ?1 AS copy", [copy.path().join(FILE_NAME).display().to_string()])?;
    step(Step::Opened)?;
    // All checks are made in the transaction that writes. It is dropped if anything fails.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    import(&tx, &dir, &here)?;
    let aliases_kept = import_aliases(&tx)?;
    let (projects, sessions) = (count(&tx, "main", TABLES[0])?, count(&tx, "main", TABLES[1])?);
    step(Step::Imported)?;
    // Before the end, so that nobody else gets them as well if this is interrupted. It can be
    // repeated by this binding.
    let known = taken_path(root).try_exists()?;
    write_json(&taken_path(root), &Taken { schema_version: 1, binding: binding.file_stem() })?;
    if let Err(e) = tx.commit() {
        if !known {
            let _ = fs::remove_file(taken_path(root));
        }
        return Err(e.into());
    }
    step(Step::Done)?;
    conn.execute_batch("DETACH copy")?;
    drop(source);
    Ok(AdoptedSessions { projects, sessions, database: dir.join(FILE_NAME), original: shared, aliases_kept })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    struct Fixture {
        tmp: tempfile::TempDir,
        root: PathBuf,
        project: PathBuf,
    }

    impl Fixture {
        /// The shared database has the conversations `main`, "of alice", and `second`.
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let base = canonical_path(tmp.path()).unwrap();
            let (root, project) = (ensure_private_dir(&base.join("state")).unwrap(), base.join("p"));
            fs::create_dir(&project).unwrap();
            drop(V2Store::open(&root, Some(&project)).unwrap());
            let conn = Connection::open(root.join(FILE_NAME)).unwrap();
            conn.execute_batch(&format!("UPDATE v2_sessions SET title = 'of alice'; {}", insert("second")))
                .unwrap();
            Self { tmp, root, project }
        }

        fn binding<'a>(&'a self, account: &'a str) -> RoleBinding<'a> {
            RoleBinding { account, workspace: "w", replica_path: self.tmp.path(), remote_identity: None }
        }

        fn dir(&self, account: &str) -> PathBuf {
            self.binding(account).workbench_dir(&self.root)
        }

        fn record(&self, account: &str, record: &str) {
            ensure_private_dir(&self.root.join("roles")).unwrap();
            fs::write(self.binding(account).role_record(&self.root), record).unwrap();
        }

        fn launch(&self, account: &str) -> V2Store {
            V2Store::open_bound(&self.root, &self.binding(account), Some(&self.project)).unwrap()
        }

        fn adopt(&self, account: &str) -> Result<AdoptedSessions, M1Error> {
            adopt(&self.root, &self.binding(account), Some(&self.project))
        }

        fn shared(&self) -> Connection {
            Connection::open(self.root.join(FILE_NAME)).unwrap()
        }
    }

    fn insert(id: &str) -> String {
        format!(
            "INSERT INTO v2_sessions (session_id, project_id, title, created_at_ms, updated_at_ms)
             VALUES ('{id}', 'proj-default', '{id}', 1, 1);"
        )
    }

    fn titles(conn: &Connection) -> Vec<String> {
        let mut q = conn.prepare("SELECT title FROM v2_sessions ORDER BY title").unwrap();
        q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    }

    /// What is in the directory of a binding, but for the names of its files.
    fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let all = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
        let mut all: Vec<_> = all
            .map(|p| (p.file_name().unwrap().to_str().unwrap().to_owned(), fs::read(p).unwrap()))
            .collect();
        all.sort();
        all
    }

    const OLD_HOME: &str = r#"{"schema_version":1,"daemon_role_mode":"embedded-home"}"#;
    const OLD_REPLICA: &str = r#"{"schema_version":1,"daemon_role_mode":"paired-remote"}"#;
    const NEW_HOME: &str = r#"{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":"home-1"}"#;

    #[test]
    fn no_role_makes_a_launch_use_the_shared_database() {
        for record in [None, Some(OLD_HOME), Some(OLD_REPLICA), Some(NEW_HOME)] {
            let f = Fixture::new();
            record.inspect(|r| f.record("bob", r));
            for _ in 0..2 {
                assert_eq!(titles(&f.launch("bob").db()), ["主对话"], "{record:?}");
                assert_eq!(titles(&f.shared()), ["of alice", "second"]);
                // Also after it lost what it had, and what was noted.
                fs::remove_dir_all(f.dir("bob")).unwrap();
                let _ = fs::remove_file(early_path(&f.root));
            }
        }
    }

    #[test]
    fn whoever_was_there_before_speaks_against_others() {
        for launched in [false, true] {
            for (records, bob, alice) in [
                (&[][..], true, true),
                (&[("alice", OLD_HOME)], false, true),
                (&[("alice", OLD_REPLICA)], false, true),
                (&[("alice", "{")], false, true),
                (&[("alice", OLD_HOME), ("carol", OLD_HOME)], false, true),
                (&[("alice", OLD_HOME), ("bob", OLD_HOME)], true, true),
                (&[("alice", NEW_HOME)], true, true),
            ] {
                for (account, may) in [("bob", bob), ("alice", alice)] {
                    let f = Fixture::new();
                    records.iter().for_each(|(a, r)| f.record(a, r));
                    if launched {
                        drop(f.launch("bob"));
                        // What a launch records later is no evidence, and hides none.
                        f.record("bob", OLD_REPLICA);
                        if records.contains(&("alice", OLD_HOME)) {
                            f.record("alice", NEW_HOME);
                        }
                    }
                    let done = f.adopt(account);
                    assert_eq!(done.is_ok(), may, "{account}, {records:?}, {launched}: {done:?}");
                    let expected = if may { vec!["of alice", "second"] } else { vec!["主对话"] };
                    assert_eq!(titles(&f.launch(account).db()), expected);
                    // It stays, but nobody else can have it as well.
                    assert_eq!(titles(&f.shared()), ["of alice", "second"]);
                    if may {
                        assert!(f.adopt("dave").unwrap_err().message().contains("has taken"));
                    }
                }
            }
        }
        // What was noted and cannot be read is no permission.
        let f = Fixture::new();
        drop(f.launch("bob"));
        fs::write(early_path(&f.root), "{").unwrap();
        assert!(f.adopt("bob").unwrap_err().message().contains("ERR_SHARED_SESSIONS"));
        assert_eq!(titles(&f.launch("bob").db()), ["主对话"]);
    }

    /// What an unreleased build wrote when it first found the shared database, and could be wrong.
    #[test]
    fn not_knowing_who_was_there_is_no_permission() {
        let alice = Fixture::new().binding("alice").file_stem();
        for (note, record, may) in [
            (r#"{"schema_version":1,"owner":null}"#.to_owned(), Some(OLD_HOME), false),
            // A launch since then has changed the record.
            (r#"{"schema_version":1,"owner":null}"#.to_owned(), Some(NEW_HOME), false),
            (r#"{"schema_version":1,"owner":null}"#.to_owned(), None, true),
            (format!(r#"{{"schema_version":1,"owner":"{alice}"}}"#), None, false),
            (r#"{"schema_version":1}"#.to_owned(), Some(OLD_HOME), false),
            // This one says that nobody was.
            (r#"{"schema_version":1,"bindings":[]}"#.to_owned(), Some(NEW_HOME), true),
            (format!(r#"{{"schema_version":1,"bindings":["{alice}"]}}"#), None, false),
            (r#"{"schema_version":2,"bindings":[]}"#.to_owned(), None, false),
            (r#"{"schema_version":1,"bindings":[],"owner":null}"#.to_owned(), None, false),
            ("{".to_owned(), None, false),
        ] {
            let f = Fixture::new();
            f.record("bob", NEW_HOME);
            record.inspect(|r| f.record("alice", r));
            fs::write(early_path(&f.root), &note).unwrap();
            assert_eq!(titles(&f.launch("bob").db()), ["主对话"], "{note}");
            let done = f.adopt("bob");
            assert_eq!(done.is_ok(), may, "{note}, {record:?}: {done:?}");
            assert_eq!(fs::read_to_string(early_path(&f.root)).unwrap(), note);
        }
    }

    /// Runs SQL as another program would, or at least as another connection. `true` only if all of
    /// it was done: without `-bail`, some versions of the program end well after an error.
    fn elsewhere(db: &Path, sql: &str) -> bool {
        let sql = format!("PRAGMA foreign_keys = ON; {sql}");
        match std::process::Command::new("sqlite3").arg("-bail").arg(db).arg(&sql).output() {
            Ok(out) => out.status.success() && out.stderr.is_empty(),
            Err(_) => Connection::open(db).unwrap().execute_batch(&sql).is_ok(),
        }
    }

    #[test]
    fn what_others_write_meanwhile_is_kept_or_refused() {
        let device = "INSERT INTO v2_devices VALUES ('late', '{}')".to_owned();
        // A new database has no project yet, and no conversation is without one.
        let conversation_of_its_own = format!(
            "INSERT OR IGNORE INTO v2_projects (project_id, name, repo_path, created_at_ms, updated_at_ms)
             VALUES ('proj-default', 'late', 'late', 1, 1); {}",
            insert("late")
        );
        for had_one in [false, true] {
            for at in [Step::Copied, Step::Opened, Step::Imported, Step::Done] {
                for conversation in [false, true] {
                    let f = Fixture::new();
                    drop(f.launch("alice"));
                    let target = f.dir("alice").join(FILE_NAME);
                    let own = fs::read(&target).unwrap();
                    if !had_one {
                        fs::remove_file(&target).unwrap();
                    }
                    let shared = f.root.join(FILE_NAME);
                    let mut written = false;
                    let sql = if conversation { &conversation_of_its_own } else { &device };
                    let done = adopt_stepwise(&f.root, &f.binding("alice"), Some(&f.project), &mut |step| {
                        assert!(!elsewhere(&shared, &insert("late")), "nobody can add to the source");
                        if step == at {
                            if !target.exists() {
                                // Another workbench appears where there was none.
                                fs::write(&target, &own).unwrap();
                            }
                            written = elsewhere(&target, sql);
                        }
                        Ok(())
                    });
                    let case = format!("{had_one} {at:?} {conversation}: {done:?}");
                    // Only the transaction itself keeps others out.
                    assert_eq!(written, at != Step::Imported, "{case}");
                    let refused = conversation && matches!(at, Step::Copied | Step::Opened);
                    assert_eq!(done.is_err(), refused, "{case}");
                    let s = f.launch("alice");
                    let late = "SELECT (SELECT COUNT(*) FROM v2_devices WHERE device_id = 'late')
                                     + (SELECT COUNT(*) FROM v2_sessions WHERE session_id = 'late')";
                    let late: i64 = s.db().query_row(late, [], |r| r.get(0)).unwrap();
                    assert_eq!(late, i64::from(written), "{case}");
                    let taken_over = titles(&s.db()).contains(&"second".to_owned());
                    assert_eq!(taken_over, !refused, "{case}");
                    assert_eq!(titles(&f.shared()), ["of alice", "second"], "{case}");
                }
            }
        }
    }

    #[test]
    fn a_change_that_is_being_written_is_never_left_out() {
        for own in [false, true] {
            // Whether the other one is done while this one waits, or only after it has given up.
            for in_time in [true, false] {
                let f = Fixture::new();
                drop(f.launch("alice"));
                let path = if own { f.dir("alice").join(FILE_NAME) } else { f.root.join(FILE_NAME) };
                let (ready, started) = mpsc::channel();
                let (release, released) = mpsc::channel();
                let done = std::thread::scope(|s| {
                    s.spawn(move || {
                        let conn = Connection::open(path).unwrap();
                        conn.execute_batch("BEGIN IMMEDIATE; UPDATE v2_sessions SET title = 'new';").unwrap();
                        conn.execute_batch(&insert("late")).unwrap();
                        ready.send(()).unwrap();
                        released.recv().unwrap();
                        if in_time {
                            std::thread::sleep(Duration::from_millis(300));
                        }
                        conn.execute_batch("COMMIT").unwrap();
                    });
                    started.recv().unwrap();
                    if in_time {
                        release.send(()).unwrap();
                        return f.adopt("alice");
                    }
                    let done = f.adopt("alice");
                    release.send(()).unwrap();
                    done
                });
                match done {
                    // It waited, and has all of it.
                    Ok(_) => assert!(!own && in_time),
                    Err(e) => {
                        assert!(own || (!in_time && e.code() == ErrorCode::StateLocked), "{e}");
                        // The workspace has what it had, and nothing is in the way of trying again.
                        let has = titles(&f.launch("alice").db());
                        assert_eq!(has, if own { vec!["late", "new"] } else { vec!["主对话"] });
                        assert!(f.root.join(FILE_NAME).exists());
                        if own {
                            continue;
                        }
                        f.adopt("alice").unwrap();
                    }
                }
                assert_eq!(titles(&f.launch("alice").db()), ["late", "new", "new"]);
            }
        }
    }

    #[test]
    fn an_interrupted_takeover_has_never_been_or_is_done() {
        for had_one in [false, true] {
            for at in [Step::Copied, Step::Opened, Step::Imported, Step::Done] {
                let f = Fixture::new();
                let target = f.dir("alice").join(FILE_NAME);
                if had_one {
                    let conn = f.launch("alice");
                    conn.db().execute_batch("INSERT INTO v2_devices VALUES ('own', '{}')").unwrap();
                }
                // What a killed process leaves is what is on disk at that moment.
                let mut left = vec![];
                let failed = adopt_stepwise(&f.root, &f.binding("alice"), Some(&f.project), &mut |step| {
                    if step == at {
                        for suffix in ["", "-wal"] {
                            let path = with_suffix(&target, suffix);
                            left.extend(fs::read(&path).ok().map(|bytes| (path, bytes)));
                        }
                        return Err(refuse("stop".into()));
                    }
                    Ok(())
                });
                assert!(failed.is_err());
                let done = at == Step::Done;
                for killed in [false, true] {
                    if killed {
                        fs::remove_dir_all(f.dir("alice")).unwrap();
                        ensure_private_dir(&f.dir("alice")).unwrap();
                        left.iter().for_each(|(path, bytes)| fs::write(path, bytes).unwrap());
                    }
                    let s = f.launch("alice");
                    let expected = if done { vec!["of alice", "second"] } else { vec!["主对话"] };
                    assert_eq!(titles(&s.db()), expected, "{had_one} {at:?} {killed}");
                    let own = count(&s.db(), "main", "v2_devices").unwrap();
                    assert_eq!(own, i64::from(had_one), "{had_one} {at:?} {killed}");
                }
                if !done {
                    f.adopt("alice").unwrap();
                    assert_eq!(titles(&f.launch("alice").db()), ["of alice", "second"]);
                }
            }
        }
    }

    /// Whatever stands next to it: only a person can tell which database is the right one.
    #[test]
    fn what_an_unreleased_build_left_unfinished_is_not_touched() {
        let plan = |version: u32, copy: &str| {
            format!(r#"{{"schema_version":{version},"copy":"{copy}","previous":"b","original":"c"}}"#)
        };
        let marks = [
            (".adopting", String::new()),
            ("adopting.json", plan(1, "a")),
            ("adopting.json", plan(2, FILE_NAME)),
            ("adopting.json", "{".to_owned()),
            ("adopting.json", String::new()),
        ];
        for (mark, body) in marks {
            for around in ["shared", "archived", "only a log", "a directory", "nothing", "in use"] {
                let f = Fixture::new();
                let (dir, shared) = (f.dir("alice"), f.root.join(FILE_NAME));
                drop(f.launch("alice"));
                let target = dir.join(FILE_NAME);
                let conn = Connection::open(&target).unwrap();
                conn.execute_batch(&format!("PRAGMA wal_autocheckpoint = 0; {}", insert("in the log")))
                    .unwrap();
                let archive = with_suffix(&shared, ".migrated");
                match around {
                    "shared" | "in use" => {}
                    "archived" => fs::rename(&shared, &archive).unwrap(),
                    _ => fs::remove_file(&shared).unwrap(),
                }
                match around {
                    "only a log" => fs::write(with_suffix(&archive, "-wal"), "log").unwrap(),
                    "a directory" => fs::create_dir(&archive).unwrap(),
                    _ => {}
                }
                fs::write(with_suffix(&target, ".unfinished-1-wal"), "of another").unwrap();
                let mark = if mark.starts_with('.') { with_suffix(&target, mark) } else { dir.join(mark) };
                fs::write(&mark, &body).unwrap();
                let conn = (around == "in use").then_some(conn);
                let before = files(&dir);
                for _ in 0..2 {
                    let e =
                        V2Store::open_bound(&f.root, &f.binding("alice"), Some(&f.project)).err().unwrap();
                    assert!(e.message().contains(mark.to_str().unwrap()), "{e}");
                    assert!(f.adopt("alice").is_err());
                    assert!(files(&dir) == before, "{around}");
                }
                drop(conn);
                // Once somebody has decided, it goes on.
                fs::remove_file(mark).unwrap();
                assert_eq!(titles(&f.launch("alice").db()), ["in the log", "主对话"]);
            }
        }
    }

    #[test]
    fn only_a_database_nobody_has_changed_is_filled() {
        for change in [
            "INSERT INTO v2_session_history VALUES ('main', 1, 1, 'summary')",
            "UPDATE v2_sessions SET title = 'renamed'",
            "UPDATE v2_sessions SET session_id = 'custom'; UPDATE v2_used_session_ids SET session_id = 'custom'",
            "UPDATE v2_sessions SET updated_at_ms = updated_at_ms + 1",
            "UPDATE v2_sessions SET model = 'other'",
            "UPDATE v2_sessions SET archived = 1",
            "UPDATE v2_sessions SET worktree_path = '/w'",
            "UPDATE v2_sessions SET external_session_id = 'x'",
            "UPDATE v2_projects SET name = 'renamed'",
            "UPDATE v2_projects SET collapsed = 1",
            "UPDATE v2_projects SET default_model = NULL",
            "UPDATE v2_projects SET repo_path = '/elsewhere'",
            "INSERT INTO v2_session_turns (turn_id, session_id, prompt, status, created_at_ms)
             VALUES ('t', 'main', 'p', 'done', 1)",
        ] {
            // It was there before, appears meanwhile, or is changed by somebody who is not done yet.
            for when in ["before", "appears", "waits"] {
                let f = Fixture::new();
                drop(f.launch("alice"));
                let target = f.dir("alice").join(FILE_NAME);
                let mut conn = Connection::open(&target).unwrap();
                conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA journal_mode = DELETE").unwrap();
                let dump = |conn: &Connection| {
                    let sql = "SELECT (SELECT group_concat(s.session_id || title || s.updated_at_ms || ifnull(model, '')
                                 || s.archived || ifnull(worktree_path, '') || ifnull(external_session_id, '')) FROM v2_sessions s)
                               || (SELECT name || collapsed || ifnull(default_model, '') || repo_path FROM v2_projects)
                               || (SELECT COUNT(*) FROM v2_session_history) || (SELECT COUNT(*) FROM v2_session_turns)";
                    conn.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap()
                };
                let (done, expected) = match when {
                    "waits" => {
                        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
                        tx.execute_batch(change).unwrap();
                        let expected = dump(&tx);
                        let done = std::thread::scope(|s| {
                            let done = s.spawn(|| f.adopt("alice"));
                            std::thread::sleep(Duration::from_millis(300));
                            tx.commit().unwrap();
                            done.join().unwrap()
                        });
                        (done, expected)
                    }
                    _ => {
                        conn.execute_batch(change).unwrap();
                        let (expected, bytes) = (dump(&conn), fs::read(&target).unwrap());
                        drop(conn);
                        if when == "appears" {
                            fs::remove_file(&target).unwrap();
                        }
                        let mut step = |step| {
                            if step == Step::Copied && when == "appears" {
                                fs::write(&target, &bytes).unwrap();
                            }
                            Ok(())
                        };
                        (adopt_stepwise(&f.root, &f.binding("alice"), Some(&f.project), &mut step), expected)
                    }
                };
                assert!(done.is_err(), "{when}: {change}");
                assert_eq!(dump(&Connection::open(&target).unwrap()), expected, "{when}: {change}");
                assert!(!taken_path(&f.root).exists());
            }
        }
    }

    #[test]
    fn it_is_not_repeated_even_if_the_result_looks_new() {
        let f = Fixture::new();
        fs::remove_file(f.root.join(FILE_NAME)).unwrap();
        drop(V2Store::open(&f.root, Some(&f.project)).unwrap());
        f.adopt("alice").unwrap();
        f.shared().execute_batch("UPDATE v2_sessions SET title = 'changed later'").unwrap();
        let e = f.adopt("alice").unwrap_err();
        assert!(e.message().contains("has the shared sessions already"), "{e}");
        assert_eq!(titles(&f.launch("alice").db()), ["主对话"]);
        // Into a new database it can be.
        fs::remove_dir_all(f.dir("alice")).unwrap();
        f.adopt("alice").unwrap();
        assert_eq!(titles(&f.launch("alice").db()), ["changed later"]);
    }

    #[test]
    fn changed_aliases_are_taken_over_but_replace_none() {
        let f = Fixture::new();
        let shared = V2Store::open(&f.root, None).unwrap();
        let s = f.launch("alice");
        // Changed on one side only, whether it came with the program or not.
        shared.set_alias("neon", "codex", "shared-neon", None, None).unwrap();
        shared.set_alias("extra", "codex", "shared-extra", None, None).unwrap();
        s.set_alias("opus", "codex", "own-opus", None, None).unwrap();
        s.set_alias("mine", "codex", "own-mine", None, None).unwrap();
        // On both sides, once deleted and made anew.
        shared.delete_alias("astra").unwrap();
        shared.set_alias("astra", "claude", "shared-astra", None, None).unwrap();
        s.set_alias("astra", "codex", "own-astra", None, None).unwrap();
        s.delete_alias("codex").unwrap();
        s.set_alias("codex", "codex", "own-codex", None, None).unwrap();
        shared.set_alias("codex", "codex", "shared-codex", None, None).unwrap();
        shared.set_alias("both", "claude", "same", None, None).unwrap();
        s.set_alias("both", "claude", "same", None, None).unwrap();
        drop((shared, s));
        assert_eq!(f.adopt("alice").unwrap().aliases_kept, ["astra", "codex"]);
        let s = f.launch("alice");
        for (alias, model) in [
            ("neon", "shared-neon"),
            ("extra", "shared-extra"),
            ("opus", "own-opus"),
            ("mine", "own-mine"),
            ("astra", "own-astra"),
            ("codex", "own-codex"),
            ("both", "same"),
            ("sonnet", "claude-sonnet-4-5"),
        ] {
            assert_eq!(s.get_alias(alias).unwrap().unwrap().model_id, model, "{alias}");
        }
    }

    #[test]
    fn every_table_is_either_taken_over_or_the_bindings_own() {
        let f = Fixture::new();
        let own = [
            "v2_account_devices",
            "v2_devices",
            "v2_model_aliases",
            "v2_model_list_owner",
            "v2_onboarding",
            "v2_open_revocations",
            "v2_used_session_ids",
        ];
        let mut known = [&TABLES[..], &own[..]].concat();
        known.sort();
        let conn = f.shared();
        let sql =
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name";
        let mut q = conn.prepare(sql).unwrap();
        let all: Vec<String> = q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        assert_eq!(all, known);
    }

    #[test]
    fn a_deleted_conversation_does_not_come_back_under_its_name() {
        for id in ["main", "second"] {
            let f = Fixture::new();
            let s = f.launch("alice");
            if id == "second" {
                s.db()
                    .execute_batch(&format!(
                        "{} INSERT INTO v2_used_session_ids VALUES ('second')",
                        insert(id)
                    ))
                    .unwrap();
            }
            s.delete_session(id).unwrap();
            drop(s);
            let e = f.adopt("alice").unwrap_err();
            assert!(e.message().contains("was deleted"), "{e}");
            let s = f.launch("alice");
            assert!(s.get_session(id).is_err() && f.root.join(FILE_NAME).exists());
        }
        // One of another name is no obstacle, and stays taken.
        let f = Fixture::new();
        let s = f.launch("alice");
        s.db()
            .execute_batch(&format!("{} INSERT INTO v2_used_session_ids VALUES ('other')", insert("other")))
            .unwrap();
        s.delete_session("other").unwrap();
        drop(s);
        f.adopt("alice").unwrap();
        assert!(f.launch("alice").was_deleted("other").unwrap());
    }
}
