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
    v2_store::{FILE_NAME, V2Store},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use wovra_m1::{ErrorCode, M1Error, util::ensure_private_dir};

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
    let dir = own_dir(root, binding)?;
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

/// The directory of a binding, without what unreleased builds left there when they were interrupted
/// while they replaced its database. To be called before that is opened.
fn own_dir(root: &Path, binding: &RoleBinding<'_>) -> Result<PathBuf, M1Error> {
    ensure_private_dir(&root.join("workbench"))?;
    let dir = ensure_private_dir(&binding.workbench_dir(root))?;
    let (shared, target) = (root.join(FILE_NAME), dir.join(FILE_NAME));
    let plan = dir.join("adopting.json");
    if plan.try_exists()? {
        // It does not say which file is which, so none is touched.
        return Err(refuse(format!(
            "an unreleased version was interrupted while it replaced {}. Nothing was changed now. Make sure that the right database has this name: files with .before- in their names are what it was, those with .copy- are copies of the shared one. Then remove {}",
            target.display(),
            plan.display()
        )));
    }
    let mark = with_suffix(&target, ".adopting");
    if !mark.try_exists()? {
        return Ok(dir);
    }
    if shared.is_file() {
        // What is there is a copy that never became final.
        if let Some(aside) = set_aside(&target)? {
            eprintln!(
                "wovrad: an earlier launch was interrupted while it took the shared sessions over; its copy is not used and kept as {}",
                aside.display()
            );
        }
    } else {
        let archive = format!("{FILE_NAME}.migrated");
        let mut names = fs::read_dir(root)?;
        let archived = names.any(|e| e.is_ok_and(|e| e.file_name().to_string_lossy().starts_with(&archive)));
        if !archived {
            return Err(refuse(format!(
                "a launch was interrupted while it took the shared sessions over, and {} is gone. Nothing was changed now. If {} is the right database, remove {}",
                shared.display(),
                target.display(),
                mark.display()
            )));
        }
    }
    fs::remove_file(&mark)?;
    Ok(dir)
}

/// Renames a database together with what belongs to it. If that was interrupted, the rest follows.
fn set_aside(target: &Path) -> Result<Option<PathBuf>, M1Error> {
    let name = |n: u32| with_suffix(target, &format!(".unfinished-{n}"));
    let mut n = 1;
    while name(n).try_exists()? {
        n += 1;
    }
    if !target.try_exists()? {
        if n == 1 {
            return Ok(None);
        }
        n -= 1;
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let (from, to) = (with_suffix(target, suffix), with_suffix(&name(n), suffix));
        if from.try_exists()? && !to.try_exists()? {
            fs::rename(from, to)?;
        }
    }
    Ok(Some(name(n)))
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
}

/// The tables that make up the projects and conversations, each after those it refers to.
const TABLES: [&str; 7] = [
    "v2_projects",
    "v2_sessions",
    "v2_session_switches",
    "v2_session_turns",
    "v2_approvals",
    "v2_session_history",
    "v2_handoff_packets",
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

/// Adds everything in the attached `copy` to a database that has no conversations of its own yet.
/// What else a binding has set up stays: its accounts, its devices, its aliases.
fn import(tx: &Transaction<'_>, dir: &Path) -> Result<(i64, i64), M1Error> {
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
    if V2Store::was_used(tx)? {
        return Err(refuse(format!(
            "this workspace already has projects or conversations of its own, which are not replaced; to use the shared ones instead, move {} away first",
            dir.display()
        )));
    }
    tx.execute_batch("PRAGMA defer_foreign_keys = ON; DELETE FROM main.v2_projects;")?;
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
    tx.execute_batch(
        "INSERT OR IGNORE INTO main.v2_used_session_ids SELECT session_id FROM copy.v2_used_session_ids;
         DELETE FROM main.v2_model_aliases
         WHERE builtin = 1 AND alias IN (SELECT alias FROM copy.v2_model_aliases WHERE builtin = 0);
         INSERT OR IGNORE INTO main.v2_model_aliases
           (alias, harness, model_id, effort, description, builtin, updated_at_ms)
         SELECT alias, harness, model_id, effort, description, builtin, updated_at_ms
         FROM copy.v2_model_aliases WHERE builtin = 0;",
    )?;
    Ok((count(tx, "main", "v2_projects")?, count(tx, "main", "v2_sessions")?))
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
    let dir = own_dir(root, binding)?;

    // Until the end nobody else can write there, so nothing is left out.
    let source = Alone::open(&shared)?;
    let project = source
        .0
        .query_row("SELECT repo_path FROM v2_projects WHERE project_id = 'proj-default'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    let here = workspace_dir.map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()));
    match project {
        Some(p) if here.as_deref() == Some(Path::new(&p)) => {}
        Some(p) => return Err(refuse(format!("the sessions belong to {p}; name it with --workspace-dir"))),
        None => return Err(refuse(format!("{} holds no project", shared.display()))),
    }
    let copy = copy(&source, &dir)?;
    step(Step::Copied)?;

    // The database the binding has, or a new one, as at any launch.
    let store = V2Store::open(&dir, None)?;
    let mut conn = store.db();
    conn.execute("ATTACH ?1 AS copy", [copy.path().join(FILE_NAME).display().to_string()])?;
    step(Step::Opened)?;
    // All checks are made in the transaction that writes. It is dropped if anything fails.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (projects, sessions) = import(&tx, &dir)?;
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
    Ok(AdoptedSessions { projects, sessions, database: dir.join(FILE_NAME), original: shared })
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
            let base = fs::canonicalize(tmp.path()).unwrap();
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

    /// Runs SQL as another program would, or at least as another connection.
    fn elsewhere(db: &Path, sql: &str) -> bool {
        match std::process::Command::new("sqlite3").arg(db).arg(sql).output() {
            Ok(out) => out.status.success(),
            Err(_) => Connection::open(db).unwrap().execute_batch(sql).is_ok(),
        }
    }

    #[test]
    fn what_others_write_meanwhile_is_kept_or_refused() {
        let device = "INSERT INTO v2_devices VALUES ('late', '{}')";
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
                    let sql = if conversation { insert("late") } else { device.to_owned() };
                    let done = adopt_stepwise(&f.root, &f.binding("alice"), Some(&f.project), &mut |step| {
                        assert!(!elsewhere(&shared, &insert("late")), "nobody can add to the source");
                        if step == at {
                            if !target.exists() {
                                // Another workbench appears where there was none.
                                fs::write(&target, &own).unwrap();
                            }
                            written = elsewhere(&target, &sql);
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
            for wait in [1500, 6500] {
                let f = Fixture::new();
                drop(f.launch("alice"));
                let path = if own { f.dir("alice").join(FILE_NAME) } else { f.root.join(FILE_NAME) };
                let (ready, started) = mpsc::channel();
                let done = std::thread::scope(|s| {
                    s.spawn(move || {
                        let conn = Connection::open(path).unwrap();
                        conn.execute_batch("BEGIN IMMEDIATE; UPDATE v2_sessions SET title = 'new';").unwrap();
                        conn.execute_batch(&insert("late")).unwrap();
                        ready.send(()).unwrap();
                        std::thread::sleep(Duration::from_millis(wait));
                        conn.execute_batch("COMMIT").unwrap();
                    });
                    started.recv().unwrap();
                    f.adopt("alice")
                });
                match done {
                    // It waited, and has all of it.
                    Ok(_) => assert!(!own && wait < 5000),
                    Err(e) => {
                        assert!(own || (wait > 5000 && e.code() == ErrorCode::StateLocked), "{e}");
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

    #[test]
    fn a_copy_an_unreleased_build_left_unfinished_is_not_used() {
        for by_launch in [false, true] {
            for wal in [false, true] {
                let f = Fixture::new();
                drop(f.launch("alice"));
                let target = f.dir("alice").join(FILE_NAME);
                fs::copy(f.root.join(FILE_NAME), &target).unwrap();
                if wal {
                    let conn = Connection::open(&target).unwrap();
                    conn.execute_batch(&format!(
                        "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; {}",
                        insert("in the log")
                    ))
                    .unwrap();
                    let bytes = ["", "-wal"].map(|s| fs::read(with_suffix(&target, s)).unwrap());
                    drop(conn);
                    fs::write(&target, &bytes[0]).unwrap();
                    fs::write(with_suffix(&target, "-wal"), &bytes[1]).unwrap();
                }
                let mark = with_suffix(&target, ".adopting");
                fs::write(&mark, "").unwrap();
                if by_launch {
                    assert_eq!(titles(&f.launch("alice").db()), ["主对话"]);
                }
                f.adopt("alice").unwrap();
                assert_eq!(titles(&f.launch("alice").db()), ["of alice", "second"]);
                assert!(!mark.exists());
                // It is kept whole.
                let kept = Connection::open(with_suffix(&target, ".unfinished-1")).unwrap();
                assert_eq!(titles(&kept).contains(&"in the log".to_owned()), wal);
            }
        }
        // Renaming it may have been interrupted, and an earlier one may be there.
        let f = Fixture::new();
        let dir = prepare(&f.root, &f.binding("alice")).unwrap();
        let target = dir.join(FILE_NAME);
        fs::write(with_suffix(&target, ".unfinished-1"), "1").unwrap();
        fs::write(with_suffix(&target, "-wal"), "log of 1").unwrap();
        assert_eq!(set_aside(&target).unwrap(), Some(with_suffix(&target, ".unfinished-1")));
        fs::write(&target, "2").unwrap();
        assert_eq!(set_aside(&target).unwrap(), Some(with_suffix(&target, ".unfinished-2")));
        let kept = |s: &str| fs::read_to_string(with_suffix(&target, s)).unwrap();
        assert_eq!(
            [kept(".unfinished-1"), kept(".unfinished-1-wal"), kept(".unfinished-2")],
            ["1", "log of 1", "2"]
        );
    }

    #[test]
    fn a_copy_that_had_become_final_is_used() {
        for archived in [true, false] {
            let f = Fixture::new();
            let target = f.dir("alice").join(FILE_NAME);
            drop(f.launch("alice"));
            fs::copy(f.root.join(FILE_NAME), &target).unwrap();
            fs::write(with_suffix(&target, ".adopting"), "").unwrap();
            let gone = f.root.join(if archived { "workbench_v2.db.migrated" } else { "elsewhere" });
            fs::rename(f.root.join(FILE_NAME), gone).unwrap();
            let before = files(&f.dir("alice"));
            let opened = V2Store::open_bound(&f.root, &f.binding("alice"), Some(&f.project));
            if archived {
                assert_eq!(titles(&opened.unwrap().db()), ["of alice", "second"]);
            } else {
                // Nothing tells whether it had.
                assert!(opened.err().unwrap().message().contains("ERR_SHARED_SESSIONS"));
                assert!(files(&f.dir("alice")) == before);
            }
        }
    }

    #[test]
    fn a_plan_an_unreleased_build_left_changes_nothing() {
        let plan = |version: u32, copy: &str| {
            format!(r#"{{"schema_version":{version},"copy":"{copy}","previous":"b","original":"c"}}"#)
        };
        for plan in [plan(1, "a"), plan(2, FILE_NAME), "{".to_owned(), String::new()] {
            let f = Fixture::new();
            let s = f.launch("alice");
            s.db().execute_batch("UPDATE v2_sessions SET title = 'hers', runtime_version = 1").unwrap();
            drop(s);
            let dir = f.dir("alice");
            fs::write(dir.join("adopting.json"), &plan).unwrap();
            let before = files(&dir);
            for _ in 0..2 {
                let e = V2Store::open_bound(&f.root, &f.binding("alice"), Some(&f.project)).err().unwrap();
                assert!(e.message().contains("adopting.json"), "{e}");
                assert!(f.adopt("alice").unwrap_err().message().contains("adopting.json"));
                assert!(files(&dir) == before, "{plan}");
            }
            fs::remove_file(dir.join("adopting.json")).unwrap();
            assert_eq!(titles(&f.launch("alice").db()), ["hers"]);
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
