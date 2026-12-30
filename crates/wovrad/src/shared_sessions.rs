//! The session database that all accounts and workspaces of a state directory shared in the first
//! builds.
//!
//! Nothing in it says whose it is, and role records do not either: they and the databases of their
//! own came with the same version. So a daemon never uses it. Only `--adopt-shared-sessions` moves
//! it to a binding, because the user says so. Role records that may be from then do speak against
//! that if they are all of others. Later launches change them, so they are noted when the shared
//! database is first found.

use crate::{
    role::{RoleBinding, early_bindings, try_lock_briefly, write_json},
    v2_store::{FILE_NAME, V2Store},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, TryLockError},
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use wovra_m1::{
    ErrorCode, M1Error,
    util::{ensure_private_dir, now_wall_ms},
};

const SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

fn refuse(message: String) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_SHARED_SESSIONS: {message}"))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, M1Error> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| refuse(format!("{} is unreadable: {e}; move it away to go on", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Renames, so that it is on disk before whatever comes next.
fn rename(from: &Path, to: &Path) -> Result<(), M1Error> {
    fs::rename(from, to)?;
    #[cfg(unix)]
    for dir in [from.parent(), to.parent()].into_iter().flatten() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// `rename` for a file that need not be there.
fn rename_if_there(from: &Path, to: &Path) -> Result<(), M1Error> {
    if from.try_exists()? { rename(from, to) } else { Ok(()) }
}

// ---------------------------------------------------------------- Whose it may be

/// Who may have used the shared database, as far as could be told when it was first found.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Early {
    schema_version: u32,
    /// Bindings, named like their role records.
    #[serde(default)]
    bindings: Vec<String>,
    /// Written by a build that was never released, instead of `bindings`.
    #[serde(default, skip_serializing)]
    owner: Option<String>,
}

fn early_path(root: &Path) -> PathBuf {
    root.join("roles").join("shared-database.json")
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

/// Reads who was here before, or finds it out now. The lock is held.
fn noted(root: &Path) -> Result<Vec<String>, M1Error> {
    let path = early_path(root);
    if let Some(e) = read_json::<Early>(&path)? {
        return Ok(e.bindings.into_iter().chain(e.owner).collect());
    }
    let bindings = early_bindings(root)?;
    write_json(&path, &Early { schema_version: 1, bindings: bindings.clone(), owner: None })?;
    Ok(bindings)
}

// ---------------------------------------------------------------- At every launch

/// Prepares the directory of a binding for its database and returns it. An unfinished takeover is
/// undone first. The shared database is not even opened.
pub(crate) fn prepare(root: &Path, binding: &RoleBinding<'_>) -> Result<PathBuf, M1Error> {
    let shared = root.join(FILE_NAME);
    // Before this launch leaves a role that would look like one from then.
    if shared.is_file() && !early_path(root).try_exists()? {
        let _lock = lock(root)?;
        noted(root)?;
    }
    ensure_private_dir(&root.join("workbench"))?;
    let dir = ensure_private_dir(&binding.workbench_dir(root))?;
    settle(&shared, &dir)?;
    if shared.is_file() {
        eprintln!(
            "wovrad: {} was shared by all accounts and workspaces, and nothing proves whose it is. It is left untouched and not used. If it belongs to workspace {:?} of account {:?}, stop wovrad and run it once with the same options and --adopt-shared-sessions",
            shared.display(),
            binding.workspace,
            binding.account,
        );
    }
    Ok(dir)
}

// ---------------------------------------------------------------- Exchanging the databases

/// What a takeover is about to rename, written down before it begins. All names are new ones.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema_version: u32,
    /// The finished copy, next to the database it replaces.
    copy: String,
    /// What that one is called afterwards.
    previous: String,
    /// What the shared one is called afterwards. Once it is, the takeover is done.
    original: String,
}

fn plan_path(dir: &Path) -> PathBuf {
    dir.join("adopting.json")
}

/// Ends a takeover that was interrupted, before anything opens the database: it is either done or
/// has never been. May itself be interrupted at any point.
fn settle(shared: &Path, dir: &Path) -> Result<(), M1Error> {
    let Some(plan) = read_json::<Plan>(&plan_path(dir))? else { return Ok(()) };
    let (target, copy) = (dir.join(FILE_NAME), dir.join(&plan.copy));
    let previous = dir.join(&plan.previous);
    if !shared.with_file_name(&plan.original).try_exists()? {
        if !copy.try_exists()? {
            // It was the last to get its place, so it is what is there.
            rename_if_there(&target, &copy)?;
        }
        for suffix in SUFFIXES {
            rename_if_there(&with_suffix(&previous, suffix), &with_suffix(&target, suffix))?;
        }
    }
    fs::remove_file(plan_path(dir))?;
    // Only now, as it told how far the exchange had come.
    let _ = fs::remove_file(copy);
    Ok(())
}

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

/// The counter in the header of a database, which every change of it in this mode increases. Not
/// for other systems: closing the file there would give up the locks SQLite has on it.
#[cfg(windows)]
fn change_counter(path: &Path) -> Result<[u8; 4], M1Error> {
    use io::{Read, Seek};
    let (mut file, mut n) = (File::open(path)?, [0; 4]);
    file.seek(io::SeekFrom::Start(24))?;
    file.read_exact(&mut n)?;
    Ok(n)
}

/// Puts the copy in place of the binding's own database and the shared one out of the way. If this
/// fails or is interrupted anywhere, `settle` undoes it. `step` is called before each change.
fn exchange(
    shared: &Path,
    dir: &Path,
    plan: &Plan,
    source: Alone,
    own: Option<Alone>,
    step: &mut dyn FnMut() -> Result<(), M1Error>,
) -> Result<(), M1Error> {
    let target = dir.join(FILE_NAME);
    let original = shared.with_file_name(&plan.original);
    step()?;
    write_json(&plan_path(dir), plan)?;
    // Windows renames no file that is open. The daemon, which writes here, is kept out by its role.
    let mut own = own.filter(|_| !cfg!(windows));
    for suffix in SUFFIXES {
        step()?;
        rename_if_there(&with_suffix(&target, suffix), &with_suffix(&dir.join(&plan.previous), suffix))?;
        // Once its file has gone, SQLite cleans up what it had put next to it.
        drop(own.take());
    }
    step()?;
    rename(&dir.join(&plan.copy), &target)?;
    step()?;
    #[cfg(not(windows))]
    {
        // Renamed while it is locked. SQLite refuses to write for whoever waited for it.
        rename(shared, &original)?;
        drop(source);
    }
    #[cfg(windows)]
    {
        // Nobody had it open, but somebody may be faster now.
        let copied = change_counter(shared)?;
        drop(source);
        rename(shared, &original)?;
        if change_counter(&original)? != copied {
            rename(&original, shared)?;
            return Err(M1Error::new(ErrorCode::StateLocked, "the shared database was changed meanwhile"));
        }
    }
    step()?;
    settle(shared, dir)
}

// ---------------------------------------------------------------- Taking it over

/// What `--adopt-shared-sessions` did.
#[derive(Debug, Serialize)]
pub struct AdoptedSessions {
    pub projects: i64,
    pub sessions: i64,
    /// The database in use now.
    pub database: PathBuf,
    /// Where the shared database is kept.
    pub original: PathBuf,
    /// Where the unused one is kept that this binding had until now.
    pub previous: Option<PathBuf>,
}

fn counts(conn: &Connection) -> Result<(i64, i64), M1Error> {
    let sql = "SELECT (SELECT COUNT(*) FROM v2_projects), (SELECT COUNT(*) FROM v2_sessions)";
    Ok(conn.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?)
}

/// Makes a checked copy of the shared database as `at`, in the form this version writes.
fn copy(source: &Alone, dir: &Path, at: &Path) -> Result<(i64, i64), M1Error> {
    let before = counts(&source.0)?;
    let tmp = tempfile::Builder::new().prefix("adopting-").tempdir_in(dir)?;
    let file = tmp.path().join(FILE_NAME);
    source.0.execute("VACUUM INTO ?1", [file.display().to_string()])?;
    drop(V2Store::open(tmp.path(), None)?);
    let conn = Alone::open(&file)?;
    let check: String = conn.0.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if check != "ok" || counts(&conn.0)? != before {
        return Err(M1Error::new(ErrorCode::Io, format!("the shared database cannot be copied: {check}")));
    }
    drop(conn);
    rename(&file, at)?;
    Ok(before)
}

/// Adds to the copy what this binding has set up itself: its accounts, its devices, its aliases.
/// Refuses if that is not all it has.
fn carry_over(own: &Alone, copy: &Path, dir: &Path) -> Result<(), M1Error> {
    let conn = &own.0;
    conn.execute("ATTACH ?1 AS copy", [copy.display().to_string()])?;
    let deleted: Option<String> = conn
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
    if V2Store::was_used(conn)? {
        return Err(refuse(format!(
            "this workspace already has projects or conversations of its own, which are not replaced; to use the shared ones instead, move {} away first",
            dir.display()
        )));
    }
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         INSERT OR REPLACE INTO copy.v2_onboarding SELECT * FROM main.v2_onboarding;
         INSERT OR REPLACE INTO copy.v2_devices SELECT * FROM main.v2_devices;
         INSERT OR REPLACE INTO copy.v2_account_devices SELECT * FROM main.v2_account_devices;
         INSERT OR REPLACE INTO copy.v2_open_revocations SELECT * FROM main.v2_open_revocations;
         INSERT OR REPLACE INTO copy.v2_model_list_owner SELECT * FROM main.v2_model_list_owner;
         INSERT OR REPLACE INTO copy.v2_model_aliases SELECT * FROM main.v2_model_aliases WHERE builtin = 0;
         INSERT OR IGNORE INTO copy.v2_used_session_ids SELECT * FROM main.v2_used_session_ids;
         COMMIT;
         DETACH copy;",
    )?;
    Ok(())
}

/// Takes over the shared database because the user says that it is this binding's. Its daemon must
/// not run, which is so while the caller holds its role. From the first look until the exchange,
/// nobody else can write to either database. Both are kept.
pub(crate) fn adopt(
    root: &Path,
    binding: &RoleBinding<'_>,
    workspace_dir: Option<&Path>,
) -> Result<AdoptedSessions, M1Error> {
    adopt_stepwise(root, binding, workspace_dir, &mut || Ok(()))
}

fn adopt_stepwise(
    root: &Path,
    binding: &RoleBinding<'_>,
    workspace_dir: Option<&Path>,
    step: &mut dyn FnMut() -> Result<(), M1Error>,
) -> Result<AdoptedSessions, M1Error> {
    let shared = root.join(FILE_NAME);
    let _lock = lock(root)?;
    ensure_private_dir(&root.join("workbench"))?;
    let dir = ensure_private_dir(&binding.workbench_dir(root))?;
    settle(&shared, &dir)?;
    if !shared.is_file() {
        return Err(refuse(format!("there is no {} to take over", shared.display())));
    }
    let early = noted(root)?;
    if !early.is_empty() && !early.contains(&binding.file_stem()) {
        return Err(refuse(format!(
            "{} may belong to another account or workspace, which was used here before this one: {}. If it certainly does not, move these files and {} away and try again",
            shared.display(),
            early.iter().map(|b| format!("{b}.role.json")).collect::<Vec<_>>().join(", "),
            early_path(root).display(),
        )));
    }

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

    let target = dir.join(FILE_NAME);
    let now = now_wall_ms();
    let plan = Plan {
        schema_version: 1,
        copy: format!("{FILE_NAME}.copy-{now}"),
        previous: format!("{FILE_NAME}.before-{now}"),
        original: format!("{FILE_NAME}.migrated-{now}"),
    };
    let had_one = target.try_exists()?;
    let done = || {
        let (projects, sessions) = copy(&source, &dir, &dir.join(&plan.copy))?;
        let own = if had_one {
            // Brings it to the form of the copy.
            drop(V2Store::open(&dir, None)?);
            let own = Alone::open(&target)?;
            carry_over(&own, &dir.join(&plan.copy), &dir)?;
            Some(own)
        } else {
            None
        };
        File::options().write(true).open(dir.join(&plan.copy))?.sync_all()?;
        exchange(&shared, &dir, &plan, source, own, step)?;
        Ok((projects, sessions))
    };
    let (projects, sessions) = match done() {
        Ok(n) => n,
        Err(e) => {
            // If this fails too, the next launch does it before it opens anything.
            settle(&shared, &dir)?;
            let _ = fs::remove_file(dir.join(&plan.copy));
            return Err(e);
        }
    };
    Ok(AdoptedSessions {
        projects,
        sessions,
        database: target,
        original: shared.with_file_name(&plan.original),
        previous: had_one.then(|| dir.join(&plan.previous)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, sync::mpsc};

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
                    assert_eq!(f.root.join(FILE_NAME).exists(), !may);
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

    #[test]
    fn nobody_writes_to_either_database_while_they_are_exchanged() {
        for own in [false, true] {
            for wal in [false, true] {
                let f = Fixture::new();
                drop(f.launch("alice"));
                f.shared()
                    .query_row(
                        &format!("PRAGMA journal_mode = {}", if wal { "WAL" } else { "DELETE" }),
                        [],
                        |_| Ok(()),
                    )
                    .unwrap();
                let path = if own { f.dir("alice").join(FILE_NAME) } else { f.root.join(FILE_NAME) };
                let tries = Cell::new(0);
                let step = || {
                    // As another program that comes at this moment.
                    if path.exists() {
                        let out =
                            std::process::Command::new("sqlite3").arg(&path).arg(insert("late")).output();
                        if let Ok(out) = out {
                            assert!(!out.status.success(), "{own} {wal} {}", tries.get());
                            tries.set(tries.get() + 1);
                        }
                    }
                    Ok(())
                };
                // Its own is only that until the copy takes its place.
                let mut left = if cfg!(windows) { 1 } else { 2 };
                let mut step: Box<dyn FnMut() -> Result<(), M1Error>> = if own {
                    Box::new(move || {
                        left -= 1;
                        if left >= 0 { step() } else { Ok(()) }
                    })
                } else {
                    Box::new(step)
                };
                let done =
                    adopt_stepwise(&f.root, &f.binding("alice"), Some(&f.project), &mut *step).unwrap();
                assert_eq!(done.sessions, 2);
                assert_eq!(titles(&Connection::open(done.original).unwrap()), ["of alice", "second"]);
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
    fn an_interrupted_exchange_has_never_been_or_is_done() {
        for had in ["nothing", "database", "log"] {
            for crash in [false, true] {
                let mut at = 0;
                loop {
                    let f = Fixture::new();
                    let dir = f.dir("alice");
                    drop(f.launch("alice"));
                    let target = dir.join(FILE_NAME);
                    match had {
                        "nothing" => fs::remove_file(&target).unwrap(),
                        "log" => {
                            fs::remove_file(&target).unwrap();
                            fs::write(with_suffix(&target, "-wal"), "left behind").unwrap();
                        }
                        _ => {
                            let conn = Connection::open(&target).unwrap();
                            conn.execute_batch("INSERT INTO v2_devices VALUES ('own', '{}')").unwrap();
                        }
                    }
                    // A database counts as the same with the same content.
                    let state = |dir: &Path| {
                        let has_own = target.exists() && {
                            let conn = Connection::open(&target).unwrap();
                            let sql = "SELECT COUNT(*) FROM v2_devices WHERE device_id = 'own'";
                            assert_eq!(conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(), 1);
                            assert_eq!(titles(&conn), ["主对话"]);
                            true
                        };
                        let mut all = files(dir);
                        all.retain(|(n, _)| n != FILE_NAME && !n.contains(".copy-"));
                        (has_own, all)
                    };
                    let before = state(&dir);
                    let mut n = 0;
                    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let mut step = || {
                            n += 1;
                            if n <= at {
                                return Ok(());
                            }
                            // Unwinding skips what would undo it, as the end of the process does.
                            if crash {
                                std::panic::resume_unwind(Box::new("crash"))
                            } else {
                                Err(refuse("stop".into()))
                            }
                        };
                        adopt_stepwise(&f.root, &f.binding("alice"), Some(&f.project), &mut step).is_err()
                    }));
                    let finished = matches!(interrupted, Ok(false));
                    let shared = f.root.join(FILE_NAME);
                    let is_done = !shared.exists();
                    let dir = prepare(&f.root, &f.binding("alice")).unwrap();
                    assert!(!plan_path(&dir).exists());
                    if !is_done {
                        assert!(state(&dir) == before, "{had}, {crash}, {at}");
                        f.adopt("alice").unwrap();
                    }
                    assert_eq!(
                        titles(&f.launch("alice").db()),
                        ["of alice", "second"],
                        "{had}, {crash}, {at}"
                    );
                    assert!(!shared.exists());
                    if finished {
                        break;
                    }
                    at += 1;
                }
                assert!(at >= 7, "{at}");
            }
        }
    }

    #[test]
    fn undoing_may_be_interrupted_too() {
        // What each state between two renames of `settle` looks like: the copy is back in its
        // place, and only some of the files that were there before are.
        for returned in 0..3 {
            let f = Fixture::new();
            let dir = prepare(&f.root, &f.binding("alice")).unwrap();
            let plan = Plan {
                schema_version: 1,
                copy: "copy".into(),
                previous: "previous".into(),
                original: "original".into(),
            };
            write_json(&plan_path(&dir), &plan).unwrap();
            fs::write(dir.join("copy"), "copy").unwrap();
            for (i, suffix) in SUFFIXES[..2].iter().enumerate() {
                let base = if i < returned { dir.join(FILE_NAME) } else { dir.join("previous") };
                fs::write(with_suffix(&base, suffix), format!("own{suffix}")).unwrap();
            }
            settle(&f.root.join(FILE_NAME), &dir).unwrap();
            let own = |s: &str| (format!("{FILE_NAME}{s}"), format!("own{s}").into_bytes());
            assert_eq!(files(&dir), [own(""), own("-wal")]);
        }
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
