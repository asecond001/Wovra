//! Takes over the session database that all accounts and workspaces of a state directory shared in
//! the first builds.
//!
//! Whose it is gets decided once, when it is first found and before this launch leaves anything that
//! could look like an earlier one, and is written down. Without proof it belongs to nobody, until
//! somebody says so with `--adopt-shared-sessions`.

use crate::{
    role::{RoleBinding, only_early_binding, try_lock_briefly, write_json},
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

const SUFFIXES: [&str; 3] = ["", "-wal", "-shm"];

/// Whose the shared database is, as decided when it was first found.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Verdict {
    schema_version: u32,
    /// The binding, named like its role record. `None` if nothing proved whose it is.
    owner: Option<String>,
}

fn verdict_path(root: &Path) -> PathBuf {
    root.join("roles").join("shared-database.json")
}

/// A verdict that cannot be read proves nothing, and is not made again.
fn read_verdict(root: &Path) -> Result<Option<Verdict>, M1Error> {
    match fs::read(verdict_path(root)) {
        Ok(raw) => Ok(Some(match serde_json::from_slice::<Verdict>(&raw) {
            Ok(v) if v.schema_version == 1 => v,
            _ => Verdict { schema_version: 1, owner: None },
        })),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn write_verdict(root: &Path, owner: Option<String>) -> Result<(), M1Error> {
    write_json(&verdict_path(root), &Verdict { schema_version: 1, owner })
}

/// Held by whoever decides about the shared database or takes it over.
fn lock(root: &Path) -> Result<File, M1Error> {
    ensure_private_dir(&root.join("roles"))?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join("roles").join("shared-database.lock"))?;
    match try_lock_briefly(&lock) {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(M1Error::new(
            ErrorCode::StateLocked,
            "another daemon is taking over the shared session database",
        )),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

/// A takeover that is not final yet. Until `commit` the shared database stays as it is, and the mark
/// tells the next launch to throw the copy away.
pub(crate) struct Adoption {
    shared: PathBuf,
    mark: PathBuf,
    /// Nobody else takes it over meanwhile.
    _lock: File,
}

impl Adoption {
    /// Moves the shared database out of the way and says where to.
    pub(crate) fn commit(&self) -> Result<PathBuf, M1Error> {
        // What is kept has to be complete in one file.
        let conn = Connection::open_with_flags(&self.shared, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy != 0 {
            return Err(M1Error::new(
                ErrorCode::StateLocked,
                format!("{} is still in use by another program", self.shared.display()),
            ));
        }
        drop(conn);
        let mut kept = with_suffix(&self.shared, ".migrated");
        if kept.try_exists()? {
            kept = with_suffix(&self.shared, &format!(".migrated-{}", now_wall_ms()));
        }
        fs::rename(&self.shared, &kept)?;
        for suffix in &SUFFIXES[1..] {
            remove(&with_suffix(&self.shared, suffix))?;
        }
        remove(&self.mark)?;
        Ok(kept)
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn remove(path: &Path) -> Result<(), M1Error> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Removes a copy that a launch made which did not succeed.
fn discard_unfinished(shared: &Path, target: &Path, mark: &Path) -> Result<(), M1Error> {
    if !mark.try_exists()? {
        return Ok(());
    }
    // Without the original, the copy had been made final and only its mark was left.
    if shared.is_file() {
        for suffix in SUFFIXES {
            remove(&with_suffix(target, suffix))?;
        }
    }
    remove(mark)
}

/// Renames a database together with what belongs to it, so that it can still be opened. Files of an
/// earlier database must not end up next to another one.
fn set_aside(target: &Path) -> Result<Option<PathBuf>, M1Error> {
    let aside = with_suffix(target, &format!(".before-{}", now_wall_ms()));
    let mut found = false;
    for suffix in SUFFIXES {
        match fs::rename(with_suffix(target, suffix), with_suffix(&aside, suffix)) {
            Ok(()) => found = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(found.then_some(aside))
}

/// Opens the shared database without ever changing it. Also closing it must not: a connection that
/// may write would move its log into it.
fn open_shared(shared: &Path) -> Result<Connection, M1Error> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(shared, flags)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(conn)
}

/// The directory the sessions in the shared database belong to.
fn project_dir(conn: &Connection) -> Result<Option<PathBuf>, M1Error> {
    let sql = "SELECT repo_path FROM v2_projects WHERE project_id = 'proj-default'";
    Ok(conn.query_row(sql, [], |r| r.get::<_, String>(0)).optional()?.map(PathBuf::from))
}

fn is_dir_of(project: Option<&Path>, workspace_dir: Option<&Path>) -> bool {
    let here = workspace_dir.map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()));
    project.is_some() && project == here.as_deref()
}

fn counts(conn: &Connection) -> Result<(i64, i64), M1Error> {
    let sql = "SELECT (SELECT COUNT(*) FROM v2_projects), (SELECT COUNT(*) FROM v2_sessions)";
    Ok(conn.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?)
}

/// A complete and checked copy of the shared database, as this version writes it.
struct Staged {
    dir: tempfile::TempDir,
    store: V2Store,
    projects: i64,
    sessions: i64,
}

impl Staged {
    fn copy(shared: &Connection, dir: &Path) -> Result<Self, M1Error> {
        let dir = tempfile::Builder::new().prefix("adopting-").tempdir_in(dir)?;
        let file = dir.path().join(FILE_NAME);
        // Includes what is committed but only in the log so far.
        shared.execute("VACUUM INTO ?1", [file.display().to_string()])?;
        let before = counts(&Connection::open(&file)?)?;
        let store = V2Store::open(dir.path(), None)?;
        let after = {
            let conn = store.db();
            let check: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            if check != "ok" {
                return Err(M1Error::new(ErrorCode::Io, format!("the shared database is damaged: {check}")));
            }
            counts(&conn)?
        };
        if before != after {
            return Err(M1Error::new(ErrorCode::Io, "the copy of the shared database is not complete"));
        }
        Ok(Self { dir, store, projects: after.0, sessions: after.1 })
    }

    /// Everything this binding has set up itself stays: its accounts, its devices, its aliases.
    fn carry_over(&self, from: &Path) -> Result<(), M1Error> {
        let conn = self.store.db();
        conn.execute("ATTACH ?1 AS mine", [from.display().to_string()])?;
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             INSERT OR REPLACE INTO v2_onboarding SELECT * FROM mine.v2_onboarding;
             INSERT OR REPLACE INTO v2_devices SELECT * FROM mine.v2_devices;
             INSERT OR REPLACE INTO v2_account_devices SELECT * FROM mine.v2_account_devices;
             INSERT OR REPLACE INTO v2_open_revocations SELECT * FROM mine.v2_open_revocations;
             INSERT OR REPLACE INTO v2_model_list_owner SELECT * FROM mine.v2_model_list_owner;
             INSERT OR REPLACE INTO v2_model_aliases SELECT * FROM mine.v2_model_aliases WHERE builtin = 0;
             INSERT OR IGNORE INTO v2_used_session_ids SELECT * FROM mine.v2_used_session_ids;
             COMMIT;
             DETACH mine;",
        )?;
        Ok(())
    }

    /// Closes the copy and gives it its place, where nothing may be any more.
    fn move_to(self, target: &Path) -> Result<(), M1Error> {
        drop(self.store);
        let file = self.dir.path().join(FILE_NAME);
        if with_suffix(&file, "-wal").try_exists()? {
            return Err(M1Error::new(ErrorCode::Io, "the copy of the shared database could not be closed"));
        }
        File::options().write(true).open(&file)?.sync_all()?;
        fs::rename(&file, target)?;
        Ok(())
    }
}

/// Prepares the directory of a binding, and copies the shared database there if it is proven to
/// be this binding's and there is none yet. The shared one stays where it is until `commit`.
pub(crate) fn adopt_if_ours(
    root: &Path,
    binding: &RoleBinding<'_>,
    workspace_dir: Option<&Path>,
) -> Result<Option<Adoption>, M1Error> {
    let shared = root.join(FILE_NAME);
    let mut held = None;
    let mut verdict = read_verdict(root)?;
    // Before anything of this launch exists, as that would be taken for a trace of an earlier one.
    if verdict.is_none() && shared.is_file() {
        held = Some(lock(root)?);
        verdict = read_verdict(root)?;
        if verdict.is_none() && shared.is_file() {
            write_verdict(root, only_early_binding(root)?)?;
            verdict = read_verdict(root)?;
        }
    }
    let ours = verdict.and_then(|v| v.owner).is_some_and(|o| o == binding.file_stem());

    ensure_private_dir(&root.join("workbench"))?;
    let target = ensure_private_dir(&binding.workbench_dir(root))?.join(FILE_NAME);
    let mark = with_suffix(&target, ".adopting");
    discard_unfinished(&shared, &target, &mark)?;
    if target.exists() || !shared.is_file() {
        return Ok(None);
    }
    let unproven = || {
        eprintln!(
            "wovrad: {} was shared by all accounts and workspaces, and nothing proves that it belongs to workspace {:?} of account {:?}. It is left untouched and not used. If it does, stop wovrad and run it once with the same options and --adopt-shared-sessions",
            shared.display(),
            binding.workspace,
            binding.account,
        );
        Ok(None)
    };
    if !ours {
        return unproven();
    }
    let lock = match held {
        Some(lock) => lock,
        None => lock(root)?,
    };
    if !shared.is_file() {
        return Ok(None);
    }
    let source = open_shared(&shared)?;
    if !is_dir_of(project_dir(&source)?.as_deref(), workspace_dir) {
        return unproven();
    }
    let staged = Staged::copy(&source, target.parent().unwrap_or(root))?;
    drop(source);
    set_aside(&target)?;
    File::create(&mark)?.sync_all()?;
    staged.move_to(&target)?;
    Ok(Some(Adoption { shared, mark, _lock: lock }))
}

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

fn refuse(message: String) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_SHARED_SESSIONS: {message}"))
}

/// Takes over the shared database because the user says that it is this binding's. Its daemon must
/// not run, which is so while the caller holds its role. Nothing is lost: conversations that the
/// binding has already are never replaced, and what is replaced is kept.
pub(crate) fn adopt_confirmed(
    root: &Path,
    binding: &RoleBinding<'_>,
    workspace_dir: Option<&Path>,
) -> Result<AdoptedSessions, M1Error> {
    let shared = root.join(FILE_NAME);
    let held = lock(root)?;
    if !shared.is_file() {
        return Err(refuse(format!("there is no {} to take over", shared.display())));
    }
    if let Some(Verdict { owner: Some(owner), .. }) = read_verdict(root)?
        && owner != binding.file_stem()
    {
        return Err(refuse(format!(
            "{} is known to belong to another account or workspace of this state directory",
            shared.display()
        )));
    }
    let source = open_shared(&shared)?;
    let project = project_dir(&source)?;
    if !is_dir_of(project.as_deref(), workspace_dir) {
        return Err(refuse(match project {
            Some(dir) => format!("the sessions belong to {}; name it with --workspace-dir", dir.display()),
            None => format!("{} holds no project", shared.display()),
        }));
    }
    ensure_private_dir(&root.join("workbench"))?;
    let dir = ensure_private_dir(&binding.workbench_dir(root))?;
    let target = dir.join(FILE_NAME);
    let mark = with_suffix(&target, ".adopting");
    discard_unfinished(&shared, &target, &mark)?;
    let staged = Staged::copy(&source, &dir)?;
    drop(source);
    if target.exists() {
        let mine = V2Store::open(&dir, None)?;
        if mine.was_used()? {
            return Err(refuse(format!(
                "this workspace already has projects or conversations of its own in {}, which are not replaced; to use the shared ones instead, move {} away first",
                target.display(),
                dir.display()
            )));
        }
        drop(mine);
        staged.carry_over(&target)?;
    }
    let (projects, sessions) = (staged.projects, staged.sessions);
    // Known from now on, so that a launch finishes this if it is interrupted.
    write_verdict(root, Some(binding.file_stem()))?;
    let previous = set_aside(&target)?;
    staged.move_to(&target)?;
    let original = Adoption { shared, mark, _lock: held }.commit()?;
    Ok(AdoptedSessions { projects, sessions, database: target, original, previous })
}
