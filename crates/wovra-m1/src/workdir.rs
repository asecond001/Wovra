//! Server-named working directories under one private root.
//!
//! Directory names contain only a kind and 128 random bits, never caller input. Each directory
//! is created exclusively and registered with its device and inode; deletion requires that
//! registration to match what is on disk. Nothing is ever removed to make room.
//!
//! Directories that outlive one operation are removed by a stored job: the decision that ends
//! a graph schedules it in the same transaction, and startup and the maintenance tick carry
//! it out. A failed removal stays on the list.

use crate::{
    error::{ErrorCode, Result, fail},
    util::{create_private_dir, ensure_private_dir, now_wall_ms, path_dev_ino, random_hex},
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) const SCHEMA: &str = "
CREATE TABLE m1_workdir (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, graph_id TEXT NOT NULL,
  dev INTEGER NOT NULL, ino INTEGER NOT NULL, state TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL, due_at_ms INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;
CREATE INDEX m1_workdir_graph ON m1_workdir (graph_id, kind, state);
";

/// Wait before a failed removal is tried again while the daemon keeps running.
const RETRY_AFTER_MS: u64 = 10 * 60 * 1000;

const DEMO_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkdirKind {
    Attempt,
    GraphRepo,
    Integration,
    DemoRepo,
}

impl WorkdirKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attempt => "attempt",
            Self::GraphRepo => "graphrepo",
            Self::Integration => "integration",
            Self::DemoRepo => "demorepo",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Workdir {
    pub id: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct WorkRoot {
    root: PathBuf,
}

impl WorkRoot {
    pub fn open(state_dir: &Path) -> Result<Self> {
        Ok(Self { root: ensure_private_dir(&state_dir.join("work"))? })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    pub fn create(&self, conn: &Connection, kind: WorkdirKind, graph_id: &str) -> Result<Workdir> {
        let id = Self::new_id(conn, kind)?;
        self.create_named(conn, kind, graph_id, id)
    }

    pub(crate) fn new_id(conn: &Connection, kind: WorkdirKind) -> Result<String> {
        Ok(format!("{}-{}", kind.as_str(), random_hex(conn)?))
    }

    /// `id` must come from [`WorkRoot::new_id`]; it is generated early so an attempt can be
    /// recorded before its directory exists.
    pub(crate) fn create_named(
        &self,
        conn: &Connection,
        kind: WorkdirKind,
        graph_id: &str,
        id: String,
    ) -> Result<Workdir> {
        ensure_private_dir(&self.root)?;
        let path = self.root.join(&id);
        // Fails for anything already there, including a dangling symlink.
        create_private_dir(&path)?;
        let (dev, ino) = match path_dev_ino(&path) {
            Ok(id) => id,
            Err(e) => {
                let _ = fs::remove_dir(&path);
                return Err(e.into());
            }
        };
        let registered = conn.execute(
            "INSERT INTO m1_workdir (id, kind, graph_id, dev, ino, state, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6)",
            params![id, kind.as_str(), graph_id, dev as i64, ino as i64, now_wall_ms() as i64],
        );
        if let Err(e) = registered {
            let _ = fs::remove_dir(&path);
            return Err(e.into());
        }
        Ok(Workdir { id, path })
    }

    /// Directory of `kind` for a graph that has not been removed yet, if its registration still matches the disk.
    pub fn find(&self, conn: &Connection, kind: WorkdirKind, graph_id: &str) -> Result<Option<Workdir>> {
        let Some(Workdir { id, .. }) = self.registered(conn, kind, graph_id)? else { return Ok(None) };
        let path = self.verified_path(conn, &id)?;
        Ok(Some(Workdir { id, path }))
    }

    /// Like [`WorkRoot::find`] without looking at the disk.
    pub(crate) fn registered(
        &self,
        conn: &Connection,
        kind: WorkdirKind,
        graph_id: &str,
    ) -> Result<Option<Workdir>> {
        let id: Option<String> = conn
            .query_row(
                "SELECT id FROM m1_workdir WHERE graph_id = ?1 AND kind = ?2 AND state IN ('active', 'cleanup')
                 ORDER BY created_at_ms DESC LIMIT 1",
                params![graph_id, kind.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id.map(|id| Workdir { path: self.root.join(&id), id }))
    }

    fn verified_path(&self, conn: &Connection, id: &str) -> Result<PathBuf> {
        let row: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT kind, dev, ino FROM m1_workdir WHERE id = ?1 AND state <> 'reclaimed'",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((kind, dev, ino)) = row else {
            return fail(ErrorCode::NotFound, format!("work directory {id} is not registered"));
        };
        let random = id.strip_prefix(&format!("{kind}-")).unwrap_or("");
        if random.len() != 32 || !random.bytes().all(|b| b.is_ascii_hexdigit()) {
            return fail(ErrorCode::PathDenied, "work directory registration is malformed");
        }
        let path = self.root.join(id);
        let meta = fs::symlink_metadata(&path)?;
        let current_id = path_dev_ino(&path)?;
        if !meta.is_dir() || current_id != (dev as u64, ino as u64) {
            return fail(ErrorCode::PathDenied, format!("work directory {id} was replaced on disk"));
        }
        Ok(path)
    }

    /// Deletes a registered directory. A mismatch or I/O error is recorded and leaves the
    /// files alone; it never fails the task that owned them.
    ///
    /// `db` is locked only for the bookkeeping, not while files are being removed.
    pub(crate) fn reclaim<G: std::ops::Deref<Target = Connection>>(
        &self,
        db: impl Fn() -> G,
        id: &str,
    ) -> Result<()> {
        let path = self.verified_path(&db(), id);
        let removed = path.and_then(|path| Ok(remove_tree(&path)?));
        let (state, detail) = match removed {
            Ok(()) => ("reclaimed", String::new()),
            Err(e) if e.code() == ErrorCode::NotFound => return Ok(()),
            Err(e) => ("retained", e.to_string()),
        };
        db().execute(
            "UPDATE m1_workdir SET state = ?2, detail = ?3, due_at_ms = ?4 WHERE id = ?1",
            params![id, state, detail, (now_wall_ms() + RETRY_AFTER_MS) as i64],
        )?;
        Ok(())
    }

    /// Stores the job of removing a finished graph's directories: the private repository right
    /// away, a demo repository later, because its published branch exists nowhere else.
    pub(crate) fn schedule(conn: &Connection, graph_id: &str) -> Result<()> {
        let now = now_wall_ms();
        conn.execute(
            "UPDATE m1_workdir SET state = 'cleanup', due_at_ms = CASE kind WHEN 'demorepo' THEN ?3 ELSE ?2 END
             WHERE graph_id = ?1 AND state = 'active' AND kind IN ('graphrepo', 'demorepo')",
            params![graph_id, now as i64, (now + DEMO_RETENTION_MS) as i64],
        )?;
        Ok(())
    }

    /// Directories of graphs that were never stored, for example after a crash in between.
    /// Only for startup, when no creation can be under way.
    pub(crate) fn schedule_orphans(conn: &Connection) -> Result<()> {
        conn.execute(
            "UPDATE m1_workdir SET state = 'cleanup', due_at_ms = 0
             WHERE state = 'active' AND graph_id NOT IN (SELECT id FROM m1_graph)",
            [],
        )?;
        Ok(())
    }

    /// Jobs due at `now_ms`; with `retry_all` also every removal that failed before.
    pub(crate) fn due(conn: &Connection, now_ms: u64, retry_all: bool) -> Result<Vec<String>> {
        let mut st = conn.prepare(
            "SELECT id FROM m1_workdir WHERE state IN ('cleanup', 'retained')
             AND (due_at_ms <= ?1 OR (?2 AND state = 'retained')) ORDER BY id",
        )?;
        let ids = st
            .query_map(params![now_ms as i64, retry_all], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(ids)
    }

    /// `(id, graph)` of the directories of `kind` that are still in use.
    pub fn active(&self, conn: &Connection, kind: WorkdirKind) -> Result<Vec<(String, String)>> {
        let mut st =
            conn.prepare("SELECT id, graph_id FROM m1_workdir WHERE kind = ?1 AND state = 'active'")?;
        let ids = st
            .query_map([kind.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(ids)
    }
}

/// Removes a directory tree we created, also when parts of it lost their write permission.
pub(crate) fn remove_tree(path: &Path) -> std::io::Result<()> {
    fs::remove_dir_all(path).or_else(|_| {
        unlock_dirs(path);
        fs::remove_dir_all(path)
    })
}

/// A worker may leave directories without write permission. Only real directories are touched.
#[cfg(unix)]
fn unlock_dirs(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(&dir) {
            stack.extend(
                entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()),
            );
        }
    }
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn unlock_dirs(root: &Path) {
    use std::os::windows::fs::MetadataExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&dir) else { continue };
        if crate::util::is_windows_reparse_point_attr(meta.file_attributes()) {
            continue;
        }
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(&dir, perms);
        }
        if meta.is_dir()
            && let Ok(entries) = fs::read_dir(&dir)
        {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(m) = fs::symlink_metadata(&p)
                    && !crate::util::is_windows_reparse_point_attr(m.file_attributes())
                {
                    let mut fp = m.permissions();
                    if fp.readonly() {
                        fp.set_readonly(false);
                        let _ = fs::set_permissions(&p, fp);
                    }
                    if m.is_dir() {
                        stack.push(p);
                    }
                }
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn unlock_dirs(_: &Path) {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn creation_is_exclusive_and_reclaim_needs_a_matching_registration() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let root = WorkRoot::open(dir.path()).unwrap();
        assert_eq!(fs::metadata(root.path()).unwrap().permissions().mode() & 0o777, 0o700);

        let victim = dir.path().join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("keep"), "x").unwrap();

        // Existing directory, live link and dangling link are all refused and left intact.
        let id = |n: u8| format!("attempt-{:032x}", n);
        fs::create_dir(root.path().join(id(1))).unwrap();
        fs::write(root.path().join(id(1)).join("keep"), "x").unwrap();
        symlink(&victim, root.path().join(id(2))).unwrap();
        symlink(dir.path().join("nowhere"), root.path().join(id(3))).unwrap();
        for n in 1..=3 {
            let err = root.create_named(&conn, WorkdirKind::Attempt, "g", id(n)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::Io);
            root.reclaim(|| &conn, &id(n)).unwrap(); // Not registered: no effect.
        }
        assert!(root.path().join(id(1)).join("keep").exists());
        assert!(!dir.path().join("nowhere").exists());

        // Registered, then swapped for a link to the victim: refused and recorded.
        let wd = root.create(&conn, WorkdirKind::Attempt, "g").unwrap();
        fs::remove_dir(&wd.path).unwrap();
        symlink(&victim, &wd.path).unwrap();
        root.reclaim(|| &conn, &wd.id).unwrap();
        assert!(victim.join("keep").exists());
        let state: String =
            conn.query_row("SELECT state FROM m1_workdir WHERE id = ?1", [&wd.id], |r| r.get(0)).unwrap();
        assert_eq!(state, "retained");
        // It stays on the list and succeeds once the real directory is back.
        assert!(WorkRoot::due(&conn, 0, false).unwrap().is_empty());
        assert_eq!(WorkRoot::due(&conn, 0, true).unwrap(), std::slice::from_ref(&wd.id));

        // The normal case works even when a worker removed write permission.
        let wd = root.create(&conn, WorkdirKind::Attempt, "g").unwrap();
        fs::create_dir(wd.path.join("d")).unwrap();
        fs::write(wd.path.join("d/f"), "x").unwrap();
        fs::set_permissions(wd.path.join("d"), fs::Permissions::from_mode(0o500)).unwrap();
        root.reclaim(|| &conn, &wd.id).unwrap();
        assert!(!wd.path.exists());
    }
}
