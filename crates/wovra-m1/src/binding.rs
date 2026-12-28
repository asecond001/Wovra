//! What a store is about: one account, one workspace, one directory and one repository.
//!
//! The storage key only names the account, the workspace ID and the replica. Which directory
//! that workspace means is recorded here at first use and compared at every start. Another
//! directory, or another repository at the same path, is refused until the user confirms the
//! change; graphs made under the earlier binding then stay readable but cannot run or merge.

use crate::{
    error::{ErrorCode, M1Error, Result, fail},
    git_iso::{RepoIdentity, SourceRepo},
    graph::TaskGraph,
    sandbox::WorkspaceGuard,
    store,
    util::now_wall_ms,
};
use rusqlite::{Connection, params};
use std::fs;

pub(crate) const SCHEMA: &str = "
CREATE TABLE m1_binding (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
  root TEXT NOT NULL, dev INTEGER NOT NULL, ino INTEGER NOT NULL, repo TEXT, current INTEGER NOT NULL,
  bound_at_ms INTEGER NOT NULL
);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    /// Stored with every graph.
    pub id: i64,
    account_id: String,
    workspace_id: String,
    /// Canonical directory; empty for a store without a workspace directory.
    root: String,
    ino: u64,
    pub repo: Option<RepoIdentity>,
}

fn load(conn: &Connection) -> Result<Vec<(Binding, bool)>> {
    let mut st = conn.prepare(
        "SELECT id, account_id, workspace_id, root, ino, repo, current FROM m1_binding ORDER BY id",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            Binding {
                id: r.get(0)?,
                account_id: r.get(1)?,
                workspace_id: r.get(2)?,
                root: r.get(3)?,
                ino: r.get::<_, i64>(4)? as u64,
                repo: None,
            },
            r.get::<_, Option<String>>(5)?,
            r.get::<_, bool>(6)?,
        ))
    })?;
    rows.map(|row| {
        let (mut b, repo, current) = row?;
        b.repo = repo.map(|r| serde_json::from_str(&r)).transpose()?;
        Ok((b, current))
    })
    .collect()
}

/// The repository whose top level is the workspace directory, if there is one.
fn repository(guard: &WorkspaceGuard) -> Result<Option<RepoIdentity>> {
    match fs::symlink_metadata(guard.root().join(".git")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(Some(SourceRepo::identify(guard.root())?.identity().clone())),
    }
}

impl Binding {
    /// Whether `guard` still is what this row describes. A repository created later in the
    /// same directory extends the binding; one that disappeared or differs breaks it.
    fn still_holds(&self, guard: Option<&WorkspaceGuard>) -> Result<bool> {
        let Some(guard) = guard else { return Ok(self.root.is_empty()) };
        if self.root != guard.root().display().to_string() || self.ino != guard.root_id().1 {
            return Ok(false);
        }
        let Some(repo) = &self.repo else { return Ok(true) };
        match SourceRepo::open_bound(guard.root(), repo) {
            Ok(_) => Ok(true),
            Err(e) if e.code() == ErrorCode::RepoIdentityMismatch => Ok(false),
            // No repository at all any more, as opposed to one that cannot be read.
            Err(_) if repository(guard)?.is_none() => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn describe(&self) -> String {
        let root = if self.root.is_empty() { "no directory" } else { &self.root };
        format!("{root} (repository {})", self.repo.as_ref().map_or("none".into(), RepoIdentity::id))
    }

    /// Records a repository or first commit that appeared after the binding was made.
    pub fn complete(&mut self, conn: &Connection, guard: &WorkspaceGuard) -> Result<()> {
        if self.repo.as_ref().is_some_and(|r| r.initial_commit.is_some()) {
            return Ok(());
        }
        let found = repository(guard)?;
        // Only a first commit may be added to a known repository, never another repository.
        if let Some(known) = &self.repo
            && !found.as_ref().is_some_and(|f| f.same_place(known))
        {
            return fail(
                ErrorCode::RepoIdentityMismatch,
                "the repository of this workspace was removed or replaced",
            );
        }
        if found != self.repo {
            let body = found.as_ref().map(serde_json::to_string).transpose()?;
            conn.execute("UPDATE m1_binding SET repo = ?2 WHERE id = ?1", params![self.id, body])?;
            self.repo = found;
        }
        Ok(())
    }
}

/// Refuses a graph of another binding. Inside the transaction of a change this also covers a
/// binding that was replaced after an earlier look.
pub(crate) fn require(conn: &Connection, g: &TaskGraph) -> Result<()> {
    let current: i64 = conn.query_row("SELECT id FROM m1_binding WHERE current = 1", [], |r| r.get(0))?;
    if g.binding_id == current {
        return Ok(());
    }
    fail(
        ErrorCode::WorkspaceBindingMismatch,
        format!("graph {} was created for another directory of this workspace; it can only be read", g.id),
    )
}

/// Binds the store at first use, later checks that nothing changed. `rebind` is the user's
/// explicit confirmation that the workspace now means `guard`.
pub(crate) fn open(
    conn: &mut Connection,
    account: &str,
    workspace: &str,
    guard: Option<&WorkspaceGuard>,
    rebind: bool,
) -> Result<Binding> {
    let known = load(conn)?;
    if known.iter().any(|(b, _)| b.account_id != account || b.workspace_id != workspace) {
        return fail(
            ErrorCode::WorkspaceBindingMismatch,
            "this store belongs to another account or workspace",
        );
    }
    if let Some((current, _)) = known.iter().find(|(_, current)| *current) {
        if current.still_holds(guard)? {
            let mut b = current.clone();
            if let Some(guard) = guard {
                b.complete(conn, guard)?;
            }
            return Ok(b);
        }
        // A store that never had a directory nor a graph has nothing that could be mixed up.
        let unused = current.root.is_empty() && !store::any_graph(conn)?;
        if !rebind && !unused {
            let now = guard.map_or("no directory".into(), |g| g.root().display().to_string());
            return fail(
                ErrorCode::WorkspaceRebindRequired,
                format!(
                    "workspace {workspace:?} is bound to {}, but was opened with {now}, which is not the same; \
                     start with --rebind-workspace to confirm the change",
                    current.describe()
                ),
            );
        }
    }
    let mut chosen = None;
    for (b, _) in known {
        if b.still_holds(guard)? {
            chosen = Some(b);
            break;
        }
    }
    let repo = guard.map(repository).transpose()?.flatten();
    let tx = conn.transaction()?;
    tx.execute("UPDATE m1_binding SET current = 0", [])?;
    let binding = if let Some(b) = chosen {
        // Going back to an earlier directory makes its graphs usable again.
        tx.execute("UPDATE m1_binding SET current = 1 WHERE id = ?1", [b.id])?;
        b
    } else {
        let root = guard.map_or(String::new(), |g| g.root().display().to_string());
        let (dev, ino) = guard.map_or((0, 0), WorkspaceGuard::root_id);
        let body = repo.as_ref().map(serde_json::to_string).transpose()?;
        tx.execute(
            "INSERT INTO m1_binding (account_id, workspace_id, root, dev, ino, repo, current, bound_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
            params![account, workspace, root, dev as i64, ino as i64, body, now_wall_ms() as i64],
        )?;
        let id = tx.last_insert_rowid();
        Binding { id, account_id: account.into(), workspace_id: workspace.into(), root, ino, repo }
    };
    crate::memory::audit(
        &tx,
        "user",
        "workspace_bind",
        &binding.root,
        true,
        if rebind { "rebind" } else { "first use" },
    )?;
    tx.commit().map_err(M1Error::from)?;
    Ok(binding)
}
