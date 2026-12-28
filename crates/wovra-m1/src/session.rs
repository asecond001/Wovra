//! Authenticated callers and the policy table their rights come from.
//!
//! Sessions are built by the server from connection or attempt facts and deliberately do not
//! implement `Deserialize`: no request body can turn into an identity.

use crate::{
    error::{ErrorCode, Result, fail},
    graph::NodeStatus,
    store,
    util::now_wall_ms,
};
use rusqlite::{Connection, OptionalExtension, params};

/// The operating-system user who owns this daemon, proven by socket peer credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSession {
    uid: u32,
}

impl UserSession {
    /// Call only after the transport verified that the peer runs as the daemon's own user.
    pub fn from_verified_peer(uid: u32) -> Self {
        Self { uid }
    }
}

/// One running attempt. Minted by the scheduler from the stored task graph.
///
/// The fields are private and only a claim: [`WorkerSession::require_live`] compares them with
/// the store before every use, so a session kept after its node ended is worth nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerSession {
    pub(crate) graph_id: String,
    pub(crate) node_id: String,
    pub(crate) attempt_id: String,
    pub(crate) attempt_token: u64,
    pub(crate) buddy_id: String,
    pub(crate) project_id: String,
    pub(crate) allowed_models: Vec<String>,
}

impl WorkerSession {
    pub(crate) fn require_live(&self, conn: &Connection) -> Result<()> {
        let g = store::load(conn, &self.graph_id)?;
        let node = g.node(&self.node_id)?;
        let live = node.status == NodeStatus::Running
            && node.attempt_id.as_ref() == Some(&self.attempt_id)
            && node.attempt_token == self.attempt_token
            && node.policy.models == self.allowed_models
            && g.buddy_id == self.buddy_id
            && g.project_id == self.project_id;
        if live {
            return Ok(());
        }
        fail(ErrorCode::MemoryUnauthorized, format!("attempt {} is no longer running", self.attempt_id))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatedSession {
    User(UserSession),
    Worker(WorkerSession),
}

impl AuthenticatedSession {
    pub fn actor(&self) -> String {
        match self {
            Self::User(u) => format!("user:{}", u.uid),
            Self::Worker(w) => format!("worker:{}", w.attempt_id),
        }
    }

    pub fn require_user(&self) -> Result<&UserSession> {
        match self {
            Self::User(u) => Ok(u),
            Self::Worker(_) => {
                fail(ErrorCode::UserSessionRequired, "this operation belongs to the user interface")
            }
        }
    }
}

/// Caller facts used for one authorisation decision, with the server's own device and clock.
#[derive(Debug, Clone)]
pub struct MemoryCaller {
    pub(crate) session: AuthenticatedSession,
    pub(crate) device_id: String,
    pub(crate) now_ms: u64,
}

impl MemoryCaller {
    pub(crate) fn new(session: &AuthenticatedSession, device_id: &str) -> Self {
        Self { session: session.clone(), device_id: device_id.into(), now_ms: now_wall_ms() }
    }
}

/// Rights stored independently of memories and proposals. No memory code path writes here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Right {
    /// `subject` device may hold the private memory of buddy `object`.
    DeviceHoldsBuddy,
    /// `subject` buddy may use memory of project `object`.
    BuddyReadsProject,
    /// `subject` buddy may read the user's personal domain.
    BuddyReadsUser,
    /// `subject` plugin may show data of project `object`.
    PluginShowsProject,
}

impl Right {
    fn as_str(self) -> &'static str {
        match self {
            Self::DeviceHoldsBuddy => "device_holds_buddy",
            Self::BuddyReadsProject => "buddy_reads_project",
            Self::BuddyReadsUser => "buddy_reads_user",
            Self::PluginShowsProject => "plugin_shows_project",
        }
    }
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE m1_policy (
  grant_kind TEXT NOT NULL, subject TEXT NOT NULL, object TEXT NOT NULL,
  granted_by TEXT NOT NULL, granted_at_ms INTEGER NOT NULL,
  PRIMARY KEY (grant_kind, subject, object)
) WITHOUT ROWID;
";

pub(crate) fn seed_grant(conn: &Connection, right: Right, subject: &str, object: &str) -> Result<()> {
    insert(conn, right, subject, object, "setup")
}

/// The only way to add a right after setup; requires proof of a user session. Call it in the
/// transaction that also writes the audit row.
pub(crate) fn grant(
    conn: &Connection,
    by: &UserSession,
    right: Right,
    subject: &str,
    object: &str,
) -> Result<()> {
    insert(conn, right, subject, object, &format!("user:{}", by.uid))
}

fn insert(conn: &Connection, right: Right, subject: &str, object: &str, by: &str) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO m1_policy (grant_kind, subject, object, granted_by, granted_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![right.as_str(), subject, object, by, now_wall_ms() as i64],
    )?;
    Ok(())
}

pub(crate) fn revoke(
    conn: &Connection,
    _by: &UserSession,
    right: Right,
    subject: &str,
    object: &str,
) -> Result<bool> {
    Ok(conn.execute(
        "DELETE FROM m1_policy WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
        params![right.as_str(), subject, object],
    )? > 0)
}

pub(crate) fn has_right(conn: &Connection, right: Right, subject: &str, object: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM m1_policy WHERE grant_kind = ?1 AND subject = ?2 AND object = ?3",
            params![right.as_str(), subject, object],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub(crate) fn objects(conn: &Connection, right: Right, subject: &str) -> Result<Vec<String>> {
    let mut st = conn.prepare_cached(
        "SELECT object FROM m1_policy WHERE grant_kind = ?1 AND subject = ?2 ORDER BY object",
    )?;
    let out = st
        .query_map(params![right.as_str(), subject], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(out)
}
