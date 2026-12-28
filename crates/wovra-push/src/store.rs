//! Durable registrations keyed by `(authenticated_device_id, app_env, workspace_id)`.

use crate::{
    AppEnvironment, AuthenticatedDevice, PushError, PushRegistration, RedactedToken, RegistrationIntent,
    Result, protocol::check_id,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{path::Path, time::Duration};

/// Bounds how much one device can store.
pub const MAX_REGISTRATIONS_PER_DEVICE: i64 = 32;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS push_registration (
    device_id        TEXT NOT NULL,
    app_env          TEXT NOT NULL CHECK (app_env IN ('development', 'production')),
    workspace_id     TEXT NOT NULL,
    device_token     TEXT NOT NULL,
    registered_at_ms INTEGER NOT NULL,
    PRIMARY KEY (device_id, app_env, workspace_id)
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS push_registration_token
    ON push_registration (device_token, app_env, workspace_id);
CREATE TABLE IF NOT EXISTS push_revoked_device (
    device_id TEXT PRIMARY KEY
) WITHOUT ROWID;
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOutcome {
    Active,
    /// Push is off for this registration and nothing is stored for it.
    OptedOut,
}

/// An active registration, ready to receive a wake.
#[derive(Debug, Clone)]
pub struct StoredRegistration {
    pub app_env: AppEnvironment,
    pub device_token: RedactedToken,
    pub registered_at_ms: u64,
}

/// SQLite registration store.
///
/// On Unix the file is `0600`. On Windows, place it in a directory with an owner-only DACL.
#[derive(Debug)]
pub struct PushStore {
    conn: Connection,
}

impl PushStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        create_private_file(path)?;
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        // DELETE journaling plus secure_delete leaves no revoked tokens in a WAL or in free pages.
        conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get::<_, String>(0))?;
        conn.query_row("PRAGMA secure_delete = ON", [], |r| r.get::<_, i64>(0))?;
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    /// Effective `PRAGMA synchronous` level (2 is `FULL`).
    pub fn synchronous_level(&self) -> Result<i64> {
        Ok(self.conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?)
    }

    /// Creates, updates or (when `push_enabled` is false) removes the caller's own registration.
    ///
    /// A token already bound to another device in the same workspace is refused. Revoking the old
    /// device releases it, which is what re-pairing a phone under a new id does.
    pub fn register(
        &mut self,
        caller: &AuthenticatedDevice,
        reg: &PushRegistration,
    ) -> Result<RegisterOutcome> {
        if caller.as_str() != reg.authenticated_device_id {
            return Err(PushError::UnauthorizedDevice);
        }
        if reg.validate()? == RegistrationIntent::OptOut {
            self.revoke(caller, &reg.authenticated_device_id, reg.app_env, &reg.workspace_id)?;
            return Ok(RegisterOutcome::OptedOut);
        }
        let Some(token) = &reg.device_token else {
            return Err(PushError::InvalidField("device_token"));
        };
        let (device, env, workspace) = (caller.as_str(), reg.app_env.as_str(), reg.workspace_id.as_str());
        let registered_at =
            i64::try_from(reg.registered_at_ms).map_err(|_| PushError::InvalidField("registered_at_ms"))?;

        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let refused: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM push_revoked_device WHERE device_id = ?1)
                 OR EXISTS (SELECT 1 FROM push_registration
                            WHERE device_token = ?2 AND app_env = ?3 AND workspace_id = ?4 AND device_id <> ?1)",
            params![device, token.expose(), env, workspace],
            |r| r.get(0),
        )?;
        if refused {
            return Err(PushError::UnauthorizedDevice);
        }
        let stored_at: Option<i64> = tx
            .query_row(
                "SELECT registered_at_ms FROM push_registration
                 WHERE device_id = ?1 AND app_env = ?2 AND workspace_id = ?3",
                params![device, env, workspace],
                |r| r.get(0),
            )
            .optional()?;
        match stored_at {
            Some(at) if registered_at < at => return Err(PushError::StaleRegistration),
            Some(_) => {}
            None => {
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM push_registration WHERE device_id = ?1",
                    [device],
                    |r| r.get(0),
                )?;
                if count >= MAX_REGISTRATIONS_PER_DEVICE {
                    return Err(PushError::RegistrationLimit);
                }
            }
        }
        tx.execute(
            "INSERT INTO push_registration (device_id, app_env, workspace_id, device_token, registered_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (device_id, app_env, workspace_id)
             DO UPDATE SET device_token = excluded.device_token, registered_at_ms = excluded.registered_at_ms",
            params![device, env, workspace, token.expose(), registered_at],
        )?;
        tx.commit()?;
        Ok(RegisterOutcome::Active)
    }

    /// Removes one registration. Only its own device may do so. Returns whether it existed.
    pub fn revoke(
        &mut self,
        caller: &AuthenticatedDevice,
        device_id: &str,
        app_env: AppEnvironment,
        workspace_id: &str,
    ) -> Result<bool> {
        if caller.as_str() != device_id {
            return Err(PushError::UnauthorizedDevice);
        }
        let removed = self.conn.execute(
            "DELETE FROM push_registration WHERE device_id = ?1 AND app_env = ?2 AND workspace_id = ?3",
            params![device_id, app_env.as_str(), workspace_id],
        )?;
        Ok(removed > 0)
    }

    /// Home control path, called when Home revokes a device certificate: drops every registration
    /// and blocks in-flight re-registration. Never expose this to device-authenticated callers.
    pub fn revoke_device(&mut self, device_id: &str) -> Result<usize> {
        check_id(device_id, "device_id")?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT OR IGNORE INTO push_revoked_device (device_id) VALUES (?1)", [device_id])?;
        let removed = tx.execute("DELETE FROM push_registration WHERE device_id = ?1", [device_id])?;
        tx.commit()?;
        Ok(removed)
    }

    /// Home control path, called after Home re-pairs a previously revoked device id.
    pub fn reinstate_device(&mut self, device_id: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM push_revoked_device WHERE device_id = ?1", [device_id])? > 0)
    }

    /// Active registrations of a device in a workspace: at most one per app environment.
    pub fn active(&self, device_id: &str, workspace_id: &str) -> Result<Vec<StoredRegistration>> {
        let mut st = self.conn.prepare_cached(
            "SELECT app_env, device_token, registered_at_ms FROM push_registration
             WHERE device_id = ?1 AND workspace_id = ?2 ORDER BY app_env",
        )?;
        let rows = st.query_map([device_id, workspace_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
        })?;
        rows.map(|row| {
            let (env, token, at) = row?;
            Ok(StoredRegistration {
                app_env: match env.as_str() {
                    "development" => AppEnvironment::Development,
                    "production" => AppEnvironment::Production,
                    _ => return Err(PushError::InvalidField("stored app_env")),
                },
                device_token: RedactedToken::new(token)?,
                registered_at_ms: u64::try_from(at)
                    .map_err(|_| PushError::InvalidField("registered_at_ms"))?,
            })
        })
        .collect()
    }

    /// Drops a token APNs reported dead, unless the device has replaced it in the meantime.
    pub fn remove_dead_token(
        &mut self,
        device_id: &str,
        app_env: AppEnvironment,
        workspace_id: &str,
        token: &RedactedToken,
    ) -> Result<bool> {
        let removed = self.conn.execute(
            "DELETE FROM push_registration
             WHERE device_id = ?1 AND app_env = ?2 AND workspace_id = ?3 AND device_token = ?4",
            params![device_id, app_env.as_str(), workspace_id, token.expose()],
        )?;
        Ok(removed > 0)
    }
}

/// Creates the database file owner-only before SQLite can create it with the umask. SQLite gives
/// its journal the same mode.
fn create_private_file(path: &Path) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        options.open(path)?.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    options.open(path)?;
    Ok(())
}
