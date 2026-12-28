//! Durable registrations keyed by `(authenticated_device_id, app_env, workspace_id)`.
//!
//! Turning a binding off erases its token but keeps the row and its `registered_at_ms`, so a
//! delayed or replayed activation cannot switch push back on, even after a restart. Only a
//! strictly newer opt-in can.
//!
//! The device stamps `registered_at_ms` when the user makes the choice and `revoked_at_ms` when
//! it asks for a revocation. Never restamp on receipt, or a replay would look new.

use crate::{
    AppEnvironment, AuthenticatedDevice, PushError, PushRegistration, RedactedToken, RegistrationIntent,
    Result, protocol::check_id,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{path::Path, time::Duration};

/// Bounds how many bindings one device can have active.
pub const MAX_REGISTRATIONS_PER_DEVICE: i64 = 32;
/// Bounds how many bindings, including switched-off ones, are remembered for one device.
pub const MAX_BINDINGS_PER_DEVICE: i64 = 256;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS push_registration (
    device_id        TEXT NOT NULL,
    app_env          TEXT NOT NULL CHECK (app_env IN ('development', 'production')),
    workspace_id     TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('active', 'opted_out', 'revoked')),
    device_token     TEXT,
    registered_at_ms INTEGER NOT NULL,
    PRIMARY KEY (device_id, app_env, workspace_id),
    CHECK ((status = 'active') = (device_token IS NOT NULL))
) WITHOUT ROWID;
CREATE UNIQUE INDEX IF NOT EXISTS push_registration_token
    ON push_registration (device_token, app_env, workspace_id) WHERE device_token IS NOT NULL;
CREATE TABLE IF NOT EXISTS push_revoked_device (
    device_id     TEXT PRIMARY KEY,
    revoked_at_ms INTEGER NOT NULL,
    blocked       INTEGER NOT NULL
) WITHOUT ROWID;
";

/// Why a binding is off.
#[derive(Clone, Copy)]
enum Off {
    OptedOut,
    Revoked,
}

impl Off {
    fn as_str(self) -> &'static str {
        match self {
            Self::OptedOut => "opted_out",
            Self::Revoked => "revoked",
        }
    }
}

fn to_ms(value: u64, field: &'static str) -> Result<i64> {
    i64::try_from(value).map_err(|_| PushError::InvalidField(field))
}

fn count(conn: &Connection, device_id: &str, only_active: bool) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM push_registration WHERE device_id = ?1 AND (status = 'active' OR NOT ?2)",
        params![device_id, only_active],
        |r| r.get(0),
    )?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOutcome {
    Active,
    /// Push is off for this binding and its token is erased.
    OptedOut,
}

/// An active registration. Token and `registered_at_ms` together identify its revision.
#[derive(Debug, Clone, PartialEq, Eq)]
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

    /// Creates, updates or (when `push_enabled` is false) switches off the caller's own binding.
    ///
    /// Activation must be strictly newer than what is stored; repeating the stored active
    /// registration unchanged is a no-op. At equal times opting out wins, whichever came first.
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
            self.switch_off(caller, reg.app_env, &reg.workspace_id, reg.registered_at_ms, Off::OptedOut)?;
            return Ok(RegisterOutcome::OptedOut);
        }
        let Some(token) = &reg.device_token else {
            return Err(PushError::InvalidField("device_token"));
        };
        let (device, env, workspace) = (caller.as_str(), reg.app_env.as_str(), reg.workspace_id.as_str());
        let registered_at = to_ms(reg.registered_at_ms, "registered_at_ms")?;

        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revocation: Option<(i64, bool)> = tx
            .query_row(
                "SELECT revoked_at_ms, blocked FROM push_revoked_device WHERE device_id = ?1",
                [device],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match revocation {
            Some((_, true)) => return Err(PushError::UnauthorizedDevice),
            Some((revoked_at, false)) if registered_at <= revoked_at => {
                return Err(PushError::StaleRegistration);
            }
            _ => {}
        }
        let stored: Option<(Option<String>, i64)> = tx
            .query_row(
                "SELECT device_token, registered_at_ms FROM push_registration
                 WHERE device_id = ?1 AND app_env = ?2 AND workspace_id = ?3",
                params![device, env, workspace],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((stored_token, at)) = &stored {
            let stored_token = stored_token.as_deref().map(RedactedToken::new).transpose()?;
            if registered_at == *at && stored_token.as_ref() == Some(token) {
                return Ok(RegisterOutcome::Active);
            }
            if registered_at <= *at {
                return Err(PushError::StaleRegistration);
            }
        }
        let token_taken: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM push_registration
                            WHERE device_token = ?2 AND app_env = ?3 AND workspace_id = ?4 AND device_id <> ?1)",
            params![device, token.expose(), env, workspace],
            |r| r.get(0),
        )?;
        if token_taken {
            return Err(PushError::UnauthorizedDevice);
        }
        let already_active = matches!(&stored, Some((Some(_), _)));
        if (!already_active && count(&tx, device, true)? >= MAX_REGISTRATIONS_PER_DEVICE)
            || (stored.is_none() && count(&tx, device, false)? >= MAX_BINDINGS_PER_DEVICE)
        {
            return Err(PushError::RegistrationLimit);
        }
        tx.execute(
            "INSERT INTO push_registration
                 (device_id, app_env, workspace_id, status, device_token, registered_at_ms)
             VALUES (?1, ?2, ?3, 'active', ?4, ?5)
             ON CONFLICT (device_id, app_env, workspace_id) DO UPDATE SET
                 status = 'active', device_token = excluded.device_token,
                 registered_at_ms = excluded.registered_at_ms",
            params![device, env, workspace, token.expose(), registered_at],
        )?;
        tx.commit()?;
        Ok(RegisterOutcome::Active)
    }

    /// Switches one binding off. Only its own device may do so. Returns whether it was active.
    pub fn revoke(
        &mut self,
        caller: &AuthenticatedDevice,
        device_id: &str,
        app_env: AppEnvironment,
        workspace_id: &str,
        revoked_at_ms: u64,
    ) -> Result<bool> {
        if caller.as_str() != device_id {
            return Err(PushError::UnauthorizedDevice);
        }
        check_id(workspace_id, "workspace_id")?;
        self.switch_off(caller, app_env, workspace_id, revoked_at_ms, Off::Revoked)
    }

    /// Erases the token and records `at_ms`, even for a binding never seen before, so that an
    /// activation still in flight is recognized as stale.
    fn switch_off(
        &mut self,
        caller: &AuthenticatedDevice,
        app_env: AppEnvironment,
        workspace_id: &str,
        at_ms: u64,
        off: Off,
    ) -> Result<bool> {
        let at = to_ms(at_ms, "registered_at_ms")?;
        if app_env.apns_host().is_none() {
            return Ok(false); // This environment can never become active.
        }
        let (device, env) = (caller.as_str(), app_env.as_str());
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<(bool, i64)> = tx
            .query_row(
                "SELECT status = 'active', registered_at_ms FROM push_registration
                 WHERE device_id = ?1 AND app_env = ?2 AND workspace_id = ?3",
                params![device, env, workspace_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match stored {
            // The user has opted in again since.
            Some((true, stored_at)) if at < stored_at => return Err(PushError::StaleRegistration),
            Some((false, stored_at)) if at <= stored_at => return Ok(false),
            // Already off. A full table refuses new activations too, so nothing is lost.
            None if count(&tx, device, false)? >= MAX_BINDINGS_PER_DEVICE => return Ok(false),
            _ => {}
        }
        tx.execute(
            "INSERT INTO push_registration
                 (device_id, app_env, workspace_id, status, device_token, registered_at_ms)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)
             ON CONFLICT (device_id, app_env, workspace_id) DO UPDATE SET
                 status = excluded.status, device_token = NULL,
                 registered_at_ms = excluded.registered_at_ms",
            params![device, env, workspace_id, off.as_str(), at],
        )?;
        tx.commit()?;
        Ok(stored.is_some_and(|(active, _)| active))
    }

    /// Home control path, called when Home revokes a device certificate: erases every token and
    /// blocks the device. Never expose this to device-authenticated callers.
    /// Returns how many bindings were active.
    pub fn revoke_device(&mut self, device_id: &str, revoked_at_ms: u64) -> Result<usize> {
        check_id(device_id, "device_id")?;
        let revoked_at = to_ms(revoked_at_ms, "revoked_at_ms")?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO push_revoked_device (device_id, revoked_at_ms, blocked) VALUES (?1, ?2, 1)
             ON CONFLICT (device_id) DO UPDATE SET
                 revoked_at_ms = max(revoked_at_ms, excluded.revoked_at_ms), blocked = 1",
            params![device_id, revoked_at],
        )?;
        let revoked = tx.execute(
            "UPDATE push_registration SET status = 'revoked', device_token = NULL
             WHERE device_id = ?1 AND status = 'active'",
            [device_id],
        )?;
        tx.commit()?;
        Ok(revoked)
    }

    /// Home control path, called after Home re-pairs a previously revoked device id. Only
    /// registrations newer than the revocation are accepted afterwards.
    pub fn reinstate_device(&mut self, device_id: &str) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE push_revoked_device SET blocked = 0 WHERE device_id = ?1 AND blocked = 1",
            [device_id],
        )?;
        Ok(changed > 0)
    }

    /// Active registrations of a device in a workspace: at most one per app environment.
    pub fn active(&self, device_id: &str, workspace_id: &str) -> Result<Vec<StoredRegistration>> {
        let mut st = self.conn.prepare_cached(
            "SELECT app_env, device_token, registered_at_ms FROM push_registration
             WHERE device_id = ?1 AND workspace_id = ?2 AND status = 'active' ORDER BY app_env",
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

    /// Whether exactly this revision of the binding is still active.
    pub fn is_current(&self, device_id: &str, workspace_id: &str, reg: &StoredRegistration) -> Result<bool> {
        Ok(self.active(device_id, workspace_id)?.contains(reg))
    }

    /// Erases a token APNs reported dead, unless the device has registered again since.
    pub fn expire_token(
        &mut self,
        device_id: &str,
        workspace_id: &str,
        reg: &StoredRegistration,
    ) -> Result<bool> {
        let changed = self.conn.execute(
            "UPDATE push_registration SET status = 'revoked', device_token = NULL
             WHERE device_id = ?1 AND app_env = ?2 AND workspace_id = ?3
               AND device_token = ?4 AND registered_at_ms = ?5",
            params![
                device_id,
                reg.app_env.as_str(),
                workspace_id,
                reg.device_token.expose(),
                to_ms(reg.registered_at_ms, "registered_at_ms")?
            ],
        )?;
        Ok(changed > 0)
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
