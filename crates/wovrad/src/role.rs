//! The one role a daemon plays for a state directory (ADR-002 §1.7).
//!
//! Which machine decides about tasks must never depend on what happens to be reachable. The
//! role is therefore fixed at launch, written into the state directory, and every later
//! launch has to agree with it: a device paired with a remote Home cannot come up as a local
//! one because somebody forgot an option.

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, File, TryLockError},
    io::{self, Write},
    path::Path,
    str::FromStr,
};
use wovra_m1::{ErrorCode, M1Error, util::ensure_private_dir};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DaemonRoleMode {
    /// An always-on Home that belongs to no desktop.
    #[serde(rename = "standalone-home")]
    StandaloneHomeService,
    /// The Home runs inside the desktop's daemon, when the user starts it.
    #[default]
    EmbeddedHome,
    /// A client of a Home elsewhere. Never a Home itself, also not while that one is offline.
    #[serde(rename = "paired-remote")]
    PairedRemoteReplica,
}

impl DaemonRoleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StandaloneHomeService => "standalone-home",
            Self::EmbeddedHome => "embedded-home",
            Self::PairedRemoteReplica => "paired-remote",
        }
    }

    pub fn may_run_home(self) -> bool {
        self != Self::PairedRemoteReplica
    }

    /// A standalone Home decides itself. Naming a second Home for it is a mistake.
    pub(crate) fn check_remote_identity(self, configured: bool) -> Result<(), M1Error> {
        if self == Self::StandaloneHomeService && configured {
            return Err(conflict("a standalone Home cannot also use WOVRA_REMOTE_HOME_IDENTITY".into()));
        }
        Ok(())
    }

    /// Refuses what only a machine that is itself a Home may do.
    pub fn check_local_home(self, method: &str) -> Result<(), M1Error> {
        if self.may_run_home() {
            return Ok(());
        }
        Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_ROLE_MODE_FORBIDDEN: {method} is not available in mode {self}; its Home is remote"),
        ))
    }
}

impl fmt::Display for DaemonRoleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DaemonRoleMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        [Self::StandaloneHomeService, Self::EmbeddedHome, Self::PairedRemoteReplica]
            .into_iter()
            .find(|m| m.as_str() == s)
            .ok_or_else(|| {
                format!("ERR_ROLE_MODE_INVALID: unknown mode {s:?}; use standalone-home, embedded-home or paired-remote")
            })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleRecord {
    schema_version: u32,
    daemon_role_mode: DaemonRoleMode,
}

const RECORD: &str = "daemon-role.json";
const LIVE: &str = "daemon-role.lock";
const GATE: &str = "daemon-role.gate";

/// Holds the role of a state directory. Several daemons may share one (one per account and
/// workspace), as long as all have the same role.
#[derive(Debug)]
pub struct RoleGuard {
    mode: DaemonRoleMode,
    _live: File,
}

impl RoleGuard {
    pub fn mode(&self) -> DaemonRoleMode {
        self.mode
    }

    /// Claims `state_root` for `wanted`, or for the role it already has if none is named.
    pub fn claim(state_root: &Path, wanted: Option<DaemonRoleMode>) -> Result<Self, M1Error> {
        let dir = ensure_private_dir(state_root)?;
        let open = |name: &str| File::options().create(true).truncate(false).write(true).open(dir.join(name));
        // One claim at a time; released on return.
        let gate = open(GATE)?;
        gate.lock()?;
        let live = open(LIVE)?;
        let alone = match live.try_lock() {
            Ok(()) => {
                live.unlock()?;
                true
            }
            Err(TryLockError::WouldBlock) => false,
            Err(TryLockError::Error(e)) => return Err(e.into()),
        };
        let recorded = read_record(&dir.join(RECORD))?;
        let mode = match (recorded, wanted) {
            (Some(is), Some(want)) if is != want => {
                return Err(conflict(format!(
                    "{} is used by a daemon in mode {is} and cannot be opened in mode {want}; use another --state-dir",
                    dir.display()
                )));
            }
            (Some(is), _) => is,
            // Its record is gone while a daemon still runs on it: the role is not known.
            (None, _) if !alone => {
                return Err(conflict(format!("{} is in use, but {RECORD} is missing", dir.display())));
            }
            (None, want) => {
                let mode = want.unwrap_or_default();
                // Used before roles were recorded, and it was a Home then.
                if !mode.may_run_home() && has_home(&dir)? {
                    return Err(conflict(format!(
                        "{} holds a local Home and cannot be opened in mode {mode}; use another --state-dir",
                        dir.display()
                    )));
                }
                write_record(&dir, mode)?;
                mode
            }
        };
        live.lock_shared()?;
        Ok(Self { mode, _live: live })
    }
}

fn conflict(message: String) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_ROLE_MODE_CONFLICT: {message}"))
}

fn has_home(state_dir: &Path) -> io::Result<bool> {
    let homes = match fs::read_dir(state_dir.join("home")) {
        Ok(homes) => homes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for home in homes {
        if home?.path().join("home.db").try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_record(path: &Path) -> Result<Option<DaemonRoleMode>, M1Error> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // Guessing a role from a damaged record could turn a replica into a Home.
    match serde_json::from_slice::<RoleRecord>(&raw) {
        Ok(r) if r.schema_version == 1 => Ok(Some(r.daemon_role_mode)),
        Ok(r) => Err(conflict(format!("{} has unknown version {}", path.display(), r.schema_version))),
        Err(e) => Err(conflict(format!("{} is unreadable: {e}", path.display()))),
    }
}

fn write_record(dir: &Path, mode: DaemonRoleMode) -> Result<(), M1Error> {
    let record = RoleRecord { schema_version: 1, daemon_role_mode: mode };
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(&serde_json::to_vec(&record)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(RECORD)).map_err(|e| M1Error::from(e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use DaemonRoleMode::*;

    #[test]
    fn names_round_trip() {
        for mode in [StandaloneHomeService, EmbeddedHome, PairedRemoteReplica] {
            assert_eq!(mode.as_str().parse(), Ok(mode));
            assert_eq!(serde_json::to_value(mode).unwrap(), mode.as_str());
            assert_eq!(mode.check_local_home("m").is_ok(), mode != PairedRemoteReplica);
        }
        for bad in ["", "home", "EmbeddedHome", "paired-remote "] {
            assert!(bad.parse::<DaemonRoleMode>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_state_directory_keeps_its_role() {
        for role in [StandaloneHomeService, EmbeddedHome, PairedRemoteReplica] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("state");
            let first = RoleGuard::claim(&dir, Some(role)).unwrap();
            // Same role, for example for another workspace.
            let second = RoleGuard::claim(&dir, Some(role)).unwrap();
            for other in [StandaloneHomeService, EmbeddedHome, PairedRemoteReplica] {
                if other != role {
                    let e = RoleGuard::claim(&dir, Some(other)).unwrap_err();
                    assert!(e.to_string().contains("ERR_ROLE_MODE_CONFLICT"), "{e}");
                }
            }
            drop((first, second));
            // Also after everybody left, and an unnamed role is the recorded one.
            for other in [StandaloneHomeService, EmbeddedHome, PairedRemoteReplica] {
                assert_eq!(RoleGuard::claim(&dir, Some(other)).is_ok(), other == role);
            }
            assert_eq!(RoleGuard::claim(&dir, None).unwrap().mode(), role);
        }
    }

    #[test]
    fn an_older_directory_with_a_home_does_not_become_a_replica() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = ensure_private_dir(&tmp.path().join("state")).unwrap();
        fs::create_dir_all(dir.join("home/k")).unwrap();
        fs::write(dir.join("home/k/home.db"), "").unwrap();
        let e = RoleGuard::claim(&dir, Some(PairedRemoteReplica)).unwrap_err();
        assert!(e.to_string().contains("ERR_ROLE_MODE_CONFLICT"), "{e}");
        assert_eq!(RoleGuard::claim(&dir, None).unwrap().mode(), EmbeddedHome);
    }

    #[test]
    fn an_unknown_role_is_never_guessed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("state");
        let live = RoleGuard::claim(&dir, None).unwrap();
        assert_eq!(live.mode(), EmbeddedHome, "the default");
        fs::remove_file(dir.join(RECORD)).unwrap();
        for wanted in [None, Some(EmbeddedHome), Some(PairedRemoteReplica)] {
            assert!(RoleGuard::claim(&dir, wanted).is_err(), "record is missing while in use");
        }
        drop(live);
        for damaged in [
            "",
            "{}",
            r#"{"schema_version":2,"daemon_role_mode":"embedded-home"}"#,
            r#"{"schema_version":1,"daemon_role_mode":"x"}"#,
        ] {
            fs::write(dir.join(RECORD), damaged).unwrap();
            assert!(RoleGuard::claim(&dir, None).is_err(), "{damaged:?}");
        }
        fs::remove_file(dir.join(RECORD)).unwrap();
        assert_eq!(RoleGuard::claim(&dir, Some(PairedRemoteReplica)).unwrap().mode(), PairedRemoteReplica);
    }
}
