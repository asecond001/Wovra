//! The one role a daemon plays for an account's workspace (ADR-002 §1.7).
//!
//! Which machine decides about tasks must never depend on what happens to be reachable. The
//! role is therefore fixed at launch and written down per (account, workspace), and every
//! later launch has to agree with it. If the record is missing although this device already
//! belongs to a Home, nobody guesses: the launch is refused until the role is named.
//!
//! The record of a machine that is a Home also names that Home. The name is random, so that two
//! machines with the same account and workspace are never taken for one another.

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, File, TryLockError},
    io::{self, Write},
    path::{Path, PathBuf},
    str::FromStr,
};
use wovra_m1::{
    ErrorCode, M1Error,
    util::{ensure_private_dir, sha256_hex},
};
use wovra_net::PairedIdentity;
use wovra_protocol::is_home_id;
use wovra_store::{HomeLineage, home_lineage, replica_origin};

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

    /// A machine that is a Home decides itself. Naming a second Home for it is a mistake.
    pub(crate) fn check_remote_identity(self, configured: bool) -> Result<(), M1Error> {
        if self.may_run_home() && configured {
            return Err(conflict(format!(
                "mode {self} runs its own Home and cannot also use WOVRA_REMOTE_HOME_IDENTITY; use --mode paired-remote"
            )));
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleRecord {
    schema_version: u32,
    daemon_role_mode: DaemonRoleMode,
    /// The Home this machine is, or will be once it is started. Missing in the record of a replica
    /// and in those from before it was written down.
    #[serde(default, deserialize_with = "written_id", skip_serializing_if = "Option::is_none")]
    home_id: Option<String>,
}

/// Only a missing field is an old record. One that is there has to say something.
fn written_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// Which account's workspace a role is for, and where to look for traces of an earlier one.
#[derive(Debug, Clone, Copy)]
pub struct RoleBinding<'a> {
    pub account: &'a str,
    pub workspace: &'a str,
    pub replica_path: &'a Path,
    /// The file with this device's identity at a remote Home, if this launch names one.
    pub remote_identity: Option<&'a Path>,
}

impl RoleBinding<'_> {
    /// Digests, so that names cannot collide or leave the directory.
    pub(crate) fn file_stem(&self) -> String {
        let part = |s: &str| sha256_hex(s.as_bytes())[..32].to_owned();
        format!("{}_{}", part(self.account), part(self.workspace))
    }

    fn home_key(&self) -> String {
        sha256_hex(serde_json::json!([self.account, self.workspace]).to_string().as_bytes())
    }

    /// Where the embedded Home of this binding keeps its data.
    pub fn home_dir(&self, state_root: &Path) -> PathBuf {
        state_root.join("home").join(&self.home_key()[..24])
    }

    /// Where the projects, sessions and handoffs of this binding are kept.
    pub(crate) fn workbench_dir(&self, state_root: &Path) -> PathBuf {
        state_root.join("workbench").join(&self.home_key()[..24])
    }

    /// Where the role of this binding is recorded.
    pub(crate) fn role_record(&self, state_root: &Path) -> PathBuf {
        state_root.join("roles").join(format!("{}.role.json", self.file_stem()))
    }

    /// What earlier versions called the Home of this binding, on every machine alike.
    fn shared_home_id(&self) -> String {
        format!("home-{}", &self.home_key()[..12])
    }

    fn traces(&self, state_root: &Path) -> Result<Traces, M1Error> {
        let origin = replica_origin(self.replica_path)
            .map_err(|e| M1Error::new(ErrorCode::Io, format!("{}: {e}", self.replica_path.display())))?
            .unwrap_or_default();
        // Somebody else's replica says nothing about this binding. Opening it is refused later.
        let ours =
            origin.owner.is_none_or(|o| o.account_id == self.account && o.workspace_id == self.workspace);
        // A replica has an owner from its first launch on, long before it has met a Home.
        let used = (ours && self.replica_path.try_exists()?)
            || self.workbench_dir(state_root).try_exists()?
            || self.home_dir(state_root).try_exists()?;
        let dir = self.home_dir(state_root);
        let home = dir.join("home.db");
        let lineage = home_lineage(&home)
            .map_err(|e| M1Error::new(ErrorCode::Io, format!("{}: {e}", home.display())))?;
        Ok(Traces {
            local_home: lineage.is_some() || dir.join("pki").join("home.key").try_exists()?,
            lineage: lineage.unwrap_or_default(),
            replica_of: origin.home_id.filter(|_| ours),
            used,
        })
    }

    /// An identity for another workspace is refused. One that cannot be read yet says nothing;
    /// using it fails with the reason.
    fn check_identity_workspace(&self) -> Result<(), M1Error> {
        match self.remote_identity.map(|path| load_remote_identity(path, self.workspace)) {
            Some(Err(e)) if e.message().contains(ERR_REMOTE_WORKSPACE) => Err(conflict(e.message().into())),
            _ => Ok(()),
        }
    }
}

/// What an earlier daemon left behind for a binding.
struct Traces {
    /// Files of a Home. Enough to refuse to be a replica, but they do not say which Home it was.
    local_home: bool,
    /// What the database of the local Home says, the current id first. Only that proves what belongs
    /// to it. Empty if there is none or it was never set up.
    lineage: HomeLineage,
    replica_of: Option<String>,
    /// Whether any daemon ever ran for this binding.
    used: bool,
}

/// Holds the role of one binding for as long as its daemon runs.
#[derive(Debug)]
pub struct RoleGuard {
    mode: DaemonRoleMode,
    home_id: Option<String>,
    /// What is not on record yet, and where it belongs.
    unwritten: Option<(PathBuf, RoleRecord)>,
    _live: File,
}

impl RoleGuard {
    pub fn mode(&self) -> DaemonRoleMode {
        self.mode
    }

    /// The Home this machine is, also before it was ever started. `None` for a replica.
    pub fn home_id(&self) -> Option<&str> {
        self.home_id.as_deref()
    }

    /// Claims the binding for `wanted`, or for the role it already has if none is named. Runs
    /// before anything of the binding is opened for writing, and writes nothing down until `keep`:
    /// a launch that fails or is killed before leaves the record as it was.
    pub fn claim(
        state_root: &Path,
        binding: &RoleBinding<'_>,
        wanted: Option<DaemonRoleMode>,
    ) -> Result<Self, M1Error> {
        if let Some(want) = wanted {
            want.check_remote_identity(binding.remote_identity.is_some())?;
        }
        let root = ensure_private_dir(state_root)?;
        let dir = ensure_private_dir(&root.join("roles"))?;
        let record = binding.role_record(&root);
        let agrees = |recorded: Option<DaemonRoleMode>| match (recorded, wanted) {
            (Some(is), Some(want)) if is != want => Err(conflict(format!(
                "workspace {:?} of account {:?} is in mode {is} here and cannot be opened in mode {want}; use another --state-dir",
                binding.workspace, binding.account,
            ))),
            _ => Ok(()),
        };
        let live = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{}.lock", binding.file_stem())))?;
        match try_lock_briefly(&live) {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                agrees(read_record(&record)?.map(|r| r.daemon_role_mode))?;
                return Err(M1Error::new(
                    ErrorCode::StateLocked,
                    "another daemon already serves this workspace",
                ));
            }
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        let before = read_record(&record)?;
        let recorded = before.as_ref().map(|r| r.daemon_role_mode);
        agrees(recorded)?;
        let traces = binding.traces(&root)?;
        let mode = match recorded.or(wanted) {
            Some(mode) => mode,
            None => {
                let reason = if binding.remote_identity.is_some() {
                    "WOVRA_REMOTE_HOME_IDENTITY is set".to_owned()
                } else if traces.local_home {
                    "it already has a local Home".to_owned()
                } else if let Some(home) = &traces.replica_of {
                    format!("its replica belongs to Home {home:?}")
                } else if traces.used {
                    "it was used before".to_owned()
                } else {
                    String::new()
                };
                if !reason.is_empty() {
                    return Err(M1Error::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "ERR_ROLE_MODE_AMBIGUOUS: no role is recorded for workspace {:?} of account {:?}, but {reason}; name it once with --mode",
                            binding.workspace, binding.account,
                        ),
                    ));
                }
                DaemonRoleMode::default()
            }
        };
        mode.check_remote_identity(binding.remote_identity.is_some())?;
        binding.check_identity_workspace()?;
        if !mode.may_run_home() && traces.local_home {
            return Err(conflict(format!(
                "workspace {:?} has a local Home and cannot be opened in mode {mode}; use another --state-dir",
                binding.workspace
            )));
        }
        let HomeLineage { workspace_id, home_ids } = &traces.lineage;
        if let Some(other) = workspace_id.as_deref().filter(|w| *w != binding.workspace) {
            return Err(conflict(format!(
                "the local Home is one of workspace {other:?} and cannot be opened for {:?}; restore it for the workspace it belongs to",
                binding.workspace
            )));
        }
        let known = before.as_ref().and_then(|r| r.home_id.clone());
        let home_id = match home_ids.first() {
            _ if !mode.may_run_home() => None,
            Some(id) => {
                if let Some(other) = known.as_ref().filter(|k| !home_ids.contains(k)) {
                    return Err(conflict(format!(
                        "the role record names Home {other:?}, but the local Home is {id:?} and was not restored from it; bring back the right Home, or move {} away and name the role once with --mode",
                        record.display()
                    )));
                }
                Some(id.clone())
            }
            // It was copied from a database that is gone. The name alone proves nothing, as every
            // machine had it.
            None if known.as_ref().is_some_and(|id| *id == binding.shared_home_id()) => {
                return Err(conflict(format!(
                    "the database of the local Home {:?} is missing or empty; bring back its home.db, or, to start with a new Home, move {} away, name the role once with --mode and use another --db",
                    binding.shared_home_id(),
                    record.display()
                )));
            }
            None => Some(known.map_or_else(new_home_id, Ok)?),
        };
        if let Some(id) =
            home_id.as_ref().filter(|id| id.trim().is_empty() || id.chars().any(char::is_control))
        {
            return Err(conflict(format!("{id:?} is no name for a Home")));
        }
        // Whatever is recorded, and whether or not there is a local Home: data of another Home
        // must not be mixed with that of this one. The name all Homes once had in common proves
        // nothing: without a database that says so, it may be that of another machine.
        let own = |id: &String| home_ids.contains(id) || home_id.as_ref() == Some(id);
        if let Some(home) = &traces.replica_of
            && mode.may_run_home() != own(home)
        {
            return Err(conflict(format!(
                "the replica belongs to Home {home:?} and cannot be opened in mode {mode}; use another --db, or bring back the home.db of that Home if it was this machine's"
            )));
        }
        // An earlier version may have restored a Home under a name no device accepts. It still starts,
        // so that a backup of it can be restored under another one, and only its database says so.
        let on_record = home_id.clone().filter(|id| is_home_id(id));
        let now = RoleRecord { schema_version: 1, daemon_role_mode: mode, home_id: on_record };
        let unwritten = (before.as_ref() != Some(&now)).then_some((record, now));
        Ok(Self { mode, home_id, unwritten, _live: live })
    }

    /// Writes the role down, once the launch has succeeded.
    pub fn keep(&mut self) -> Result<(), M1Error> {
        if let Some((path, record)) = &self.unwritten {
            write_json(path, record)?;
            self.unwritten = None;
        }
        Ok(())
    }
}

const ERR_REMOTE_WORKSPACE: &str = "ERR_REMOTE_HOME_WORKSPACE";

/// Reads this device's identity at a remote Home. It has to be one for `workspace`.
pub(crate) fn load_remote_identity(path: &Path, workspace: &str) -> Result<PairedIdentity, M1Error> {
    let raw = fs::read_to_string(path).map_err(|e| {
        M1Error::new(ErrorCode::Io, format!("ERR_REMOTE_HOME_IDENTITY: cannot read {path:?}: {e}"))
    })?;
    let id: PairedIdentity = serde_json::from_str(&raw).map_err(|e| {
        M1Error::new(
            ErrorCode::InvalidArgument,
            format!("ERR_REMOTE_HOME_IDENTITY: invalid identity JSON: {e}"),
        )
    })?;
    if id.workspace != workspace {
        return Err(M1Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "{ERR_REMOTE_WORKSPACE}: the remote Home identity is for workspace {:?}, not {workspace:?}",
                id.workspace
            ),
        ));
    }
    Ok(id)
}

/// A child process holds copies of all locks between its fork and its exec. That is no daemon,
/// so a lock counts as taken only if it stays so. On a busy machine the first start of a program
/// was seen to take 600 ms.
pub(crate) fn try_lock_briefly(file: &File) -> Result<(), TryLockError> {
    for _ in 0..100 {
        match file.try_lock() {
            Err(TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(15)),
            other => return other,
        }
    }
    file.try_lock()
}

fn new_home_id() -> Result<String, M1Error> {
    let random = wovra_net::pki::random_bytes(16)
        .map_err(|e| M1Error::new(ErrorCode::Internal, format!("cannot name the Home: {e}")))?;
    Ok(format!("home-{}", wovra_protocol::hex(&random)))
}

fn conflict(message: String) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_ROLE_MODE_CONFLICT: {message}"))
}

fn read_record(path: &Path) -> Result<Option<RoleRecord>, M1Error> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // Guessing a role from a damaged record could turn a replica into a Home.
    match serde_json::from_slice::<RoleRecord>(&raw) {
        Ok(r) if r.schema_version == 1 => match &r.home_id {
            Some(id) if !is_home_id(id) || !r.daemon_role_mode.may_run_home() => {
                Err(conflict(format!("{} names a Home that cannot be", path.display())))
            }
            _ => Ok(Some(r)),
        },
        Ok(r) => Err(conflict(format!("{} has unknown version {}", path.display(), r.schema_version))),
        Err(e) => Err(conflict(format!("{} is unreadable: {e}", path.display()))),
    }
}

/// The only binding that had a role under this state root before there was a database of sessions for
/// each, named like its record. Later versions wrote the name of its Home down in the same launch in
/// which they gave a binding its own database. So whoever has either of them has either taken the
/// shared one over then, or was refused it.
pub(crate) fn only_early_binding(state_root: &Path) -> Result<Option<String>, M1Error> {
    let entries = |dir: &str| match fs::read_dir(state_root.join(dir)) {
        Ok(all) => all.map(|e| Ok(e?.path())).collect::<io::Result<Vec<_>>>(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e),
    };
    // A copy that is still marked is from a launch that failed.
    let own_database = |dir: &PathBuf| !dir.join("workbench_v2.db.adopting").exists();
    if entries("workbench")?.iter().any(own_database) {
        return Ok(None);
    }
    let name = |p: &PathBuf| Some(p.file_name()?.to_str()?.strip_suffix(".role.json")?.to_owned());
    let records: Vec<_> = entries("roles")?.into_iter().filter_map(|p| Some((name(&p)?, p))).collect();
    let [(stem, path)] = &records[..] else { return Ok(None) };
    let early = matches!(read_record(path), Ok(Some(RoleRecord { home_id: None, .. })));
    Ok(early.then(|| stem.clone()))
}

pub(crate) fn write_json(path: &Path, record: &impl Serialize) -> Result<(), M1Error> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    tmp.write_all(&serde_json::to_vec(record)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| M1Error::from(e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use DaemonRoleMode::*;
    use wovra_client::WovraClient;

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

    /// A launch that succeeds if its claim does.
    fn claim(
        dir: &Path,
        binding: &RoleBinding<'_>,
        wanted: Option<DaemonRoleMode>,
    ) -> Result<RoleGuard, M1Error> {
        let mut role = RoleGuard::claim(dir, binding, wanted)?;
        role.keep()?;
        Ok(role)
    }

    struct Fixture {
        dir: PathBuf,
        replica: PathBuf,
        _tmp: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            Self { dir: tmp.path().join("state"), replica: tmp.path().join("replica.db"), _tmp: tmp }
        }

        fn binding<'a>(&'a self, account: &'a str, workspace: &'a str) -> RoleBinding<'a> {
            RoleBinding { account, workspace, replica_path: &self.replica, remote_identity: None }
        }

        fn claim(&self, wanted: Option<DaemonRoleMode>) -> Result<RoleGuard, M1Error> {
            claim(&self.dir, &self.binding("a", "w"), wanted)
        }

        fn record(&self) -> PathBuf {
            self.dir.join("roles").join(format!("{}.role.json", self.binding("a", "w").file_stem()))
        }

        fn add_local_home(&self) {
            let home = self.binding("a", "w").home_dir(&self.dir);
            ensure_private_dir(&self.dir).unwrap();
            fs::create_dir_all(&home).unwrap();
            fs::write(home.join("home.db"), "").unwrap();
        }

        /// What is left of a Home whose database is gone.
        fn add_home_key(&self) {
            let pki = self.binding("a", "w").home_dir(&self.dir).join("pki");
            ensure_private_dir(&self.dir).unwrap();
            fs::create_dir_all(&pki).unwrap();
            fs::write(pki.join("home.key"), "key").unwrap();
        }

        /// The record of a version that did not name the Home yet.
        fn add_old_record(&self, mode: DaemonRoleMode) -> String {
            ensure_private_dir(&ensure_private_dir(&self.dir).unwrap().join("roles")).unwrap();
            let record = format!(r#"{{"schema_version":1,"daemon_role_mode":"{mode}"}}"#);
            fs::write(self.record(), &record).unwrap();
            record
        }

        /// A database of the Home with this identity.
        fn add_home_of(&self, home_id: &str) {
            let mut cfg = wovra_net::HomeServerConfig::local(self.binding("a", "w").home_dir(&self.dir), "w");
            cfg.home_id = home_id.into();
            ensure_private_dir(&self.dir).unwrap();
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                wovra_net::HomeServer::start(cfg).await.unwrap().stop().await;
            });
        }

        fn legacy_id(&self) -> String {
            self.binding("a", "w").shared_home_id()
        }

        /// A replica that has met the Home with this identity.
        fn add_replica_of(&self, home_id: &str) {
            let client = WovraClient::open(&self.replica).unwrap();
            let welcome = wovra_protocol::envelope(
                "w",
                "m1",
                wovra_protocol::v1::envelope::Body::Welcome(wovra_protocol::v1::Welcome {
                    version: wovra_protocol::PROTOCOL_VERSION,
                    max_frame_bytes: wovra_protocol::DEFAULT_MAX_FRAME as u32,
                    mode: wovra_protocol::v1::HomeMode::Active as i32,
                    home: Some(wovra_protocol::v1::HomeIdentity { home_id: home_id.into(), epoch: 1 }),
                    ..Default::default()
                }),
            );
            client.receive(&wovra_protocol::encode(&welcome).unwrap()).unwrap();
        }
    }

    fn code(r: Result<RoleGuard, M1Error>) -> String {
        let message = r.unwrap_err().to_string();
        message
            .split(": ")
            .find(|part| part.starts_with("ERR_ROLE") || part.starts_with("ERR_STATE"))
            .unwrap()
            .into()
    }

    #[test]
    fn a_binding_keeps_its_role() {
        for role in [StandaloneHomeService, EmbeddedHome, PairedRemoteReplica] {
            let f = Fixture::new();
            let first = f.claim(Some(role)).unwrap();
            assert_eq!(code(f.claim(Some(role))), "ERR_STATE_LOCKED", "one daemon per binding");
            for other in [StandaloneHomeService, EmbeddedHome, PairedRemoteReplica] {
                if other != role {
                    assert_eq!(code(f.claim(Some(other))), "ERR_ROLE_MODE_CONFLICT", "while it runs");
                }
            }
            drop(first);
            for other in [StandaloneHomeService, EmbeddedHome, PairedRemoteReplica] {
                match f.claim(Some(other)) {
                    Ok(_) => assert_eq!(other, role, "after it left"),
                    e => assert_eq!((code(e).as_str(), other != role), ("ERR_ROLE_MODE_CONFLICT", true)),
                }
            }
            assert_eq!(f.claim(None).unwrap().mode(), role);
        }
    }

    #[test]
    fn bindings_in_one_directory_have_their_own_roles() {
        let f = Fixture::new();
        // The last two would be one name if the parts were only joined.
        let all = [("a", "w"), ("a", "w2"), ("b", "w"), ("a_b", "c"), ("a", "b_c")];
        let modes =
            [EmbeddedHome, PairedRemoteReplica, StandaloneHomeService, PairedRemoteReplica, EmbeddedHome];
        let live: Vec<_> = all
            .iter()
            .zip(modes)
            .map(|((a, w), mode)| claim(&f.dir, &f.binding(a, w), Some(mode)).unwrap())
            .collect();
        drop(live);
        for ((a, w), mode) in all.iter().zip(modes) {
            assert_eq!(claim(&f.dir, &f.binding(a, w), None).unwrap().mode(), mode, "{a} {w}");
        }
    }

    #[test]
    fn a_lost_record_is_not_replaced_by_a_guess() {
        // A remote identity.
        let f = Fixture::new();
        let missing = f.dir.join("remote.json");
        let remote = RoleBinding { remote_identity: Some(&missing), ..f.binding("a", "w") };
        assert_eq!(code(claim(&f.dir, &remote, None)), "ERR_ROLE_MODE_AMBIGUOUS");
        for home in [StandaloneHomeService, EmbeddedHome] {
            assert_eq!(code(claim(&f.dir, &remote, Some(home))), "ERR_ROLE_MODE_CONFLICT");
        }
        assert!(!f.record().exists(), "a refused launch leaves no role");
        drop(claim(&f.dir, &remote, Some(PairedRemoteReplica)).unwrap());
        assert_eq!(claim(&f.dir, &remote, None).unwrap().mode(), PairedRemoteReplica);
        fs::remove_file(f.record()).unwrap();
        assert_eq!(code(claim(&f.dir, &remote, None)), "ERR_ROLE_MODE_AMBIGUOUS");

        // A replica that belongs to a Home elsewhere.
        let f = Fixture::new();
        f.add_replica_of("home-elsewhere");
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_AMBIGUOUS");
        assert_eq!(code(f.claim(Some(EmbeddedHome))), "ERR_ROLE_MODE_CONFLICT");
        assert_eq!(f.claim(Some(PairedRemoteReplica)).unwrap().mode(), PairedRemoteReplica);

        // One that belongs to the Home of this very binding.
        let f = Fixture::new();
        f.add_home_of("home-here");
        f.add_replica_of("home-here");
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_AMBIGUOUS");
        assert_eq!(code(f.claim(Some(PairedRemoteReplica))), "ERR_ROLE_MODE_CONFLICT");
        assert_eq!(f.claim(Some(EmbeddedHome)).unwrap().mode(), EmbeddedHome);

        // A local Home, or only its key.
        let f = Fixture::new();
        f.add_home_key();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_AMBIGUOUS");
        assert_eq!(code(f.claim(Some(PairedRemoteReplica))), "ERR_ROLE_MODE_CONFLICT");
        let f = Fixture::new();
        f.add_local_home();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_AMBIGUOUS");
        assert_eq!(code(f.claim(Some(PairedRemoteReplica))), "ERR_ROLE_MODE_CONFLICT");
        assert_eq!(f.claim(Some(EmbeddedHome)).unwrap().mode(), EmbeddedHome);
        // Another binding of the same directory is not affected.
        let other = RoleBinding { account: "b", ..f.binding("a", "w") };
        assert_eq!(claim(&f.dir, &other, None).unwrap().mode(), EmbeddedHome);
    }

    #[test]
    fn a_recorded_home_takes_no_remote_identity() {
        for home in [StandaloneHomeService, EmbeddedHome] {
            let f = Fixture::new();
            drop(f.claim(Some(home)).unwrap());
            let missing = f.dir.join("remote.json");
            let remote = RoleBinding { remote_identity: Some(&missing), ..f.binding("a", "w") };
            assert_eq!(code(claim(&f.dir, &remote, None)), "ERR_ROLE_MODE_CONFLICT");
        }
    }

    #[test]
    fn a_foreign_replica_is_refused_whatever_else_is_there() {
        // The role is recorded, then the replica is exchanged.
        let f = Fixture::new();
        drop(f.claim(Some(EmbeddedHome)).unwrap());
        f.add_replica_of("home-elsewhere");
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT");
        // A local Home does not make it any better.
        f.add_local_home();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT");
        assert_eq!(code(f.claim(Some(EmbeddedHome))), "ERR_ROLE_MODE_CONFLICT");

        // The replica of one new machine in another one of the same name.
        let (one, two) = (Fixture::new(), Fixture::new());
        let id = one.claim(None).unwrap().home_id().unwrap().to_owned();
        two.add_replica_of(&id);
        assert_eq!(code(two.claim(Some(EmbeddedHome))), "ERR_ROLE_MODE_CONFLICT");
        assert!(!two.record().exists());
    }

    #[test]
    fn every_home_has_a_name_of_its_own_and_keeps_it() {
        let mut names = std::collections::BTreeSet::new();
        for role in [EmbeddedHome, StandaloneHomeService, EmbeddedHome] {
            let f = Fixture::new();
            // Nothing is left of a launch that failed, so also not its name.
            let failed = RoleGuard::claim(&f.dir, &f.binding("a", "w"), Some(role)).unwrap();
            names.insert(failed.home_id().unwrap().to_owned());
            drop(failed);
            assert!(!f.record().exists());
            let id = f.claim(Some(role)).unwrap().home_id().unwrap().to_owned();
            assert!(id.len() == "home-".len() + 32 && id != f.legacy_id(), "{id}");
            assert_eq!(f.claim(None).unwrap().home_id(), Some(&*id));
            // Its database, once there is one, does not change that.
            f.add_home_of(&id);
            f.add_replica_of(&id);
            assert_eq!(f.claim(None).unwrap().home_id(), Some(&*id));
            names.insert(id);
        }
        assert_eq!(names.len(), 6);
    }

    #[test]
    fn a_replica_is_no_home_and_goes_on_with_one_of_the_old_common_name() {
        let f = Fixture::new();
        let first = f.claim(Some(PairedRemoteReplica)).unwrap();
        assert_eq!(first.home_id(), None);
        drop(first);
        assert!(!fs::read_to_string(f.record()).unwrap().contains("home_id"));
        // The Home elsewhere was named by a version that called all of them the same.
        f.add_replica_of(&f.legacy_id());
        for wanted in [None, Some(PairedRemoteReplica)] {
            assert_eq!(f.claim(wanted).unwrap().mode(), PairedRemoteReplica);
        }
        // Also with a record from then, which stays as it is.
        let old = f.add_old_record(PairedRemoteReplica);
        assert_eq!(f.claim(None).unwrap().home_id(), None);
        assert_eq!(fs::read_to_string(f.record()).unwrap(), old);
    }

    #[test]
    fn an_update_keeps_the_name_of_a_home_that_exists() {
        // The database says it, whatever the name is.
        for id in [Fixture::new().legacy_id(), "home-restored".to_owned()] {
            let f = Fixture::new();
            f.add_home_of(&id);
            f.add_replica_of(&id);
            let old = f.add_old_record(EmbeddedHome);
            // A launch that fails leaves the record as it was.
            drop(RoleGuard::claim(&f.dir, &f.binding("a", "w"), None).unwrap());
            assert_eq!(read_record(&f.record()).unwrap().unwrap().home_id, None, "{old}");
            for _ in 0..2 {
                assert_eq!(f.claim(None).unwrap().home_id(), Some(&*id));
            }
            assert_eq!(code(f.claim(Some(PairedRemoteReplica))), "ERR_ROLE_MODE_CONFLICT");
        }
        // Never started, it gets a new one.
        let f = Fixture::new();
        f.add_old_record(EmbeddedHome);
        let id = f.claim(None).unwrap().home_id().unwrap().to_owned();
        assert_ne!(id, f.legacy_id());
        assert_eq!(f.claim(None).unwrap().home_id(), Some(&*id));
        // Without a database that says so, the replica may be that of another machine. Files that
        // are only there prove nothing.
        let f = Fixture::new();
        f.add_old_record(EmbeddedHome);
        f.add_replica_of(&f.legacy_id());
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT");
        f.add_home_key();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT", "a key");
        f.add_local_home();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT", "an empty database");
        assert_eq!(code(f.claim(Some(EmbeddedHome))), "ERR_ROLE_MODE_CONFLICT", "an empty database");
        assert_eq!(read_record(&f.record()).unwrap().unwrap().home_id, None);
        // One that has a schema but was never set up is no better.
        let home = f.binding("a", "w").home_dir(&f.dir);
        fs::remove_file(home.join("home.db")).unwrap();
        drop(wovra_store::HomeDb::open(&home, wovra_store::Durability::Off).unwrap());
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT", "a database without a Home");
        // The one that belongs to it is.
        fs::remove_dir_all(&home).unwrap();
        f.add_home_of(&f.legacy_id());
        assert_eq!(f.claim(None).unwrap().home_id(), Some(&*f.legacy_id()));

        // The record has the name now. That is a copy, and no better without the database.
        let named = fs::read_to_string(f.record()).unwrap();
        assert!(named.contains(&f.legacy_id()));
        let db = home.join("home.db");
        for lost in ["missing", "empty", "never set up"] {
            fs::remove_file(&db).unwrap();
            match lost {
                "empty" => fs::write(&db, "").unwrap(),
                "never set up" => {
                    drop(wovra_store::HomeDb::open(&home, wovra_store::Durability::Off).unwrap())
                }
                _ => {}
            }
            for wanted in [None, Some(EmbeddedHome), None] {
                assert_eq!(code(f.claim(wanted)), "ERR_ROLE_MODE_CONFLICT", "{lost}");
            }
            assert_eq!(fs::read_to_string(f.record()).unwrap(), named, "{lost}");
            if lost == "missing" {
                fs::write(&db, "").unwrap();
            }
        }
        // Also if its replica is gone: nobody may be called that again.
        fs::remove_file(&f.replica).unwrap();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT");
        // Said explicitly, it is a new Home with a name of its own.
        fs::remove_file(f.record()).unwrap();
        assert_ne!(f.claim(Some(EmbeddedHome)).unwrap().home_id(), Some(&*f.legacy_id()));
    }

    #[test]
    fn a_home_of_another_workspace_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let backup = tmp.path().join("home.wovrabk");
        let mut cfg = wovra_net::HomeServerConfig::local(tmp.path().join("old"), "w2");
        cfg.home_id = "home-a".into();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let srv = wovra_net::HomeServer::start(cfg).await.unwrap();
            srv.runtime().create_encrypted_backup(&backup, "a passphrase").unwrap();
            srv.stop().await;
        });
        for (workspace, fits) in [("w", false), ("w2", true)] {
            for recorded in [false, true] {
                let f = Fixture::new();
                let binding = f.binding("a", workspace);
                if recorded {
                    drop(claim(&f.dir, &binding, Some(EmbeddedHome)).unwrap());
                    let old = r#"{"schema_version":1,"daemon_role_mode":"embedded-home"}"#;
                    fs::write(binding.role_record(&f.dir), old).unwrap();
                }
                let before = fs::read(binding.role_record(&f.dir)).ok();
                let home = binding.home_dir(&f.dir);
                ensure_private_dir(&f.dir).unwrap();
                fs::create_dir_all(home.parent().unwrap()).unwrap();
                let now = wovra_core::Now { mono_ms: 0, wall_ms: 1 };
                wovra_store::restore_encrypted_backup(&backup, "a passphrase", &home, "home-b", now).unwrap();
                match claim(&f.dir, &binding, Some(EmbeddedHome)) {
                    Ok(role) => assert!(fits && role.home_id() == Some("home-b"), "{workspace}"),
                    e => {
                        assert!(!fits && code(e) == "ERR_ROLE_MODE_CONFLICT", "{workspace}");
                        assert_eq!(fs::read(binding.role_record(&f.dir)).ok(), before);
                    }
                }
            }
        }
    }

    #[test]
    fn a_home_restored_under_an_odd_name_by_an_earlier_version_still_starts() {
        for name in ["h".repeat(300), "家".to_owned(), "Zuhause 2".to_owned()] {
            let f = Fixture::new();
            f.add_home_of(&name);
            for wanted in [Some(EmbeddedHome), None, None] {
                assert_eq!(f.claim(wanted).unwrap().home_id(), Some(&*name));
            }
        }
    }

    #[test]
    fn a_restored_home_agrees_with_the_record_or_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let backup = tmp.path().join("home.wovrabk");
        let mut cfg = wovra_net::HomeServerConfig::local(tmp.path().join("old"), "w");
        cfg.home_id = "home-a".into();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let srv = wovra_net::HomeServer::start(cfg).await.unwrap();
            srv.runtime().create_encrypted_backup(&backup, "a passphrase").unwrap();
            srv.stop().await;
        });
        for recorded in ["home-x", "home-a", "home-b"] {
            for replica_of in [None, Some("home-x"), Some("home-a"), Some("home-b")] {
                let f = Fixture::new();
                f.add_old_record(EmbeddedHome);
                let before = format!(
                    r#"{{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":"{recorded}"}}"#
                );
                fs::write(f.record(), &before).unwrap();
                if let Some(id) = replica_of {
                    f.add_replica_of(id);
                }
                let home = f.binding("a", "w").home_dir(&f.dir);
                fs::create_dir_all(home.parent().unwrap()).unwrap();
                let now = wovra_core::Now { mono_ms: 0, wall_ms: 1 };
                wovra_store::restore_encrypted_backup(&backup, "a passphrase", &home, "home-b", now).unwrap();
                let fits = recorded != "home-x" && replica_of != Some("home-x");
                let what = format!("{recorded} {replica_of:?}");
                let first = RoleGuard::claim(&f.dir, &f.binding("a", "w"), None);
                assert_eq!(first.is_ok(), fits, "{what}");
                drop(first);
                assert_eq!(fs::read_to_string(f.record()).unwrap(), before, "{what}: it was not kept");
                for _ in 0..2 {
                    match f.claim(None) {
                        Ok(role) => assert!(fits && role.home_id() == Some("home-b"), "{what}"),
                        e => assert!(!fits && code(e) == "ERR_ROLE_MODE_CONFLICT", "{what}"),
                    }
                }
                let after = read_record(&f.record()).unwrap().unwrap().home_id;
                assert_eq!(after.as_deref(), Some(if fits { "home-b" } else { recorded }), "{what}");
            }
        }
    }

    #[test]
    fn only_a_binding_that_was_never_used_gets_the_default_role() {
        // A replica that has not met its Home yet: it has an owner and nothing else.
        let f = Fixture::new();
        let owner = wovra_store::Owner { account_id: "a".into(), workspace_id: "w".into() };
        let cfg = wovra_client::OpenConfig {
            workspace: "w".into(),
            owner: Some(owner),
            ..wovra_client::OpenConfig::default()
        };
        drop(WovraClient::open_with(&f.replica, cfg).unwrap());
        assert_eq!(replica_origin(&f.replica).unwrap().unwrap().home_id, None);
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_AMBIGUOUS");
        // It says nothing about another workspace.
        assert_eq!(claim(&f.dir, &f.binding("a", "w2"), None).unwrap().mode(), EmbeddedHome);
        assert_eq!(f.claim(Some(PairedRemoteReplica)).unwrap().mode(), PairedRemoteReplica);

        // The replica is somewhere else now, but the sessions of the binding are here.
        let f = Fixture::new();
        ensure_private_dir(&f.dir).unwrap();
        fs::create_dir_all(f.binding("a", "w").workbench_dir(&f.dir)).unwrap();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_AMBIGUOUS");
        assert!(!f.record().exists());
        assert_eq!(f.claim(Some(EmbeddedHome)).unwrap().mode(), EmbeddedHome);
    }

    #[test]
    fn a_restored_home_keeps_the_replica_of_the_one_before() {
        let tmp = tempfile::tempdir().unwrap();
        let backup = tmp.path().join("home.wovrabk");
        let mut cfg = wovra_net::HomeServerConfig::local(tmp.path().join("old"), "w");
        cfg.home_id = "home-old".into();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let srv = wovra_net::HomeServer::start(cfg).await.unwrap();
            srv.runtime().create_encrypted_backup(&backup, "a passphrase").unwrap();
            srv.stop().await;
        });
        for (replica_of, fits) in [("home-old", true), ("home-restored", true), ("home-other", false)] {
            let f = Fixture::new();
            f.add_replica_of(replica_of);
            let home = f.binding("a", "w").home_dir(&f.dir);
            ensure_private_dir(&f.dir).unwrap();
            fs::create_dir_all(home.parent().unwrap()).unwrap();
            let now = wovra_core::Now { mono_ms: 0, wall_ms: 1 };
            wovra_store::restore_encrypted_backup(&backup, "a passphrase", &home, "home-restored", now)
                .unwrap();
            assert_eq!(f.claim(Some(EmbeddedHome)).is_ok(), fits, "{replica_of}");
        }
    }

    #[test]
    fn an_identity_for_another_workspace_is_refused() {
        let f = Fixture::new();
        ensure_private_dir(&f.dir).unwrap();
        let path = f.dir.join("remote.json");
        let identity = |workspace: &str| {
            let id = serde_json::json!({
                "workspace": workspace, "device_id": "d", "home_cert_pem": "", "client_cert_pem": "",
                "client_key_pem": "", "sync_addr": "", "home_cert_fp": "",
            });
            fs::write(&path, id.to_string()).unwrap();
        };
        let remote = RoleBinding { remote_identity: Some(&path), ..f.binding("a", "w") };
        identity("w2");
        assert_eq!(code(claim(&f.dir, &remote, Some(PairedRemoteReplica))), "ERR_ROLE_MODE_CONFLICT");
        assert!(!f.record().exists());
        identity("w");
        drop(claim(&f.dir, &remote, Some(PairedRemoteReplica)).unwrap());
        // Exchanged later: neither the next launch nor a running daemon uses it.
        identity("w2");
        assert_eq!(code(claim(&f.dir, &remote, None)), "ERR_ROLE_MODE_CONFLICT");
        assert!(load_remote_identity(&path, "w").unwrap_err().message().contains(ERR_REMOTE_WORKSPACE));
    }

    #[test]
    fn a_replica_with_a_local_home_is_refused_even_if_recorded() {
        let f = Fixture::new();
        drop(f.claim(Some(PairedRemoteReplica)).unwrap());
        f.add_local_home();
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT");
    }

    #[test]
    fn a_damaged_record_is_never_guessed() {
        let f = Fixture::new();
        let live = f.claim(None).unwrap();
        assert_eq!(live.mode(), EmbeddedHome, "the default of an empty binding");
        drop(live);
        for damaged in [
            "",
            "{}",
            r#"{"schema_version":2,"daemon_role_mode":"embedded-home"}"#,
            r#"{"schema_version":1,"daemon_role_mode":"x"}"#,
            r#"{"schema_version":1,"daemon_role_mode":"embedded-home","home":"home-1"}"#,
            r#"{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":""}"#,
            r#"{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":"  "}"#,
            r#"{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":"home\n1"}"#,
            r#"{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":null}"#,
            r#"{"schema_version":1,"daemon_role_mode":"paired-remote","home_id":null}"#,
            r#"{"schema_version":2,"daemon_role_mode":"embedded-home","home_id":"home-1"}"#,
            &format!(
                r#"{{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":"{}"}}"#,
                "h".repeat(65)
            ),
            r#"{"schema_version":1,"daemon_role_mode":"paired-remote","home_id":"home-1"}"#,
        ] {
            fs::write(f.record(), damaged).unwrap();
            assert!(f.claim(None).is_err(), "{damaged:?}");
            assert!(f.claim(Some(EmbeddedHome)).is_err(), "{damaged:?}");
        }
        // Whoever restores a Home chooses its name.
        for id in ["restored", "Zuhause_2"] {
            fs::write(
                f.record(),
                format!(r#"{{"schema_version":1,"daemon_role_mode":"embedded-home","home_id":"{id}"}}"#),
            )
            .unwrap();
            assert_eq!(f.claim(None).unwrap().home_id(), Some(id));
        }
    }

    #[test]
    fn a_failed_launch_leaves_only_an_older_record() {
        let f = Fixture::new();
        let fail = |wanted| drop(RoleGuard::claim(&f.dir, &f.binding("a", "w"), wanted).unwrap());
        fail(Some(PairedRemoteReplica));
        drop(f.claim(Some(EmbeddedHome)).unwrap());
        fail(None);
        assert!(f.record().exists());
        assert_eq!(f.claim(None).unwrap().mode(), EmbeddedHome);
    }
}
