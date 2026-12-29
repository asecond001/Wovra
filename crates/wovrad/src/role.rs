//! The one role a daemon plays for an account's workspace (ADR-002 §1.7).
//!
//! Which machine decides about tasks must never depend on what happens to be reachable. The
//! role is therefore fixed at launch and written down per (account, workspace), and every
//! later launch has to agree with it. If the record is missing although this device already
//! belongs to a Home, nobody guesses: the launch is refused until the role is named.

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
use wovra_store::{home_lineage, replica_origin};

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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleRecord {
    schema_version: u32,
    daemon_role_mode: DaemonRoleMode,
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
    fn file_stem(&self) -> String {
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

    pub fn home_id(&self) -> String {
        format!("home-{}", &self.home_key()[..12])
    }

    fn traces(&self, state_root: &Path) -> Result<Traces, M1Error> {
        let origin = replica_origin(self.replica_path)
            .map_err(|e| M1Error::new(ErrorCode::Io, format!("{}: {e}", self.replica_path.display())))?
            .unwrap_or_default();
        // Somebody else's replica says nothing about this binding. Opening it is refused later.
        let ours =
            origin.owner.is_none_or(|o| o.account_id == self.account && o.workspace_id == self.workspace);
        let home = self.home_dir(state_root).join("home.db");
        let lineage = home_lineage(&home)
            .map_err(|e| M1Error::new(ErrorCode::Io, format!("{}: {e}", home.display())))?;
        Ok(Traces {
            local_home: lineage.is_some(),
            own_ids: lineage.into_iter().flatten().chain([self.home_id()]).collect(),
            replica_of: origin.home_id.filter(|_| ours),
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
    local_home: bool,
    /// The ids under which the Home of this binding is, was or would be known.
    own_ids: Vec<String>,
    replica_of: Option<String>,
}

/// Holds the role of one binding for as long as its daemon runs.
#[derive(Debug)]
pub struct RoleGuard {
    mode: DaemonRoleMode,
    /// The record, if this claim wrote it and may still fail.
    written: Option<PathBuf>,
    _live: File,
}

impl RoleGuard {
    pub fn mode(&self) -> DaemonRoleMode {
        self.mode
    }

    /// Claims the binding for `wanted`, or for the role it already has if none is named. Runs
    /// before anything of the binding is opened for writing.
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
        let record = dir.join(format!("{}.role.json", binding.file_stem()));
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
                agrees(read_record(&record)?)?;
                return Err(M1Error::new(
                    ErrorCode::StateLocked,
                    "another daemon already serves this workspace",
                ));
            }
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        let recorded = read_record(&record)?;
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
        // Whatever is recorded, and whether or not there is a local Home: data of another Home
        // must not be mixed with that of this one.
        if let Some(home) = &traces.replica_of
            && mode.may_run_home() != traces.own_ids.contains(home)
        {
            return Err(conflict(format!(
                "the replica belongs to Home {home:?} and cannot be opened in mode {mode}; use another --db"
            )));
        }
        let mut written = None;
        if recorded.is_none() {
            write_record(&dir, &record, mode)?;
            written = Some(record);
        }
        Ok(Self { mode, written, _live: live })
    }

    /// Makes the role permanent, once everything of the binding has been opened.
    pub(crate) fn keep(&mut self) {
        self.written = None;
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

/// A launch that failed does not leave a role behind.
/// A child process holds copies of all locks between its fork and its exec. That is no daemon,
/// so a lock counts as taken only if it stays so for a moment.
fn try_lock_briefly(file: &File) -> Result<(), TryLockError> {
    for _ in 0..20 {
        match file.try_lock() {
            Err(TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(15)),
            other => return other,
        }
    }
    file.try_lock()
}

impl Drop for RoleGuard {
    fn drop(&mut self) {
        if let Some(record) = &self.written {
            let _ = fs::remove_file(record);
        }
    }
}

fn conflict(message: String) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_ROLE_MODE_CONFLICT: {message}"))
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

fn write_record(dir: &Path, path: &Path, mode: DaemonRoleMode) -> Result<(), M1Error> {
    let record = RoleRecord { schema_version: 1, daemon_role_mode: mode };
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(&serde_json::to_vec(&record)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| M1Error::from(e.error))?;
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

    /// A launch that succeeds if its claim does.
    fn claim(
        dir: &Path,
        binding: &RoleBinding<'_>,
        wanted: Option<DaemonRoleMode>,
    ) -> Result<RoleGuard, M1Error> {
        let mut role = RoleGuard::claim(dir, binding, wanted)?;
        role.keep();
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

        /// A replica that has met the Home with this identity.
        fn add_replica_of(&self, home_id: &str) {
            let client = wovra_client::WovraClient::open(&self.replica).unwrap();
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
                assert_eq!(f.claim(Some(other)).is_ok(), other == role, "after it left");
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
        f.add_replica_of(&f.binding("a", "w").home_id());
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_AMBIGUOUS");
        assert_eq!(code(f.claim(Some(PairedRemoteReplica))), "ERR_ROLE_MODE_CONFLICT");
        assert_eq!(f.claim(Some(EmbeddedHome)).unwrap().mode(), EmbeddedHome);

        // A local Home.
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

        let f = Fixture::new();
        drop(f.claim(Some(PairedRemoteReplica)).unwrap());
        f.add_replica_of(&f.binding("a", "w").home_id());
        assert_eq!(code(f.claim(None)), "ERR_ROLE_MODE_CONFLICT");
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
        ] {
            fs::write(f.record(), damaged).unwrap();
            assert!(f.claim(None).is_err(), "{damaged:?}");
            assert!(f.claim(Some(EmbeddedHome)).is_err(), "{damaged:?}");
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
