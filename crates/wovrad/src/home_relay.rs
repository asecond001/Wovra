//! Where the Home of this binding is, and how other devices reach it (`v2.home.*`).
//!
//! - **Local**: this computer decides. On request it registers with a relay, outbound only. The
//!   relay forwards TLS between devices and this Home and holds neither of their keys: it sees
//!   who talks when and how much, not what (ADR-002).
//! - **Remote**: another computer of the user decides. It is tried in the local network first,
//!   then through its relay. Either way its certificate has to be the one paired with.
//! - **Cloud**: somebody else's computer decides and therefore reads along. Only the interface
//!   exists. Without a connector it is refused; nothing stands in for it.
//!
//! The role of a daemon stays what it was launched as (`role.rs`). Choosing a Home that needs
//! another role is recorded and reported as not active, never acted out.
//!
//! What was configured and whether it may be used are two things. Working offline takes away the
//! second only: a relay stays in the settings and is not contacted until the user allows it.

use crate::{
    DaemonRoleMode, EventBus,
    m2_rpc::{HomeLaunch, M2HomeManager, map_net_err},
    onboarding::{
        AuthMode, OnboardingState, clean_name, code_of, load_state, parse_args, step_error, update_state,
    },
    role::load_remote_identity,
    task_gate::TaskGate,
    v2_store::V2Store,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::params;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
use wovra_client::WovraClient;
use wovra_m1::{
    ErrorCode, M1Error, now_wall_ms,
    util::{sha256_hex, validate_id},
};
use wovra_net::{
    DeviceEntry, DevicePlatform, DeviceRole, HomeRuntime, LOCAL_OPERATOR_DEVICE, NetError, Origin,
    PairedIdentity, PairingOffer, QrPayloadV2, RelayLinkState, RouteSelector, SyncClient, SyncClientOptions,
    SyncOutcome, TicketPurpose, is_host_port, pki::ed25519_pubkey_from_pem, relay_ca_roots, security_code,
};
use wovra_store::{HomeDeviceRecord, TicketRelay, home_device_records};

const MAX_CA_BYTES: usize = 64 * 1024;
/// How long configuring a relay waits to tell whether it works.
const CONFIGURE_WAIT: Duration = Duration::from_secs(3);
/// An offer is worth waiting for a little longer, since it cannot be extended later.
const OFFER_WAIT: Duration = Duration::from_secs(8);
const LINK_CHECK: Duration = Duration::from_secs(1);
const MAX_LINK_DELAY: Duration = Duration::from_secs(15);
/// How long a connection that was replaced may take to end.
const LINK_END: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HomeMode {
    #[serde(rename = "local_embedded_home")]
    LocalEmbedded,
    #[serde(rename = "remote_self_hosted_home")]
    RemoteSelfHosted,
    #[serde(rename = "cloud_managed_home")]
    CloudManaged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySettings {
    pub url: String,
    /// Certificate authority of a relay the user runs. Public, no key.
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
}

/// The user's own Home on another computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteHomeTarget {
    pub device_id: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub lan_addr: Option<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub relay_ca_pem: Option<String>,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    /// SHA-256 of its certificate. The address may change, this may not.
    pub home_cert_fp: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeModeRequest {
    home_mode: HomeMode,
    /// Listen for other computers of the local network. Default: as before.
    #[serde(default)]
    lan_access: Option<bool>,
    /// Optional atomic relay update applied in the same lock when choosing `local_embedded_home`.
    #[serde(default)]
    relay: Option<ConfigureRelayArgs>,
    #[serde(default)]
    remote: Option<RemoteHomeTarget>,
    #[serde(default)]
    accept_trust_boundary: bool,
}

// ---------------------------------------------------------------------------------- Addresses

/// An address the rules of [`Origin`] allow.
pub(crate) fn checked_origin(url: &str, schemes: [&str; 2], allow_loopback: bool) -> Result<Origin, M1Error> {
    Origin::parse(url, schemes, allow_loopback).map_err(|e| M1Error::new(ErrorCode::InvalidArgument, e))
}

fn check_ca(pem: Option<&str>) -> Result<Option<String>, M1Error> {
    let Some(pem) = pem.map(str::trim).filter(|p| !p.is_empty()) else { return Ok(None) };
    if pem.contains("PRIVATE KEY") {
        return Err(invalid(
            "ERR_RELAY_CA_INVALID: this contains a private key; only the certificate is needed",
        ));
    }
    if pem.len() > MAX_CA_BYTES || relay_ca_roots(pem).is_err() {
        return Err(invalid("ERR_RELAY_CA_INVALID: not a list of X.509 certificates in PEM format"));
    }
    Ok(Some(pem.to_owned()))
}

impl RelaySettings {
    fn checked(url: &str, ca: Option<&str>, allow_insecure_loopback: bool) -> Result<Self, M1Error> {
        let origin = checked_origin(url.trim(), ["wss", "ws"], allow_insecure_loopback)?;
        Ok(Self {
            url: origin.url(),
            ca_pem: check_ca(ca)?,
            allow_insecure_loopback: allow_insecure_loopback && !origin.secure,
        })
    }

    pub(crate) fn for_home(&self) -> (String, Option<String>) {
        (self.url.clone(), self.ca_pem.clone())
    }
}

impl RemoteHomeTarget {
    fn checked(self) -> Result<Self, M1Error> {
        validate_id("device_id", &self.device_id)?;
        let fp = self.home_cert_fp.trim().to_ascii_lowercase();
        if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("ERR_REMOTE_HOME_FINGERPRINT: name the SHA-256 of the Home's certificate"));
        }
        if self.lan_addr.as_deref().is_some_and(|a| !is_host_port(a)) {
            return Err(invalid("ERR_ENDPOINT_NOT_ALLOWED: the local address has to be host:port"));
        }
        let relay = self
            .relay_url
            .as_deref()
            .map(|u| RelaySettings::checked(u, self.relay_ca_pem.as_deref(), self.allow_insecure_loopback))
            .transpose()?;
        if self.lan_addr.is_none() && relay.is_none() {
            return Err(invalid("ERR_REMOTE_HOME_UNREACHABLE: name its local address or its relay"));
        }
        let (relay_url, relay_ca_pem, plain) =
            relay.map_or((None, None, false), |r| (Some(r.url), r.ca_pem, r.allow_insecure_loopback));
        Ok(Self {
            display_name: self.display_name.map(|n| clean_name(&n)).filter(|n| !n.is_empty()),
            relay_url,
            relay_ca_pem,
            allow_insecure_loopback: plain,
            home_cert_fp: fp,
            ..self
        })
    }
}

/// What the Home elsewhere said when this device last asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCheck {
    /// Digest of the identity that was used. Another one has not been checked.
    identity: String,
    accepted: bool,
}

fn identity_digest(id: &PairedIdentity) -> String {
    sha256_hex(format!("{}\n{}\n{}", id.workspace, id.home_cert_fp, id.client_cert_pem).as_bytes())
}

/// The Home elsewhere: who this device is there and by which routes it is reached. Everything
/// that connects to it asks here, so nothing uses a route the settings do not show.
pub(crate) struct RemoteHome {
    store: Arc<V2Store>,
    /// Written by pairing.
    file: Option<PathBuf>,
    workspace: String,
}

impl RemoteHome {
    pub fn new(store: Arc<V2Store>, file: Option<PathBuf>, workspace: String) -> Self {
        Self { store, file, workspace }
    }

    /// Whether this computer was paired with a Home elsewhere.
    fn is_paired(&self) -> bool {
        self.file.as_deref().is_some_and(|p| p.exists())
    }

    /// As it was handed out while pairing.
    fn paired(&self) -> Result<PairedIdentity, M1Error> {
        let file = self.file.as_deref().ok_or_else(|| {
            invalid("ERR_REMOTE_HOME_IDENTITY: mode paired-remote needs WOVRA_REMOTE_HOME_IDENTITY")
        })?;
        load_remote_identity(file, &self.workspace)
    }

    /// The identity to connect with now. If the user never chose anything, the daemon was only
    /// launched with an identity, and that says it all. After a reset, or when the user wants to
    /// work offline, there is none until a Home is chosen again.
    pub fn identity(&self) -> Result<PairedIdentity, M1Error> {
        let state = load_state(&self.store)?;
        match (state.home_mode, &state.remote) {
            (None, None) if !state.remote_closed => self.paired(),
            _ => self.chosen(&state),
        }
    }

    /// The same for questions that also make sense without a Home. One that is there and cannot
    /// be used is still an error.
    pub fn identity_if_any(&self) -> Result<Option<PairedIdentity>, M1Error> {
        if self.file.is_none() {
            return Ok(None);
        }
        match self.identity() {
            Err(e) if needs_pairing(&e) || code_of(&e) == "ERR_REMOTE_HOME_NOT_CHOSEN" => Ok(None),
            other => other.map(Some),
        }
    }

    /// The identity at the chosen Home with exactly the routes the user named. Its certificate has
    /// to be the one the user named as well.
    fn chosen(&self, state: &OnboardingState) -> Result<PairedIdentity, M1Error> {
        let target = state
            .remote
            .as_ref()
            .filter(|_| state.home_mode == Some(HomeMode::RemoteSelfHosted))
            .ok_or_else(|| invalid("ERR_REMOTE_HOME_NOT_CHOSEN: name the Home to use"))?;
        if !self.is_paired() {
            return Err(invalid("ERR_REMOTE_HOME_NOT_PAIRED: pair this computer with the Home first"));
        }
        with_routes(self.paired()?, target)
    }
}

fn with_routes(mut id: PairedIdentity, target: &RemoteHomeTarget) -> Result<PairedIdentity, M1Error> {
    if !id.home_cert_fp.trim().eq_ignore_ascii_case(&target.home_cert_fp) {
        return Err(M1Error::new(
            ErrorCode::PolicyDenied,
            "ERR_REMOTE_HOME_FINGERPRINT: this computer is paired with a Home that has another certificate",
        ));
    }
    if let Some(addr) = &target.lan_addr {
        id.sync_addr = addr.clone();
    }
    id.relay = match (&target.relay_url, id.relay.take()) {
        (None, _) => None,
        (Some(url), Some(mut relay)) => {
            relay.route.relay_url = url.clone();
            relay.ca_pem = target.relay_ca_pem.clone();
            relay.relay_only = target.lan_addr.is_none();
            Some(relay)
        }
        (Some(_), None) => {
            return Err(invalid(
                "ERR_REMOTE_HOME_PAIR_AGAIN: this computer was paired without a relay and has no ticket for one; pair it again",
            ));
        }
    };
    Ok(id)
}

// -------------------------------------------------------------------------------------- Cloud

/// What the user gives away with a Home that is not on a computer of theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloudTrustBoundary {
    /// Whether there is a real endpoint behind this.
    pub configured: bool,
    pub operator: Option<String>,
    pub endpoint: Option<String>,
    pub decides_about_tasks: &'static str,
    pub operator_can_read_content: bool,
    /// Private keys of devices never leave them, whoever runs the Home.
    pub operator_holds_device_keys: bool,
}

impl CloudTrustBoundary {
    pub fn unconfigured() -> Self {
        Self {
            configured: false,
            operator: None,
            endpoint: None,
            decides_about_tasks: "cloud_operator",
            operator_can_read_content: true,
            operator_holds_device_keys: false,
        }
    }
}

/// The place where a managed Home would be plugged in. Methods may block.
pub trait CloudHomeConnector: Debug + Send + Sync {
    fn trust_boundary(&self) -> CloudTrustBoundary;
    /// Succeeds only once the endpoint has proven who it is and accepted this device.
    fn activate(&self) -> Result<(), M1Error>;
}

/// What this version has: no endpoint.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnconfiguredCloudHome;

fn cloud_not_configured() -> M1Error {
    M1Error::new(
        ErrorCode::PolicyDenied,
        "ERR_CLOUD_HOME_NOT_CONFIGURED: this version has no trusted cloud endpoint; use a Home of your own",
    )
}

impl CloudHomeConnector for UnconfiguredCloudHome {
    fn trust_boundary(&self) -> CloudTrustBoundary {
        CloudTrustBoundary::unconfigured()
    }

    fn activate(&self) -> Result<(), M1Error> {
        Err(cloud_not_configured())
    }
}

// ------------------------------------------------------------------------------------ Manager

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
struct RemoteLink {
    /// `inactive`, `pairing_required`, `connecting`, `connected`, `error` or `revoked`.
    state: &'static str,
    /// `lan` or `relay`.
    route: Option<&'static str>,
    error: Option<String>,
}

impl RemoteLink {
    fn new(state: &'static str) -> Self {
        Self { state, route: None, error: None }
    }

    fn failed(state: &'static str, error: String) -> Self {
        Self { state, route: None, error: Some(error) }
    }
}

/// The ways to this Home that a device was given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Routes {
    pub ticket_id: Option<String>,
    /// Policy generation with which the Home revoked the device first.
    #[serde(default)]
    pub revoked_generation: Option<u64>,
    /// Every relay that was told to let the ticket through, and whether it confirmed the end.
    pub relays: Vec<TicketRelay>,
}

/// Proof that nothing else starts, stops or configures the Home.
pub(crate) type Held<'a> = tokio::sync::MutexGuard<'a, ()>;

pub(crate) struct Parts {
    pub store: Arc<V2Store>,
    pub events: Arc<EventBus>,
    pub m2: Arc<M2HomeManager>,
    pub client: Arc<WovraClient>,
    pub remote: Arc<RemoteHome>,
    pub gate: Arc<TaskGate>,
    /// For downloads from a Home elsewhere.
    pub staging: PathBuf,
    pub cloud: Arc<dyn CloudHomeConnector>,
}

pub struct HomeRelayManager {
    p: Parts,
    role: DaemonRoleMode,
    link_stop: Mutex<Option<watch::Sender<bool>>>,
    /// Held while one connection takes the place of another.
    link_task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    link: Arc<Mutex<RemoteLink>>,
    announced: Mutex<Option<Value>>,
    closing: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl HomeRelayManager {
    pub(crate) fn new(p: Parts) -> Result<Self, M1Error> {
        let state = load_state(&p.store)?;
        p.m2.set_relay(allowed_relay(&state));
        p.m2.begin_elsewhere(is_elsewhere(state.home_mode));
        Ok(Self {
            role: p.m2.mode(),
            p,
            link_stop: Mutex::default(),
            link_task: tokio::sync::Mutex::default(),
            link: Arc::new(Mutex::new(RemoteLink::new("inactive"))),
            announced: Mutex::default(),
            closing: AtomicBool::new(false),
        })
    }

    /// After a reset no Home is chosen, here or elsewhere. Returns when a connection to one has
    /// ended. A local Home that runs goes on, but none is started with the relay from before.
    pub async fn forget_choice(&self, held: &Held<'_>) {
        self.p.m2.set_relay(None);
        self.p.m2.set_elsewhere(false).await;
        self.apply_link(held).await;
    }

    /// While this is held, no setting of the Home changes, and nobody starts or stops it.
    pub async fn hold(&self) -> Held<'_> {
        self.p.m2.lifecycle().await
    }

    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    pub fn shutdown(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.stop_link();
        self.p.m2.remote_sync().begin();
    }

    /// Brings back what was running before the daemon was started again.
    pub async fn resume(&self) {
        let held = self.hold().await;
        self.apply_link(&held).await;
        let Ok(state) = load_state(&self.p.store) else { return };
        if state.comes_back()
            && self.role.may_run_home()
            && !self.is_closing()
            && self.p.m2.launched().await.is_none()
            && let Err(e) = self.p.m2.start_home(&launch_of(&state)).await
        {
            eprintln!("wovrad: the Home could not be started again: {}", e.code());
        }
    }

    /// Notices what changed by itself.
    pub async fn tick(&self, refresh_devices: bool) {
        if refresh_devices && let Some(rt) = self.p.m2.running_runtime().await {
            let _ = self.refresh_devices(Some(&rt));
        }
        let Ok(state) = load_state(&self.p.store) else { return };
        let (connection, error) = self.connection(&state, self.p.m2.running_runtime().await.as_deref());
        let now = json!({ "connection_state": connection, "error": error, "home_mode": state.home_mode });
        let mut last = lock(&self.announced);
        let first = last.is_none();
        if last.as_ref() != Some(&now) {
            *last = Some(now.clone());
            if !first {
                self.p.events.emit("home.relay_changed", now);
            }
        }
    }

    // --------------------------------------------------------------------------- Home modes

    pub fn device_role(&self) -> DeviceRole {
        match self.role {
            DaemonRoleMode::StandaloneHomeService => DeviceRole::StandaloneHome,
            DaemonRoleMode::EmbeddedHome => DeviceRole::EmbeddedHome,
            DaemonRoleMode::PairedRemoteReplica => DeviceRole::PairedRemote,
        }
    }

    pub fn choices(&self) -> Value {
        let cloud = self.p.cloud.trust_boundary();
        json!([
            {
                "home_mode": HomeMode::LocalEmbedded,
                "recommended": true,
                "available": self.role.may_run_home(),
                "decides_about_tasks": "this_computer",
                "relay_can_read_content": false,
            },
            {
                "home_mode": HomeMode::RemoteSelfHosted,
                "recommended": false,
                "available": true,
                "needs_relaunch": self.role.may_run_home(),
                "decides_about_tasks": "own_device",
                "relay_can_read_content": false,
            },
            {
                "home_mode": HomeMode::CloudManaged,
                "recommended": false,
                "available": cloud.configured,
                "unavailable_reason": (!cloud.configured).then_some("ERR_CLOUD_HOME_NOT_CONFIGURED"),
                "trust_boundary": cloud,
            },
        ])
    }

    /// Whether the chosen Home is the one this daemon works with.
    pub fn check_active(&self, state: &OnboardingState) -> Result<(), M1Error> {
        match state.home_mode {
            None => Err(invalid("ERR_HOME_MODE_NOT_CHOSEN: choose a Home first")),
            Some(HomeMode::LocalEmbedded) => self.runs_home(state),
            Some(HomeMode::RemoteSelfHosted) if self.role.may_run_home() => Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_HOME_MODE_NEEDS_RELAUNCH: start Wovra in mode paired-remote with a state directory of its own",
            )),
            Some(HomeMode::RemoteSelfHosted) => {
                let digest = identity_digest(&self.p.remote.chosen(state)?);
                match state.remote_check.as_ref().filter(|c| c.identity == digest) {
                    Some(c) if c.accepted => Ok(()),
                    Some(_) => Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_DEVICE_REVOKED: the Home no longer accepts this computer; pair it again",
                    )),
                    None => Err(M1Error::new(
                        ErrorCode::UpstreamUnavailable,
                        "ERR_REMOTE_HOME_NOT_CONNECTED: the Home has not answered this computer yet",
                    )),
                }
            }
            Some(HomeMode::CloudManaged) if self.p.cloud.trust_boundary().configured => Ok(()),
            Some(HomeMode::CloudManaged) => Err(cloud_not_configured()),
        }
    }

    pub fn activation(&self, state: &OnboardingState) -> Value {
        if state.home_mode.is_none() {
            return json!({ "state": "not_chosen" });
        }
        let Err(e) = self.check_active(state) else { return json!({ "state": "active" }) };
        let code = code_of(&e);
        let name = match code.as_str() {
            "ERR_HOME_MODE_NEEDS_RELAUNCH" => "needs_relaunch",
            "ERR_REMOTE_HOME_NOT_PAIRED" | "ERR_REMOTE_HOME_PAIR_AGAIN" => "needs_pairing",
            "ERR_REMOTE_HOME_NOT_CONNECTED" => "connecting",
            "ERR_DEVICE_REVOKED" => "revoked",
            _ => "unavailable",
        };
        let requires = (name == "needs_relaunch").then(|| {
            json!({
                "daemon_role_mode": DaemonRoleMode::PairedRemoteReplica,
                "separate_state_dir": true,
                "remote_home_identity": true,
            })
        });
        json!({ "state": name, "error": code, "message": e.message(), "requires": requires })
    }

    fn runs_home(&self, state: &OnboardingState) -> Result<(), M1Error> {
        if !self.role.may_run_home() {
            return Err(role_conflict("this daemon was started for a Home elsewhere and cannot be one"));
        }
        match state.home_mode {
            None | Some(HomeMode::LocalEmbedded) => Ok(()),
            Some(_) => {
                Err(invalid("ERR_HOME_MODE_NOT_LOCAL: another Home is chosen; choose the local one first"))
            }
        }
    }

    /// Gives the Home elsewhere a moment to accept or refuse this computer.
    pub async fn wait_for_remote(&self) {
        let until = Instant::now() + CONFIGURE_WAIT;
        while !self.role.may_run_home() && lock(&self.link).state == "connecting" && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// `setup` is the run of the first steps the request was made in. If they were started over
    /// while it waited, it is void: nothing is saved and nobody is connected to.
    pub async fn set_mode(&self, a: HomeModeRequest, setup: u64) -> Result<(), M1Error> {
        let wait_relay = {
            let held = self.hold().await;
            let state = load_state(&self.p.store)?;
            if state.setup != setup || state.auth_mode == AuthMode::Uninitialized {
                return Err(step_error("sign in or continue offline first"));
            }
            let wait_relay = self.set_mode_locked(a).await?;
            // Still under the lock, so a reset comes either before all of this or after it.
            self.apply_link(&held).await;
            wait_relay
        };
        if wait_relay {
            self.wait_for_relay(CONFIGURE_WAIT).await;
        }
        self.wait_for_remote().await;
        Ok(())
    }

    async fn set_mode_locked(&self, a: HomeModeRequest) -> Result<bool, M1Error> {
        let old = load_state(&self.p.store)?;
        if a.remote.is_some() && a.home_mode != HomeMode::RemoteSelfHosted {
            return Err(invalid("remote belongs to remote_self_hosted_home only"));
        }
        if a.relay.is_some() && a.home_mode != HomeMode::LocalEmbedded {
            return Err(invalid("relay belongs to local_embedded_home only"));
        }
        let mut new = old.clone();
        (new.home_mode, new.current_step) = (Some(a.home_mode), 3);
        match a.home_mode {
            HomeMode::LocalEmbedded => {
                if !self.role.may_run_home() {
                    return Err(role_conflict(
                        "this daemon was started for a Home elsewhere and cannot be one",
                    ));
                }
                let names_relay =
                    a.relay.as_ref().is_some_and(|r| r.relay_url.is_some() || r.enabled.is_some());
                if let Some(relay_patch) = a.relay {
                    new = relay_patch.applied_to(&new)?;
                }
                new.lan_access = a.lan_access.unwrap_or(old.lan_access);
                let params = (new.lan_access != old.lan_access).then(|| start_params(&new));
                self.p.m2.set_elsewhere(false).await;
                let start = new.comes_back();
                let done = self.reconfigure(&old, &new, params, start, names_relay).await;
                if done.is_err() {
                    self.p.m2.set_elsewhere(is_elsewhere(old.home_mode)).await;
                }
                return done.map(|()| names_relay && start);
            }
            HomeMode::RemoteSelfHosted => {
                let target = a
                    .remote
                    .or_else(|| old.remote.clone())
                    .ok_or_else(|| invalid("ERR_REMOTE_HOME_NOT_CHOSEN: name the Home to use"))?;
                new.remote = Some(target.checked()?);
                new.remote_closed = false;
                // Asked for again, a refusal is checked again.
                new.remote_check = old.remote_check.clone().filter(|c| c.accepted);
                if self.role.may_run_home() {
                    self.p.m2.leave_to_another_home().await?;
                } else {
                    match self.p.remote.chosen(&new) {
                        Err(e) if !needs_pairing(&e) => return Err(e),
                        _ => {}
                    }
                }
            }
            HomeMode::CloudManaged => {
                if !self.p.cloud.trust_boundary().configured {
                    return Err(cloud_not_configured());
                }
                if !a.accept_trust_boundary {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_TRUST_BOUNDARY_NOT_ACCEPTED: the operator of a cloud Home can read its content; confirm that first",
                    ));
                }
                // The same rule as above, before anything outside learns about it.
                if self.role.may_run_home() {
                    self.p.m2.leave_to_another_home().await?;
                } else if self.p.remote.is_paired() {
                    return Err(role_conflict(
                        "this computer is paired with another Home; use another state directory for a cloud Home",
                    ));
                }
                let cloud = Arc::clone(&self.p.cloud);
                let activated = tokio::task::spawn_blocking(move || cloud.activate())
                    .await
                    .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))
                    .and_then(|r| r);
                if let Err(e) = activated {
                    self.p.m2.set_elsewhere(is_elsewhere(old.home_mode)).await;
                    return Err(e);
                }
            }
        }
        new.completed = old.completed && self.check_active(&new).is_ok();
        let saved = self.save(&new);
        if saved.is_err() {
            self.p.m2.set_elsewhere(is_elsewhere(old.home_mode)).await;
        }
        saved.map(|()| false)
    }

    /// Writes down what concerns the Home and leaves the account alone.
    fn save(&self, new: &OnboardingState) -> Result<(), M1Error> {
        update_state(&self.p.store, |s| {
            if s.setup != new.setup {
                return Err(step_error("the first steps were started over"));
            }
            s.take_home_from(new);
            Ok(())
        })
    }

    /// Replaces the settings of the local Home, which starts again if they concern it. While it is
    /// busy nothing changes, and if it does not start it comes back as it was. `params` of `None`
    /// are those it runs with, and `names_relay` says that the user has just chosen the relay of
    /// `new`, or none. Needs `hold`, so that what is looked at here is what is stopped.
    async fn reconfigure(
        &self,
        old: &OnboardingState,
        new: &OnboardingState,
        params: Option<String>,
        start: bool,
        names_relay: bool,
    ) -> Result<(), M1Error> {
        if self.is_closing() {
            return Err(M1Error::new(
                ErrorCode::UpstreamUnavailable,
                "ERR_DAEMON_STOPPING: Wovra is closing",
            ));
        }
        let m2 = &self.p.m2;
        let next_relay = m2.next_relay();
        // After a reset the relay in the settings is only remembered. Until the user names it or
        // chooses a Home, both the Home that runs and the next one keep the route they have.
        let in_force = next_relay.is_some() && next_relay == old.relay_in_use();
        let chosen = names_relay || new.home_mode.is_some() || in_force;
        let relay = if chosen { new.relay_in_use() } else { next_relay.clone() };
        let running = m2.launched().await;
        let is_changed = |running: &HomeLaunch| {
            chosen && running.relay != relay || params.as_ref().is_some_and(|p| *p != running.params)
        };
        let gate = match &running {
            Some(running) if is_changed(running) => Some(self.p.gate.close_if_idle().await?),
            _ => None,
        };
        let done = async {
            // Written down first: a Home must never use a relay nobody can see in the settings.
            self.save(new)?;
            m2.set_relay(relay.clone());
            match &running {
                Some(running) if is_changed(running) => {
                    m2.stop_if_running().await;
                    let params = params.clone().unwrap_or_else(|| running.params.clone());
                    m2.start_home(&HomeLaunch { relay: relay.clone(), params }).await
                }
                None if start => {
                    m2.start_home(&HomeLaunch { relay: relay.clone(), params: start_params(new) }).await
                }
                _ => Ok(()),
            }
        }
        .await;
        let done = match done {
            Ok(()) => Ok(()),
            Err(e) => self.roll_back(old, running.as_ref(), next_relay).await.and(Err(e)),
        };
        if let Some(gate) = gate {
            gate.open().await;
        }
        done
    }

    async fn roll_back(
        &self,
        old: &OnboardingState,
        running: Option<&HomeLaunch>,
        next_relay: Option<(String, Option<String>)>,
    ) -> Result<(), M1Error> {
        let back = match running {
            Some(launch) => self.p.m2.start_home(launch).await,
            None => Ok(()),
        };
        self.p.m2.set_relay(next_relay);
        self.save(old)?;
        back.map_err(|e| {
            let why = "ERR_HOME_STOPPED: the Home started neither with the new nor with the old settings";
            M1Error::new(e.code(), format!("{why}: {}", e.message()))
        })
    }

    /// Ends every way by which others reach this computer, or by which it reaches its Home, and
    /// forbids to open them again. Relay and remote Home stay in the settings.
    pub async fn go_offline(&self, held: &Held<'_>) -> Result<(), M1Error> {
        let old = load_state(&self.p.store)?;
        let mut new = old.clone();
        if !self.role.may_run_home() {
            // Without the Home elsewhere there is none, so the first steps are not finished either.
            (new.home_mode, new.remote_check, new.remote_closed) = (None, None, true);
            (new.completed, new.current_step) = (false, 2);
            self.save(&new)?;
            self.apply_link(held).await;
            return Ok(());
        }
        new.home_mode = Some(HomeMode::LocalEmbedded);
        (new.relay_enabled, new.home_autostart, new.lan_access) = (false, false, false);
        let open = self.p.m2.running_runtime().await.is_some_and(|rt| is_reachable(rt.sync_addr()));
        self.reconfigure(&old, &new, open.then(|| start_params(&new)), false, false).await?;
        self.p.m2.set_elsewhere(false).await;
        Ok(())
    }

    // -------------------------------------------------------------------------------- Calls

    pub async fn call(&self, method: &str, params: &str) -> Result<Value, M1Error> {
        match method {
            "v2.home.status" => {
                let _: Nothing = parse_args(params)?;
                self.status().await
            }
            "v2.home.configure_relay" => {
                self.configure_relay(parse_args(params)?).await?;
                self.status().await
            }
            "v2.home.pairing_payload" => self.pairing_payload(parse_args(params)?).await,
            _ => Err(M1Error::new(ErrorCode::NotFound, format!("unknown v2 method {method:?}"))),
        }
    }

    async fn configure_relay(&self, a: ConfigureRelayArgs) -> Result<(), M1Error> {
        let held = self.hold().await;
        let old = load_state(&self.p.store)?;
        self.runs_home(&old)?;
        let names_relay = a.relay_url.is_some() || a.enabled.is_some();
        let new = a.applied_to(&old)?;
        let start = new.home_autostart && new.relay_in_use().is_some();
        self.reconfigure(&old, &new, None, start, names_relay).await?;
        drop(held);
        if start {
            self.wait_for_relay(CONFIGURE_WAIT).await;
        }
        Ok(())
    }

    async fn wait_for_relay(&self, at_most: Duration) -> bool {
        let until = Instant::now() + at_most;
        loop {
            let link = self.p.m2.running_runtime().await.and_then(|rt| rt.relay_link());
            let Some((_, link)) = link else { return false };
            if link.state == RelayLinkState::Connected {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// `(connection_state, error)`: the best route by which other devices get here, or by which
    /// this one gets to its Home. A relay that fails is reported even if the network works.
    fn connection(
        &self,
        state: &OnboardingState,
        rt: Option<&HomeRuntime>,
    ) -> (&'static str, Option<String>) {
        if state.home_mode == Some(HomeMode::RemoteSelfHosted) {
            let link = lock(&self.link).clone();
            return match (link.state, link.route) {
                ("connected", Some("relay")) => ("relay_connected", None),
                ("connected", _) => ("lan_ready", None),
                _ if state.remote.as_ref().is_none_or(|t| t.relay_url.is_none()) => {
                    ("relay_unconfigured", link.error)
                }
                _ => ("relay_error", link.error.or_else(|| Some("ERR_REMOTE_HOME_NOT_CONNECTED".into()))),
            };
        }
        let lan = rt.is_some_and(|rt| is_reachable(rt.sync_addr()));
        if state.relay_in_use().is_none() {
            return (if lan { "lan_ready" } else { "relay_unconfigured" }, None);
        }
        let Some(rt) = rt else {
            return ("relay_error", Some("ERR_HOME_NOT_RUNNING".into()));
        };
        let Some((_, link)) = rt.relay_link() else {
            // It runs without the relay in the settings. After a reset that is as it should be: the
            // relay is only remembered until it is chosen again.
            return match state.home_mode {
                None if lan => ("lan_ready", None),
                None => ("relay_unconfigured", Some("ERR_RELAY_NOT_IN_USE".into())),
                Some(_) => ("relay_error", Some("ERR_RELAY_NOT_IN_USE".into())),
            };
        };
        match link.state {
            RelayLinkState::Connected => ("relay_connected", None),
            RelayLinkState::Connecting if lan => ("lan_ready", None),
            RelayLinkState::Connecting => ("relay_error", Some("ERR_RELAY_CONNECTING".into())),
            RelayLinkState::Error => ("relay_error", Some("ERR_RELAY_UNAVAILABLE".into())),
        }
    }

    async fn status(&self) -> Result<Value, M1Error> {
        let state = load_state(&self.p.store)?;
        let rt = self.p.m2.running_runtime().await;
        let (connection, error) = self.connection(&state, rt.as_deref());
        let link = rt.as_ref().and_then(|rt| rt.relay_link());
        let home = match &rt {
            Some(rt) => {
                let st = rt.status(true).map_err(map_net_err)?;
                json!({
                    "running": true,
                    "home_id": st.home_id,
                    "sync_addr": st.sync_addr,
                    "pairing_addr": st.pairing_addr,
                    "lan_ready": is_reachable(&st.sync_addr),
                    "home_cert_fp": st.home_cert_fp,
                    "security_code": security_code(&st.home_cert_fp),
                    "policy_generation": st.policy_generation,
                    "pending_pairings": st.pending_pairings,
                })
            }
            None => json!({ "running": false, "lan_ready": false, "pending_pairings": [] }),
        };
        let relay = state.relay.as_ref().map(|r| {
            let (route, link) = link.map_or((None, None), |(r, l)| (Some(r.home_route_id), Some(l)));
            json!({
                "url": r.url,
                "enabled": state.relay_enabled,
                "own_ca": r.ca_pem.is_some(),
                "allow_insecure_loopback": r.allow_insecure_loopback,
                "home_route_id": route,
                "link": link,
                "can_read_content": false,
            })
        });
        let remote = state.remote.as_ref().map(|t| {
            // The routes that are really tried, or none.
            let routes = self.p.remote.chosen(&state).ok().map(|id| {
                let relay = id.relay.as_ref();
                let lan = relay.is_none_or(|r| !r.relay_only).then_some(&id.sync_addr);
                json!({ "lan": lan, "relay": relay.map(|r| &r.route.relay_url) })
            });
            json!({
                "target": t,
                "routes": routes,
                "security_code": security_code(&t.home_cert_fp),
                "link": lock(&self.link).clone(),
            })
        });
        Ok(json!({
            "connection_state": connection,
            "error": error,
            "home_mode": state.home_mode,
            "home_activation": self.activation(&state),
            "daemon_role_mode": self.role,
            "lan_access": state.lan_access,
            "autostart": state.home_autostart,
            "home": home,
            "relay": relay,
            "remote": remote,
            "cloud": self.p.cloud.trust_boundary(),
        }))
    }

    /// An offer for one new device. It carries one-time tickets and has to be confirmed with
    /// six digits at this Home, so it is an answer to its caller and never an event.
    async fn pairing_payload(&self, a: PairingPayloadArgs) -> Result<Value, M1Error> {
        let state = {
            let _held = self.hold().await;
            let state = load_state(&self.p.store)?;
            self.runs_home(&state)?;
            if a.start_home && self.p.m2.running_runtime().await.is_none() {
                // Offering this computer to a device does not choose a relay.
                let relay = self.p.m2.next_relay();
                self.p.m2.start_home(&HomeLaunch { relay, params: start_params(&state) }).await?;
            }
            state
        };
        let rt = self.p.m2.running_runtime().await.ok_or_else(|| {
            M1Error::new(ErrorCode::InvalidArgument, "ERR_HOME_NOT_RUNNING: start the Home first")
        })?;
        let lan = is_reachable(rt.sync_addr());
        let mut relay_error = None;
        let mut invite = None;
        if rt.relay_link().is_some() {
            if self.wait_for_relay(OFFER_WAIT).await {
                match rt.create_configured_invite(a.ttl_secs).await {
                    Ok(i) => invite = Some(i),
                    Err(NetError::Network(_)) => relay_error = Some("ERR_RELAY_UNAVAILABLE"),
                    Err(e) => return Err(map_net_err(e)),
                }
            } else {
                relay_error = Some("ERR_RELAY_UNAVAILABLE");
            }
        }
        let relay = invite.is_some();
        if relay_error.is_some() && !lan {
            return Err(M1Error::new(
                ErrorCode::UpstreamUnavailable,
                "ERR_RELAY_UNAVAILABLE: the relay does not answer and the Home does not listen in the local network",
            ));
        }
        let invite = match invite {
            Some(i) => i,
            None => rt.create_invite_v2(a.ttl_secs, None).map_err(map_net_err)?,
        };
        let qr: QrPayloadV2 = serde_json::from_str(&invite.qr_payload)?;
        let account = state.account.as_ref().map(|a| a.account_id.clone());
        let offer = PairingOffer::new(account, self.own_entry(&state).await?, qr);
        Ok(json!({
            "payload": offer.encode(now_wall_ms()).map_err(map_net_err)?,
            "qr_payload": invite.qr_payload,
            "invite_id": invite.invite_id,
            "expires_at_ms": invite.expires_at_ms,
            "home_cert_fp": invite.home_cert_fp,
            "security_code": security_code(&invite.home_cert_fp),
            "reach": { "lan": lan, "relay": relay, "loopback_only": !lan && !relay },
            "relay_error": relay_error,
            "approve_with": "m2.pairing.approve",
        }))
    }

    // ------------------------------------------------------------------------------ Devices

    /// This device as others may know it. Public keys only.
    pub async fn own_entry(&self, state: &OnboardingState) -> Result<DeviceEntry, M1Error> {
        let rt = self.p.m2.running_runtime().await;
        let key = match &rt {
            Some(rt) => Some(rt.relay_public_key().map_err(map_net_err)?),
            None if self.role.may_run_home() => None,
            None => self
                .p
                .remote
                .paired()
                .ok()
                .and_then(|id| ed25519_pubkey_from_pem(&id.client_key_pem).ok())
                .map(|k| URL_SAFE_NO_PAD.encode(k)),
        };
        let addr = rt.map(|rt| rt.sync_addr().to_owned()).filter(|a| is_reachable(a) && is_host_port(a));
        Ok(DeviceEntry {
            device_id: state.device_id.clone(),
            display_name: state.device_name.clone(),
            platform: DevicePlatform::current(),
            role: self.device_role(),
            online: true,
            last_seen_ms: Some(now_wall_ms()),
            lan_addrs: addr.into_iter().collect(),
            relay_ticket_id: None,
            ed25519_pubkey: key,
            revoked: false,
        })
    }

    fn stored_devices(&self) -> Result<Vec<DeviceEntry>, M1Error> {
        let db = self.p.store.db();
        let mut q = db.prepare("SELECT body FROM v2_devices ORDER BY device_id")?;
        let rows = q.query_map([], |r| r.get::<_, String>(0))?;
        rows.map(|b| Ok(serde_json::from_str(&b?)?)).collect()
    }

    /// Writes down what the Home knows now, also if it is stopped: its own records count, and they
    /// name every device with its key.
    fn refresh_devices(&self, rt: Option<&HomeRuntime>) -> Result<(), M1Error> {
        let mut known: HashMap<String, DeviceEntry> =
            self.stored_devices()?.into_iter().map(|d| (d.device_id.clone(), d)).collect();
        let (records, connected) = match rt {
            Some(rt) => {
                let devices = rt.status(true).map_err(map_net_err)?.devices;
                let connected = devices.into_iter().filter(|d| d.connected).map(|d| d.device_id).collect();
                (rt.device_records().map_err(map_net_err)?, connected)
            }
            None => (self.records_on_disk()?, HashSet::new()),
        };
        let mut changed = vec![];
        for r in records.into_iter().filter(|r| r.device_id != LOCAL_OPERATOR_DEVICE) {
            let old = known.remove(&r.device_id);
            let mut e = old.clone().unwrap_or_else(|| DeviceEntry {
                device_id: r.device_id.clone(),
                display_name: r.device_id.clone(),
                platform: DevicePlatform::Unknown,
                role: DeviceRole::PairedRemote,
                online: false,
                last_seen_ms: None,
                lan_addrs: vec![],
                relay_ticket_id: None,
                ed25519_pubkey: None,
                revoked: false,
            });
            if let Some(name) = r.name.map(|n| clean_name(&n)).filter(|n| !n.is_empty()) {
                (e.platform, e.role) = kind_from_name(&name);
                e.display_name = name;
            }
            e.ed25519_pubkey = r.ed25519_pubkey.or(e.ed25519_pubkey);
            e.revoked = r.revoked;
            e.online = !r.revoked && connected.contains(&r.device_id);
            if e.online {
                e.last_seen_ms = Some(now_wall_ms());
            }
            e.relay_ticket_id = r.relay_ticket_id.filter(|_| !r.revoked);
            if old.as_ref() != Some(&e) {
                changed.push(e);
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        self.p.store.write(|tx| {
            for e in &changed {
                tx.execute(
                    "INSERT OR REPLACE INTO v2_devices (device_id, body) VALUES (?1, ?2)",
                    params![e.device_id, serde_json::to_string(e)?],
                )?;
            }
            Ok(())
        })
    }

    fn records_on_disk(&self) -> Result<Vec<HomeDeviceRecord>, M1Error> {
        let records = home_device_records(self.p.m2.home_dir());
        Ok(records.map_err(|e| map_net_err(e.into()))?.unwrap_or_default())
    }

    pub async fn paired_devices(&self) -> Result<Vec<DeviceEntry>, M1Error> {
        let rt = self.p.m2.running_runtime().await;
        if self.role.may_run_home() {
            self.refresh_devices(rt.as_deref())?;
        }
        self.stored_devices()
    }

    /// Whether this daemon decides which devices are paired.
    pub fn decides_about_devices(&self) -> bool {
        self.role.may_run_home()
    }

    /// Ends every access of one device: its session at the Home and its route at the relay.
    /// Verifies the ACTUAL running or on-disk persisted `workspace.home_id` (never just the config
    /// derived ID or restore lineage), `device_id`, and `expected_key` inside the write transaction.
    /// `None` if the records of the Home do not contain `device_id`.
    /// Returns `ERR_HOME_ID_MISMATCH` / `ERR_DEVICE_KEY_CONFLICT` if the persisted identity does
    /// not match, leaving the currently paired device and its relay ticket untouched.
    pub async fn revoke_paired(
        &self,
        expected_home_id: &str,
        device_id: &str,
        expected_key: HomeKeyMatch<'_>,
    ) -> Result<Option<Routes>, M1Error> {
        if !self.role.may_run_home() {
            return Ok(None);
        }
        let _held = self.hold().await;
        if let Some(rt) = self.p.m2.running_runtime().await {
            return self.revoke_at(&rt, expected_home_id, device_id, expected_key).await;
        }
        // Stopped Home: verify actual persisted `workspace.home_id` on disk BEFORE starting Home!
        let persisted_id =
            wovra_store::home_persisted_id(self.p.m2.home_dir()).map_err(|e| map_net_err(e.into()))?;
        match persisted_id {
            Some(ref actual) if actual != expected_home_id => {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_HOME_ID_MISMATCH: revocation targets a different Home",
                ));
            }
            None => return Ok(None),
            Some(_) => {}
        }
        let on_disk = self.records_on_disk()?;
        match on_disk.iter().find(|d| d.device_id == device_id && device_id != LOCAL_OPERATOR_DEVICE) {
            None => return Ok(None),
            Some(d) if !expected_key.matches(d.ed25519_pubkey.as_deref()) => {
                return Err(M1Error::new(
                    ErrorCode::PolicyDenied,
                    "ERR_DEVICE_KEY_CONFLICT: Home paired device key does not match revocation target",
                ));
            }
            Some(_) => {}
        }
        // A stopped Home has to learn it too, or the device is let in at its next start. It runs
        // for this alone and takes on nothing else. It uses the relay it would use anyway, which
        // is none after a reset, and leaves that as it was.
        let gate = self.p.gate.close_if_idle().await?;
        let relay = self.p.m2.next_relay();
        let started = self.p.m2.start_home(&HomeLaunch { relay, params: "{}".into() }).await;
        let out = match (started, self.p.m2.running_runtime().await) {
            (Err(e), _) => Err(e),
            (_, None) => Err(M1Error::new(ErrorCode::Internal, "the Home did not start")),
            (_, Some(rt)) => {
                if rt.relay_link().is_some() {
                    self.wait_for_relay(CONFIGURE_WAIT).await;
                }
                self.revoke_at(&rt, expected_home_id, device_id, expected_key).await
            }
        };
        self.p.m2.stop_if_running().await;
        gate.open().await;
        out
    }

    /// The actual current `workspace.home_id` of the running or persisted Home DB, falling back
    /// to the configured Home ID only when no `home.db` exists yet.
    pub async fn current_home_id(&self) -> Result<String, M1Error> {
        if let Some(rt) = self.p.m2.running_runtime().await {
            return rt.home_id().map_err(map_net_err);
        }
        if let Some(id) =
            wovra_store::home_persisted_id(self.p.m2.home_dir()).map_err(|e| map_net_err(e.into()))?
        {
            return Ok(id);
        }
        Ok(self.p.m2.home_id().unwrap_or_default().to_owned())
    }

    /// Lets the relay that is connected now confirm what is revoked, and returns the routes of the
    /// device as the Home has them on record (verified against the actual current `home_id` and
    /// `expected_key`). Contacts no relay that is not in use.
    pub async fn routes_of(
        &self,
        expected_home_id: &str,
        device_id: &str,
        expected_key: HomeKeyMatch<'_>,
    ) -> Result<Routes, M1Error> {
        if !self.role.may_run_home() {
            return Ok(Routes::default());
        }
        let records = match self.p.m2.running_runtime().await {
            Some(rt) => {
                let actual_id = rt.home_id().map_err(map_net_err)?;
                if actual_id != expected_home_id {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_HOME_ID_MISMATCH: revocation targets a different Home",
                    ));
                }
                if rt.relay_link().is_some() {
                    // Whether it worked is on record.
                    let _ = rt.sync_relay().await;
                }
                rt.device_records().map_err(map_net_err)?
            }
            None => {
                let persisted_id = wovra_store::home_persisted_id(self.p.m2.home_dir())
                    .map_err(|e| map_net_err(e.into()))?;
                match persisted_id {
                    Some(ref actual) if actual != expected_home_id => {
                        return Err(M1Error::new(
                            ErrorCode::PolicyDenied,
                            "ERR_HOME_ID_MISMATCH: revocation targets a different Home",
                        ));
                    }
                    None => return Ok(Routes::default()),
                    Some(_) => self.records_on_disk()?,
                }
            }
        };
        match records.into_iter().find(|r| r.device_id == device_id) {
            None => Ok(Routes::default()),
            Some(r) if !expected_key.matches(r.ed25519_pubkey.as_deref()) => Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_DEVICE_KEY_CONFLICT: Home paired device key does not match revocation target",
            )),
            Some(r) => Ok(routes_in(r)),
        }
    }

    /// Why this relay has not confirmed something yet.
    pub async fn relay_error(&self, relay_url: Option<&str>) -> &'static str {
        let Some(relay_url) = relay_url else { return "ERR_RELAY_UNKNOWN" };
        let link = self.p.m2.running_runtime().await.and_then(|rt| rt.relay_link());
        let in_use = match link {
            Some((route, _)) => route.relay_url == relay_url,
            None => self.p.m2.next_relay().is_some_and(|(url, _)| url == relay_url),
        };
        if in_use { "ERR_RELAY_UNAVAILABLE" } else { "ERR_RELAY_NOT_IN_USE" }
    }

    async fn revoke_at(
        &self,
        rt: &HomeRuntime,
        expected_home_id: &str,
        device_id: &str,
        expected_key: HomeKeyMatch<'_>,
    ) -> Result<Option<Routes>, M1Error> {
        let expected_pubkey = match expected_key {
            HomeKeyMatch::Exact(k) => Some(k),
            HomeKeyMatch::Keyless => None,
        };
        let applied =
            rt.revoke_device_checked(expected_home_id, device_id, expected_pubkey).map_err(map_net_err)?;
        if !applied {
            return Ok(None);
        }
        self.refresh_devices(Some(rt))?;
        // The Home refuses the device from here on. The relay hears about it right away as well,
        // or else as soon as it is back.
        if rt.relay_link().is_some() {
            let _ = rt.sync_relay().await;
        }
        let records = rt.device_records().map_err(map_net_err)?;
        Ok(records
            .into_iter()
            .find(|r| r.device_id == device_id && expected_key.matches(r.ed25519_pubkey.as_deref()))
            .map(routes_in))
    }

    // ----------------------------------------------------------------- Link to a remote Home

    fn stop_link(&self) {
        if let Some(stop) = lock(&self.link_stop).take() {
            let _ = stop.send(true);
        }
    }

    /// Connects to the chosen Home elsewhere, or ends that connection if there is none any more.
    /// The connection before it has ended when the next one begins. What is chosen cannot change
    /// in between.
    pub async fn apply_link(&self, _held: &Held<'_>) {
        let mut running = self.link_task.lock().await;
        self.stop_link();
        // From here on the old connection can no longer put itself or its state in place.
        let version = self.p.m2.remote_sync().begin();
        *lock(&self.link) = RemoteLink::new("inactive");
        if let Some(mut old) = running.take()
            && tokio::time::timeout(LINK_END, &mut old).await.is_err()
        {
            old.abort();
            let _ = old.await;
        }
        let set = |l: RemoteLink| *lock(&self.link) = l;
        if self.role.may_run_home() || self.is_closing() {
            return;
        }
        let Ok(state) = load_state(&self.p.store) else { return };
        if state.home_mode != Some(HomeMode::RemoteSelfHosted) {
            return;
        }
        let identity = match self.p.remote.chosen(&state) {
            Ok(id) => id,
            Err(e) if needs_pairing(&e) => {
                return set(RemoteLink::failed("pairing_required", code_of(&e)));
            }
            Err(e) => return set(RemoteLink::failed("error", code_of(&e))),
        };
        let routes =
            identity.relay.clone().map(|c| RouteSelector::configured(c, TicketPurpose::DeviceStream, None));
        let routes = match routes.transpose() {
            Ok(r) => r.map(Arc::new),
            Err(_) => return set(RemoteLink::failed("error", "ERR_ENDPOINT_NOT_ALLOWED".into())),
        };
        set(RemoteLink::new("connecting"));
        let (stop, stopped) = watch::channel(false);
        *lock(&self.link_stop) = Some(stop);
        if self.is_closing() {
            self.stop_link();
        }
        let task = LinkTask {
            version,
            store: Arc::clone(&self.p.store),
            m2: Arc::clone(&self.p.m2),
            client: Arc::clone(&self.p.client),
            events: Arc::clone(&self.p.events),
            link: Arc::clone(&self.link),
            staging: self.p.staging.clone(),
            identity,
            routes,
            stopped,
        };
        *running = Some(tokio::spawn(task.run()));
    }
}

/// Keeps this device connected to its Home. Never decides anything while that is away.
struct LinkTask {
    /// Of the shared connection. Once there is a later one, this task changes nothing any more.
    version: u64,
    store: Arc<V2Store>,
    m2: Arc<M2HomeManager>,
    client: Arc<WovraClient>,
    events: Arc<EventBus>,
    link: Arc<Mutex<RemoteLink>>,
    staging: PathBuf,
    identity: PairedIdentity,
    routes: Option<Arc<RouteSelector>>,
    stopped: watch::Receiver<bool>,
}

impl LinkTask {
    async fn run(mut self) {
        let mut stopped = self.stopped.clone();
        let sync = tokio::select! {
            _ = stopped.changed() => return,
            sync = self.connect() => sync,
        };
        if let Some(sync) = sync {
            tokio::select! {
                _ = stopped.changed() => {}
                () = self.keep(&sync) => {}
            }
            sync.shutdown().await;
        }
    }

    fn set(&self, new: RemoteLink) {
        // Checked under the lock: whoever replaces this task writes the state afterwards.
        let mut link = lock(&self.link);
        if !self.m2.remote_sync().is_current(self.version) || *link == new {
            return;
        }
        *link = new.clone();
        drop(link);
        self.events.emit("home.remote_link", json!(new));
    }

    /// Writes down whether the Home accepts this computer. One that does not is no Home to finish
    /// the first steps with.
    fn record(&self, accepted: bool) {
        let check = RemoteCheck { identity: identity_digest(&self.identity), accepted };
        let changed = update_state(&self.store, |s| {
            let current = self.m2.remote_sync().is_current(self.version);
            if !current || s.remote_check.as_ref() == Some(&check) {
                return Ok(false);
            }
            s.remote_check = Some(check);
            s.completed &= accepted;
            Ok(true)
        });
        if let (Ok(true), Ok(state)) = (changed, load_state(&self.store)) {
            self.events.emit("onboarding.changed", state.summary());
        }
    }

    async fn connect(&mut self) -> Option<Arc<SyncClient>> {
        let mut delay = Duration::from_millis(500);
        loop {
            let mut options = SyncClientOptions::local_operator(self.staging.clone());
            options.routes = self.routes.clone();
            let (client, id) = (Arc::clone(&self.client), self.identity.clone());
            match SyncClient::connect_with_options(client, id, "main".into(), options).await {
                Ok(sync) => {
                    if !self.m2.remote_sync().set(self.version, Some(Arc::clone(&sync))) {
                        sync.shutdown().await;
                        return None;
                    }
                    self.record(true);
                    return Some(sync);
                }
                Err(e) if self.is_final(&e) => return None,
                Err(_) => {}
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(MAX_LINK_DELAY);
        }
    }

    /// Whether trying again is pointless.
    fn is_final(&self, e: &NetError) -> bool {
        // A device that was away meanwhile is refused while connecting, by the certificate that
        // was checked just before.
        let refused = matches!(e, NetError::Network(why) if why.contains("CertificateRevoked"));
        match e {
            _ if refused || matches!(e, NetError::DeviceRevoked(_)) => {
                self.record(false);
                self.set(RemoteLink::failed("revoked", "ERR_DEVICE_REVOKED".into()));
                self.m2.remote_sync().set(self.version, None);
                return true;
            }
            NetError::TlsUntrusted(_) => self.set(RemoteLink::failed("error", "ERR_TLS_UNTRUSTED".into())),
            _ => self.set(RemoteLink::failed("error", "ERR_REMOTE_HOME_UNREACHABLE".into())),
        }
        false
    }

    async fn keep(&self, sync: &Arc<SyncClient>) {
        let mut delay = LINK_CHECK;
        loop {
            let st = sync.status();
            let behind = st.outcome != SyncOutcome::Complete || sync.active_session_needs_catchup();
            let result = if st.connected && !behind { Ok(st) } else { sync.reconnect_if_needed().await };
            match result {
                Ok(st) if st.revoked => {
                    self.is_final(&NetError::DeviceRevoked(String::new()));
                    return;
                }
                Ok(st) if st.connected => {
                    let relay = self.routes.as_ref().and_then(|r| r.last_was_relay()) == Some(true);
                    self.set(RemoteLink {
                        state: "connected",
                        route: Some(if relay { "relay" } else { "lan" }),
                        error: None,
                    });
                    delay = LINK_CHECK;
                }
                Ok(_) => {
                    self.set(RemoteLink::new("connecting"));
                    delay = (delay * 2).min(MAX_LINK_DELAY);
                }
                Err(e) if self.is_final(&e) => return,
                Err(_) => delay = (delay * 2).min(MAX_LINK_DELAY),
            }
            tokio::time::sleep(delay).await;
        }
    }
}

// ------------------------------------------------------------------------------------ Helpers

fn routes_in(r: HomeDeviceRecord) -> Routes {
    Routes { ticket_id: r.relay_ticket_id, revoked_generation: r.revoked_generation, relays: r.relays }
}

fn start_params(state: &OnboardingState) -> String {
    if state.lan_access { json!({ "bind_host": "0.0.0.0" }).to_string() } else { "{}".into() }
}

/// The relay the Home may use if somebody starts it now. Before a Home is chosen again after a
/// reset, none.
fn allowed_relay(state: &OnboardingState) -> Option<(String, Option<String>)> {
    state.home_mode.and_then(|_| state.relay_in_use())
}

fn launch_of(state: &OnboardingState) -> HomeLaunch {
    HomeLaunch { relay: state.relay_in_use(), params: start_params(state) }
}

fn is_elsewhere(mode: Option<HomeMode>) -> bool {
    mode.is_some_and(|m| m != HomeMode::LocalEmbedded)
}

fn needs_pairing(e: &M1Error) -> bool {
    matches!(code_of(e).as_str(), "ERR_REMOTE_HOME_NOT_PAIRED" | "ERR_REMOTE_HOME_PAIR_AGAIN")
}

/// Whether another computer could connect to `addr`.
fn is_reachable(addr: &str) -> bool {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h).trim_matches(['[', ']']);
    host != "localhost" && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn kind_from_name(name: &str) -> (DevicePlatform, DeviceRole) {
    let name = name.to_lowercase();
    if ["iphone", "ipad", "ios"].iter().any(|k| name.contains(k)) {
        return (DevicePlatform::Ios, DeviceRole::IosCompanion);
    }
    let platform = if name.contains("mac") {
        DevicePlatform::Macos
    } else if name.contains("windows") {
        DevicePlatform::Windows
    } else if name.contains("linux") {
        DevicePlatform::Linux
    } else {
        DevicePlatform::Unknown
    };
    (platform, DeviceRole::PairedRemote)
}

fn invalid(why: &str) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, why)
}

fn role_conflict(why: &str) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_ROLE_MODE_CONFLICT: {why}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

fn yes() -> bool {
    true
}

/// Tells `null`, which removes a value, from a field that is not there, which leaves it.
/// What Ed25519 public key a Home paired device record must match before mutating or reading routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HomeKeyMatch<'a> {
    /// Must match this exact Ed25519 public key.
    Exact(&'a str),
    /// Must have no Ed25519 public key (`ed25519_pubkey: None`).
    Keyless,
}

impl<'a> HomeKeyMatch<'a> {
    pub(crate) fn from_opt(key: Option<&'a str>) -> Self {
        match key {
            Some(k) => Self::Exact(k),
            None => Self::Keyless,
        }
    }

    fn matches(self, record_key: Option<&str>) -> bool {
        match self {
            Self::Exact(k) => record_key == Some(k),
            Self::Keyless => record_key.is_none(),
        }
    }
}

fn given<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}

/// A change. What is missing stays as it is, and one that names nothing is an error.
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct ConfigureRelayArgs {
    /// `null` forgets the relay.
    #[serde(deserialize_with = "given")]
    relay_url: Option<Option<String>>,
    #[serde(deserialize_with = "given")]
    relay_ca_pem: Option<Option<String>>,
    allow_insecure_loopback: Option<bool>,
    /// Whether the relay may be used. Default: yes if one is named.
    enabled: Option<bool>,
    /// Starts the Home now and whenever the daemon starts. Default: yes if one is named or enabled.
    start_home: Option<bool>,
}

impl ConfigureRelayArgs {
    fn applied_to(self, old: &OnboardingState) -> Result<OnboardingState, M1Error> {
        if self == Self::default() {
            return Err(invalid("ERR_RELAY_SETTINGS_MISSING: name relay_url, or null to remove the relay"));
        }
        let mut new = old.clone();
        let touches_relay = self.relay_ca_pem.is_some() || self.allow_insecure_loopback.is_some();
        match (&self.relay_url, &old.relay) {
            (Some(None), _) => {
                if self.enabled == Some(true) || matches!(self.relay_ca_pem, Some(Some(_))) {
                    return Err(invalid("ERR_RELAY_SETTINGS_CONFLICT: a relay cannot be removed and used"));
                }
                (new.relay, new.relay_enabled, new.home_autostart) = (None, false, false);
                return Ok(new);
            }
            (None, None) => {
                return Err(invalid("ERR_RELAY_SETTINGS_MISSING: there is no relay yet; name relay_url"));
            }
            (Some(Some(url)), saved) => {
                // The certificate and the consent belong to one relay and not to the next one.
                let same = saved.as_ref().filter(|s| s.url == url.trim().trim_end_matches('/'));
                new.relay = Some(self.checked(url, same)?);
            }
            (None, Some(saved)) if touches_relay => new.relay = Some(self.checked(&saved.url, Some(saved))?),
            (None, Some(_)) => {}
        }
        new.relay_enabled = self.enabled.unwrap_or(old.relay_enabled || self.relay_url.is_some());
        let named = self.relay_url.is_some() || self.enabled == Some(true);
        new.home_autostart = new.relay_enabled && self.start_home.unwrap_or(named || old.home_autostart);
        Ok(new)
    }

    fn checked(&self, url: &str, saved: Option<&RelaySettings>) -> Result<RelaySettings, M1Error> {
        let ca = match &self.relay_ca_pem {
            Some(ca) => ca.as_deref(),
            None => saved.and_then(|s| s.ca_pem.as_deref()),
        };
        let plain =
            self.allow_insecure_loopback.unwrap_or_else(|| saved.is_some_and(|s| s.allow_insecure_loopback));
        RelaySettings::checked(url, ca, plain)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingPayloadArgs {
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default = "yes")]
    start_home: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use wovra_net::{RelayCredential, RelayRoute};

    #[test]
    fn a_relay_certificate_is_no_place_for_a_key() {
        assert!(check_ca(Some(" ")).unwrap().is_none());
        let fake = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----";
        for bad in ["x", fake, "-----BEGIN PRIVATE KEY-----"] {
            assert_eq!(code_of(&check_ca(Some(bad)).unwrap_err()), "ERR_RELAY_CA_INVALID", "{bad}");
        }
    }

    #[test]
    fn a_relay_setting_that_is_not_named_stays() {
        let old = OnboardingState::default();
        let apply = |json: &str, to: &OnboardingState| {
            serde_json::from_str::<ConfigureRelayArgs>(json).unwrap().applied_to(to)
        };
        let code = |r: Result<OnboardingState, M1Error>| code_of(&r.err().unwrap());
        assert_eq!(code(apply("{}", &old)), "ERR_RELAY_SETTINGS_MISSING");
        assert_eq!(code(apply(r#"{"enabled":true}"#, &old)), "ERR_RELAY_SETTINGS_MISSING");
        let on = apply(r#"{"relay_url":"wss://r.example/"}"#, &old).unwrap();
        assert!(on.relay_enabled && on.home_autostart);
        assert_eq!(on.relay.as_ref().unwrap().url, "wss://r.example");
        assert_eq!(code(apply("{}", &on)), "ERR_RELAY_SETTINGS_MISSING");
        assert_eq!(code(apply(r#"{"relay_ca_pem":"x"}"#, &on)), "ERR_RELAY_CA_INVALID");
        assert_eq!(code(apply(r#"{"relay_url":null,"enabled":true}"#, &on)), "ERR_RELAY_SETTINGS_CONFLICT");

        let off = apply(r#"{"enabled":false}"#, &on).unwrap();
        assert!(off.relay == on.relay && !off.home_autostart && off.relay_in_use().is_none());
        let again = apply(r#"{"enabled":true}"#, &off).unwrap();
        assert!(again.home_autostart && again.relay_in_use().is_some());
        let manual = apply(r#"{"start_home":false}"#, &on).unwrap();
        assert!(manual.relay_enabled && !manual.home_autostart);
        let gone = apply(r#"{"relay_url":null}"#, &on).unwrap();
        assert!(gone.relay.is_none() && !gone.relay_enabled && !gone.home_autostart);

        // Consent to an unencrypted relay on this computer does not pass on to another one.
        let plain = r#"{"relay_url":"ws://127.0.0.1:9","allow_insecure_loopback":true}"#;
        let plain = apply(plain, &old).unwrap();
        assert!(apply(r#"{"relay_url":"ws://127.0.0.1:9"}"#, &plain).is_ok());
        assert_eq!(code(apply(r#"{"relay_url":"ws://127.0.0.1:8"}"#, &plain)), "ERR_ENDPOINT_NOT_ALLOWED");
    }

    #[test]
    fn only_the_routes_the_user_named_are_used() {
        let relay = |url: &str| {
            let route = RelayRoute { relay_url: url.into(), home_route_id: "0".repeat(64) };
            Some(RelayCredential::new(route, "ticket".into()))
        };
        let id = |relay| PairedIdentity {
            workspace: "w1".into(),
            device_id: "me".into(),
            home_cert_pem: String::new(),
            client_cert_pem: String::new(),
            client_key_pem: String::new(),
            sync_addr: "10.0.0.1:1".into(),
            home_cert_fp: "AB".repeat(32),
            relay,
        };
        let to = |lan: Option<&str>, url: Option<&str>| RemoteHomeTarget {
            device_id: "home".into(),
            display_name: None,
            lan_addr: lan.map(Into::into),
            relay_url: url.map(Into::into),
            relay_ca_pem: url.map(|_| "ca".into()),
            allow_insecure_loopback: false,
            home_cert_fp: "ab".repeat(32),
        };
        let (lan, url) = (Some("10.0.0.2:2"), Some("wss://new.example"));
        let only_lan = with_routes(id(relay("wss://old.example")), &to(lan, None)).unwrap();
        assert!(
            only_lan.relay.is_none() && only_lan.sync_addr == "10.0.0.2:2",
            "the old relay is still used"
        );
        let only_relay = with_routes(id(relay("wss://old.example")), &to(None, url)).unwrap().relay.unwrap();
        assert!(only_relay.relay_only, "the old local address is still tried");
        assert_eq!(
            (only_relay.route.relay_url.as_str(), only_relay.ca_pem.as_deref()),
            (url.unwrap(), Some("ca"))
        );
        assert!(
            !with_routes(id(relay("wss://old.example")), &to(lan, url)).unwrap().relay.unwrap().relay_only
        );
        // Paired before there was a relay: no ticket, and nothing else is tried in its place.
        for t in [to(None, url), to(lan, url)] {
            let e = with_routes(id(None), &t).unwrap_err();
            assert_eq!(code_of(&e), "ERR_REMOTE_HOME_PAIR_AGAIN");
        }
        assert!(with_routes(id(None), &to(lan, None)).is_ok());
        let other = RemoteHomeTarget { home_cert_fp: "cd".repeat(32), ..to(lan, None) };
        assert_eq!(code_of(&with_routes(id(None), &other).unwrap_err()), "ERR_REMOTE_HOME_FINGERPRINT");
    }

    #[test]
    fn a_remote_home_needs_a_fingerprint_and_a_way_there() {
        let target = |lan: Option<&str>, relay: Option<&str>, fp: &str| RemoteHomeTarget {
            device_id: "home-mac".into(),
            display_name: None,
            lan_addr: lan.map(Into::into),
            relay_url: relay.map(Into::into),
            relay_ca_pem: None,
            allow_insecure_loopback: false,
            home_cert_fp: fp.into(),
        };
        let fp = "AB".repeat(32);
        let ok = target(Some("192.168.1.4:7001"), Some("wss://r.example"), &fp).checked().unwrap();
        assert_eq!(ok.home_cert_fp, "ab".repeat(32));
        assert!(target(None, None, &fp).checked().is_err());
        assert!(target(Some("192.168.1.4:7001"), None, "abc").checked().is_err());
        assert!(target(Some("http://192.168.1.4:7001"), None, &fp).checked().is_err());
        assert!(target(Some("169.254.169.254:80"), None, &fp).checked().is_err());
        assert!(target(None, Some("ws://127.0.0.1:1"), &fp).checked().is_err());
    }
}
