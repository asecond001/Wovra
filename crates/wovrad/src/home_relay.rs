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

use crate::{
    DaemonRoleMode, EventBus,
    m2_rpc::{M2HomeManager, map_net_err},
    onboarding::{OnboardingState, clean_name, code_of, load_state, parse_args, update_state},
    role::load_remote_identity,
    v2_store::V2Store,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fmt::Debug,
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;
use wovra_client::WovraClient;
use wovra_m1::{ErrorCode, M1Error, now_wall_ms, util::validate_id};
use wovra_net::{
    DeviceEntry, DevicePlatform, DeviceRole, HomeRuntime, NetError, PairedIdentity, PairingOffer,
    QrPayloadV2, RelayLinkState, RouteSelector, SyncClient, SyncClientOptions, SyncOutcome, TicketPurpose,
    is_host_port, pki::ed25519_pubkey_from_pem, security_code,
};

const MAX_CA_BYTES: usize = 64 * 1024;
/// How long configuring a relay waits to tell whether it works.
const CONFIGURE_WAIT: Duration = Duration::from_secs(3);
/// An offer is worth waiting for a little longer, since it cannot be extended later.
const OFFER_WAIT: Duration = Duration::from_secs(8);
const LINK_CHECK: Duration = Duration::from_secs(1);
const MAX_LINK_DELAY: Duration = Duration::from_secs(15);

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
    #[serde(default)]
    remote: Option<RemoteHomeTarget>,
    #[serde(default)]
    accept_trust_boundary: bool,
}

// ---------------------------------------------------------------------------------- Addresses

/// Where to connect: scheme, host and port, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    pub secure: bool,
    /// Without brackets.
    pub host: String,
    pub port: u16,
    scheme: String,
}

impl Origin {
    /// Takes `secure` origins, and with `allow_loopback` also `plain` ones, but only to an IP
    /// address of this computer: a name could be made to point elsewhere.
    pub fn parse(url: &str, [secure, plain]: [&str; 2], allow_loopback: bool) -> Result<Self, M1Error> {
        let bad = |why: &str| {
            let text = format!("ERR_ENDPOINT_NOT_ALLOWED: {why}; use {secure}://host[:port]");
            M1Error::new(ErrorCode::InvalidArgument, text)
        };
        let (scheme, rest) = url.split_once("://").ok_or_else(|| bad("the address has no scheme"))?;
        let is_secure = scheme == secure;
        if !is_secure && scheme != plain {
            return Err(bad("the scheme is not supported"));
        }
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b)) {
            return Err(bad("the address may only name a host and a port"));
        }
        let (host, port) = match rest.strip_prefix('[') {
            Some(v6) => {
                let (host, port) = v6.split_once(']').ok_or_else(|| bad("the host is invalid"))?;
                host.parse::<std::net::Ipv6Addr>().map_err(|_| bad("the host is invalid"))?;
                let port = if port.is_empty() { None } else { port.strip_prefix(':').or(Some("")) };
                (host, port)
            }
            None => rest.split_once(':').map_or((rest, None), |(h, p)| (h, Some(p))),
        };
        let port = match port {
            None => [80, 443][usize::from(is_secure)],
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse().ok().filter(|p| *p > 0).ok_or_else(|| bad("the port is invalid"))?
            }
            Some(_) => return Err(bad("the port is invalid")),
        };
        let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        match ip {
            Some(ip) if never_a_server(ip) => return Err(bad("this address cannot be a server")),
            Some(_) => {}
            // `127.1` or `0x7f000001` are no names, but some resolvers take them for addresses.
            None if !is_host_name(host) => return Err(bad("the host is invalid")),
            None => {}
        }
        if !is_secure && !ip.is_some_and(|ip| ip.is_loopback()) {
            return Err(bad("unencrypted connections may not leave this computer"));
        }
        if !is_secure && !allow_loopback {
            return Err(bad("unencrypted connections have to be allowed explicitly"));
        }
        Ok(Self { secure: is_secure, host: host.to_ascii_lowercase(), port, scheme: scheme.to_owned() })
    }

    /// `host[:port]` as in a `Host` header.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == [80, 443][usize::from(self.secure)] { host } else { format!("{host}:{}", self.port) }
    }

    fn url(&self) -> String {
        format!("{}://{}", self.scheme, self.authority())
    }
}

/// Link-local addresses include the metadata services of cloud providers.
fn never_a_server(ip: IpAddr) -> bool {
    ip.is_unspecified()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        }
}

fn is_host_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
        && !host.contains(':')
        && host.rsplit('.').next().is_some_and(|last| !last.starts_with(|c: char| c.is_ascii_digit()))
}

fn check_ca(pem: Option<&str>) -> Result<Option<String>, M1Error> {
    let Some(pem) = pem.map(str::trim).filter(|p| !p.is_empty()) else { return Ok(None) };
    if pem.contains("PRIVATE KEY") {
        return Err(invalid(
            "ERR_RELAY_CA_INVALID: this contains a private key; only the certificate is needed",
        ));
    }
    if pem.len() > MAX_CA_BYTES || !pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(invalid("ERR_RELAY_CA_INVALID: not a PEM certificate"));
    }
    Ok(Some(pem.to_owned()))
}

impl RelaySettings {
    fn checked(url: &str, ca: Option<&str>, allow_insecure_loopback: bool) -> Result<Self, M1Error> {
        let origin = Origin::parse(url.trim(), ["wss", "ws"], allow_insecure_loopback)?;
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
        if let Some(addr) = &self.lan_addr {
            let ip =
                addr.rsplit_once(':').and_then(|(h, _)| h.trim_matches(['[', ']']).parse::<IpAddr>().ok());
            if !is_host_port(addr) || ip.is_some_and(|ip| never_a_server(ip.to_canonical())) {
                return Err(invalid("ERR_ENDPOINT_NOT_ALLOWED: the local address has to be host:port"));
            }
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

pub(crate) struct RevokedAtHome {
    pub policy_generation: u64,
    pub relay_ticket_id: Option<String>,
    pub relay_route_revoked: Option<bool>,
    pub relay_error: Option<String>,
}

pub(crate) struct Parts {
    pub store: Arc<V2Store>,
    pub events: Arc<EventBus>,
    pub m2: Arc<M2HomeManager>,
    pub client: Arc<WovraClient>,
    pub remote_identity: Option<PathBuf>,
    /// For downloads from a Home elsewhere.
    pub staging: PathBuf,
    pub cloud: Arc<dyn CloudHomeConnector>,
}

pub struct HomeRelayManager {
    p: Parts,
    role: DaemonRoleMode,
    /// Held while the Home is configured, started or restarted.
    change: tokio::sync::Mutex<()>,
    link_stop: Mutex<Option<watch::Sender<bool>>>,
    link: Arc<Mutex<RemoteLink>>,
    announced: Mutex<Option<Value>>,
    closing: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl HomeRelayManager {
    pub(crate) fn new(p: Parts) -> Result<Self, M1Error> {
        // Whoever starts the Home, it registers with the relay the user chose.
        p.m2.set_relay(load_state(&p.store)?.relay.map(|r| r.for_home()));
        Ok(Self {
            role: p.m2.mode(),
            p,
            change: tokio::sync::Mutex::default(),
            link_stop: Mutex::default(),
            link: Arc::new(Mutex::new(RemoteLink::new("inactive"))),
            announced: Mutex::default(),
            closing: AtomicBool::new(false),
        })
    }

    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    pub fn shutdown(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.stop_link();
    }

    /// Brings back what was running before the daemon was started again.
    pub async fn resume(&self) {
        self.apply_link();
        let _one = self.change.lock().await;
        let Ok(state) = load_state(&self.p.store) else { return };
        let wanted = state.home_autostart && state.relay.is_some() && self.runs_home(&state).is_ok();
        if wanted
            && !self.is_closing()
            && let Err(e) = self.p.m2.start_home(Some(start_params(&state))).await
        {
            eprintln!("wovrad: the Home could not be started again: {}", e.code());
        }
    }

    /// Notices what changed by itself.
    pub async fn tick(&self, refresh_devices: bool) {
        if refresh_devices && let Some(rt) = self.p.m2.running_runtime().await {
            let _ = self.refresh_devices(&rt);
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

    /// The mode that needs no decision, if there is one.
    pub fn local_mode(&self) -> Option<HomeMode> {
        self.role.may_run_home().then_some(HomeMode::LocalEmbedded)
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
            Some(HomeMode::RemoteSelfHosted) => self.remote_identity(state).map(|_| ()),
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
            "ERR_REMOTE_HOME_NOT_PAIRED" => "needs_pairing",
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

    /// This device's identity at the chosen Home. Its certificate has to be the one the user named.
    fn remote_identity(&self, state: &OnboardingState) -> Result<PairedIdentity, M1Error> {
        let Some(target) = state.remote.as_ref() else {
            return Err(invalid("ERR_REMOTE_HOME_NOT_CHOSEN: name the Home to use"));
        };
        let path =
            self.p.remote_identity.as_deref().filter(|p| p.exists()).ok_or_else(|| {
                invalid("ERR_REMOTE_HOME_NOT_PAIRED: pair this computer with the Home first")
            })?;
        let mut id = load_remote_identity(path, self.p.m2.workspace())?;
        if !id.home_cert_fp.trim().eq_ignore_ascii_case(&target.home_cert_fp) {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_REMOTE_HOME_FINGERPRINT: this computer is paired with a Home that has another certificate",
            ));
        }
        if let Some(addr) = &target.lan_addr {
            id.sync_addr = addr.clone();
        }
        if let (Some(relay), Some(url)) = (&mut id.relay, &target.relay_url) {
            relay.route.relay_url = url.clone();
        }
        Ok(id)
    }

    pub async fn set_mode(&self, a: HomeModeRequest) -> Result<(), M1Error> {
        let _one = self.change.lock().await;
        let old = load_state(&self.p.store)?;
        if a.remote.is_some() && a.home_mode != HomeMode::RemoteSelfHosted {
            return Err(invalid("remote belongs to remote_self_hosted_home only"));
        }
        let mut new = old.clone();
        new.home_mode = Some(a.home_mode);
        match a.home_mode {
            HomeMode::LocalEmbedded => {
                if !self.role.may_run_home() {
                    return Err(role_conflict(
                        "this daemon was started for a Home elsewhere and cannot be one",
                    ));
                }
                new.lan_access = a.lan_access.unwrap_or(old.lan_access);
                if new.lan_access != old.lan_access
                    && let Some(rt) = self.p.m2.running_runtime().await
                {
                    let relay = old.relay.as_ref().map(RelaySettings::for_home);
                    let params = |s| Some(start_params(s));
                    self.restart(&rt, [relay.clone(), relay], [params(&new), params(&old)]).await?;
                }
            }
            HomeMode::RemoteSelfHosted => {
                let target = a
                    .remote
                    .or_else(|| old.remote.clone())
                    .ok_or_else(|| invalid("ERR_REMOTE_HOME_NOT_CHOSEN: name the Home to use"))?;
                new.remote = Some(target.checked()?);
                if self.role.may_run_home() {
                    // Tasks of this binding were decided here. Two Homes would disagree about them.
                    let has_home = self.p.m2.home_dir().join("home.db").exists();
                    if has_home || self.p.m2.running_runtime().await.is_some() {
                        return Err(role_conflict(
                            "this workspace already has a local Home; use another state directory for a remote one",
                        ));
                    }
                } else {
                    match self.remote_identity(&new) {
                        Err(e) if code_of(&e) != "ERR_REMOTE_HOME_NOT_PAIRED" => return Err(e),
                        _ => {}
                    }
                }
            }
            HomeMode::CloudManaged => {
                let cloud = Arc::clone(&self.p.cloud);
                if !cloud.trust_boundary().configured {
                    return Err(cloud_not_configured());
                }
                if !a.accept_trust_boundary {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_TRUST_BOUNDARY_NOT_ACCEPTED: the operator of a cloud Home can read its content; confirm that first",
                    ));
                }
                tokio::task::spawn_blocking(move || cloud.activate())
                    .await
                    .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))??;
            }
        }
        update_state(&self.p.store, |s| {
            (s.home_mode, s.remote, s.lan_access) = (new.home_mode, new.remote, new.lan_access);
            s.current_step = 3;
            Ok(())
        })?;
        self.apply_link();
        Ok(())
    }

    /// Starts the Home again with the first relay and parameters, or if that fails with the
    /// second. Parameters of `None` are those it was started with before.
    async fn restart(
        &self,
        rt: &HomeRuntime,
        [relay, old_relay]: [Option<(String, Option<String>)>; 2],
        [params, old_params]: [Option<String>; 2],
    ) -> Result<(), M1Error> {
        if rt.list_m3_tasks(None).map_err(map_net_err)?.iter().any(|t| t.has_active_attempt) {
            return Err(M1Error::new(
                ErrorCode::PolicyDenied,
                "ERR_ACTIVE_TASKS_RUNNING: the Home has to start again, but tasks are running on it",
            ));
        }
        self.p.m2.stop_if_running().await;
        self.p.m2.set_relay(relay);
        if let Err(e) = self.p.m2.start_home(params).await {
            self.p.m2.set_relay(old_relay);
            let _ = self.p.m2.start_home(old_params).await;
            return Err(e);
        }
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
        let _one = self.change.lock().await;
        let old = load_state(&self.p.store)?;
        self.runs_home(&old)?;
        let relay = a
            .relay_url
            .as_deref()
            .map(|url| RelaySettings::checked(url, a.relay_ca_pem.as_deref(), a.allow_insecure_loopback))
            .transpose()?;
        let start = relay.is_some() && a.start_home;
        let save = |relay: &Option<RelaySettings>, autostart: bool| {
            update_state(&self.p.store, |s| {
                (s.relay, s.home_autostart) = (relay.clone(), autostart);
                Ok(())
            })
        };
        let for_home = |r: &Option<RelaySettings>| r.as_ref().map(RelaySettings::for_home);
        let running = self.p.m2.running_runtime().await;
        // Written down first: a Home must never use a relay nobody can see in the settings.
        save(&relay, start)?;
        let done = match running {
            Some(rt) if relay != old.relay => {
                self.restart(&rt, [for_home(&relay), for_home(&old.relay)], [None, None]).await
            }
            Some(_) => Ok(()),
            None => {
                self.p.m2.set_relay(for_home(&relay));
                match start {
                    true => self.p.m2.start_home(Some(start_params(&old))).await.map(|_| ()),
                    false => Ok(()),
                }
            }
        };
        if let Err(e) = done {
            if self.p.m2.running_runtime().await.is_none() {
                self.p.m2.set_relay(for_home(&old.relay));
            }
            save(&old.relay, old.home_autostart)?;
            return Err(e);
        }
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
        if state.relay.is_none() {
            return (if lan { "lan_ready" } else { "relay_unconfigured" }, None);
        }
        let Some((_, link)) = rt.and_then(HomeRuntime::relay_link) else {
            return ("relay_error", Some("ERR_HOME_NOT_RUNNING".into()));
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
                "own_ca": r.ca_pem.is_some(),
                "allow_insecure_loopback": r.allow_insecure_loopback,
                "home_route_id": route,
                "link": link,
                "can_read_content": false,
            })
        });
        let remote = state.remote.as_ref().map(|t| {
            json!({
                "target": t,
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
            let _one = self.change.lock().await;
            let state = load_state(&self.p.store)?;
            self.runs_home(&state)?;
            if a.start_home && self.p.m2.running_runtime().await.is_none() {
                self.p.m2.start_home(Some(start_params(&state))).await?;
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
                .remote_identity
                .as_deref()
                .and_then(|p| load_remote_identity(p, self.p.m2.workspace()).ok())
                .and_then(|id| ed25519_pubkey_from_pem(&id.client_key_pem).ok())
                .map(|k| URL_SAFE_NO_PAD.encode(k)),
        };
        let addr = rt.map(|rt| rt.sync_addr().to_owned()).filter(|a| is_reachable(a));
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

    /// Writes down what the Home knows now: it forgets names and keys once a pairing is done.
    fn refresh_devices(&self, rt: &HomeRuntime) -> Result<(), M1Error> {
        let mut known: HashMap<String, DeviceEntry> =
            self.stored_devices()?.into_iter().map(|d| (d.device_id.clone(), d)).collect();
        let tickets: HashMap<String, String> =
            rt.relay_device_tickets().map_err(map_net_err)?.into_iter().collect();
        let details = rt.paired_device_details();
        let devices = rt.status(true).map_err(map_net_err)?.devices;
        let mut changed = vec![];
        for d in devices.into_iter().filter(|d| !d.is_local_operator) {
            let old = known.remove(&d.device_id);
            let mut e = old.clone().unwrap_or_else(|| DeviceEntry {
                device_id: d.device_id.clone(),
                display_name: d.device_id.clone(),
                platform: DevicePlatform::Unknown,
                role: DeviceRole::PairedRemote,
                online: false,
                last_seen_ms: None,
                lan_addrs: vec![],
                relay_ticket_id: None,
                ed25519_pubkey: None,
                revoked: false,
            });
            if let Some(p) = details.iter().find(|p| p.device_id == d.device_id) {
                let name = clean_name(&p.device_name);
                if !name.is_empty() {
                    (e.platform, e.role) = kind_from_name(&name);
                    e.display_name = name;
                }
                e.ed25519_pubkey = Some(p.ed25519_pubkey.clone());
            }
            e.revoked = d.revoked;
            e.online = d.connected && !d.revoked;
            if e.online {
                e.last_seen_ms = Some(now_wall_ms());
            }
            e.relay_ticket_id = tickets.get(&d.device_id).filter(|_| !d.revoked).cloned();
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

    pub async fn paired_devices(&self) -> Result<Vec<DeviceEntry>, M1Error> {
        let rt = self.p.m2.running_runtime().await;
        if let Some(rt) = &rt {
            self.refresh_devices(rt)?;
        }
        let mut devices = self.stored_devices()?;
        if rt.is_none() {
            devices.iter_mut().for_each(|d| d.online = false);
        }
        Ok(devices)
    }

    /// Ends every access of one device: its session at the Home and its route at the relay.
    /// `None` if it is not paired here.
    pub async fn revoke_paired(&self, device_id: &str) -> Result<Option<RevokedAtHome>, M1Error> {
        if !self.role.may_run_home() {
            return Ok(None);
        }
        let _one = self.change.lock().await;
        let running = self.p.m2.running_runtime().await;
        if running.is_none() && !self.stored_devices()?.iter().any(|d| d.device_id == device_id) {
            return Ok(None);
        }
        // A stopped Home has to learn it too, or the device is let in at its next start.
        let borrowed = running.is_none();
        if borrowed {
            self.p.m2.start_home(Some("{}".into())).await?;
        }
        let out = match self.p.m2.running_runtime().await {
            Some(rt) => {
                if borrowed && rt.relay_link().is_some() {
                    self.wait_for_relay(CONFIGURE_WAIT).await;
                }
                self.revoke_at(&rt, device_id).await
            }
            None => Err(M1Error::new(ErrorCode::Internal, "the Home did not start")),
        };
        if borrowed {
            self.p.m2.stop_if_running().await;
        }
        out
    }

    async fn revoke_at(&self, rt: &HomeRuntime, device_id: &str) -> Result<Option<RevokedAtHome>, M1Error> {
        let known = rt.status(true).map_err(map_net_err)?.devices;
        let Some(device) = known.iter().find(|d| d.device_id == device_id && !d.is_local_operator) else {
            return Ok(None);
        };
        let tickets = rt.relay_device_tickets().map_err(map_net_err)?;
        let ticket = tickets.into_iter().find(|(d, _)| d == device_id).map(|(_, t)| t);
        if !device.revoked {
            rt.revoke_device(device_id).map_err(map_net_err)?;
        }
        self.refresh_devices(rt)?;
        // The Home refuses the device from here on. The relay hears about it right away as well,
        // or else as soon as it is back.
        let (cut, error) = match rt.relay_link() {
            None => (None, None),
            Some(_) => match rt.sync_relay().await {
                Ok(()) => (Some(true), None),
                Err(_) => (Some(false), Some("ERR_RELAY_UNAVAILABLE".to_owned())),
            },
        };
        Ok(Some(RevokedAtHome {
            policy_generation: rt.status(true).map_err(map_net_err)?.policy_generation,
            relay_ticket_id: ticket,
            relay_route_revoked: cut,
            relay_error: error,
        }))
    }

    // ----------------------------------------------------------------- Link to a remote Home

    fn stop_link(&self) {
        if let Some(stop) = lock(&self.link_stop).take() {
            let _ = stop.send(true);
        }
        self.p.m2.set_remote_sync(None);
    }

    /// Connects to the chosen Home elsewhere, or ends that connection if there is none any more.
    pub fn apply_link(&self) {
        self.stop_link();
        let set = |l: RemoteLink| *lock(&self.link) = l;
        set(RemoteLink::new("inactive"));
        if self.role.may_run_home() || self.is_closing() {
            return;
        }
        let Ok(state) = load_state(&self.p.store) else { return };
        if state.home_mode != Some(HomeMode::RemoteSelfHosted) {
            return;
        }
        let identity = match self.remote_identity(&state) {
            Ok(id) => id,
            Err(e) if code_of(&e) == "ERR_REMOTE_HOME_NOT_PAIRED" => {
                return set(RemoteLink::failed("pairing_required", code_of(&e)));
            }
            Err(e) => return set(RemoteLink::failed("error", code_of(&e))),
        };
        let ca = state.remote.and_then(|t| t.relay_ca_pem);
        let routes = match identity
            .relay
            .clone()
            .map(|c| RouteSelector::configured(c, TicketPurpose::DeviceStream, ca))
            .transpose()
        {
            Ok(r) => r.map(Arc::new),
            Err(_) => return set(RemoteLink::failed("error", "ERR_ENDPOINT_NOT_ALLOWED".into())),
        };
        set(RemoteLink::new("connecting"));
        let (stop, stopped) = watch::channel(false);
        *lock(&self.link_stop) = Some(stop);
        let task = LinkTask {
            m2: Arc::clone(&self.p.m2),
            client: Arc::clone(&self.p.client),
            events: Arc::clone(&self.p.events),
            link: Arc::clone(&self.link),
            staging: self.p.staging.clone(),
            identity,
            routes,
            stopped,
        };
        tokio::spawn(task.run());
    }
}

/// Keeps this device connected to its Home. Never decides anything while that is away.
struct LinkTask {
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
        // Checked under the lock: whoever stops this task writes the state afterwards.
        let mut link = lock(&self.link);
        if *self.stopped.borrow() || self.stopped.has_changed().is_err() || *link == new {
            return;
        }
        *link = new.clone();
        drop(link);
        self.events.emit("home.remote_link", json!(new));
    }

    async fn connect(&mut self) -> Option<Arc<SyncClient>> {
        let mut delay = Duration::from_millis(500);
        loop {
            let mut options = SyncClientOptions::local_operator(self.staging.clone());
            options.routes = self.routes.clone();
            let (client, id) = (Arc::clone(&self.client), self.identity.clone());
            match SyncClient::connect_with_options(client, id, "main".into(), options).await {
                Ok(sync) => {
                    self.m2.set_remote_sync(Some(Arc::clone(&sync)));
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
                self.set(RemoteLink::failed("revoked", "ERR_DEVICE_REVOKED".into()));
                self.m2.set_remote_sync(None);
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

fn start_params(state: &OnboardingState) -> String {
    if state.lan_access { json!({ "bind_host": "0.0.0.0" }).to_string() } else { "{}".into() }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigureRelayArgs {
    /// `null` stops using a relay.
    relay_url: Option<String>,
    #[serde(default)]
    relay_ca_pem: Option<String>,
    #[serde(default)]
    allow_insecure_loopback: bool,
    /// Starts the Home now and whenever the daemon starts.
    #[serde(default = "yes")]
    start_home: bool,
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

    #[test]
    fn origins_name_a_server_and_nothing_else() {
        let parse = |u, l| Origin::parse(u, ["wss", "ws"], l);
        assert_eq!(parse("wss://Relay.example.com/", false).unwrap().url(), "wss://relay.example.com");
        assert_eq!(parse("wss://10.0.0.5:8443", false).unwrap().url(), "wss://10.0.0.5:8443");
        assert_eq!(parse("wss://[fd00::1]:8443", false).unwrap().url(), "wss://[fd00::1]:8443");
        assert_eq!(parse("ws://127.0.0.1:9000", true).unwrap().url(), "ws://127.0.0.1:9000");
        assert_eq!(parse("ws://[::1]:9000", true).unwrap().port, 9000);
        assert!(parse("ws://127.0.0.1:9000", false).is_err(), "has to be allowed");
        for bad in [
            "",
            "relay.example.com",
            "https://relay.example.com",
            "ws://relay.example.com",
            "ws://localhost:1",
            "ws://10.0.0.5:1",
            "wss://",
            "wss://user@relay.example.com",
            "wss://user:pw@relay.example.com",
            "wss://relay.example.com/path",
            "wss://relay.example.com?x=1",
            "wss://relay.example.com#x",
            "wss://relay.example.com:0",
            "wss://relay.example.com:99999",
            "wss://relay.example.com:",
            "wss://relay.example.com:+1",
            "wss://0.0.0.0",
            "wss://169.254.169.254",
            "wss://[fe80::1]",
            "wss://[::]",
            "wss://224.0.0.1",
            "wss://127.1",
            "wss://2130706433",
            "wss://0x7f000001",
            "wss://a..b",
            "wss://[::1",
            "wss://[::1]x",
            "wss://relay.example.com\r\nX: y",
            "ws://127.0.0.1.evil.com",
            "wss://[::ffff:169.254.169.254]",
        ] {
            let e = parse(bad, true).expect_err(bad);
            assert_eq!(code_of(&e), "ERR_ENDPOINT_NOT_ALLOWED", "{bad}");
        }
    }

    #[test]
    fn a_relay_certificate_is_no_place_for_a_key() {
        let cert = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----";
        assert_eq!(check_ca(Some(cert)).unwrap().as_deref(), Some(cert));
        assert!(check_ca(Some(" ")).unwrap().is_none());
        for bad in ["x".to_owned(), format!("{cert}\n-----BEGIN PRIVATE KEY-----"), cert.repeat(2000)] {
            assert_eq!(code_of(&check_ca(Some(&bad)).unwrap_err()), "ERR_RELAY_CA_INVALID");
        }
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
