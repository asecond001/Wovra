//! First steps on this computer (`v2.onboarding.*`): who is using it, where the Home is, and
//! what is already here. Also hands `v2.home.*` to [`HomeRelayManager`].
//!
//! - Working offline needs no account and no network. An account can be added at any time.
//! - An account service only knows who somebody is, which devices they have and where those
//!   listen. It gets no private key, no task and no conversation.
//! - Session tokens go to the secure storage of the operating system and nowhere else. If there
//!   is none, signing in fails. No event, answer or log contains a token, a code or a verifier.
//! - Every session has a version, and its tokens are kept under a name made of the service, the
//!   account and that version. New tokens are written beside the old ones and count from the
//!   moment the state names their version. So a service never gets tokens of another one, and
//!   whoever comes back late with an earlier version changes nothing.
//! - Signing out counts from the moment the state says so, in one transaction. Only then are the
//!   tokens removed, again and again until the secure storage confirms that they are gone.
//! - One sign-in runs at a time. Its answer is accepted once, only for the `state` and with the
//!   PKCE verifier of that run, and only if nobody has reset or restarted it meanwhile.
//! - Everything here belongs to one `(account, workspace)` binding, like the rest of its store.

mod account;
mod secrets;

pub use account::AccountServiceConfig;
pub use secrets::{OsSecretStore, SecretStore};

use crate::{
    EventBus,
    home_relay::{
        CloudHomeConnector, HomeKeyMatch, HomeMode, HomeModeRequest, HomeRelayManager, RelaySettings,
        RemoteCheck, RemoteHomeTarget, Routes, UnconfiguredCloudHome,
    },
    provider_auth::ProviderAuthManager,
    v2_store::V2Store,
};
use account::{Grant, ServiceError, Session};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use wovra_m1::{
    AuthenticatedSession, ErrorCode, M1Error, now_wall_ms,
    util::{sha256_hex, user_home_dir},
};
use wovra_net::{
    DeviceDirectory, DeviceEntry, DevicePlatform,
    pki::{constant_time_eq, random_bytes},
};

/// Added next to the workbench tables without a new version of theirs.
pub(crate) const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS v2_onboarding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    body TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
-- Devices paired with the Home of this binding, as they were last seen.
CREATE TABLE IF NOT EXISTS v2_devices (
    device_id TEXT PRIMARY KEY,
    body TEXT NOT NULL
);
-- Devices of an account as its service listed them last.
CREATE TABLE IF NOT EXISTS v2_account_devices (
    account TEXT NOT NULL,
    device_id TEXT NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (account, device_id)
);
-- What is left to do of revocations that not everybody has confirmed. `id` is a digest of the
-- account, the Home and the device, so that those of another account are never replaced.
-- A table v2_revocations was only written by an unreleased build. It is not taken over.
CREATE TABLE IF NOT EXISTS v2_open_revocations (
    id TEXT PRIMARY KEY,
    body TEXT NOT NULL
);
";

pub const REDIRECT_URI: &str = "wovra://auth/callback";
const ATTEMPT_TTL: Duration = Duration::from_secs(600);
const MAX_WRONG_CODES: u32 = 5;
const TICK: Duration = Duration::from_secs(2);
const DEVICES_EVERY: u64 = 15;
const ACCOUNT_EVERY: u64 = 30;
/// A session that ends sooner than this is renewed before it is used.
const RENEW_BEFORE_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    #[default]
    Uninitialized,
    SignedIn,
    OfflineLocal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub service: AccountServiceConfig,
    pub account_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub signed_in_at_ms: u64,
    /// Made when signing in. Stays while the session is renewed.
    #[serde(default)]
    pub login: String,
    /// Version of the session. Every renewal makes a new one.
    #[serde(default)]
    pub session: String,
    /// The service no longer accepts the session. The user has to sign in again.
    #[serde(default)]
    pub session_expired: bool,
}

impl AccountRecord {
    /// Names the account at its service, whatever session it has.
    fn key(&self) -> Result<String, M1Error> {
        Ok(sha256_hex(serde_json::to_string(&(&self.service, &self.account_id))?.as_bytes()))
    }

    /// Whether both came from one sign-in, however often it was renewed.
    fn same_login(&self, other: &Self) -> bool {
        (&self.service, &self.account_id, &self.login) == (&other.service, &other.account_id, &other.login)
    }

    /// Opaque non-secret identifier for this sign-in generation (changes on account switch or re-login).
    fn login_epoch(&self) -> Result<String, M1Error> {
        Ok(sha256_hex(serde_json::to_string(&(&self.service, &self.account_id, &self.login))?.as_bytes())
            [..24]
            .to_owned())
    }
}

fn login_epoch_of(account: Option<&AccountRecord>) -> Result<Option<String>, M1Error> {
    account.map(AccountRecord::login_epoch).transpose()
}

fn same_login_snapshot(a: Option<&AccountRecord>, b: Option<&AccountRecord>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.same_login(y),
        _ => false,
    }
}

fn keys_conflict(a: Option<&str>, b: Option<&str>) -> bool {
    matches!((a, b), (Some(x), Some(y)) if x != y)
}

/// For non-self devices (Home vs Account), identity is provably identical ONLY when BOTH sides
/// hold the exact same Ed25519 public key. Dual-keyless (`None`/`None`) or mixed `None`/`Some`
/// entries cannot be proven to be the same device and MUST NOT be merged.
fn device_identities_conflict(a: Option<&str>, b: Option<&str>) -> bool {
    !matches!((a, b), (Some(x), Some(y)) if x == y)
}

/// Everything decided so far. No secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OnboardingState {
    /// Grows with every change.
    pub revision: u64,
    /// Grows when the first steps are started over. What was asked for before that is void.
    pub setup: u64,
    pub completed: bool,
    pub current_step: u8,
    pub auth_mode: AuthMode,
    pub account: Option<AccountRecord>,
    pub home_mode: Option<HomeMode>,
    pub relay: Option<RelaySettings>,
    /// Whether the relay may be used. It stays in the settings if not.
    pub relay_enabled: bool,
    pub remote: Option<RemoteHomeTarget>,
    pub remote_check: Option<RemoteCheck>,
    /// No Home elsewhere may be contacted until the user chooses one again.
    pub remote_closed: bool,
    /// Whether the Home listens for other computers of the local network.
    pub lan_access: bool,
    /// The Home was started to be reached through a relay and comes back with the daemon.
    pub home_autostart: bool,
    pub device_id: String,
    pub device_name: String,
    /// Names of everything that may be in the secure storage. Written down before it is put
    /// there and removed after it is gone, so nothing is forgotten in between.
    pub session_keys: Vec<String>,
}

impl OnboardingState {
    /// The relay the Home may register with.
    pub(crate) fn relay_in_use(&self) -> Option<(String, Option<String>)> {
        self.relay.as_ref().filter(|_| self.relay_enabled).map(RelaySettings::for_home)
    }

    /// Whether the local Home starts with the daemon.
    pub(crate) fn comes_back(&self) -> bool {
        self.home_autostart
            && self.relay_in_use().is_some()
            && self.home_mode == Some(HomeMode::LocalEmbedded)
            && self.auth_mode != AuthMode::Uninitialized
    }

    /// Everything that concerns the Home, and nothing of the account.
    pub(crate) fn take_home_from(&mut self, new: &Self) {
        let new = new.clone();
        (self.home_mode, self.remote, self.remote_check) = (new.home_mode, new.remote, new.remote_check);
        self.remote_closed = new.remote_closed;
        (self.relay, self.relay_enabled) = (new.relay, new.relay_enabled);
        (self.lan_access, self.home_autostart) = (new.lan_access, new.home_autostart);
        (self.completed, self.current_step) = (new.completed, new.current_step);
    }

    /// What an event may say.
    pub(crate) fn summary(&self) -> Value {
        json!({
            "completed": self.completed,
            "current_step": self.current_step,
            "auth_mode": self.auth_mode,
            "home_mode": self.home_mode,
        })
    }
}

impl Default for OnboardingState {
    fn default() -> Self {
        Self {
            revision: 0,
            setup: 0,
            completed: false,
            current_step: 1,
            auth_mode: AuthMode::Uninitialized,
            account: None,
            home_mode: None,
            relay: None,
            relay_enabled: false,
            remote: None,
            remote_check: None,
            remote_closed: false,
            lan_access: false,
            home_autostart: false,
            device_id: String::new(),
            device_name: String::new(),
            session_keys: vec![],
        }
    }
}

fn read_state(conn: &Connection) -> Result<Option<OnboardingState>, M1Error> {
    let body: Option<String> =
        conn.query_row("SELECT body FROM v2_onboarding WHERE id = 1", [], |r| r.get(0)).optional()?;
    // A damaged record is reported. Starting over would silently forget the account and Home.
    Ok(body.map(|b| serde_json::from_str(&b)).transpose()?)
}

/// The state of this binding, made on first use.
pub(crate) fn load_state(store: &V2Store) -> Result<OnboardingState, M1Error> {
    if let Some(state) = read_state(&store.db())? {
        return Ok(state);
    }
    let name = computer_name();
    let id = format!("desk-{}", random_hex(8)?);
    update_state(store, |s| {
        if s.device_id.is_empty() {
            (s.device_id, s.device_name) = (id, name);
        }
        Ok(s.clone())
    })
}

/// Changes the state in one transaction, or not at all if `f` refuses.
pub(crate) fn update_state<T>(
    store: &V2Store,
    f: impl FnOnce(&mut OnboardingState) -> Result<T, M1Error>,
) -> Result<T, M1Error> {
    update_state_and(store, |_, s| f(s))
}

/// The same, with other changes in the same transaction.
fn update_state_and<T>(
    store: &V2Store,
    f: impl FnOnce(&Connection, &mut OnboardingState) -> Result<T, M1Error>,
) -> Result<T, M1Error> {
    store.write(|tx| {
        let old = read_state(tx)?;
        let mut state = old.clone().unwrap_or_default();
        let out = f(tx, &mut state)?;
        if old.as_ref() == Some(&state) {
            return Ok(out);
        }
        state.revision += 1;
        tx.execute(
            "INSERT OR REPLACE INTO v2_onboarding (id, body, updated_at_ms) VALUES (1, ?1, ?2)",
            params![serde_json::to_string(&state)?, now_wall_ms() as i64],
        )?;
        Ok(out)
    })
}

/// What this computer offers for onboarding. Named in tests, looked up otherwise.
#[derive(Debug, Clone)]
pub struct OnboardingHost {
    /// The account service to use unless the user names another one.
    pub account_service: Option<AccountServiceConfig>,
    pub secrets: Arc<dyn SecretStore>,
    /// Where other programs keep their conversations.
    pub user_home: Option<PathBuf>,
    pub cloud: Arc<dyn CloudHomeConnector>,
}

impl OnboardingHost {
    pub(crate) fn of_user() -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let account_service = var("WOVRA_ACCOUNT_API_URL")
            .map(|url| AccountServiceConfig::Http { url, allow_insecure_loopback: false })
            .or_else(|| {
                var("WOVRA_ACCOUNT_DIRECTORY")
                    .map(|path| AccountServiceConfig::LocalDirectory { path: path.into() })
            });
        Self {
            account_service,
            secrets: Arc::new(OsSecretStore::default()),
            user_home: user_home_dir(),
            cloud: Arc::new(UnconfiguredCloudHome),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Method {
    Email,
    Oauth,
}

/// A sign-in that waits for its answer. Kept in memory only: after a restart it is void.
struct Attempt {
    id: String,
    epoch: u64,
    method: Method,
    service: AccountServiceConfig,
    state: String,
    verifier: String,
    challenge_id: Option<String>,
    deadline: Instant,
    expires_at_ms: u64,
    wrong_codes: u32,
}

/// What is written to the secure storage.
#[derive(Serialize, Deserialize)]
struct StoredSession {
    access_token: String,
    refresh_token: Option<String>,
    expires_at_ms: Option<u64>,
}

impl From<&Session> for StoredSession {
    fn from(s: &Session) -> Self {
        Self {
            access_token: s.access_token.clone(),
            refresh_token: s.refresh_token.clone(),
            expires_at_ms: s.expires_at_ms,
        }
    }
}

pub(crate) struct Parts {
    pub store: Arc<V2Store>,
    pub events: Arc<EventBus>,
    pub providers: Arc<ProviderAuthManager>,
    pub home: Arc<HomeRelayManager>,
    pub host: OnboardingHost,
    /// Names the secrets of this binding. Another state directory has another key.
    pub secret_key: String,
    pub default_directory: PathBuf,
}

pub struct OnboardingManager {
    p: Parts,
    attempt: Mutex<Option<Attempt>>,
    /// Grows whenever a running sign-in must no longer have an effect.
    epoch: AtomicU64,
    /// Held while the account changes, never while waiting for the network.
    account_change: tokio::sync::Mutex<()>,
    /// Held while a session is renewed. Every sign-in brings its own, so that it never waits for
    /// the service of the one before.
    renewing: Mutex<Arc<tokio::sync::Mutex<()>>>,
    revoking: tokio::sync::Mutex<()>,
    revoke_stage_hook: Mutex<Option<wovra_m1::StageHook>>,
    running: AtomicBool,
}

impl OnboardingManager {
    pub(crate) fn new(p: Parts) -> Self {
        let me = Self {
            p,
            attempt: Mutex::default(),
            epoch: AtomicU64::new(1),
            account_change: tokio::sync::Mutex::default(),
            renewing: Mutex::default(),
            revoking: tokio::sync::Mutex::default(),
            revoke_stage_hook: Mutex::default(),
            running: AtomicBool::new(false),
        };
        let _ = me.migrate_open_revocations();
        me
    }

    pub fn set_revoke_stage_hook_for_test(&self, hook: Option<wovra_m1::StageHook>) {
        *self.revoke_stage_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    async fn fire_revoke_stage_hook(&self, stage: &'static str) {
        let hook = self.revoke_stage_hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(h) = hook {
            let _ = tokio::task::spawn_blocking(move || h(stage)).await;
        }
    }

    /// Migrates any legacy 3-tuple `v2_open_revocations` rows (prior to including `key` in the
    /// primary key digest) to the canonical ID in a single IMMEDIATE transaction, merging
    /// confirmed progress if a canonical row already exists, and compacts any duplicate
    /// pre-revoke `revoked_generation: None` relay placeholders on the same concrete `ticket_id`.
    ///
    /// Groups all rows by their target `canonical_id` first and writes/deletes each target at most
    /// once so row enumeration order can NEVER overwrite or delete a freshly merged canonical row
    /// with a stale prefetched snapshot.
    fn migrate_open_revocations(&self) -> Result<(), M1Error> {
        self.p.store.write(|tx| {
            let rows: Vec<(String, String)> = {
                let mut q = tx.prepare("SELECT id, body FROM v2_open_revocations ORDER BY id ASC")?;
                q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
            };
            let mut groups: BTreeMap<String, Vec<(String, Revocation)>> = BTreeMap::new();
            for (row_id, body) in rows {
                let Ok(rec) = serde_json::from_str::<Revocation>(&body) else { continue };
                let canonical_id = rec.id()?;
                groups.entry(canonical_id).or_default().push((row_id, rec));
            }
            for (canonical_id, mut entries) in groups {
                if entries.len() == 1 && entries[0].0 == canonical_id {
                    let mut single = entries.remove(0).1;
                    if !single.compact_relays() {
                        continue;
                    }
                    if single.pending().is_empty() {
                        tx.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [&canonical_id])?;
                    } else {
                        tx.execute(
                            "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                            params![canonical_id, serde_json::to_string(&single)?],
                        )?;
                    }
                    continue;
                }
                let base_idx = entries.iter().position(|(rid, _)| rid == &canonical_id).unwrap_or(0);
                let (base_row_id, mut merged) = entries.remove(base_idx);
                merged.compact_relays();
                let mut old_ids = Vec::new();
                if base_row_id != canonical_id {
                    old_ids.push(base_row_id);
                }
                for (row_id, mut other) in entries {
                    other.compact_relays();
                    merge_revocation_progress(&mut merged, &other);
                    if row_id != canonical_id {
                        old_ids.push(row_id);
                    }
                }
                merged.compact_relays();
                for old_id in old_ids {
                    tx.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [&old_id])?;
                }
                if merged.pending().is_empty() {
                    tx.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [&canonical_id])?;
                } else {
                    tx.execute(
                        "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                        params![canonical_id, serde_json::to_string(&merged)?],
                    )?;
                }
            }
            Ok(())
        })
    }

    /// Looks after the Home and the device list for as long as the daemon runs. Needs a runtime;
    /// without one, the first call starts it.
    pub fn start(self: &Arc<Self>) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let this = Arc::downgrade(self);
        rt.spawn(async move {
            let mut n = 0u64;
            loop {
                let Some(me) = this.upgrade().filter(|m| !m.p.home.is_closing()) else { return };
                if n == 0 {
                    me.p.home.resume().await;
                }
                me.p.home.tick(n.is_multiple_of(DEVICES_EVERY)).await;
                if n.is_multiple_of(ACCOUNT_EVERY) {
                    let _ = me.clean_up().await;
                    let _ = me.announce_device().await;
                    let _ = me.retry_revocations().await;
                }
                drop(me);
                n += 1;
                tokio::time::sleep(TICK).await;
            }
        });
    }

    pub fn shutdown(&self) {
        self.p.home.shutdown();
    }

    pub async fn call(
        self: &Arc<Self>,
        session: &AuthenticatedSession,
        method: &str,
        params: &str,
    ) -> Result<Value, M1Error> {
        session.require_user()?;
        self.start();
        match method {
            "v2.onboarding.status" => {
                let a: StatusArgs = parse_args(params)?;
                self.status(a.include_probes).await
            }
            "v2.onboarding.sign_in_start" => self.sign_in_start(parse_args(params)?).await,
            "v2.onboarding.sign_in_complete" => self.sign_in_complete(parse_args(params)?).await,
            "v2.onboarding.skip_local" => self.skip_local(parse_args(params)?).await,
            "v2.onboarding.set_home_mode" => {
                let a: HomeModeRequest = parse_args(params)?;
                let setup = self.state()?.setup;
                self.p.home.set_mode(a, setup).await?;
                self.changed()?;
                self.status(false).await
            }
            "v2.onboarding.complete" => {
                let _: Nothing = parse_args(params)?;
                self.complete().await
            }
            "v2.onboarding.reset" => {
                let _: Nothing = parse_args(params)?;
                self.reset().await
            }
            "v2.home.devices" => {
                let a: DevicesArgs = parse_args(params)?;
                self.devices(a.offset, a.reconfirmation_offset).await
            }
            "v2.home.revoke_device" => {
                let a: DeviceArgs = parse_args(params)?;
                self.revoke_device(a).await
            }
            _ => self.p.home.call(method, params).await,
        }
    }

    fn state(&self) -> Result<OnboardingState, M1Error> {
        load_state(&self.p.store)
    }

    fn attempt(&self) -> MutexGuard<'_, Option<Attempt>> {
        self.attempt.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn renewing(&self) -> MutexGuard<'_, Arc<tokio::sync::Mutex<()>>> {
        self.renewing.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn changed(&self) -> Result<(), M1Error> {
        self.p.events.emit("onboarding.changed", self.state()?.summary());
        Ok(())
    }

    // -------------------------------------------------------------------------------- Status

    async fn status(&self, include_probes: bool) -> Result<Value, M1Error> {
        let mut s = self.state()?;
        // Also if the identity at the Home was removed behind our back.
        s.completed &= self.p.home.check_active(&s).is_ok();
        let sign_in = self
            .attempt()
            .as_ref()
            .filter(|a| Instant::now() < a.deadline)
            .map(|a| json!({ "attempt_id": a.id, "method": a.method, "expires_at_ms": a.expires_at_ms }));
        let service = self.service_for(&s, None).ok();
        let current = s.account.as_ref().map(|a| self.session_key(a)).transpose()?;
        let left_over = s.session_keys.iter().any(|k| Some(k) != current.as_ref());
        let login_epoch = login_epoch_of(s.account.as_ref())?;
        let mut out = json!({
            "completed": s.completed,
            "current_step": s.current_step,
            "auth_mode": s.auth_mode,
            "mode": match s.auth_mode {
                AuthMode::Uninitialized => Value::Null,
                AuthMode::SignedIn => "account".into(),
                AuthMode::OfflineLocal => "local_only".into(),
            },
            "login_epoch": login_epoch,
            "account": s.account.as_ref().map(|a| json!({
                "account_id": a.account_id,
                "email": a.email,
                "display_name": a.display_name,
                "service": a.service,
                "signed_in_at_ms": a.signed_in_at_ms,
                "session": if a.session_expired { "expired" } else { "active" },
                "login_epoch": login_epoch,
            })),
            "account_service": {
                "configured": service.is_some(),
                "service": service,
                "methods": service.as_ref().map(AccountServiceConfig::methods).unwrap_or_default(),
            },
            // Tokens of earlier sessions that the secure storage has not removed yet.
            "session_cleanup_pending": left_over,
            "sign_in": sign_in,
            "home_mode": s.home_mode,
            "home_activation": self.p.home.activation(&s),
            "home_modes": self.p.home.choices(),
            "device": {
                "device_id": s.device_id,
                "display_name": s.device_name,
                "platform": DevicePlatform::current(),
                "role": self.p.home.device_role(),
            },
        });
        if include_probes {
            let (providers, home) = (Arc::clone(&self.p.providers), self.p.host.user_home.clone());
            let (providers, sources) = tokio::task::spawn_blocking(move || {
                (providers.cached_or_probe_all(), import_sources(home.as_deref()))
            })
            .await
            .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?;
            out["providers"] = providers
                .iter()
                .map(|p| {
                    json!({
                        "provider": p.provider,
                        "display_name": p.display_name,
                        "installed": p.installed,
                        "version": p.version,
                        "authenticated": p.authenticated,
                        "plan_tier": p.plan_tier,
                        "needs_refresh": p.needs_refresh,
                    })
                })
                .collect();
            out["import_sources"] = json!({ "count": sources.len(), "sources": sources });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------------- Account

    /// The service `asked` for, else the one used before, else the configured one.
    fn service_for(
        &self,
        state: &OnboardingState,
        asked: Option<AskedService>,
    ) -> Result<AccountServiceConfig, M1Error> {
        let service = match asked {
            Some(AskedService::Http { url, allow_insecure_loopback }) => {
                AccountServiceConfig::Http { url, allow_insecure_loopback }
            }
            Some(AskedService::LocalDirectory {}) => match &self.p.host.account_service {
                Some(c @ AccountServiceConfig::LocalDirectory { .. }) => c.clone(),
                _ => AccountServiceConfig::LocalDirectory { path: self.p.default_directory.clone() },
            },
            None => state
                .account
                .as_ref()
                .map(|a| a.service.clone())
                .or_else(|| self.p.host.account_service.clone())
                .ok_or_else(|| {
                    M1Error::new(
                        ErrorCode::InvalidArgument,
                        "ERR_ACCOUNT_SERVICE_NOT_CONFIGURED: name an account service, or continue offline",
                    )
                })?,
        };
        service.validate()?;
        Ok(service)
    }

    /// Ends the first steps, but only for the choice that was checked and only if it works.
    async fn complete(&self) -> Result<Value, M1Error> {
        self.p.home.wait_for_remote().await;
        loop {
            let _settings = self.p.home.hold().await;
            let state = self.state()?;
            if state.auth_mode == AuthMode::Uninitialized || state.home_mode.is_none() {
                return Err(step_error("sign in or continue offline, and choose a Home first"));
            }
            // Finishing here would open a workbench whose Home is not the one chosen.
            self.p.home.check_active(&state)?;
            let done = update_state(&self.p.store, |s| {
                let same = s.revision == state.revision;
                if same {
                    (s.completed, s.current_step) = (true, 3);
                }
                Ok(same)
            })?;
            if done {
                break;
            }
        }
        self.changed()?;
        self.status(false).await
    }

    async fn sign_in_start(&self, a: SignInArgs) -> Result<Value, M1Error> {
        let service = self.service_for(&self.state()?, a.service)?;
        let method = a.method;
        if !service.methods().iter().any(|m| *m == if method == Method::Email { "email" } else { "oauth" }) {
            return Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_AUTH_METHOD_UNSUPPORTED: this account service has no such way to sign in",
            ));
        }
        let (state, verifier) = (random_b64(32)?, random_b64(48)?);
        let challenge = pkce_challenge(&verifier);
        // From here on an earlier sign-in is over, whatever it is waiting for.
        let epoch = {
            let mut slot = self.attempt();
            *slot = None;
            self.epoch.fetch_add(1, Ordering::SeqCst) + 1
        };
        let mut answer = json!({ "method": method, "code_challenge_method": "S256" });
        let mut ttl = ATTEMPT_TTL;
        let mut challenge_id = None;
        match method {
            Method::Email => {
                let email = account::normalize_email(a.email.as_deref().unwrap_or_default())?;
                let sent = service.start_email(&email, &state, &challenge).await?;
                ttl = ttl.min(sent.expires_in);
                answer["delivery"] = sent.delivery;
                challenge_id = Some(sent.challenge_id);
            }
            Method::Oauth => {
                let provider = a.provider.as_deref().unwrap_or_default();
                answer["authorize_url"] = service.authorize_url(provider, &state, &challenge)?.into();
                answer["redirect_uri"] = REDIRECT_URI.into();
            }
        }
        let id = format!("signin-{}", random_hex(8)?);
        let expires_at_ms = now_wall_ms() + ttl.as_millis() as u64;
        answer["attempt_id"] = id.clone().into();
        answer["expires_at_ms"] = expires_at_ms.into();
        let mut slot = self.attempt();
        if self.epoch.load(Ordering::SeqCst) != epoch {
            return Err(attempt_ended());
        }
        *slot = Some(Attempt {
            id,
            epoch,
            method,
            service,
            state,
            verifier,
            challenge_id,
            deadline: Instant::now() + ttl,
            expires_at_ms,
            wrong_codes: 0,
        });
        Ok(answer)
    }

    /// Takes the running sign-in out if this answer is for it. Nobody else can use it then.
    fn take_attempt(&self, a: &CompleteArgs) -> Result<(Attempt, String), M1Error> {
        let callback = a.callback_url.as_deref().map(parse_callback).transpose()?;
        let mut slot = self.attempt();
        if slot.as_ref().is_some_and(|t| Instant::now() >= t.deadline) {
            *slot = None;
        }
        let running = slot.as_ref().ok_or_else(attempt_ended)?;
        if a.attempt_id.as_ref().is_some_and(|id| *id != running.id) {
            return Err(attempt_ended());
        }
        let code = match (running.method, callback) {
            (Method::Oauth, Some(c)) => {
                // A page can open this address with anything in it. That does not end the
                // sign-in the user is in the middle of.
                if !constant_time_eq(c.state.as_bytes(), running.state.as_bytes()) {
                    return Err(M1Error::new(
                        ErrorCode::PolicyDenied,
                        "ERR_AUTH_STATE_MISMATCH: this answer does not belong to the running sign-in",
                    ));
                }
                match c.code {
                    Some(code) => code,
                    None => {
                        *slot = None;
                        return Err(M1Error::new(
                            ErrorCode::PolicyDenied,
                            "ERR_AUTH_DENIED: the sign-in was refused or cancelled",
                        ));
                    }
                }
            }
            (Method::Email, None) if a.attempt_id.is_some() => {
                let code = a.code.as_deref().unwrap_or_default().trim().to_owned();
                if code.is_empty() || code.len() > 32 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Err(invalid("ERR_AUTH_CODE_INVALID: enter the code you were sent"));
                }
                code
            }
            _ => return Err(invalid("ERR_AUTH_RESPONSE_INVALID: this answer does not fit the sign-in")),
        };
        slot.take().map(|t| (t, code)).ok_or_else(attempt_ended)
    }

    async fn sign_in_complete(&self, a: CompleteArgs) -> Result<Value, M1Error> {
        let (mut attempt, code) = self.take_attempt(&a)?;
        let grant = Grant {
            code: &code,
            challenge_id: attempt.challenge_id.as_deref(),
            state: &attempt.state,
            verifier: &attempt.verifier,
        };
        let session = match attempt.service.exchange(grant).await {
            Ok(s) => s,
            Err(e) => {
                attempt.wrong_codes += u32::from(matches!(e, ServiceError::Rejected));
                // A mailed code may be mistyped. A code from a redirect has one chance.
                let again = attempt.method == Method::Email && attempt.wrong_codes < MAX_WRONG_CODES;
                let mut slot = self.attempt();
                if again && slot.is_none() && self.epoch.load(Ordering::SeqCst) == attempt.epoch {
                    *slot = Some(attempt);
                }
                return Err(e.into());
            }
        };

        let old = {
            let _one = self.account_change.lock().await;
            let old = match self.state()?.account {
                Some(a) => self.stored_session(&a).await.ok().flatten().map(|s| (a.service, s)),
                None => None,
            };
            let record = AccountRecord {
                service: attempt.service.clone(),
                account_id: session.account_id.clone(),
                email: session.email.clone(),
                display_name: session.display_name.clone(),
                signed_in_at_ms: now_wall_ms(),
                login: random_hex(8)?,
                session: random_hex(8)?,
                session_expired: false,
            };
            let published = self
                .publish(record, &StoredSession::from(&session), |s| {
                    if self.epoch.load(Ordering::SeqCst) != attempt.epoch {
                        return false;
                    }
                    s.auth_mode = AuthMode::SignedIn;
                    s.current_step = s.current_step.max(2);
                    true
                })
                .await;
            if !matches!(published, Ok(true)) {
                let service = attempt.service.clone();
                tokio::spawn(async move { service.sign_out(&session.access_token).await });
                return Err(published.err().unwrap_or_else(attempt_ended));
            }
            *self.renewing() = Arc::default();
            old
        };
        if let Some((service, old)) = old {
            tokio::spawn(async move { service.sign_out(&old.access_token).await });
        }
        self.changed()?;
        let registered = self.announce_device().await;
        let mut out = self.status(false).await?;
        out["device_registered"] = registered.is_ok().into();
        out["device_error"] = registered.err().map(|e| code_of(&e)).into();
        Ok(out)
    }

    async fn skip_local(&self, a: SkipArgs) -> Result<Value, M1Error> {
        let _one = self.account_change.lock().await;
        let check = |s: &OnboardingState| match s.auth_mode {
            AuthMode::SignedIn => Err(M1Error::new(
                ErrorCode::InvalidArgument,
                "ERR_ALREADY_SIGNED_IN: sign out with v2.onboarding.reset first",
            )),
            _ => Ok(()),
        };
        let held = self.p.home.hold().await;
        check(&self.state()?)?;
        if !a.continue_setup {
            // Said first and done first: nobody is told to be offline while a relay or a Home
            // elsewhere is connected.
            self.p.home.go_offline(&held).await?;
        }
        let state = self.state()?;
        // A Home elsewhere cannot be guessed, and without one there is no workbench to open.
        let ready = !a.continue_setup && self.p.home.check_active(&state).is_ok();
        update_state(&self.p.store, |s| {
            check(s)?;
            s.auth_mode = AuthMode::OfflineLocal;
            if ready && s.home_mode == state.home_mode && s.remote_check == state.remote_check {
                (s.completed, s.current_step) = (true, 3);
            } else {
                s.current_step = s.current_step.max(2);
            }
            Ok(())
        })?;
        drop(held);
        self.end_attempt();
        self.changed()?;
        self.status(false).await
    }

    fn end_attempt(&self) {
        let mut slot = self.attempt();
        *slot = None;
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Signs out and starts over. Paired devices and the relay stay as they are.
    ///
    /// First the state, in one transaction: from then on there is no session, whatever happens.
    /// Its tokens stay on the list in `session_keys` until they are gone. If one cannot be
    /// removed that is an error, and both this call and `clean_up` try it again.
    async fn reset(&self) -> Result<Value, M1Error> {
        self.end_attempt();
        {
            let _one = self.account_change.lock().await;
            let account = self.state()?.account;
            let session = match &account {
                Some(a) => self.stored_session(a).await.ok().flatten(),
                None => None,
            };
            {
                let held = self.p.home.hold().await;
                update_state_and(&self.p.store, |tx, s| {
                    tx.execute("DELETE FROM v2_account_devices", [])?;
                    s.setup += 1;
                    (s.completed, s.current_step) = (false, 1);
                    (s.auth_mode, s.account) = (AuthMode::Uninitialized, None);
                    (s.home_mode, s.remote_closed) = (None, true);
                    Ok(())
                })?;
                self.p.home.forget_choice(&held).await;
            }
            self.changed()?;
            if let Some((a, session)) = account.zip(session) {
                tokio::spawn(async move { a.service.sign_out(&session.access_token).await });
            }
            self.forget_sessions(None).await?;
        }
        self.status(false).await
    }

    async fn secrets<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn SecretStore) -> Result<T, M1Error> + Send + 'static,
    ) -> Result<T, M1Error> {
        let store = Arc::clone(&self.p.host.secrets);
        tokio::task::spawn_blocking(move || f(&*store))
            .await
            .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?
    }

    /// Where the tokens of exactly this session of this account at this service are kept.
    fn session_key(&self, a: &AccountRecord) -> Result<String, M1Error> {
        let name = serde_json::to_string(&(&self.p.secret_key, a.key()?, &a.login, &a.session))?;
        Ok(sha256_hex(name.as_bytes())[..40].to_owned())
    }

    async fn stored_session(&self, a: &AccountRecord) -> Result<Option<StoredSession>, M1Error> {
        let key = self.session_key(a)?;
        let raw = self.secrets(move |s| s.get(&key)).await?;
        // The parser would quote what it cannot read.
        raw.map(|r| serde_json::from_str(&r))
            .transpose()
            .map_err(|_| M1Error::new(ErrorCode::Storage, "ERR_ACCOUNT_SESSION_UNREADABLE: sign in again"))
    }

    /// Writes `session` beside the current one, reads it back and only then makes it the current
    /// one, if `still_wanted` agrees. Whatever fails, the current one is untouched. Needs
    /// `account_change`.
    async fn publish(
        &self,
        record: AccountRecord,
        session: &StoredSession,
        still_wanted: impl FnOnce(&mut OnboardingState) -> bool,
    ) -> Result<bool, M1Error> {
        let (key, text) = (self.session_key(&record)?, serde_json::to_string(session)?);
        let written = key.clone();
        update_state(&self.p.store, |s| {
            s.session_keys.push(written);
            Ok(())
        })?;
        let stored = self
            .secrets(move |s| {
                s.put(&key, &text)?;
                match s.get(&key)?.as_deref() == Some(text.as_str()) {
                    true => Ok(()),
                    false => Err(M1Error::new(
                        ErrorCode::Storage,
                        "ERR_SECURE_STORAGE_UNAVAILABLE: it did not keep what was written",
                    )),
                }
            })
            .await;
        let published = match stored {
            Ok(()) => update_state_and(&self.p.store, |tx, s| {
                let wanted = still_wanted(s);
                if wanted {
                    // What one sign-in was shown is not for the next one.
                    if !s.account.as_ref().is_some_and(|a| a.same_login(&record)) {
                        tx.execute("DELETE FROM v2_account_devices", [])?;
                    }
                    s.account = Some(record);
                }
                Ok(wanted)
            }),
            Err(e) => Err(e),
        };
        // What is left over now is tried again later.
        let _ = self.forget_old_sessions().await;
        published
    }

    async fn clean_up(&self) -> Result<(), M1Error> {
        let _one = self.account_change.lock().await;
        self.forget_old_sessions().await
    }

    async fn forget_old_sessions(&self) -> Result<(), M1Error> {
        let current = self.state()?.account.map(|a| self.session_key(&a)).transpose()?;
        self.forget_sessions(current).await
    }

    /// Removes all tokens but those of `keep`. What could not be removed stays on the list.
    async fn forget_sessions(&self, keep: Option<String>) -> Result<(), M1Error> {
        let mut result = Ok(());
        for key in self.state()?.session_keys.into_iter().filter(|k| Some(k) != keep.as_ref()) {
            let name = key.clone();
            match self.secrets(move |s| s.delete(&name)).await {
                Ok(()) => update_state(&self.p.store, |s| {
                    s.session_keys.retain(|k| *k != key);
                    Ok(())
                })?,
                Err(e) => result = result.and(Err(e)),
            }
        }
        result
    }

    /// The session `used` has ended. If it was replaced meanwhile, that says nothing about the
    /// current one.
    fn session_expired(&self, used: &AccountRecord) -> M1Error {
        let marked = update_state(&self.p.store, |s| {
            let current = s.account.as_mut().filter(|a| a.session == used.session && a.login == used.login);
            Ok(current.map(|a| a.session_expired = true).is_some())
        });
        match marked {
            Ok(true) => {
                let _ = self.changed();
                expired()
            }
            Ok(false) => account_changed(),
            Err(e) => e,
        }
    }

    /// The account as it is now, if it is still the sign-in `of`.
    fn still(&self, of: &AccountRecord) -> Result<AccountRecord, M1Error> {
        self.state()?.account.filter(|a| a.same_login(of)).ok_or_else(account_changed)
    }

    /// Fails unless the same sign-in, or nobody, is still there.
    fn unchanged(&self, since: Option<&AccountRecord>) -> Result<(), M1Error> {
        let now = self.state()?.account;
        let same = match (&now, since) {
            (Some(a), Some(b)) => a.same_login(b),
            (None, None) => true,
            _ => false,
        };
        if same { Ok(()) } else { Err(account_changed()) }
    }

    /// The sign-in `of` with a token that is valid for a while, renewed if necessary. Never one of
    /// another sign-in.
    async fn session(&self, of: &AccountRecord) -> Result<(AccountRecord, String), M1Error> {
        let renewing = Arc::clone(&self.renewing());
        let _one = renewing.lock().await;
        let account = self.still(of)?;
        if account.session_expired {
            return Err(expired());
        }
        let Some(stored) = self.stored_session(&account).await? else {
            return Err(self.session_expired(&account));
        };
        let refresh = match (stored.expires_at_ms, stored.refresh_token) {
            (Some(end), refresh) if end <= now_wall_ms() + RENEW_BEFORE_MS => refresh,
            _ => return Ok((account, stored.access_token)),
        };
        let Some(refresh) = refresh else { return Err(self.session_expired(&account)) };
        let mut new = match account.service.refresh(&refresh).await {
            Ok(s) if s.account_id == account.account_id => s,
            Ok(_) | Err(ServiceError::Rejected | ServiceError::Unauthorized) => {
                return Err(self.session_expired(&account));
            }
            Err(e) => return Err(e.into()),
        };
        new.refresh_token = new.refresh_token.or(Some(refresh));
        let record = AccountRecord { session: random_hex(8)?, ..account.clone() };
        let _change = self.account_change.lock().await;
        let published = self
            .publish(record.clone(), &StoredSession::from(&new), |s| s.account.as_ref() == Some(&account))
            .await?;
        if !published {
            // Somebody signed in or out meanwhile. Nobody is going to use these tokens.
            tokio::spawn(async move { account.service.sign_out(&new.access_token).await });
            return Err(account_changed());
        }
        Ok((record, new.access_token))
    }

    /// Runs `f` with a valid session of the sign-in `of`. If another one has taken its place,
    /// nothing is sent, and what `f` learned until then is thrown away.
    async fn with_account<T, F>(
        &self,
        of: &AccountRecord,
        f: impl Fn(AccountServiceConfig, String) -> F,
    ) -> Result<T, M1Error>
    where
        F: Future<Output = Result<T, ServiceError>>,
    {
        let mut again = true;
        loop {
            let (used, token) = self.session(of).await?;
            self.still(of)?;
            let result = f(used.service.clone(), token).await;
            let current = self.still(of)?;
            return match result {
                Ok(v) => Ok(v),
                // Renewed by somebody else while this one was on its way.
                Err(ServiceError::Unauthorized) if current.session != used.session && again => {
                    again = false;
                    continue;
                }
                Err(ServiceError::Unauthorized) => Err(self.session_expired(&used)),
                Err(e) => Err(e.into()),
            };
        }
    }

    // ------------------------------------------------------------------------------- Devices

    /// Tells the account service that this device is here and where it listens.
    async fn announce_device(&self) -> Result<(), M1Error> {
        let state = self.state()?;
        let Some(account) = &state.account else { return Ok(()) };
        let entry = self.p.home.own_entry(&state).await?;
        self.with_account(account, |service, token| {
            let entry = entry.clone();
            async move { service.register(&token, &entry).await }
        })
        .await
    }

    /// The devices of the sign-in `of`, and why its service could not be asked. Then they are
    /// those it listed last. If another sign-in has taken its place that is an error, and nothing
    /// of the earlier one is returned.
    async fn listed(
        &self,
        of: Option<&AccountRecord>,
    ) -> Result<(Vec<DeviceEntry>, Option<M1Error>), M1Error> {
        let Some(of) = of else { return Ok((vec![], None)) };
        let key = of.key()?;
        let asked = self.with_account(of, |service, token| async move { service.devices(&token).await });
        let asked = asked.await;
        if let Err(e) = &asked
            && code_of(e) == code_of(&account_changed())
        {
            return Err(account_changed());
        }
        self.p.store.write(|tx| {
            // Checked together with what is written or read.
            if !read_state(tx)?.and_then(|s| s.account).is_some_and(|a| a.same_login(of)) {
                return Err(account_changed());
            }
            match asked {
                Ok(devices) => {
                    tx.execute("DELETE FROM v2_account_devices WHERE account = ?1", [&key])?;
                    for d in &devices {
                        tx.execute(
                            "INSERT OR REPLACE INTO v2_account_devices VALUES (?1, ?2, ?3)",
                            params![key, d.device_id, serde_json::to_string(d)?],
                        )?;
                    }
                    Ok((devices, None))
                }
                Err(e) => {
                    let mut q = tx.prepare(
                        "SELECT body FROM v2_account_devices WHERE account = ?1 ORDER BY device_id",
                    )?;
                    let rows = q.query_map([key], |r| r.get::<_, String>(0))?;
                    let known: Result<Vec<DeviceEntry>, M1Error> =
                        rows.map(|b| Ok(serde_json::from_str(&b?)?)).collect();
                    let offline = known?.into_iter().map(|d| DeviceEntry { online: false, ..d });
                    Ok((offline.collect(), Some(e)))
                }
            }
        })
    }

    /// The devices from the `offset`th on, plus bounded paginated legacy keyless revocation rows
    /// from `reconfirmation_offset` on. Always fits within [`DeviceDirectory::parse`] byte limits
    /// while guaranteeing forward cursor progress on both `next_offset` and
    /// `reconfirmation_next_offset`.
    async fn devices(&self, offset: usize, reconfirmation_offset: usize) -> Result<Value, M1Error> {
        const MAX_RECONF_PER_PAGE: usize = 64;
        let state = self.state()?;
        let (listed, error) = self.listed(state.account.as_ref()).await?;
        let own = self.p.home.own_entry(&state).await?;
        let paired = self.p.home.paired_devices().await?;
        if state.account.is_some() {
            self.unchanged(state.account.as_ref())?;
        }
        let login_epoch = login_epoch_of(state.account.as_ref())?;
        let current_account_key =
            state.account.as_ref().map(AccountRecord::key).transpose()?.unwrap_or_default();
        let current_home_id = self.p.home.current_home_id().await?;
        let all_reconf = self.legacy_pending_revocations(&current_account_key, &current_home_id)?;
        let reconf_rest = all_reconf.get(reconfirmation_offset..).unwrap_or_default();
        let all = merge_devices(own, paired, listed);
        let rest = all.get(offset..).unwrap_or_default();
        let answer = |n: usize, m: usize| {
            let page = &rest[..n];
            let mut sources: serde_json::Map<String, Value> = serde_json::Map::new();
            for (d, from) in page {
                let entry = sources.entry(d.device_id.clone()).or_insert_with(|| Value::Array(Vec::new()));
                if let Value::Array(arr) = entry {
                    for s in from {
                        let v = json!(s);
                        if !arr.contains(&v) {
                            arr.push(v);
                        }
                    }
                }
            }
            let directory = DeviceDirectory::new(page.iter().map(|(d, _)| d.clone()).collect());
            let device_sources: Vec<&[&'static str]> = page.iter().map(|(_, from)| from.as_slice()).collect();
            json!({
                "v": directory.v,
                "devices": directory.devices,
                "total": all.len(),
                "next_offset": (n < rest.len()).then_some(offset + n),
                "this_device_id": state.device_id,
                "known_from": sources,
                "device_sources": device_sources,
                "reconfirmation_pending": &reconf_rest[..m],
                "reconfirmation_total": all_reconf.len(),
                "reconfirmation_next_offset": (m < reconf_rest.len()).then_some(reconfirmation_offset + m),
                "account_error": error.as_ref().map(code_of),
                "login_epoch": login_epoch,
            })
        };
        // Step 1: Fit `n` devices within the wire byte budget (with `m = 0` legacy items first).
        let mut n = rest.len().min(DeviceDirectory::MAX_DEVICES);
        loop {
            let page = answer(n, 0);
            match DeviceDirectory::parse(&page.to_string()) {
                Ok(_) => break,
                Err(_) if n > 1 => n /= 2,
                Err(e) => {
                    let why = format!("ERR_DEVICE_DIRECTORY_INVALID: {e}");
                    return Err(M1Error::new(ErrorCode::Internal, why));
                }
            }
        }
        // Step 2: Fit as many bounded legacy items `m` as possible (at least 1 when `reconf_rest`
        // is non-empty so `reconfirmation_next_offset` always makes forward progress!).
        let m_max = reconf_rest.len().min(MAX_RECONF_PER_PAGE);
        if m_max == 0 {
            return Ok(answer(n, 0));
        }
        // Fast path: most pages fit all `m_max` items immediately alongside `n` devices.
        let full = answer(n, m_max);
        if DeviceDirectory::parse(&full.to_string()).is_ok() {
            return Ok(full);
        }
        // Ensure at least 1 legacy item fits (shrinking `n` if `devices` alone nearly filled 256 KiB).
        while DeviceDirectory::parse(&answer(n, 1).to_string()).is_err() {
            if n > 1 {
                n /= 2;
            } else if n == 1 && reconfirmation_offset > 0 {
                n = 0;
            } else {
                // `n == 1` with `offset` still needed or even `(0, 1)` could not fit -> return
                // the valid `(n, 0)` device page if `n > 0`, else surface the size error.
                if n > 0 {
                    return Ok(answer(n, 0));
                }
                let e = DeviceDirectory::parse(&answer(0, 1).to_string()).unwrap_err();
                let why = format!("ERR_DEVICE_DIRECTORY_INVALID: {e}");
                return Err(M1Error::new(ErrorCode::Internal, why));
            }
        }
        // Binary search largest `m` in `[1, m_max]` that fits strictly inside `DeviceDirectory::parse`.
        let mut lo = 1usize;
        let mut hi = m_max;
        let mut best_page = answer(n, 1);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            let candidate = answer(n, mid);
            if DeviceDirectory::parse(&candidate.to_string()).is_ok() {
                lo = mid;
                best_page = candidate;
            } else {
                hi = mid - 1;
            }
        }
        Ok(best_page)
    }

    /// Takes every access from a device: at the Home, which alone decides who may connect, at the
    /// relay and at the account. Each says for itself whether it did. What did not work yet is
    /// written down and tried again.
    async fn revoke_device(&self, args: DeviceArgs) -> Result<Value, M1Error> {
        let device_id = args.device_id.as_str();
        // This is asked for by whoever is signed in at this moment. To anybody who signs in while it
        // waits for its turn, or later, the same name may be another device.
        let state = self.state()?;
        let _one = self.revoking.lock().await;
        let live_after_lock = self.state()?;
        if live_after_lock.setup != state.setup
            || !same_login_snapshot(live_after_lock.account.as_ref(), state.account.as_ref())
        {
            return Err(account_changed());
        }
        let current_epoch = login_epoch_of(state.account.as_ref())?;
        if let Some(expected_epoch) = &args.expected_login_epoch
            && expected_epoch != &current_epoch
        {
            return Err(account_changed());
        }
        if device_id == state.device_id {
            return Err(invalid("ERR_CANNOT_REVOKE_SELF: sign out instead"));
        }
        let (listed, error) = self.listed(state.account.as_ref()).await?;
        let paired = self.p.home.paired_devices().await?;
        let expected_key_spec = match &args.expected_device_key {
            Some(Some(k)) if k.trim().is_empty() => {
                return Err(invalid("ERR_INVALID_PARAMS: expected_device_key must not be empty"));
            }
            Some(Some(k)) => Some(Some(k.as_str())),
            Some(None) => Some(None),
            None => None,
        };

        let (home_entry, account_entry, target_key, raw_source): (
            Option<&DeviceEntry>,
            Option<&DeviceEntry>,
            Option<String>,
            Option<RevokeTargetSource>,
        ) = match expected_key_spec {
            Some(Some(ek)) => {
                // Strict key mode: ONLY match entries holding `expected_device_key`, bounded by `target_source`!
                let want_home = !matches!(args.target_source, Some(RevokeTargetSource::Account));
                let want_account = !matches!(args.target_source, Some(RevokeTargetSource::Home));
                let h = if want_home {
                    paired
                        .iter()
                        .find(|d| d.device_id == device_id && d.ed25519_pubkey.as_deref() == Some(ek))
                        .or_else(|| paired.iter().find(|d| d.ed25519_pubkey.as_deref() == Some(ek)))
                } else {
                    None
                };
                let a = if want_account {
                    listed
                        .iter()
                        .find(|d| d.device_id == device_id && d.ed25519_pubkey.as_deref() == Some(ek))
                        .or_else(|| listed.iter().find(|d| d.ed25519_pubkey.as_deref() == Some(ek)))
                } else {
                    None
                };
                if h.is_none() && a.is_none() {
                    if want_account && let Some(e) = &error {
                        return Err(M1Error::new(
                            ErrorCode::NotFound,
                            format!(
                                "{}: the device is not paired here and its account could not be asked",
                                code_of(e)
                            ),
                        ));
                    }
                    return Err(account_changed());
                }
                (h, a, Some(ek.to_owned()), args.target_source)
            }
            Some(None) => {
                let want_home = !matches!(args.target_source, Some(RevokeTargetSource::Account));
                let want_account = !matches!(args.target_source, Some(RevokeTargetSource::Home));
                let h = if want_home {
                    paired.iter().find(|d| d.device_id == device_id && d.ed25519_pubkey.is_none())
                } else {
                    None
                };
                let a = if want_account {
                    listed.iter().find(|d| d.device_id == device_id && d.ed25519_pubkey.is_none())
                } else {
                    None
                };
                (h, a, None, args.target_source)
            }
            None => {
                let want_home = !matches!(args.target_source, Some(RevokeTargetSource::Account));
                let want_account = !matches!(args.target_source, Some(RevokeTargetSource::Home));
                let h_by_id = if want_home { paired.iter().find(|d| d.device_id == device_id) } else { None };
                let a_by_id =
                    if want_account { listed.iter().find(|d| d.device_id == device_id) } else { None };
                if let (Some(h), Some(a)) = (h_by_id, a_by_id)
                    && device_identities_conflict(h.ed25519_pubkey.as_deref(), a.ed25519_pubkey.as_deref())
                {
                    return Err(invalid(
                        "ERR_DEVICE_KEY_CONFLICT: Home and account list incompatible or keyless entries for this device_id; specify expected_device_key and target_source",
                    ));
                }
                let key = h_by_id
                    .and_then(|d| d.ed25519_pubkey.as_deref())
                    .or_else(|| a_by_id.and_then(|d| d.ed25519_pubkey.as_deref()));
                let h = if want_home {
                    h_by_id.or_else(|| {
                        key.and_then(|k| paired.iter().find(|d| d.ed25519_pubkey.as_deref() == Some(k)))
                    })
                } else {
                    None
                };
                let a = if want_account {
                    a_by_id.or_else(|| {
                        key.and_then(|k| listed.iter().find(|d| d.ed25519_pubkey.as_deref() == Some(k)))
                    })
                } else {
                    None
                };
                (h, a, key.map(ToOwned::to_owned), args.target_source)
            }
        };

        // Unified post-resolution invariant for keyless devices (applies BOTH when
        // `expected_device_key: null` AND when `expected_device_key` was omitted!):
        // A keyless device has no shared cryptographic identity across Home and Account, so:
        // - `target_source: "both"` is ALWAYS forbidden (`ERR_DEVICE_KEY_CONFLICT`),
        // - it MUST resolve to exactly ONE located side (Home OR Account), never queuing an
        //   unlocated other side or proceeding when neither side was located!
        let (home_entry, account_entry, effective_source) = if target_key.is_none() {
            if raw_source == Some(RevokeTargetSource::Both) {
                return Err(invalid(
                    "ERR_DEVICE_KEY_CONFLICT: keyless device cannot be jointly revoked across Home and Account; specify target_source 'home' or 'account'",
                ));
            }
            match (raw_source, home_entry, account_entry) {
                (Some(RevokeTargetSource::Home), Some(h), _) => {
                    (Some(h), None, Some(RevokeTargetSource::Home))
                }
                (Some(RevokeTargetSource::Account), _, Some(a)) => {
                    (None, Some(a), Some(RevokeTargetSource::Account))
                }
                (None, Some(h), None) => (Some(h), None, Some(RevokeTargetSource::Home)),
                (None, None, Some(a)) => (None, Some(a), Some(RevokeTargetSource::Account)),
                (None, Some(_), Some(_)) => {
                    return Err(invalid(
                        "ERR_DEVICE_KEY_CONFLICT: both Home and account list keyless entries for this device_id; specify target_source 'home' or 'account'",
                    ));
                }
                _ => {
                    if !matches!(raw_source, Some(RevokeTargetSource::Home))
                        && let Some(e) = &error
                    {
                        return Err(M1Error::new(
                            ErrorCode::NotFound,
                            format!(
                                "{}: the device is not paired here and its account could not be asked",
                                code_of(e)
                            ),
                        ));
                    }
                    if expected_key_spec.is_some() || raw_source.is_some() {
                        return Err(account_changed());
                    }
                    return Err(M1Error::new(ErrorCode::NotFound, "ERR_DEVICE_NOT_FOUND: no such device"));
                }
            }
        } else {
            (home_entry, account_entry, raw_source)
        };

        let at_home = home_entry.map_or(device_id, |d| d.device_id.as_str()).to_owned();
        let at_account = account_entry.map_or(device_id, |d| d.device_id.as_str()).to_owned();
        if [device_id, &at_home, &at_account].contains(&state.device_id.as_str()) {
            return Err(invalid("ERR_CANNOT_REVOKE_SELF: sign out instead"));
        }
        if home_entry.is_none()
            && account_entry.is_none()
            && let Some(e) = &error
        {
            return Err(M1Error::new(
                ErrorCode::NotFound,
                format!("{}: the device is not paired here and its account could not be asked", code_of(e)),
            ));
        }

        let explicit_key_bound = expected_key_spec.is_some();
        let home_only = effective_source == Some(RevokeTargetSource::Home);
        let account_only = effective_source == Some(RevokeTargetSource::Account);
        let home = if account_only {
            Step::NotPaired
        } else if !self.p.home.decides_about_devices() {
            Step::DecidedElsewhere
        } else if home_entry.is_none() {
            Step::NotPaired
        } else {
            Step::Pending
        };
        let account = state.account.as_ref().map(AccountRecord::key).transpose()?;
        let account_step = if account.is_none() {
            Step::NotSignedIn
        } else if home_only || (explicit_key_bound && account_entry.is_none() && error.is_none()) {
            Step::NotListed
        } else {
            Step::Pending
        };
        let home_id = self.p.home.current_home_id().await?;
        let routes = if home == Step::Pending {
            self.p.home.routes_of(&home_id, &at_home, HomeKeyMatch::from_opt(target_key.as_deref())).await?
        } else {
            Routes::default()
        };
        let pending_relays = extract_relay_obligations(&routes);
        let mut r = Revocation {
            device_id: device_id.to_owned(),
            home,
            relay: Step::NotUsed,
            home_id,
            routes,
            pending_relays,
            account: account_step,
            id_at_home: at_home,
            id_at_account: at_account,
            account_key: account.unwrap_or_default(),
            login_epoch: current_epoch,
            key: target_key,
            target_source: effective_source,
        };
        r.relay = r.relay_step();
        // Asked for again, it goes on where it was. What is confirmed stays confirmed, and
        // unrelated pending obligations (such as older relay tickets or the other side's pending
        // work) are preserved atomically inside the DB transactions — never overwritten or dropped!
        let mut replaced_row_id: Option<String> = None;
        if let Some((old_id, before)) = self.open_revocation_for(&r)? {
            if before.account == Step::Revoked && r.account == Step::Pending {
                r.account = Step::Revoked;
            }
            if old_id != r.id()? {
                replaced_row_id = Some(old_id);
            }
        }
        self.fire_revoke_stage_hook("before_initial_revocation").await;
        // Transactional CAS against BOTH `setup` generation AND the full login snapshot (including
        // signed-out `None`) BEFORE persisting pending state or executing any side effects!
        self.save_initial_revocation(&r, state.account.as_ref(), state.setup, replaced_row_id.as_deref())?;
        let did_home = r.home == Step::Pending;
        let did_account = r.account == Step::Pending;
        let (mut errors, by) = self.advance(&mut r, state.account.as_ref()).await;
        let (counts, persisted, legacy_pending) =
            self.save_revocation(&mut r, by.as_ref(), None, did_home, did_account)?;
        if !counts {
            errors.insert("account_error".into(), code_of(&account_changed()).into());
        }
        let report_source = persisted.as_ref().unwrap_or(&r);
        if ![report_source.home, report_source.account]
            .iter()
            .any(|s| matches!(s, Step::Revoked | Step::Pending))
            && report_source.relay != Step::Pending
        {
            return Err(M1Error::new(ErrorCode::NotFound, "ERR_DEVICE_NOT_FOUND: no such device"));
        }
        let out = report_source.report_with_legacy(&errors, &legacy_pending);
        self.p.events.emit("home.devices_changed", out.clone());
        Ok(out)
    }

    /// Commits a brand-new revocation only while BOTH `setup` generation and the full login
    /// snapshot (including signed-out `None`) still match inside the same IMMEDIATE DB transaction.
    /// Merges with any pre-existing row at `id` / `replaced_row_id` so earlier pending relays or
    /// other-side obligations are never lost if a single-side foreground call arrives.
    fn save_initial_revocation(
        &self,
        r: &Revocation,
        expected_account: Option<&AccountRecord>,
        expected_setup: u64,
        replaced_row_id: Option<&str>,
    ) -> Result<(), M1Error> {
        let id = r.id()?;
        self.p.store.write(|tx| {
            let live = read_state(tx)?;
            let live_setup = live.as_ref().map_or(0, |s| s.setup);
            let live_account = live.and_then(|s| s.account);
            if live_setup != expected_setup || !same_login_snapshot(live_account.as_ref(), expected_account) {
                return Err(account_changed());
            }
            let existing_at_id: Option<Revocation> = tx
                .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [&id], |row| {
                    row.get::<_, String>(0)
                })
                .optional()?
                .map(|b| serde_json::from_str(&b))
                .transpose()?;
            let existing_at_old: Option<Revocation> = if let Some(old_id) = replaced_row_id
                && old_id != id
            {
                let prev = tx
                    .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [old_id], |row| {
                        row.get::<_, String>(0)
                    })
                    .optional()?
                    .map(|b| serde_json::from_str(&b))
                    .transpose()?;
                tx.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [old_id])?;
                prev
            } else {
                None
            };
            let mut merged = r.clone();
            if let Some(prev) = existing_at_id {
                merge_revocation_progress(&mut merged, &prev);
            }
            if let Some(prev) = existing_at_old {
                merge_revocation_progress(&mut merged, &prev);
            }
            if !merged.pending().is_empty() {
                tx.execute(
                    "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                    params![id, serde_json::to_string(&merged)?],
                )?;
            }
            Ok(())
        })
    }

    fn open_revocation_for(&self, r: &Revocation) -> Result<Option<(String, Revocation)>, M1Error> {
        let canonical = r.id()?;
        let sql = "SELECT body FROM v2_open_revocations WHERE id = ?1";
        if let Some(body) =
            self.p.store.db().query_row(sql, [&canonical], |row| row.get::<_, String>(0)).optional()?
        {
            return Ok(Some((canonical, serde_json::from_str(&body)?)));
        }
        let legacy = r.legacy_id()?;
        if legacy != canonical
            && let Some(body) =
                self.p.store.db().query_row(sql, [&legacy], |row| row.get::<_, String>(0)).optional()?
        {
            let prev: Revocation = serde_json::from_str(&body)?;
            if prev.key == r.key && (prev.key.is_some() || prev.target_source == r.target_source) {
                return Ok(Some((legacy, prev)));
            }
        }
        Ok(None)
    }

    /// Lists all open legacy unproven keyless revocation rows (`key == None` with `target_source`
    /// `None` or `Both`) scoped to the active `(account_key, home_id)` in deterministic `id ASC`
    /// order so callers/UI can surface BOTH rows awaiting explicit single-side re-confirmation
    /// (`reconfirmation_required: true`) AND rows whose side was re-confirmed while historical
    /// relay obligations remain pending (`reconfirmation_required: false`, `relay: "pending"`).
    fn legacy_pending_revocations(&self, account_key: &str, home_id: &str) -> Result<Vec<Value>, M1Error> {
        let db = self.p.store.db();
        let mut q = db.prepare("SELECT body FROM v2_open_revocations ORDER BY id ASC")?;
        let rows: Vec<String> = q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for body in rows {
            let Ok(r) = serde_json::from_str::<Revocation>(&body) else { continue };
            if !r.is_legacy_unproven_keyless() || r.pending().is_empty() {
                continue;
            }
            if r.home_id != home_id || (!r.account_key.is_empty() && r.account_key != account_key) {
                continue;
            }
            out.push(r.legacy_summary());
        }
        Ok(out)
    }

    /// Merges the scoped outcome of `r` into any pre-existing row at `r.id()` inside ONE IMMEDIATE
    /// DB transaction: only sides actually executed (`did_home`, `did_account`) may transition an
    /// existing `Pending` step, and unconfirmed relay obligations for other tickets are NEVER dropped.
    /// When the user explicitly executes a single-side keyless re-confirmation (`key == None` and
    /// `target_source == Some(Home | Account)`), also atomically settles ONLY that confirmed side
    /// on any matching quarantined legacy row (`None` / `Both` / 3-tuple) for the exact same
    /// `(account_key, home_id, id_at_home, key: None)` while preserving all remaining obligations.
    /// Returns `(account_counted, effective_merged_state_if_prior_existed, remaining_legacy_obligations)`.
    fn save_revocation(
        &self,
        r: &mut Revocation,
        by: Option<&AccountRecord>,
        source_row_id: Option<&str>,
        did_home: bool,
        did_account: bool,
    ) -> Result<(bool, Option<Revocation>, Vec<Value>), M1Error> {
        let id = r.id()?;
        let quarantined_ids = if r.key.is_none()
            && matches!(r.target_source, Some(RevokeTargetSource::Home | RevokeTargetSource::Account))
        {
            r.quarantined_legacy_ids()?
        } else {
            Vec::new()
        };
        self.p.store.write(|tx| {
            let mut counts = true;
            if let Some(by) = by {
                counts = read_state(tx)?.and_then(|s| s.account).is_some_and(|a| a.same_login(by));
                if !counts {
                    r.account = Step::Pending;
                }
            }
            let existing: Option<Revocation> = tx
                .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [&id], |row| {
                    row.get::<_, String>(0)
                })
                .optional()?
                .map(|b| serde_json::from_str(&b))
                .transpose()?;
            if let Some(src_id) = source_row_id
                && src_id != id
            {
                tx.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [src_id])?;
            }
            let merged = match existing {
                Some(mut stored) => {
                    apply_scoped_revocation_update(&mut stored, r, did_home, did_account);
                    Some(stored)
                }
                None => None,
            };
            let to_store = merged.as_ref().unwrap_or(r);
            if to_store.pending().is_empty() {
                tx.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [&id])?;
            } else {
                tx.execute(
                    "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                    params![id, serde_json::to_string(to_store)?],
                )?;
            }
            // Atomically settle ONLY the explicitly re-confirmed side on matching quarantined
            // legacy keyless rows (`None` / `Both` / 3-tuple), preserving any other pending steps
            // or relay obligations without ever inferring ownership of the unconfirmed side, and
            // report any still-unsettled legacy obligations separately from this single-side receipt!
            let mut remaining_legacy = Vec::new();
            for qid in &quarantined_ids {
                if qid == &id {
                    continue;
                }
                let qrow: Option<Revocation> = tx
                    .query_row("SELECT body FROM v2_open_revocations WHERE id = ?1", [qid], |row| {
                        row.get::<_, String>(0)
                    })
                    .optional()?
                    .map(|b| serde_json::from_str(&b))
                    .transpose()?;
                let Some(mut stored) = qrow else { continue };
                if !stored.is_legacy_unproven_keyless()
                    || stored.account_key != r.account_key
                    || stored.home_id != r.home_id
                    || stored.id_at_home != r.id_at_home
                {
                    continue;
                }
                let settle_home = did_home && r.target_source == Some(RevokeTargetSource::Home);
                let settle_account = did_account && r.target_source == Some(RevokeTargetSource::Account);
                apply_scoped_revocation_update(&mut stored, r, settle_home, settle_account);
                if stored.pending().is_empty() {
                    tx.execute("DELETE FROM v2_open_revocations WHERE id = ?1", [qid])?;
                } else {
                    tx.execute(
                        "INSERT OR REPLACE INTO v2_open_revocations (id, body) VALUES (?1, ?2)",
                        params![qid, serde_json::to_string(&stored)?],
                    )?;
                    remaining_legacy.push(stored.legacy_summary());
                }
            }
            Ok((counts, merged, remaining_legacy))
        })
    }

    /// Tries everything that is pending, at the account only with the sign-in `of`. Returns why
    /// something still is, and that sign-in if the account answered to it.
    async fn advance(
        &self,
        r: &mut Revocation,
        of: Option<&AccountRecord>,
    ) -> (serde_json::Map<String, Value>, Option<AccountRecord>) {
        let mut errors = serde_json::Map::new();
        let mut failed = |field: &str, code: String| _ = errors.insert(field.to_owned(), code.into());
        // Legacy keyless rows lacking an explicit single-side `target_source` (`None` OR `Both`)
        // cannot prove which side the user confirmed: refuse to auto-execute pending Home or
        // Account writes by ID + `null`, preserving confirmed steps and relay obligations until
        // explicit single-side user re-confirmation!
        let unproven_legacy_keyless = r.requires_source_reconfirmation();
        // Strictly honor persisted `target_source` on both foreground & background retry so a
        // Home-only keyless revoke NEVER expands to Account (and vice versa).
        if r.target_source == Some(RevokeTargetSource::Home) && r.account == Step::Pending {
            r.account = Step::NotListed;
        }
        if r.target_source == Some(RevokeTargetSource::Account) && r.home == Step::Pending {
            r.home = Step::NotPaired;
        }
        r.ensure_relay_obligations();
        let expected_home_key = HomeKeyMatch::from_opt(r.key.as_deref());
        if r.home == Step::Pending {
            if unproven_legacy_keyless {
                failed("home_error", "ERR_DEVICE_KEY_CONFLICT".into());
            } else {
                match self.p.home.revoke_paired(&r.home_id, &r.id_at_home, expected_home_key).await {
                    Ok(None) => r.home = Step::NotPaired,
                    Ok(Some(routes)) => {
                        r.home = Step::Revoked;
                        r.reconcile_live_routes(&routes);
                        r.routes = routes;
                    }
                    Err(e) => failed("home_error", code_of(&e)),
                }
            }
        } else if r.relay == Step::Pending {
            match self.p.home.routes_of(&r.home_id, &r.id_at_home, expected_home_key).await {
                Ok(routes) => {
                    // Reconcile matching `(ticket_id, revoked_generation, relay_url)` ACKs ONLY;
                    // NEVER wipe out unconfirmed obligations for older/missing tickets!
                    r.reconcile_live_routes(&routes);
                    if !routes.relays.is_empty() {
                        r.routes = routes;
                    }
                }
                Err(e) => failed("relay_error", code_of(&e)),
            }
        }
        r.relay = r.relay_step();
        if let Some(open) = r.first_unconfirmed_relay() {
            failed("relay_error", self.p.home.relay_error(open.relay_url.as_deref()).await.into());
        }
        let mut by = None;
        if r.account == Step::Pending {
            if unproven_legacy_keyless {
                failed("account_error", "ERR_DEVICE_KEY_CONFLICT".into());
            } else {
                match self.revoke_at_account(r, of).await {
                    Ok(found) => {
                        r.account = if found { Step::Revoked } else { Step::NotListed };
                        by = of.cloned();
                    }
                    Err(e) => failed("account_error", code_of(&e)),
                }
            }
        }
        (errors, by)
    }

    /// Whether the account had the device. Asks and revokes with the sign-in `of` or not at all.
    async fn revoke_at_account(&self, r: &Revocation, of: Option<&AccountRecord>) -> Result<bool, M1Error> {
        let account = of.ok_or_else(account_changed)?;
        if account.key()? != r.account_key {
            return Err(account_changed());
        }
        let (listed, error) = self.listed(Some(account)).await?;
        if let Some(e) = error {
            return Err(e);
        }
        let same = |d: &&DeviceEntry| match r.key.as_deref() {
            Some(k) => d.ed25519_pubkey.as_deref() == Some(k),
            None => d.device_id == r.id_at_account && d.ed25519_pubkey.is_none(),
        };
        let Some(id) = listed.iter().find(same).map(|d| d.device_id.clone()) else { return Ok(false) };
        let expected_key = r.key.clone();
        self.with_account(account, |service, token| {
            let id = id.clone();
            let expected_key = expected_key.clone();
            async move { service.revoke(&token, &id, expected_key.as_deref()).await }
        })
        .await
    }

    async fn retry_revocations(&self) -> Result<(), M1Error> {
        let _one = self.revoking.lock().await;
        let open: Vec<(String, String)> = {
            let db = self.p.store.db();
            let mut q = db.prepare("SELECT id, body FROM v2_open_revocations")?;
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
        };
        for (row_id, body) in open {
            let old: Revocation = serde_json::from_str(&body)?;
            let mut r = old.clone();
            let unproven = old.requires_source_reconfirmation();
            let did_home = old.home == Step::Pending && !unproven;
            let did_account = old.account == Step::Pending && !unproven;
            // Every attempt belongs to one sign-in, which may be a later one than it was asked for
            // with, but only at the same account.
            let account = self.state()?.account;
            let (errors, by) = self.advance(&mut r, account.as_ref()).await;
            let needs_rekey = row_id != r.id()?;
            if r != old || needs_rekey {
                let (saved, merged, legacy_pending) =
                    self.save_revocation(&mut r, by.as_ref(), Some(&row_id), did_home, did_account)?;
                let report_source = merged.as_ref().unwrap_or(&r);
                if r != old && (saved || r != old) {
                    self.p.events.emit(
                        "home.devices_changed",
                        report_source.report_with_legacy(&errors, &legacy_pending),
                    );
                }
            }
        }
        Ok(())
    }
}

/// How far a revocation got with one of those who have to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Step {
    /// Confirmed.
    Revoked,
    /// Not confirmed yet. Tried again by itself.
    Pending,
    /// The Home has no such device.
    NotPaired,
    /// This computer does not decide about the devices of its Home.
    DecidedElsewhere,
    /// No relay was ever told to let it through.
    NotUsed,
    /// The account has no such device.
    NotListed,
    NotSignedIn,
}

/// Provenance scope bound to a device revocation confirmation, IPC call, persisted pending work,
/// retry, and receipt. Keyless revocations MUST be bound to a single side (`Home` or `Account`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RevokeTargetSource {
    Home,
    Account,
    Both,
}

/// One persisted relay-route revocation obligation bound to exact
/// `(relay_url, ticket_id, revoked_generation)`. Only a matching confirmation for the SAME
/// `(relay_url, ticket_id, revoked_generation)` settles this item; older or missing tickets are
/// preserved across retries and restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingRelayTicket {
    relay_url: Option<String>,
    ticket_id: Option<String>,
    revoked_generation: Option<u64>,
    #[serde(default)]
    confirmed_generation: Option<u64>,
}

impl PendingRelayTicket {
    fn is_confirmed(&self) -> bool {
        matches!((self.confirmed_generation, self.revoked_generation), (Some(c), Some(g)) if c >= g)
    }
}

fn extract_relay_obligations(routes: &Routes) -> Vec<PendingRelayTicket> {
    routes
        .relays
        .iter()
        .map(|r| PendingRelayTicket {
            relay_url: r.relay_url.clone(),
            ticket_id: routes.ticket_id.clone(),
            revoked_generation: routes.revoked_generation,
            confirmed_generation: r.confirmed_generation,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Revocation {
    device_id: String,
    home_id: String,
    home: Step,
    relay: Step,
    account: Step,
    id_at_home: String,
    id_at_account: String,
    /// Another account is not asked.
    account_key: String,
    #[serde(default)]
    login_epoch: Option<String>,
    key: Option<String>,
    #[serde(default)]
    target_source: Option<RevokeTargetSource>,
    /// As the Home has them on record. A relay counts as told only if it confirmed it itself,
    /// also if another one or none is used now.
    routes: Routes,
    /// Per-item relay obligations keyed by `(relay_url, ticket_id, revoked_generation)`.
    #[serde(default)]
    pending_relays: Vec<PendingRelayTicket>,
}

impl Revocation {
    /// Whether this row is a legacy keyless row lacking single-side provenance (`None` or `Both`).
    fn is_legacy_unproven_keyless(&self) -> bool {
        self.key.is_none()
            && !matches!(self.target_source, Some(RevokeTargetSource::Home | RevokeTargetSource::Account))
    }

    /// A keyless revocation row is only authorized to execute automatically when explicitly bound
    /// to a single side (`Home` or `Account`). Legacy rows with `target_source: None` OR
    /// `target_source: Some(Both)` that still have a pending `home` or `account` step cannot prove
    /// cross-side identity and are quarantined until explicit single-side re-confirmation.
    fn requires_source_reconfirmation(&self) -> bool {
        self.is_legacy_unproven_keyless() && (self.home == Step::Pending || self.account == Step::Pending)
    }

    /// Bounded wire summary for an open legacy keyless row (used both by paginated
    /// `v2.home.devices.reconfirmation_pending` and by `v2.home.revoke_device.legacy_pending`).
    fn legacy_summary(&self) -> Value {
        const MAX_LEGACY_RELAY_PREVIEW: usize = 16;
        let all_relays = self.effective_relay_obligations();
        let preview: Vec<_> = all_relays.iter().take(MAX_LEGACY_RELAY_PREVIEW).cloned().collect();
        json!({
            "device_id": self.device_id,
            "home": self.home,
            "account": self.account,
            "relay": self.relay,
            "pending": self.pending(),
            "target_source": self.target_source,
            "reconfirmation_required": self.requires_source_reconfirmation(),
            "pending_relays": preview,
            "pending_relays_total": all_relays.len(),
            "pending_relays_truncated": all_relays.len() > MAX_LEGACY_RELAY_PREVIEW,
        })
    }

    /// Whose revocation of what this is. For keyless rows, also includes `target_source` so
    /// Home-keyless and Account-keyless revocations never collide on the same primary key.
    fn id(&self) -> Result<String, M1Error> {
        let what = if self.key.is_none() && self.target_source.is_some() {
            serde_json::to_string(&(
                &self.account_key,
                &self.home_id,
                &self.id_at_home,
                &self.key,
                &self.target_source,
            ))?
        } else {
            serde_json::to_string(&(&self.account_key, &self.home_id, &self.id_at_home, &self.key))?
        };
        Ok(sha256_hex(what.as_bytes()))
    }

    /// Pre-key-scoped primary key digest used before `key` was included in `id()`.
    fn legacy_id(&self) -> Result<String, M1Error> {
        let what = serde_json::to_string(&(&self.account_key, &self.home_id, &self.id_at_home))?;
        Ok(sha256_hex(what.as_bytes()))
    }

    /// All legacy primary keys under which an unproven keyless row for the exact same
    /// `(account_key, home_id, id_at_home, key: None)` could exist (3-tuple, 4-tuple `None`,
    /// or parent 5-tuple `Some(Both)`).
    fn quarantined_legacy_ids(&self) -> Result<Vec<String>, M1Error> {
        let three = self.legacy_id()?;
        let four = sha256_hex(
            serde_json::to_string(&(
                &self.account_key,
                &self.home_id,
                &self.id_at_home,
                &Option::<String>::None,
            ))?
            .as_bytes(),
        );
        let five_both = sha256_hex(
            serde_json::to_string(&(
                &self.account_key,
                &self.home_id,
                &self.id_at_home,
                &Option::<String>::None,
                &Some(RevokeTargetSource::Both),
            ))?
            .as_bytes(),
        );
        Ok(vec![three, four, five_both])
    }

    fn ensure_relay_obligations(&mut self) {
        if self.pending_relays.is_empty() && !self.routes.relays.is_empty() {
            self.pending_relays = extract_relay_obligations(&self.routes);
        }
        compact_relay_obligations(&mut self.pending_relays);
    }

    /// Repairs duplicate pre-revoke `(None, None)` placeholders coexisting with a known `(Some(g), _)`
    /// entry for the exact same `(relay_url, Some(ticket_id))`. Returns `true` if the row changed.
    fn compact_relays(&mut self) -> bool {
        let before_relays = self.pending_relays.clone();
        let before_step = self.relay;
        if !self.pending_relays.is_empty() {
            compact_relay_obligations(&mut self.pending_relays);
            self.relay = self.relay_step();
        }
        self.pending_relays != before_relays || self.relay != before_step
    }

    fn effective_relay_obligations(&self) -> Vec<PendingRelayTicket> {
        if !self.pending_relays.is_empty() {
            self.pending_relays.clone()
        } else {
            extract_relay_obligations(&self.routes)
        }
    }

    fn first_unconfirmed_relay(&self) -> Option<PendingRelayTicket> {
        self.effective_relay_obligations().into_iter().find(|o| !o.is_confirmed())
    }

    /// Reconciles live Home `routes` into `pending_relays`: ONLY confirmations matching the exact
    /// `(relay_url, ticket_id, revoked_generation)` settle an existing item (or promote a
    /// pre-revoke `revoked_generation: None` placeholder on the same concrete `Some(ticket_id)`).
    /// Unconfirmed items for older tickets or distinct known generations are preserved untouched!
    fn reconcile_live_routes(&mut self, live: &Routes) {
        self.ensure_relay_obligations();
        for item in extract_relay_obligations(live) {
            upsert_relay_obligation(&mut self.pending_relays, item);
        }
    }

    fn relay_step(&self) -> Step {
        let obligations = self.effective_relay_obligations();
        if obligations.is_empty() {
            Step::NotUsed
        } else if obligations.iter().any(|o| !o.is_confirmed()) {
            Step::Pending
        } else {
            Step::Revoked
        }
    }

    fn pending(&self) -> Vec<&'static str> {
        let steps = [("home", self.home), ("relay", self.relay), ("account", self.account)];
        steps.into_iter().filter(|(_, s)| *s == Step::Pending).map(|(name, _)| name).collect()
    }

    fn report_with_legacy(&self, errors: &serde_json::Map<String, Value>, legacy_pending: &[Value]) -> Value {
        let pending = self.pending();
        // The Home alone lets devices in, so only its word makes a device revoked.
        let revoked = self.home == Step::Revoked;
        json!({
            "device_id": self.device_id,
            "ed25519_pubkey": self.key,
            "target_source": self.target_source,
            "reconfirmation_required": self.requires_source_reconfirmation(),
            "legacy_pending": legacy_pending,
            "login_epoch": self.login_epoch,
            "revoked": revoked,
            "complete": pending.is_empty(),
            "pending": pending,
            "home": self.home,
            "relay": self.relay,
            "account": self.account,
            "home_revoked": revoked,
            "account_revoked": self.account == Step::Revoked,
            "relay_route_revoked": match self.relay {
                Step::Revoked => Some(true),
                Step::Pending => Some(false),
                _ => None,
            },
            "home_error": errors.get("home_error"),
            "relay_error": errors.get("relay_error"),
            "account_error": errors.get("account_error"),
            // Of the first revocation, however often it is asked for.
            "policy_generation": self.routes.revoked_generation,
            "relay_ticket_id": self.routes.ticket_id,
            "relays": self.routes.relays,
            "pending_relays": self.effective_relay_obligations(),
        })
    }
}

/// Upserts one relay obligation while strictly preserving distinct tickets and distinct known
/// generations (`Some(g1) != Some(g2)`):
/// - Exact `(relay_url, ticket_id, revoked_generation)` match -> merge `confirmed_generation = max`.
/// - Same concrete `Some(ticket_id)` + same `relay_url` where one side is a pre-revoke placeholder
///   (`revoked_generation: None`) and the other has a known `Some(g)` -> promote the placeholder
///   in-place to `Some(g)` and merge `confirmed_generation = max`!
fn upsert_relay_obligation(items: &mut Vec<PendingRelayTicket>, incoming: PendingRelayTicket) {
    if let Some(eo) = items.iter_mut().find(|o| {
        o.relay_url == incoming.relay_url
            && o.ticket_id == incoming.ticket_id
            && o.revoked_generation == incoming.revoked_generation
    }) {
        if incoming.confirmed_generation > eo.confirmed_generation {
            eo.confirmed_generation = incoming.confirmed_generation;
        }
        return;
    }
    if incoming.ticket_id.is_some() {
        if incoming.revoked_generation.is_some() {
            if let Some(placeholder) = items.iter_mut().find(|o| {
                o.relay_url == incoming.relay_url
                    && o.ticket_id == incoming.ticket_id
                    && o.revoked_generation.is_none()
            }) {
                placeholder.revoked_generation = incoming.revoked_generation;
                placeholder.confirmed_generation = incoming.confirmed_generation;
                return;
            }
        } else if items.iter().any(|o| {
            o.relay_url == incoming.relay_url
                && o.ticket_id == incoming.ticket_id
                && o.revoked_generation.is_some()
        }) {
            // A pre-revoke placeholder (`revoked_generation: None`) carries no confirmation for an
            // already-known concrete generation on the same `(relay_url, Some(ticket_id))`.
            return;
        }
    }
    items.push(incoming);
}

fn compact_relay_obligations(items: &mut Vec<PendingRelayTicket>) {
    let old = std::mem::take(items);
    for item in old {
        upsert_relay_obligation(items, item);
    }
}

fn merge_step(existing: Step, legacy: Step) -> Step {
    if existing == Step::Revoked || legacy == Step::Revoked {
        Step::Revoked
    } else if existing == Step::Pending || legacy == Step::Pending {
        Step::Pending
    } else {
        existing
    }
}

fn merge_revocation_progress(existing: &mut Revocation, legacy: &Revocation) {
    existing.home = merge_step(existing.home, legacy.home);
    existing.account = merge_step(existing.account, legacy.account);
    if existing.key.is_some() && existing.target_source != legacy.target_source {
        // Keyed obligations spanning different scopes widen to `Both` so retry advances all pending sides!
        existing.target_source = Some(RevokeTargetSource::Both);
    }
    existing.ensure_relay_obligations();
    for lo in legacy.effective_relay_obligations() {
        upsert_relay_obligation(&mut existing.pending_relays, lo);
    }
    if existing.routes.relays.is_empty() && !legacy.routes.relays.is_empty() {
        existing.routes = legacy.routes.clone();
    }
    existing.relay = existing.relay_step();
}

/// Applies the scoped result of a single execution (`delta`) onto an existing persisted row
/// (`stored`), updating ONLY the sides that `delta` actually executed (`did_home`, `did_account`)
/// and monotonically merging relay obligations without ever dropping unrelated pending items.
fn apply_scoped_revocation_update(
    stored: &mut Revocation,
    delta: &Revocation,
    did_home: bool,
    did_account: bool,
) {
    if did_home {
        if delta.home == Step::Revoked {
            stored.home = Step::Revoked;
        } else if stored.home != Step::Revoked {
            stored.home = delta.home;
        }
    } else if delta.home == Step::Revoked {
        stored.home = Step::Revoked;
    }
    if did_account {
        if delta.account == Step::Revoked {
            stored.account = Step::Revoked;
        } else if stored.account != Step::Revoked {
            stored.account = delta.account;
        }
    } else if delta.account == Step::Revoked {
        stored.account = Step::Revoked;
    }
    if stored.key.is_some()
        && ((stored.home == Step::Pending && stored.target_source == Some(RevokeTargetSource::Account))
            || (stored.account == Step::Pending && stored.target_source == Some(RevokeTargetSource::Home))
            || (stored.target_source != delta.target_source
                && (stored.home == Step::Pending || stored.account == Step::Pending)))
    {
        stored.target_source = Some(RevokeTargetSource::Both);
    }
    stored.ensure_relay_obligations();
    for lo in delta.effective_relay_obligations() {
        upsert_relay_obligation(&mut stored.pending_relays, lo);
    }
    if !delta.routes.relays.is_empty() {
        stored.routes = delta.routes.clone();
    }
    stored.relay = stored.relay_step();
}

/// One entry per device: this one, those of the Home, and what the account adds to them.
/// For non-self devices (Home vs Account), entries sharing a `device_id` are ONLY merged when
/// both hold the exact same key or both are keyless; mixed keyless+keyed OR differing keys are
/// kept separate without overwriting display names or keys and flagged with `"key_conflict"`.
fn merge_devices(
    own: DeviceEntry,
    paired: Vec<DeviceEntry>,
    listed: Vec<DeviceEntry>,
) -> Vec<(DeviceEntry, Vec<&'static str>)> {
    let mut out = vec![(own, vec!["this_device"])];
    out.extend(paired.into_iter().map(|d| (d, vec!["home"])));
    for l in listed {
        let same_key = |d: &DeviceEntry| d.ed25519_pubkey.is_some() && d.ed25519_pubkey == l.ed25519_pubkey;
        if let Some((d, from)) = out.iter_mut().find(|(d, _)| same_key(d)) {
            let first = from[0];
            if !from.contains(&"account") {
                from.push("account");
            }
            if first == "home" {
                (d.display_name, d.platform) = (l.display_name, l.platform);
                if !l.role.is_home() {
                    d.role = l.role;
                }
                d.lan_addrs = l.lan_addrs;
                d.last_seen_ms = d.last_seen_ms.max(l.last_seen_ms);
            }
            continue;
        }
        if let Some((d, from)) = out.iter_mut().find(|(d, _)| d.device_id == l.device_id) {
            let first = from[0];
            let conflict = if first == "this_device" {
                keys_conflict(d.ed25519_pubkey.as_deref(), l.ed25519_pubkey.as_deref())
            } else {
                device_identities_conflict(d.ed25519_pubkey.as_deref(), l.ed25519_pubkey.as_deref())
            };
            if conflict {
                if !from.contains(&"key_conflict") {
                    from.push("key_conflict");
                }
                out.push((l, vec!["account", "key_conflict"]));
                continue;
            }
            if !from.contains(&"account") {
                from.push("account");
            }
            if first == "home" {
                (d.display_name, d.platform) = (l.display_name, l.platform);
                if !l.role.is_home() {
                    d.role = l.role;
                }
                d.lan_addrs = l.lan_addrs;
                d.last_seen_ms = d.last_seen_ms.max(l.last_seen_ms);
            }
            continue;
        }
        out.push((l, vec!["account"]));
    }
    out
}

struct Callback {
    state: String,
    code: Option<String>,
}

/// Reads the address the browser was sent back to. Nothing of it appears in an error.
fn parse_callback(url: &str) -> Result<Callback, M1Error> {
    let bad = || invalid("ERR_AUTH_RESPONSE_INVALID: not an answer of the sign-in page");
    let query = url
        .strip_prefix(REDIRECT_URI)
        .and_then(|rest| rest.strip_prefix('?'))
        .filter(|q| q.len() <= 4096 && !q.contains('#'))
        .ok_or_else(bad)?;
    let (mut state, mut code, mut error) = (None, None, None);
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or_else(bad)?;
        let slot = match key {
            "state" => &mut state,
            "code" => &mut code,
            "error" => &mut error,
            _ => continue,
        };
        let value = percent_decode(value).ok_or_else(bad)?;
        // Said twice, it is unclear which one counts.
        if value.is_empty() || slot.replace(value).is_some() {
            return Err(bad());
        }
    }
    match (state, code, error) {
        (Some(state), Some(code), None) => Ok(Callback { state, code: Some(code) }),
        (Some(state), None, Some(_)) => Ok(Callback { state, code: None }),
        _ => Err(bad()),
    }
}

/// Visible ASCII only, which is all a code or a state may consist of.
fn percent_decode(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        let b = if b == b'%' {
            let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            digit(bytes.next()?)? * 16 + digit(bytes.next()?)?
        } else {
            b
        };
        out.push(b.is_ascii_graphic().then_some(b as char)?);
    }
    Some(out)
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(wovra_protocol::sha256(verifier.as_bytes()))
}

fn random(n: usize) -> Result<Vec<u8>, M1Error> {
    random_bytes(n).map_err(|e| M1Error::new(ErrorCode::Internal, format!("random numbers: {e}")))
}

pub(crate) fn random_hex(n: usize) -> Result<String, M1Error> {
    Ok(wovra_protocol::hex(&random(n)?))
}

fn random_b64(n: usize) -> Result<String, M1Error> {
    Ok(URL_SAFE_NO_PAD.encode(random(n)?))
}

/// Where the secrets of a binding are found again, whatever else is stored for this user.
pub(crate) fn secret_key(private_dir: &Path) -> String {
    let dir = fs::canonicalize(private_dir).unwrap_or_else(|_| private_dir.to_owned());
    sha256_hex(dir.to_string_lossy().as_bytes())[..40].to_owned()
}

pub(crate) fn clean_name(name: &str) -> String {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    wovra_m1::util::clip(name.trim(), 120).to_owned()
}

fn computer_name() -> String {
    let named = if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        crate::cli::run(Path::new("hostname"), &[], Duration::from_secs(2)).ok().map(|o| o.stdout)
    };
    let name = clean_name(&named.unwrap_or_default());
    let name = name.trim_end_matches(".local");
    if name.is_empty() { "This computer".into() } else { name.to_owned() }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct ImportSource {
    source_app: &'static str,
    path: String,
    /// What lies directly in there, counted up to a limit. Nothing is opened.
    entries: usize,
}

/// Which programs left conversations here. Only looks at names.
fn import_sources(home: Option<&Path>) -> Vec<ImportSource> {
    const MAX: usize = 1000;
    let Some(home) = home else { return vec![] };
    let apps = if cfg!(windows) { "AppData/Roaming" } else { "Library/Application Support" };
    let mut found = vec![
        ("claude_code", home.join(".claude/projects")),
        ("codex", home.join(".codex/sessions")),
        ("lody", home.join(".lody")),
    ];
    let mut others: Vec<PathBuf> =
        fs::read_dir(home.join(apps)).into_iter().flatten().flatten().map(|e| e.path()).collect();
    others.sort();
    for path in others {
        match path.file_name().and_then(|n| n.to_str()) {
            Some("Lody") => found.push(("lody", path)),
            Some(n) if n.starts_with("Cindy") => found.push(("cindy", path)),
            _ => {}
        }
    }
    found
        .into_iter()
        .filter_map(|(source_app, path)| {
            let entries = fs::read_dir(&path).ok()?.take(MAX).count();
            Some(ImportSource { source_app, path: path.display().to_string(), entries })
        })
        .collect()
}

/// The most specific code of an error, e.g. `ERR_ACCOUNT_SESSION_EXPIRED`.
pub(crate) fn code_of(e: &M1Error) -> String {
    let own = e.message().split(':').next().filter(|c| c.starts_with("ERR_") && !c.contains(' '));
    own.unwrap_or(e.code().as_str()).to_owned()
}

fn invalid(why: &str) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, why)
}

pub(crate) fn step_error(why: &str) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_ONBOARDING_STEP: {why}"))
}

fn expired() -> M1Error {
    M1Error::new(ErrorCode::PolicyDenied, "ERR_ACCOUNT_SESSION_EXPIRED: sign in again")
}

fn account_changed() -> M1Error {
    M1Error::new(
        ErrorCode::PolicyDenied,
        "ERR_ACCOUNT_CHANGED: somebody signed in or out meanwhile; try again",
    )
}

fn attempt_ended() -> M1Error {
    M1Error::new(ErrorCode::NotFound, "ERR_AUTH_ATTEMPT_ENDED: no such sign-in is running; start again")
}

/// Parameters may contain a code, so a parse error names the place and not the text.
pub(crate) fn parse_args<T: DeserializeOwned>(params: &str) -> Result<T, M1Error> {
    let text = if params.trim().is_empty() { "{}" } else { params };
    serde_json::from_str(text).map_err(|e| {
        let why = match e.classify() {
            serde_json::error::Category::Data => "a field is missing, unknown or of the wrong type",
            _ => "not valid JSON",
        };
        M1Error::new(ErrorCode::InvalidArgument, format!("parameters: {why} (column {})", e.column()))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    /// Also asks the installed agent programs and looks for conversations to import.
    #[serde(default = "yes")]
    include_probes: bool,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum AskedService {
    Http {
        url: String,
        #[serde(default)]
        allow_insecure_loopback: bool,
    },
    LocalDirectory {},
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignInArgs {
    method: Method,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    service: Option<AskedService>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteArgs {
    /// Not needed with `callback_url`, whose `state` names the sign-in.
    #[serde(default)]
    attempt_id: Option<String>,
    #[serde(default)]
    callback_url: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SkipArgs {
    /// Goes on with choosing a Home instead of opening the workbench.
    #[serde(default)]
    continue_setup: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicesArgs {
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    reconfirmation_offset: usize,
}

fn given_opt<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceArgs {
    device_id: String,
    /// Expected opaque non-secret login generation from the directory the user confirmed against.
    #[serde(default, deserialize_with = "given_opt")]
    expected_login_epoch: Option<Option<String>>,
    /// Expected Ed25519 public key of the confirmed device:
    /// - omitted (`None`): legacy caller without explicit key expectation
    /// - `Some(None)`: caller explicitly confirmed a keyless (`ed25519_pubkey: null`) row
    /// - `Some(Some(k))`: caller explicitly confirmed a row holding public key `k`
    #[serde(default, deserialize_with = "given_opt")]
    expected_device_key: Option<Option<String>>,
    /// Provenance scope bound to the user's confirmation (`home`, `account`, or `both`).
    #[serde(default)]
    target_source: Option<RevokeTargetSource>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use wovra_net::DeviceRole;

    #[test]
    fn callbacks_are_read_strictly() {
        let c = parse_callback("wovra://auth/callback?code=a%2Fb&state=s1&iss=x").unwrap();
        assert_eq!((c.code.as_deref(), c.state.as_str()), (Some("a/b"), "s1"));
        assert!(parse_callback("wovra://auth/callback?error=access_denied&state=s").unwrap().code.is_none());
        for bad in [
            "https://auth/callback?code=c&state=s",
            "wovra://auth/callback/x?code=c&state=s",
            "wovra://auth/callbackx?code=c&state=s",
            "wovra://auth/callback?code=c",
            "wovra://auth/callback?code=c&state=s&state=t",
            "wovra://auth/callback?code=c&state=s&error=e",
            "wovra://auth/callback?code=c&state=s#x",
            "wovra://auth/callback?code=c%0a&state=s",
            "wovra://auth/callback?code=c%+1&state=s",
            "wovra://auth/callback?code=&state=s",
        ] {
            let e = parse_callback(bad).err().expect(bad);
            assert_eq!(code_of(&e), "ERR_AUTH_RESPONSE_INVALID");
        }
        // RFC 7636, appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[tokio::test]
    async fn a_choice_belongs_to_the_run_of_the_first_steps_it_was_made_in() {
        let tmp = tempfile::tempdir().unwrap();
        let path = |name: &str| tmp.path().join(name);
        let mut config = crate::DaemonConfig::new(path("a.db"), "w1", path("a.sock"));
        config.state_dir = Some(path("state"));
        config.onboarding = Some(OnboardingHost {
            account_service: None,
            secrets: Arc::new(OsSecretStore::default()),
            user_home: None,
            cloud: Arc::new(UnconfiguredCloudHome),
        });
        let daemon = crate::DaemonState::open(config).unwrap();
        let me = daemon.v2.onboarding();
        let skip = || SkipArgs { continue_setup: true };
        let choice = || -> HomeModeRequest {
            let remote = json!({
                "device_id": "home", "lan_addr": "10.0.0.1:1", "home_cert_fp": "ab".repeat(32),
            });
            let choice = json!({ "home_mode": "remote_self_hosted_home", "remote": remote });
            serde_json::from_value(choice).unwrap()
        };
        me.skip_local(skip()).await.unwrap();
        let before = me.state().unwrap().setup;
        me.reset().await.unwrap();
        me.skip_local(skip()).await.unwrap();
        // The request was on its way all the time, and choosing a Home is allowed again.
        let e = me.p.home.set_mode(choice(), before).await.unwrap_err();
        assert_eq!(code_of(&e), "ERR_ONBOARDING_STEP");
        let now = me.state().unwrap();
        assert_eq!((now.home_mode, &now.remote), (None, &None));
        me.p.home.set_mode(choice(), now.setup).await.unwrap();
        assert_eq!(me.state().unwrap().home_mode, Some(HomeMode::RemoteSelfHosted));
    }

    #[test]
    fn errors_about_parameters_do_not_repeat_them() {
        let e = parse_args::<CompleteArgs>(r#"{"code":"s3cret","s3cret-field":1}"#).err().unwrap();
        assert!(!e.message().contains("s3cret"), "{}", e.message());
    }

    #[test]
    fn a_device_known_twice_is_listed_once() {
        let d = |id: &str, role, key: Option<&str>| DeviceEntry {
            device_id: id.into(),
            display_name: id.into(),
            platform: DevicePlatform::Unknown,
            role,
            online: false,
            last_seen_ms: None,
            lan_addrs: vec![],
            relay_ticket_id: None,
            ed25519_pubkey: key.map(str::to_owned),
            revoked: false,
        };
        let own = d("desk", DeviceRole::EmbeddedHome, Some("k0"));
        let mut phone = d("dev-1", DeviceRole::PairedRemote, Some("k1"));
        phone.revoked = true;
        let mut listed = d("phone-own-id", DeviceRole::IosCompanion, Some("k1"));
        listed.online = true;
        let all = merge_devices(
            own.clone(),
            vec![phone],
            vec![
                listed,
                d("desk", DeviceRole::EmbeddedHome, None),
                d("other", DeviceRole::StandaloneHome, None),
            ],
        );
        let ids: Vec<_> = all.iter().map(|(d, from)| (d.device_id.as_str(), from.as_slice())).collect();
        assert_eq!(
            ids,
            [
                ("desk", &["this_device", "account"][..]),
                ("dev-1", &["home", "account"]),
                ("other", &["account"])
            ]
        );
        let phone = &all[1].0;
        assert!(phone.revoked && !phone.online, "the account cannot undo what the Home decided");
        assert_eq!((phone.role, phone.display_name.as_str()), (DeviceRole::IosCompanion, "phone-own-id"));
    }

    #[test]
    fn sources_are_found_by_name_only() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(import_sources(Some(tmp.path())).is_empty() && import_sources(None).is_empty());
        fs::create_dir_all(tmp.path().join(".claude/projects/p1")).unwrap();
        fs::create_dir_all(tmp.path().join(".claude/projects/p2")).unwrap();
        fs::write(tmp.path().join(".codex"), "a file").unwrap();
        let found = import_sources(Some(tmp.path()));
        assert_eq!(found.iter().map(|s| (s.source_app, s.entries)).collect::<Vec<_>>(), [("claude_code", 2)]);
    }

    #[test]
    fn mixed_keyless_and_keyed_devices_never_merge_in_either_direction() {
        let d = |id: &str, name: &str, role, key: Option<&str>| DeviceEntry {
            device_id: id.into(),
            display_name: name.into(),
            platform: DevicePlatform::Ios,
            role,
            online: true,
            last_seen_ms: None,
            lan_addrs: vec![],
            relay_ticket_id: None,
            ed25519_pubkey: key.map(str::to_owned),
            revoked: false,
        };
        let own = d("desk", "Desk", DeviceRole::EmbeddedHome, Some("k0"));

        // Direction 1: Home phone/null + Account phone/K2 MUST remain 2 separate rows!
        let dir1 = merge_devices(
            own.clone(),
            vec![d("phone", "Home Legacy Phone", DeviceRole::PairedRemote, None)],
            vec![d("phone", "Account Phone K2", DeviceRole::IosCompanion, Some("k2"))],
        );
        let p1: Vec<_> = dir1.iter().filter(|(x, _)| x.device_id == "phone").collect();
        assert_eq!(p1.len(), 2);
        assert_eq!(p1[0].0.display_name, "Home Legacy Phone");
        assert_eq!(p1[0].0.ed25519_pubkey, None);
        assert_eq!(p1[0].1, vec!["home", "key_conflict"]);
        assert_eq!(p1[1].0.display_name, "Account Phone K2");
        assert_eq!(p1[1].0.ed25519_pubkey.as_deref(), Some("k2"));
        assert_eq!(p1[1].1, vec!["account", "key_conflict"]);

        // Direction 2: Home phone/K1 + Account phone/null MUST remain 2 separate rows!
        let dir2 = merge_devices(
            own.clone(),
            vec![d("phone", "Home Phone K1", DeviceRole::PairedRemote, Some("k1"))],
            vec![d("phone", "Account Keyless Phone", DeviceRole::IosCompanion, None)],
        );
        let p2: Vec<_> = dir2.iter().filter(|(x, _)| x.device_id == "phone").collect();
        assert_eq!(p2.len(), 2);
        assert_eq!(p2[0].0.display_name, "Home Phone K1");
        assert_eq!(p2[0].0.ed25519_pubkey.as_deref(), Some("k1"));
        assert_eq!(p2[0].1, vec!["home", "key_conflict"]);
        assert_eq!(p2[1].0.display_name, "Account Keyless Phone");
        assert_eq!(p2[1].0.ed25519_pubkey, None);
        assert_eq!(p2[1].1, vec!["account", "key_conflict"]);

        // Direction 3: Dual keyless (Home phone/null + Account phone/null) MUST NOT merge!
        let dir3 = merge_devices(
            own,
            vec![d("phone", "Home Legacy Keyless", DeviceRole::PairedRemote, None)],
            vec![d("phone", "Account Keyless Alias", DeviceRole::IosCompanion, None)],
        );
        let p3: Vec<_> = dir3.iter().filter(|(x, _)| x.device_id == "phone").collect();
        assert_eq!(p3.len(), 2, "dual-null devices must NOT merge on null==null");
        assert_eq!(p3[0].0.display_name, "Home Legacy Keyless");
        assert_eq!(p3[0].0.ed25519_pubkey, None);
        assert_eq!(p3[0].1, vec!["home", "key_conflict"]);
        assert_eq!(p3[1].0.display_name, "Account Keyless Alias");
        assert_eq!(p3[1].0.ed25519_pubkey, None);
        assert_eq!(p3[1].1, vec!["account", "key_conflict"]);
    }

    #[test]
    fn merge_revocation_progress_preserves_pending_and_binds_relay_acks_to_ticket_and_generation() {
        let mk = |account: Step, ticket: &str, generation: u64, confirmed: Option<u64>| Revocation {
            device_id: "phone".into(),
            home_id: "h1".into(),
            home: Step::Revoked,
            relay: if confirmed >= Some(generation) { Step::Revoked } else { Step::Pending },
            account,
            id_at_home: "phone".into(),
            id_at_account: "phone".into(),
            account_key: "acc".into(),
            login_epoch: Some("ep1".into()),
            key: Some("k1".into()),
            target_source: None,
            routes: Routes {
                ticket_id: Some(ticket.into()),
                revoked_generation: Some(generation),
                relays: vec![wovra_store::TicketRelay {
                    relay_url: Some("wss://relay.example".into()),
                    confirmed_generation: confirmed,
                }],
            },
            pending_relays: vec![],
        };

        // 1. Legacy NotListed MUST NOT swallow canonical Pending!
        let mut canonical = mk(Step::Pending, "t1", 5, Some(5));
        let legacy = mk(Step::NotListed, "t1", 5, None);
        merge_revocation_progress(&mut canonical, &legacy);
        assert_eq!(canonical.account, Step::Pending, "NotListed must not swallow Pending");
        assert_eq!(canonical.relay, Step::Revoked, "same ticket+gen preserves confirmed relay");

        // 2. Mismatched (ticket_id, revoked_generation) MUST NOT cross-apply relay ACK!
        let mut canonical_new_ticket = mk(Step::Revoked, "t-new", 7, Some(7));
        let legacy_old_ticket = mk(Step::Revoked, "t-old", 3, None);
        merge_revocation_progress(&mut canonical_new_ticket, &legacy_old_ticket);
        assert_eq!(
            canonical_new_ticket.relay,
            Step::Pending,
            "mismatched ticket/gen must keep relay pending for re-verification"
        );

        // 3. Same concrete ticket_id: pre-revoke `(None, None)` placeholder compacts cleanly into
        //    known `(Some(2), Some(2))` without leaving a permanent duplicate, while distinct
        //    known generations `(Some(3), None)` vs `(Some(7), Some(7))` stay separate & pending!
        let mut dup = mk(Step::Revoked, "t-dup", 2, Some(2));
        dup.pending_relays = vec![
            PendingRelayTicket {
                relay_url: Some("wss://relay.example".into()),
                ticket_id: Some("t-dup".into()),
                revoked_generation: Some(2),
                confirmed_generation: Some(2),
            },
            PendingRelayTicket {
                relay_url: Some("wss://relay.example".into()),
                ticket_id: Some("t-dup".into()),
                revoked_generation: None,
                confirmed_generation: None,
            },
        ];
        assert!(dup.compact_relays(), "duplicate None placeholder must be compacted");
        assert_eq!(dup.pending_relays.len(), 1);
        assert_eq!(dup.relay, Step::Revoked);

        let mut distinct_gens = mk(Step::Revoked, "t-gen", 7, Some(7));
        distinct_gens.relay = Step::Pending;
        distinct_gens.pending_relays = vec![
            PendingRelayTicket {
                relay_url: Some("wss://relay.example".into()),
                ticket_id: Some("t-gen".into()),
                revoked_generation: Some(3),
                confirmed_generation: None,
            },
            PendingRelayTicket {
                relay_url: Some("wss://relay.example".into()),
                ticket_id: Some("t-gen".into()),
                revoked_generation: Some(7),
                confirmed_generation: Some(7),
            },
        ];
        assert!(!distinct_gens.compact_relays(), "distinct known generations must not collapse");
        assert_eq!(distinct_gens.pending_relays.len(), 2);
        assert_eq!(distinct_gens.relay, Step::Pending);
    }
}
