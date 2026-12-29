//! First steps on this computer (`v2.onboarding.*`): who is using it, where the Home is, and
//! what is already here. Also hands `v2.home.*` to [`HomeRelayManager`].
//!
//! - Working offline needs no account and no network. An account can be added at any time.
//! - An account service only knows who somebody is, which devices they have and where those
//!   listen. It gets no private key, no task and no conversation.
//! - Session tokens go to the secure storage of the operating system and nowhere else. If there
//!   is none, signing in fails. No event, answer or log contains a token, a code or a verifier.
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
        CloudHomeConnector, HomeMode, HomeModeRequest, HomeRelayManager, RelaySettings, RemoteHomeTarget,
        UnconfiguredCloudHome,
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
    /// The service no longer accepts the session. The user has to sign in again.
    #[serde(default)]
    pub session_expired: bool,
}

/// Everything decided so far. No secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OnboardingState {
    pub completed: bool,
    pub current_step: u8,
    pub auth_mode: AuthMode,
    pub account: Option<AccountRecord>,
    pub home_mode: Option<HomeMode>,
    pub relay: Option<RelaySettings>,
    pub remote: Option<RemoteHomeTarget>,
    /// Whether the Home listens for other computers of the local network.
    pub lan_access: bool,
    /// The Home was started to be reached through a relay and comes back with the daemon.
    pub home_autostart: bool,
    pub device_id: String,
    pub device_name: String,
}

impl Default for OnboardingState {
    fn default() -> Self {
        Self {
            completed: false,
            current_step: 1,
            auth_mode: AuthMode::Uninitialized,
            account: None,
            home_mode: None,
            relay: None,
            remote: None,
            lan_access: false,
            home_autostart: false,
            device_id: String::new(),
            device_name: String::new(),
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
    store.write(|tx| {
        let mut state = read_state(tx)?.unwrap_or_default();
        let out = f(&mut state)?;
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
    /// `private_dir` belongs to one binding alone.
    pub(crate) fn of_user(private_dir: &Path) -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let account_service = var("WOVRA_ACCOUNT_API_URL")
            .map(|url| AccountServiceConfig::Http { url, allow_insecure_loopback: false })
            .or_else(|| {
                var("WOVRA_ACCOUNT_DIRECTORY")
                    .map(|path| AccountServiceConfig::LocalDirectory { path: path.into() })
            });
        Self {
            account_service,
            secrets: Arc::new(OsSecretStore::new(private_dir)),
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
    renewing: tokio::sync::Mutex<()>,
    running: AtomicBool,
}

impl OnboardingManager {
    pub(crate) fn new(p: Parts) -> Self {
        Self {
            p,
            attempt: Mutex::default(),
            epoch: AtomicU64::new(1),
            account_change: tokio::sync::Mutex::default(),
            renewing: tokio::sync::Mutex::default(),
            running: AtomicBool::new(false),
        }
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
                    let _ = me.announce_device().await;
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
                let state = self.state()?;
                if state.auth_mode == AuthMode::Uninitialized {
                    return Err(step_error("sign in or continue offline first"));
                }
                self.p.home.set_mode(a).await?;
                self.changed()?;
                self.status(false).await
            }
            "v2.onboarding.complete" => {
                let _: Nothing = parse_args(params)?;
                let state = self.state()?;
                if state.auth_mode == AuthMode::Uninitialized || state.home_mode.is_none() {
                    return Err(step_error("sign in or continue offline, and choose a Home first"));
                }
                // Finishing here would open a workbench whose Home is not the one chosen.
                self.p.home.check_active(&state)?;
                update_state(&self.p.store, |s| {
                    if s.auth_mode == AuthMode::Uninitialized || s.home_mode != state.home_mode {
                        return Err(step_error("the choice was changed meanwhile"));
                    }
                    (s.completed, s.current_step) = (true, 3);
                    Ok(())
                })?;
                self.changed()?;
                self.status(false).await
            }
            "v2.onboarding.reset" => {
                let _: Nothing = parse_args(params)?;
                self.reset().await
            }
            "v2.home.devices" => {
                let _: Nothing = parse_args(params)?;
                self.devices().await
            }
            "v2.home.revoke_device" => {
                let a: DeviceArgs = parse_args(params)?;
                self.revoke_device(&a.device_id).await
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

    fn changed(&self) -> Result<(), M1Error> {
        let s = self.state()?;
        self.p.events.emit(
            "onboarding.changed",
            json!({
                "completed": s.completed,
                "current_step": s.current_step,
                "auth_mode": s.auth_mode,
                "home_mode": s.home_mode,
            }),
        );
        Ok(())
    }

    // -------------------------------------------------------------------------------- Status

    async fn status(&self, include_probes: bool) -> Result<Value, M1Error> {
        let s = self.state()?;
        let sign_in = self
            .attempt()
            .as_ref()
            .filter(|a| Instant::now() < a.deadline)
            .map(|a| json!({ "attempt_id": a.id, "method": a.method, "expires_at_ms": a.expires_at_ms }));
        let service = self.service_for(&s, None).ok();
        let mut out = json!({
            "completed": s.completed,
            "current_step": s.current_step,
            "auth_mode": s.auth_mode,
            "mode": match s.auth_mode {
                AuthMode::Uninitialized => Value::Null,
                AuthMode::SignedIn => "account".into(),
                AuthMode::OfflineLocal => "local_only".into(),
            },
            "account": s.account.as_ref().map(|a| json!({
                "account_id": a.account_id,
                "email": a.email,
                "display_name": a.display_name,
                "service": a.service,
                "signed_in_at_ms": a.signed_in_at_ms,
                "session": if a.session_expired { "expired" } else { "active" },
            })),
            "account_service": {
                "configured": service.is_some(),
                "service": service,
                "methods": service.as_ref().map(AccountServiceConfig::methods).unwrap_or_default(),
            },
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
            let old = self.stored_session().await.ok().flatten();
            let old = self.state()?.account.map(|a| a.service).zip(old);
            if self.epoch.load(Ordering::SeqCst) != attempt.epoch {
                let service = attempt.service.clone();
                tokio::spawn(async move { service.sign_out(&session.access_token).await });
                return Err(attempt_ended());
            }
            self.put_session(&StoredSession::from(&session)).await?;
            let saved = update_state(&self.p.store, |s| {
                s.auth_mode = AuthMode::SignedIn;
                s.account = Some(AccountRecord {
                    service: attempt.service.clone(),
                    account_id: session.account_id.clone(),
                    email: session.email.clone(),
                    display_name: session.display_name.clone(),
                    signed_in_at_ms: now_wall_ms(),
                    session_expired: false,
                });
                s.current_step = s.current_step.max(2);
                Ok(())
            });
            if let Err(e) = saved {
                let _ = self.delete_session().await;
                return Err(e);
            }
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
        let role = self.p.home.local_mode();
        update_state(&self.p.store, |s| {
            if s.auth_mode == AuthMode::SignedIn {
                return Err(M1Error::new(
                    ErrorCode::InvalidArgument,
                    "ERR_ALREADY_SIGNED_IN: sign out with v2.onboarding.reset first",
                ));
            }
            s.auth_mode = AuthMode::OfflineLocal;
            if a.continue_setup {
                s.current_step = s.current_step.max(2);
            } else {
                // Straight to the workbench. A Home elsewhere cannot be guessed, though.
                s.home_mode = s.home_mode.or(role);
                (s.completed, s.current_step) = (true, 3);
            }
            Ok(())
        })?;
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
    async fn reset(&self) -> Result<Value, M1Error> {
        self.end_attempt();
        {
            let _one = self.account_change.lock().await;
            let old = self.state()?.account.map(|a| a.service);
            let session = if old.is_some() { self.stored_session().await.ok().flatten() } else { None };
            // First the token. If that cannot be removed, nothing claims that it was.
            if old.is_some() {
                self.delete_session().await?;
            }
            update_state(&self.p.store, |s| {
                (s.completed, s.current_step) = (false, 1);
                (s.auth_mode, s.account, s.home_mode) = (AuthMode::Uninitialized, None, None);
                Ok(())
            })?;
            if let Some((service, session)) = old.zip(session) {
                tokio::spawn(async move { service.sign_out(&session.access_token).await });
            }
        }
        self.p.home.apply_link();
        self.changed()?;
        self.status(false).await
    }

    async fn secrets<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn SecretStore, &str) -> Result<T, M1Error> + Send + 'static,
    ) -> Result<T, M1Error> {
        let (store, key) = (Arc::clone(&self.p.host.secrets), self.p.secret_key.clone());
        tokio::task::spawn_blocking(move || f(&*store, &key))
            .await
            .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?
    }

    async fn stored_session(&self) -> Result<Option<StoredSession>, M1Error> {
        let raw = self.secrets(|s, key| s.get(key)).await?;
        // The parser would quote what it cannot read.
        raw.map(|r| serde_json::from_str(&r))
            .transpose()
            .map_err(|_| M1Error::new(ErrorCode::Storage, "ERR_ACCOUNT_SESSION_UNREADABLE: sign in again"))
    }

    async fn put_session(&self, session: &StoredSession) -> Result<(), M1Error> {
        let text = serde_json::to_string(session)?;
        self.secrets(move |s, key| s.put(key, &text)).await
    }

    async fn delete_session(&self) -> Result<(), M1Error> {
        self.secrets(|s, key| s.delete(key)).await
    }

    fn session_expired(&self, epoch: u64) -> M1Error {
        let marked = update_state(&self.p.store, |s| {
            let same = self.epoch.load(Ordering::SeqCst) == epoch;
            Ok(match s.account.as_mut().filter(|a| same && !a.session_expired) {
                Some(a) => {
                    a.session_expired = true;
                    true
                }
                None => false,
            })
        });
        if marked.unwrap_or(false) {
            let _ = self.changed();
        }
        M1Error::new(ErrorCode::PolicyDenied, "ERR_ACCOUNT_SESSION_EXPIRED: sign in again")
    }

    /// Runs `f` with a valid session, renewed if it is about to end. `None` if nobody is signed in.
    async fn with_account<T, F>(
        &self,
        f: impl FnOnce(AccountServiceConfig, String) -> F,
    ) -> Result<Option<T>, M1Error>
    where
        F: Future<Output = Result<T, ServiceError>>,
    {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let Some(account) = self.state()?.account else { return Ok(None) };
        if account.session_expired {
            return Err(M1Error::new(ErrorCode::PolicyDenied, "ERR_ACCOUNT_SESSION_EXPIRED: sign in again"));
        }
        let token = {
            let _one = self.renewing.lock().await;
            let Some(stored) = self.stored_session().await? else { return Err(self.session_expired(epoch)) };
            match (stored.expires_at_ms, stored.refresh_token) {
                (Some(end), refresh) if end <= now_wall_ms() + RENEW_BEFORE_MS => {
                    let Some(refresh) = refresh else { return Err(self.session_expired(epoch)) };
                    let mut new = match account.service.refresh(&refresh).await {
                        Ok(s) if s.account_id == account.account_id => s,
                        Ok(_) | Err(ServiceError::Rejected | ServiceError::Unauthorized) => {
                            return Err(self.session_expired(epoch));
                        }
                        Err(e) => return Err(e.into()),
                    };
                    new.refresh_token = new.refresh_token.or(Some(refresh));
                    let _change = self.account_change.lock().await;
                    if self.epoch.load(Ordering::SeqCst) != epoch {
                        return Ok(None);
                    }
                    self.put_session(&StoredSession::from(&new)).await?;
                    new.access_token
                }
                _ => stored.access_token,
            }
        };
        match f(account.service, token).await {
            Ok(v) => Ok(Some(v)),
            Err(ServiceError::Unauthorized) => Err(self.session_expired(epoch)),
            Err(e) => Err(e.into()),
        }
    }

    // ------------------------------------------------------------------------------- Devices

    /// Tells the account service that this device is here and where it listens.
    async fn announce_device(&self) -> Result<(), M1Error> {
        let state = self.state()?;
        if state.account.is_none() {
            return Ok(());
        }
        let entry = self.p.home.own_entry(&state).await?;
        self.with_account(|service, token| async move { service.register(&token, &entry).await }).await?;
        Ok(())
    }

    async fn devices(&self) -> Result<Value, M1Error> {
        let state = self.state()?;
        let account = self.with_account(|service, token| async move { service.devices(&token).await }).await;
        let (listed, error) = match account {
            Ok(l) => (l.unwrap_or_default(), None),
            Err(e) => (vec![], Some(code_of(&e))),
        };
        let own = self.p.home.own_entry(&state).await?;
        let paired = self.p.home.paired_devices().await?;
        let devices = merge_devices(own, paired, listed);
        let directory = DeviceDirectory::new(devices.iter().map(|(d, _)| d.clone()).collect());
        let sources: serde_json::Map<String, Value> =
            devices.into_iter().map(|(d, from)| (d.device_id, json!(from))).collect();
        Ok(json!({
            "v": directory.v,
            "devices": directory.devices,
            "this_device_id": state.device_id,
            "known_from": sources,
            "account_error": error,
        }))
    }

    async fn revoke_device(&self, device_id: &str) -> Result<Value, M1Error> {
        let state = self.state()?;
        if device_id == state.device_id {
            return Err(invalid("ERR_CANNOT_REVOKE_SELF: sign out instead"));
        }
        // The Home comes first: it alone decides who may connect. A device has one name there and
        // another at the account, but one key.
        let listed = self.with_account(|service, token| async move { service.devices(&token).await }).await;
        let listed = listed.ok().flatten().unwrap_or_default();
        let paired = self.p.home.paired_devices().await?;
        let at_home = self.p.home.revoke_paired(&same_device(device_id, &listed, &paired)).await?;
        let id = same_device(device_id, &paired, &listed);
        if id == state.device_id {
            return Err(invalid("ERR_CANNOT_REVOKE_SELF: sign out instead"));
        }
        let at_account =
            self.with_account(|service, token| async move { service.revoke(&token, &id).await }).await;
        let (at_account, account_error) = match at_account {
            Ok(found) => (found.unwrap_or(false), None),
            Err(e) => (false, Some(code_of(&e))),
        };
        if at_home.is_none() && !at_account {
            return Err(match account_error {
                Some(code) => M1Error::new(
                    ErrorCode::NotFound,
                    format!("{code}: the device is not paired here and its account could not be asked"),
                ),
                None => M1Error::new(ErrorCode::NotFound, "ERR_DEVICE_NOT_FOUND: no such device"),
            });
        }
        self.p.events.emit("home.devices_changed", json!({ "device_id": device_id, "revoked": true }));
        let mut out = json!({
            "device_id": device_id,
            "revoked": true,
            "home_revoked": at_home.is_some(),
            "account_revoked": at_account,
            "account_error": account_error,
        });
        if let Some(home) = at_home {
            out["policy_generation"] = home.policy_generation.into();
            out["relay_ticket_id"] = home.relay_ticket_id.into();
            // Without a relay there is no route to cut.
            out["relay_route_revoked"] = home.relay_route_revoked.into();
            out["relay_error"] = home.relay_error.into();
        }
        Ok(out)
    }
}

/// The id in `there` of the device called `id` in `here`, matched by its key.
fn same_device(id: &str, here: &[DeviceEntry], there: &[DeviceEntry]) -> String {
    let key = here.iter().find(|d| d.device_id == id).and_then(|d| d.ed25519_pubkey.as_ref());
    there
        .iter()
        .find(|d| d.device_id != id && key.is_some() && d.ed25519_pubkey.as_ref() == key)
        .filter(|_| !there.iter().any(|d| d.device_id == id))
        .map_or(id, |d| &d.device_id)
        .to_owned()
}

/// One entry per device: this one, those of the Home, and what the account adds to them.
fn merge_devices(
    own: DeviceEntry,
    paired: Vec<DeviceEntry>,
    listed: Vec<DeviceEntry>,
) -> Vec<(DeviceEntry, Vec<&'static str>)> {
    let mut out = vec![(own, vec!["this_device"])];
    out.extend(paired.into_iter().map(|d| (d, vec!["home"])));
    for l in listed {
        let same_key = |d: &DeviceEntry| d.ed25519_pubkey.is_some() && d.ed25519_pubkey == l.ed25519_pubkey;
        match out.iter_mut().find(|(d, _)| d.device_id == l.device_id || same_key(d)) {
            Some((d, from)) => {
                let first = from[0];
                from.push("account");
                if first == "home" {
                    // The device knows its own name and kind best. What it may do and whether it
                    // is connected, the Home does.
                    (d.display_name, d.platform) = (l.display_name, l.platform);
                    if !l.role.is_home() {
                        d.role = l.role;
                    }
                    d.lan_addrs = l.lan_addrs;
                    d.last_seen_ms = d.last_seen_ms.max(l.last_seen_ms);
                }
            }
            None => out.push((l, vec!["account"])),
        }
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

fn step_error(why: &str) -> M1Error {
    M1Error::new(ErrorCode::InvalidArgument, format!("ERR_ONBOARDING_STEP: {why}"))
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
struct DeviceArgs {
    device_id: String,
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
}
