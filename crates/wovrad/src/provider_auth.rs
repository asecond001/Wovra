//! Sign-in state, quota and sign-in runs of the subscription providers on this computer.
//!
//! - Tokens and API keys never leave this module. What is reported is who is signed in, with
//!   which plan, and what is left of it.
//! - A quota belongs to one account. It is never shown for another one, nor after signing out.
//!   Where a provider does not say what is left, that is what is reported.
//! - Every sign-in run has an ID. Only the run that owns the provider at that moment may change
//!   its state; a replaced run ends its own program and nothing else.
//! - The page to sign in at is not part of any event. The desktop's main process asks for it
//!   with the run's ID and opens it; only official hosts are ever handed out.

use crate::{
    EventBus,
    cli::{self, CliOutput},
    egress::HostCredentials,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, MutexGuard, mpsc},
    thread,
    time::{Duration, Instant},
};
use wovra_m1::{
    AgentEngineKind, ErrorCode, M1Error, adapter::discover_all_adapters, now_wall_ms, util::sha256_hex,
};

pub const PROVIDERS: [&str; 3] = ["antigravity", "codex", "claude"];

/// A quota older than this says little about now.
const QUOTA_MAX_AGE_MS: u64 = 15 * 60 * 1000;
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
/// How long a new sign-in waits for the program of the one it replaces to end.
const HANDOVER: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaBucket {
    pub id: String,
    pub group: String,
    pub name: String,
    pub window: String,
    pub remaining_fraction: Option<f64>,
    pub reset_time: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProviderQuotaSummary {
    pub updated_at_ms: u64,
    pub summary_text: Option<String>,
    pub buckets: Vec<QuotaBucket>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuotaStatus {
    Known,
    /// `quota_reason` says why.
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoginState {
    Idle,
    InProgress,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProviderStatus {
    pub provider: String,
    pub display_name: String,
    pub installed: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub authenticated: bool,
    pub auth_method: Option<String>,
    pub account_label: Option<String>,
    pub plan_tier: Option<String>,
    pub token_expires_at_ms: Option<u64>,
    pub needs_refresh: bool,
    pub auth_in_progress: bool,
    /// The latest sign-in run and how it stands.
    pub login_attempt_id: Option<String>,
    pub login_state: LoginState,
    pub login_error: Option<String>,
    /// Whether the run has a page to open. The address itself is not reported here.
    pub login_page_ready: bool,
    pub quota: Option<ProviderQuotaSummary>,
    pub quota_status: QuotaStatus,
    pub quota_reason: Option<String>,
    /// A code, never the output of a program.
    pub error: Option<String>,
    pub checked_at_ms: u64,
}

impl ProviderStatus {
    fn new(provider: &str) -> Self {
        Self {
            provider: provider.into(),
            display_name: match provider {
                "antigravity" => "Google Antigravity",
                "codex" => "Codex (OpenAI)",
                _ => "Claude Code (Anthropic)",
            }
            .into(),
            installed: false,
            binary_path: None,
            version: None,
            authenticated: false,
            auth_method: None,
            account_label: None,
            plan_tier: None,
            token_expires_at_ms: None,
            needs_refresh: false,
            auth_in_progress: false,
            login_attempt_id: None,
            login_state: LoginState::Idle,
            login_error: None,
            login_page_ready: false,
            quota: None,
            quota_status: QuotaStatus::Unknown,
            quota_reason: None,
            error: None,
            checked_at_ms: now_wall_ms(),
        }
    }

    /// Whose quota this is. `None` if the provider does not say who is signed in.
    pub fn account_identity(&self) -> Option<String> {
        let label = self.account_label.as_deref().filter(|_| self.authenticated)?;
        let method = self.auth_method.as_deref().unwrap_or_default();
        Some(sha256_hex(json!([self.provider, method, label]).to_string().as_bytes()))
    }

    fn unknown_quota(&mut self, reason: &str) {
        (self.quota, self.quota_status, self.quota_reason) =
            (None, QuotaStatus::Unknown, Some(reason.to_owned()));
    }
}

/// The page of a sign-in run, for the desktop's main process only.
#[derive(Clone, Serialize)]
pub struct LoginPage {
    pub provider: String,
    pub attempt_id: String,
    pub url: Option<String>,
    /// To be typed in there, for a sign-in by device code.
    pub user_code: Option<String>,
}

struct Login {
    attempt_id: String,
    state: LoginState,
    error: Option<String>,
    url: Option<String>,
    user_code: Option<String>,
    /// Ends the program of this run. Its thread answers on `ended` once it is reaped.
    stop: mpsc::Sender<LoginState>,
    ended: Option<mpsc::Receiver<()>>,
}

/// An account that was the one found every time since `since`.
struct SignedIn {
    /// `None` if nobody was signed in, or it is not known who.
    account: Option<String>,
    since: u64,
    seen_at: u64,
}

#[derive(Default)]
struct State {
    /// Latest answer of each provider, without what `logins` and `quotas` add.
    status: HashMap<String, ProviderStatus>,
    /// By provider and account.
    quotas: HashMap<(String, String), ProviderQuotaSummary>,
    logins: HashMap<String, Login>,
    /// Who was found signed in at each provider the last time anybody looked.
    signed_in: HashMap<String, SignedIn>,
    /// Grows with every sign-in or sign-out. An answer asked for before one is outdated.
    epochs: HashMap<String, u64>,
}

impl State {
    fn epoch(&self, provider: &str) -> u64 {
        self.epochs.get(provider).copied().unwrap_or_default()
    }

    /// The account of `provider` may be another one from now on.
    fn account_changed(&mut self, provider: &str) {
        *self.epochs.entry(provider.to_owned()).or_default() += 1;
        self.quotas.retain(|(p, _), _| p != provider);
        self.status.remove(provider);
        self.see(provider, None, now_wall_ms());
    }

    /// Notes who was found signed in, asked for at `asked_at`. Anything else than the same account
    /// again ends its time: no account, an unknown one, another one.
    fn see(&mut self, provider: &str, account: Option<String>, asked_at: u64) {
        let now = now_wall_ms();
        match self.signed_in.get_mut(provider) {
            Some(s) if s.account == account => s.seen_at = now,
            last => {
                // Two that asked at the same time and disagree: which was first is not known.
                let certain = last.is_none_or(|s| s.seen_at <= asked_at);
                let seen = SignedIn { account: account.filter(|_| certain), since: now, seen_at: now };
                self.signed_in.insert(provider.to_owned(), seen);
            }
        }
    }

    /// `status` with the current quota and sign-in run.
    fn complete(&self, mut status: ProviderStatus) -> ProviderStatus {
        if status.authenticated && status.quota_status == QuotaStatus::Unknown {
            let known =
                status.account_identity().and_then(|id| self.quotas.get(&(status.provider.clone(), id)));
            match known {
                Some(q) if now_wall_ms().saturating_sub(q.updated_at_ms) <= QUOTA_MAX_AGE_MS => {
                    (status.quota, status.quota_status, status.quota_reason) =
                        (Some(q.clone()), QuotaStatus::Known, None);
                }
                Some(_) => status.unknown_quota("expired"),
                None => {}
            }
        }
        if let Some(l) = self.logins.get(&status.provider) {
            status.auth_in_progress = l.state == LoginState::InProgress;
            status.login_attempt_id = Some(l.attempt_id.clone());
            status.login_state = l.state;
            status.login_error.clone_from(&l.error);
            status.login_page_ready = status.auth_in_progress && l.url.is_some();
        }
        status
    }
}

/// Where the programs are. Fixed in tests, looked up on this computer otherwise.
type Binaries = Arc<dyn Fn() -> HashMap<&'static str, (PathBuf, Option<String>)> + Send + Sync>;

#[derive(Clone)]
pub struct ProviderAuthManager {
    events: Arc<EventBus>,
    state: Arc<Mutex<State>>,
    binaries: Binaries,
    credentials: HostCredentials,
    /// Taken while a sign-in is renewed: two programs doing it at once can end the session.
    renewing: Arc<Mutex<()>>,
}

impl ProviderAuthManager {
    pub fn new(events: Arc<EventBus>) -> Self {
        Self::with(events, Arc::new(installed_binaries), HostCredentials::of_user())
    }

    /// With programs that are named instead of looked for.
    pub fn with_programs(
        events: Arc<EventBus>,
        programs: Vec<(&'static str, PathBuf)>,
        credentials: HostCredentials,
    ) -> Self {
        let found: HashMap<_, _> = programs.into_iter().map(|(p, b)| (p, (b, None))).collect();
        Self::with(events, Arc::new(move || found.clone()), credentials)
    }

    fn with(events: Arc<EventBus>, binaries: Binaries, credentials: HostCredentials) -> Self {
        Self { events, state: Arc::default(), binaries, credentials, renewing: Arc::default() }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Asks all providers. Blocks for as long as their programs take.
    pub fn probe_all(&self, include_quota: bool) -> Vec<ProviderStatus> {
        self.probe(&PROVIDERS, include_quota)
    }

    fn probe(&self, providers: &[&str], include_quota: bool) -> Vec<ProviderStatus> {
        let binaries = (self.binaries)();
        thread::scope(|s| {
            let asked: Vec<_> = providers
                .iter()
                .map(|p| s.spawn(|| self.probe_one(p, binaries.get(p), include_quota)))
                .collect();
            asked.into_iter().filter_map(|t| t.join().ok()).collect()
        })
    }

    fn probe_one(
        &self,
        provider: &str,
        binary: Option<&(PathBuf, Option<String>)>,
        include_quota: bool,
    ) -> ProviderStatus {
        let epoch = self.state().epoch(provider);
        let mut status = self.ask_account(provider, binary);
        let mut fresh = None;
        if !status.installed {
            status.unknown_quota("not_installed");
        } else if !status.authenticated {
            status.unknown_quota("not_signed_in");
        } else if provider != "antigravity" {
            // Neither `codex` nor `claude` has a command that tells what is left.
            status.unknown_quota("cli_does_not_expose_quota");
        } else {
            status.unknown_quota("not_queried");
            if let Some((bin, _)) = binary.filter(|_| include_quota) {
                match ask_quota(bin) {
                    // The account may have changed between the two questions.
                    Ok(q)
                        if self.ask_account(provider, binary).account_identity()
                            == status.account_identity() =>
                    {
                        (status.quota, status.quota_status, status.quota_reason) =
                            (Some(q.clone()), QuotaStatus::Known, None);
                        fresh = Some(q);
                    }
                    Ok(_) => status.unknown_quota("account_changed"),
                    Err(reason) => status.unknown_quota(reason),
                }
            }
        }

        let mut st = self.state();
        if st.epoch(provider) != epoch {
            // Somebody signed in or out meanwhile; this answer is about the time before.
            let newer = st.status.get(provider).cloned();
            return st.complete(newer.unwrap_or(status));
        }
        let identity = status.account_identity();
        st.see(provider, identity.clone(), status.checked_at_ms);
        st.quotas.retain(|(p, id), _| p != provider || Some(id) == identity.as_ref());
        if let (Some(q), Some(id)) = (fresh, identity) {
            st.quotas.insert((provider.to_owned(), id), q);
        } else if provider == "antigravity" && include_quota {
            // Asked and not answered: what was known before is not known any more.
            st.quotas.retain(|(p, _), _| p != provider);
        }
        let mut kept = status.clone();
        if kept.quota_status == QuotaStatus::Known {
            // The quota is kept by account above, where it also ages.
            kept.unknown_quota("not_queried");
        }
        st.status.insert(provider.to_owned(), kept);
        st.complete(status)
    }

    pub fn cached_or_probe_all(&self) -> Vec<ProviderStatus> {
        let missing: Vec<&str> = {
            let st = self.state();
            PROVIDERS.into_iter().filter(|p| !st.status.contains_key(*p)).collect()
        };
        let probed = if missing.is_empty() { vec![] } else { self.probe(&missing, false) };
        let st = self.state();
        PROVIDERS
            .iter()
            .filter_map(|p| {
                let kept = st.status.get(*p).cloned().map(|s| st.complete(s));
                kept.or_else(|| probed.iter().find(|s| s.provider == *p).cloned())
            })
            .collect()
    }

    /// Since when `account` was found signed in every time, without a break.
    pub(crate) fn signed_in_since(&self, provider: &str, account: &str) -> Option<u64> {
        let st = self.state();
        st.signed_in.get(provider).filter(|s| s.account.as_deref() == Some(account)).map(|s| s.since)
    }

    pub fn status(&self, provider: &str) -> Option<ProviderStatus> {
        self.cached_or_probe_all().into_iter().find(|s| s.provider == provider)
    }

    /// Has the provider's own program renew a sign-in that ends soon, and looks at the result.
    /// The long-lived token stays with that program; nothing of it is read here.
    ///
    /// Claude Code has no command for this. It is only asked who is signed in, which is enough
    /// where it renews on that occasion.
    pub fn renew(&self, provider: &str) -> Result<ProviderStatus, M1Error> {
        const RENEW: Duration = Duration::from_secs(20);
        validate_provider(provider)?;
        let _one = self.renewing.lock().unwrap_or_else(|e| e.into_inner());
        // Somebody may have done it while this one was waiting.
        if let Some(s) = self.probe(&[provider], false).pop().filter(|s| s.authenticated && !s.needs_refresh)
            && s.token_expires_at_ms.is_some()
        {
            return Ok(s);
        }
        let binary = self.binary(provider)?;
        let asked = match provider {
            "codex" => {
                let lines = [
                    json!({ "id": 1, "method": "initialize",
                            "params": { "clientInfo": { "name": "wovrad", "version": env!("CARGO_PKG_VERSION") } } }),
                    json!({ "method": "initialized" }),
                    json!({ "id": 2, "method": "account/read", "params": { "refreshToken": true } }),
                ];
                let lines: String = lines.iter().map(|l| format!("{l}\n")).collect();
                let answer = cli::ask(&binary, &["app-server"], &lines, RENEW, |l| {
                    serde_json::from_str::<Value>(l).is_ok_and(|v| v["id"] == 2)
                })?;
                answer
                    .and_then(|l| serde_json::from_str::<Value>(&l).ok())
                    .is_some_and(|v| v.get("error").is_none())
            }
            "antigravity" => cli::run(&binary, &["models"], RENEW).is_ok_and(|o| o.success()),
            _ => cli::run(&binary, &["auth", "status"], RENEW).is_ok_and(|o| o.success()),
        };
        let status = self.probe(&[provider], false).pop();
        if let Some(s) = &status {
            self.announce(s);
        }
        match status {
            Some(s) if s.authenticated && !s.needs_refresh => Ok(s),
            _ => Err(M1Error::new(
                ErrorCode::PolicyDenied,
                format!(
                    "ERR_LOGIN_EXPIRED: the {provider} sign-in on this computer has expired and {}; sign in again",
                    if asked { "was not renewed" } else { "could not be renewed" }
                ),
            )),
        }
    }

    pub fn refresh_quota(&self, provider: Option<&str>) -> Result<Vec<ProviderStatus>, M1Error> {
        match provider {
            Some(p) => {
                validate_provider(p)?;
                self.probe(&[p], true);
            }
            None => _ = self.probe_all(true),
        }
        let all = self.cached_or_probe_all();
        self.events.emit(
            "provider.quota_updated",
            json!({ "providers": all.iter().map(|s| &s.provider).collect::<Vec<_>>() }),
        );
        Ok(all)
    }

    fn binary(&self, provider: &str) -> Result<PathBuf, M1Error> {
        (self.binaries)().get(provider).map(|(b, _)| b.clone()).ok_or_else(|| {
            M1Error::new(ErrorCode::NotFound, format!("ERR_PROVIDER_NOT_INSTALLED: {provider}"))
        })
    }

    fn announce(&self, status: &ProviderStatus) {
        self.events.emit(
            "provider.auth_changed",
            json!({
                "provider": status.provider,
                "authenticated": status.authenticated,
                "auth_in_progress": status.auth_in_progress,
                "login_attempt_id": status.login_attempt_id,
                "login_state": status.login_state,
                "login_error": status.login_error,
                "login_page_ready": status.login_page_ready,
            }),
        );
    }

    /// Status as known now, without asking any program.
    fn current(&self, provider: &str) -> ProviderStatus {
        let st = self.state();
        st.complete(st.status.get(provider).cloned().unwrap_or_else(|| ProviderStatus::new(provider)))
    }

    /// Starts the provider's own sign-in program. A run that is still going is ended first,
    /// since both would wait for the browser on the same port.
    pub fn start_login(&self, provider: &str, device_auth: bool) -> Result<ProviderStatus, M1Error> {
        validate_provider(provider)?;
        let binary = self.binary(provider)?;
        let random = wovra_net::pki::random_bytes(8)
            .map_err(|e| M1Error::new(ErrorCode::Internal, format!("random numbers: {e}")))?;
        let attempt_id = format!("login-{}", wovra_protocol::hex(&random));
        let (stop, stop_rx) = mpsc::channel();
        let (ended_tx, ended) = mpsc::channel();
        // From here on this run owns the provider; the one before can no longer change anything.
        let replaced = self.state().logins.insert(
            provider.to_owned(),
            Login {
                attempt_id: attempt_id.clone(),
                state: LoginState::InProgress,
                error: None,
                url: None,
                user_code: None,
                stop,
                ended: Some(ended),
            },
        );
        if let Some(old) = replaced {
            let _ = old.stop.send(LoginState::Cancelled);
            if let Some(ended) = old.ended {
                let _ = ended.recv_timeout(HANDOVER);
            }
        }

        let mut cmd = Command::new(&binary);
        cmd.args(login_args(provider, device_auth));
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let started = {
            // Under the lock: whoever replaces or cancels this run now does so before or after
            // its program is started, never in between.
            let mut st = self.state();
            match st.logins.get_mut(provider).filter(|l| l.attempt_id == attempt_id) {
                Some(l) if l.state == LoginState::InProgress => {
                    let started = cli::own_group(&mut cmd).spawn();
                    if started.is_err() {
                        (l.state, l.error) = (LoginState::Failed, Some("ERR_LOGIN_START_FAILED".into()));
                    }
                    started.ok()
                }
                _ => None,
            }
        };
        let Some(mut child) = started else {
            let status = self.current(provider);
            self.announce(&status);
            return Ok(status);
        };
        for stream in [
            child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
            child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let (this, provider, attempt_id) = (self.clone(), provider.to_owned(), attempt_id.clone());
            thread::spawn(move || this.read_login_output(stream, &provider, &attempt_id));
        }
        {
            let (this, provider) = (self.clone(), provider.to_owned());
            thread::spawn(move || this.watch_login(child, &provider, &attempt_id, &stop_rx, &ended_tx));
        }
        let status = self.current(provider);
        self.announce(&status);
        Ok(status)
    }

    /// Owns the program of one run until it has ended and is reaped.
    fn watch_login(
        &self,
        mut child: Child,
        provider: &str,
        attempt_id: &str,
        stop: &mpsc::Receiver<LoginState>,
        ended: &mpsc::Sender<()>,
    ) {
        let deadline = Instant::now() + LOGIN_TIMEOUT;
        let (mut state, mut error) = loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break (LoginState::Succeeded, None),
                Ok(Some(_)) => break (LoginState::Failed, Some("ERR_LOGIN_FAILED")),
                Ok(None) if Instant::now() < deadline => {}
                other => {
                    cli::kill_group(&mut child);
                    let why = if other.is_ok() { "ERR_LOGIN_TIMEOUT" } else { "ERR_LOGIN_FAILED" };
                    break (LoginState::Failed, Some(why));
                }
            }
            match stop.recv_timeout(Duration::from_millis(100)) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                _ => {
                    cli::kill_group(&mut child);
                    break (LoginState::Cancelled, None);
                }
            }
        };
        let _ = ended.send(());
        let owns = |st: &State| {
            st.logins
                .get(provider)
                .is_some_and(|l| l.attempt_id == attempt_id && l.state == LoginState::InProgress)
        };
        {
            let mut st = self.state();
            if !owns(&st) {
                return;
            }
            // Also a failed run may have replaced or dropped the account.
            st.account_changed(provider);
        }
        // What counts is who is signed in now, not only how the program ended.
        let found = self.probe(&[provider], true).pop();
        if state == LoginState::Succeeded && !found.is_some_and(|s| s.authenticated) {
            (state, error) = (LoginState::Failed, Some("ERR_LOGIN_NOT_CONFIRMED"));
        }
        {
            let mut st = self.state();
            if !owns(&st) {
                return;
            }
            if let Some(l) = st.logins.get_mut(provider) {
                (l.state, l.error) = (state, error.map(str::to_owned));
                (l.url, l.user_code) = (None, None);
            }
        }
        self.announce(&self.current(provider));
    }

    /// Looks for the page to open. Reads to the end, so that the program never blocks.
    fn read_login_output(&self, stream: impl Read, provider: &str, attempt_id: &str) {
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        loop {
            line.clear();
            match (&mut reader).take(64 * 1024).read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let text = strip_ansi(&String::from_utf8_lossy(&line));
            let url = extract_https_url(&text).filter(|u| is_login_page(provider, u));
            let code = extract_user_code(&text);
            if url.is_none() && code.is_none() {
                continue;
            }
            let changed = {
                let mut st = self.state();
                match st.logins.get_mut(provider) {
                    Some(l) if l.attempt_id == attempt_id && l.state == LoginState::InProgress => {
                        let first = l.url.is_none() && url.is_some();
                        l.url = l.url.take().or(url);
                        l.user_code = l.user_code.take().or(code);
                        first
                    }
                    _ => false,
                }
            };
            if changed {
                self.announce(&self.current(provider));
            }
        }
    }

    /// The page of a running sign-in. Known only to whoever holds the ID of the run.
    pub fn login_page(&self, provider: &str, attempt_id: &str) -> Result<LoginPage, M1Error> {
        validate_provider(provider)?;
        let st = self.state();
        let login = st
            .logins
            .get(provider)
            .filter(|l| l.attempt_id == attempt_id && l.state == LoginState::InProgress)
            .ok_or_else(|| M1Error::new(ErrorCode::NotFound, "ERR_LOGIN_ATTEMPT_ENDED: no such sign-in"))?;
        Ok(LoginPage {
            provider: provider.to_owned(),
            attempt_id: attempt_id.to_owned(),
            url: login.url.clone(),
            user_code: login.user_code.clone(),
        })
    }

    /// Ends a sign-in, or only the one named `attempt_id`. The answer already shows the result.
    pub fn cancel_login(
        &self,
        provider: &str,
        attempt_id: Option<&str>,
    ) -> Result<(bool, ProviderStatus), M1Error> {
        validate_provider(provider)?;
        let stopped = {
            let mut st = self.state();
            st.logins
                .get_mut(provider)
                .filter(|l| l.state == LoginState::InProgress && attempt_id.is_none_or(|a| a == l.attempt_id))
                .map(|l| {
                    (l.state, l.url, l.user_code) = (LoginState::Cancelled, None, None);
                    let _ = l.stop.send(LoginState::Cancelled);
                    l.ended.take()
                })
        };
        let cancelled = stopped.is_some();
        if let Some(Some(ended)) = stopped {
            let _ = ended.recv_timeout(HANDOVER);
        }
        let status = self.current(provider);
        if cancelled {
            self.announce(&status);
        }
        Ok((cancelled, status))
    }

    pub fn logout(&self, provider: &str) -> Result<ProviderStatus, M1Error> {
        validate_provider(provider)?;
        self.cancel_login(provider, None)?;
        let binary = self.binary(provider)?;
        let args: &[&str] = if provider == "claude" { &["auth", "logout"] } else { &["logout"] };
        let ran = cli::run(&binary, args, Duration::from_secs(15));
        {
            // Whatever the program did, nothing known before may be shown as current.
            let mut st = self.state();
            st.account_changed(provider);
            st.logins.remove(provider);
        }
        let status = self.probe(&[provider], false).pop().unwrap_or_else(|| ProviderStatus::new(provider));
        self.announce(&status);
        match ran {
            Ok(out) if out.success() => Ok(status),
            Ok(out) => Err(M1Error::new(ErrorCode::Internal, logout_error(provider, &out))),
            Err(e) => Err(M1Error::new(
                e.code(),
                format!("ERR_PROVIDER_LOGOUT_FAILED: {provider}; reason={}", probe_error(&e)),
            )),
        }
    }

    /// Who is signed in, according to the provider's own program.
    fn ask_account(&self, provider: &str, binary: Option<&(PathBuf, Option<String>)>) -> ProviderStatus {
        let mut s = ProviderStatus::new(provider);
        let Some((bin, version)) = binary else {
            s.error = Some("ERR_PROVIDER_NOT_INSTALLED".into());
            return s;
        };
        (s.installed, s.version) = (true, version.clone());
        s.binary_path = Some(bin.display().to_string());
        let args: &[&str] = match provider {
            "antigravity" => &["login", "--status"],
            "codex" => &["login", "status"],
            _ => &["auth", "status"],
        };
        let out = match cli::run(bin, args, PROBE_TIMEOUT) {
            Ok(out) => out,
            Err(e) => {
                s.error = Some(probe_error(&e).into());
                return s;
            }
        };
        match provider {
            "antigravity" => self.read_antigravity(&mut s, &out),
            "codex" => self.read_codex(&mut s, &out),
            _ => self.read_claude(&mut s, &out),
        }
        if !s.authenticated {
            // Files on disk may still name an account that is signed out.
            (s.account_label, s.plan_tier, s.token_expires_at_ms) = (None, None, None);
            s.auth_method = Some("none".into());
        }
        s.needs_refresh = s.token_expires_at_ms.is_some_and(|t| t <= now_wall_ms().saturating_add(300_000));
        s
    }

    fn read_antigravity(&self, s: &mut ProviderStatus, out: &CliOutput) {
        if out.success() {
            let (label, method) = parse_agy_login_status(&format!("{}\n{}", out.stdout, out.stderr));
            s.authenticated = true;
            s.account_label = label;
            s.auth_method = method.or_else(|| Some("google_oauth".into()));
            s.plan_tier = Some("Google Antigravity Subscription".into());
        }
    }

    fn read_codex(&self, s: &mut ProviderStatus, out: &CliOutput) {
        let text = format!("{}\n{}", out.stdout, out.stderr).to_ascii_lowercase();
        if !out.success() || !text.contains("logged in") || text.contains("not logged in") {
            return;
        }
        s.authenticated = true;
        let (method, plan) = if text.contains("chatgpt") {
            ("chatgpt", Some("ChatGPT Subscription"))
        } else if text.contains("api key") {
            ("api_key", Some("OpenAI API Key"))
        } else {
            ("oauth", None)
        };
        s.auth_method = Some(method.into());
        let meta = inspect_codex_auth_metadata(self.credentials.codex_auth.as_deref());
        s.account_label = meta.email;
        s.plan_tier = meta.plan_tier.or(plan.map(str::to_owned));
        s.token_expires_at_ms = meta.expires_at_ms;
    }

    /// The models Codex itself was last told this account may use.
    pub(crate) fn codex_models_file(&self) -> Option<PathBuf> {
        Some(self.credentials.codex_auth.as_deref()?.with_file_name("models_cache.json"))
    }

    fn read_claude(&self, s: &mut ProviderStatus, out: &CliOutput) {
        let Ok(v) = serde_json::from_str::<Value>(out.stdout.trim()) else {
            s.error = Some("ERR_PROVIDER_STATUS_UNREADABLE".into());
            return;
        };
        let text = |keys: &[&str]| {
            keys.iter()
                .filter_map(|k| v.get(k).and_then(Value::as_str))
                .find(|t| !t.trim().is_empty())
                .map(str::to_owned)
        };
        s.authenticated = v.get("loggedIn").and_then(Value::as_bool).unwrap_or(false);
        s.auth_method = text(&["authMethod"]);
        s.account_label = text(&["email", "accountEmail", "orgName"]);
        let meta = inspect_claude_credentials_metadata(self.credentials.claude_credentials.as_deref())
            .unwrap_or_default();
        s.plan_tier = text(&["subscriptionType", "billingType"]).or(meta.subscription_type);
        s.token_expires_at_ms = v.get("loginExpiresAt").and_then(Value::as_u64).or(meta.expires_at_ms);
    }
}

// ------------------------------------------------------------------ Asking and reading

fn installed_binaries() -> HashMap<&'static str, (PathBuf, Option<String>)> {
    discover_all_adapters()
        .into_iter()
        .filter_map(|a| {
            let provider = match a.engine {
                AgentEngineKind::Antigravity => "antigravity",
                AgentEngineKind::Codex => "codex",
                AgentEngineKind::ClaudeCode => "claude",
                _ => return None,
            };
            Some((provider, (PathBuf::from(a.binary_path?), a.version)))
        })
        .collect()
}

fn validate_provider(provider: &str) -> Result<(), M1Error> {
    if PROVIDERS.contains(&provider) {
        return Ok(());
    }
    Err(M1Error::new(
        ErrorCode::InvalidArgument,
        format!("unknown provider {provider:?}; expected antigravity, codex, or claude"),
    ))
}

fn login_args(provider: &str, device_auth: bool) -> &'static [&'static str] {
    match (provider, device_auth) {
        ("claude", _) => &["auth", "login"],
        ("codex", true) => &["login", "--device-auth"],
        _ => &["login"],
    }
}

fn probe_error(e: &M1Error) -> &'static str {
    match e.code() {
        ErrorCode::ProcessTimeout => "ERR_PROVIDER_TIMEOUT",
        ErrorCode::Io => "ERR_PROVIDER_START_FAILED",
        _ => "ERR_PROVIDER_FAILED",
    }
}

/// What went wrong in words of our own. The program's output may quote tokens or addresses.
fn logout_error(provider: &str, out: &CliOutput) -> String {
    let text = format!("{}\n{}", out.stdout, out.stderr).to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
    let reason = if has(&["network", "connect", "resolve", "offline", "timed out", "timeout"]) {
        "network"
    } else if has(&["permission", "denied", "keychain"]) {
        "permission"
    } else if has(&["not logged in", "not signed in", "no credentials"]) {
        "not_signed_in"
    } else {
        "unknown"
    };
    let code = out.code.map_or_else(|| "signal".to_owned(), |c| c.to_string());
    format!("ERR_PROVIDER_LOGOUT_FAILED: {provider}; exit={code}; reason={reason}")
}

fn ask_quota(binary: &Path) -> Result<ProviderQuotaSummary, &'static str> {
    match cli::run(binary, &["usage", "--json"], Duration::from_secs(12)) {
        Ok(out) if out.success() => {
            parse_agy_usage_json(&out.stdout, now_wall_ms()).ok_or("unrecognized_output")
        }
        _ => Err("query_failed"),
    }
}

/// Official hosts a provider's sign-in page can be on. The desktop checks the same list.
fn login_hosts(provider: &str) -> &'static [&'static str] {
    match provider {
        "antigravity" => &["accounts.google.com", "antigravity.google"],
        "codex" => &["auth.openai.com", "chatgpt.com"],
        _ => &["claude.ai", "claude.com", "console.anthropic.com", "platform.claude.com"],
    }
}

fn is_login_page(provider: &str, url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Exact names only: no port, no user part, no other spelling.
    login_hosts(provider).contains(&host)
}

fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
        } else if chars.next() == Some('[') {
            // A control sequence ends with its first letter.
            let _ = chars.by_ref().find(char::is_ascii_alphabetic);
        }
    }
    out
}

fn extract_https_url(line: &str) -> Option<String> {
    let rest = &line[line.find("https://")?..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | ')' | '>' | ']'))
        .unwrap_or(rest.len());
    Some(rest[..end].to_owned())
}

/// A device code such as `ABCD-12345`, alone between spaces.
fn extract_user_code(line: &str) -> Option<String> {
    let part = |p: &str| {
        (4..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    };
    line.split_whitespace()
        .find(|w| w.split_once('-').is_some_and(|(a, b)| part(a) && part(b)))
        .map(str::to_owned)
}

/// Parses `"Signed in as user@example.com (Google OAuth)."` from `agy login --status`.
pub fn parse_agy_login_status(text: &str) -> (Option<String>, Option<String>) {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Signed in as ") {
            let rest = rest.trim_end_matches('.');
            if let Some((who, method_part)) = rest.split_once(" (") {
                let method = method_part.trim_end_matches(')').trim();
                return (
                    (!who.trim().is_empty()).then(|| who.trim().to_owned()),
                    (!method.is_empty()).then(|| method.to_owned()),
                );
            }
            return ((!rest.trim().is_empty()).then(|| rest.trim().to_owned()), None);
        }
    }
    (None, None)
}

/// Parses `agy usage --json` output into structured 5h & weekly quota buckets.
pub fn parse_agy_usage_json(raw: &str, now_ms: u64) -> Option<ProviderQuotaSummary> {
    // Strip any leading non-JSON lines if CLI emitted spinner text.
    let json_start = raw.find('{')?;
    let v: Value = serde_json::from_str(raw[json_start..].trim()).ok()?;
    let summary_text = v.get("response").and_then(Value::as_str).map(str::to_owned);
    let mut buckets = Vec::new();
    if let Some(groups) = v.pointer("/command/data/groups").and_then(Value::as_array) {
        for g in groups {
            let group_name = g.get("name").and_then(Value::as_str).unwrap_or("Models").to_owned();
            if let Some(list) = g.get("buckets").and_then(Value::as_array) {
                for b in list {
                    let id = b.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
                    let name = b.get("name").and_then(Value::as_str).unwrap_or(&id).to_owned();
                    let window = b.get("window").and_then(Value::as_str).unwrap_or("unknown").to_owned();
                    let remaining_fraction = b.get("remaining_fraction").and_then(Value::as_f64);
                    let reset_time = b
                        .get("reset_time")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let description = b.get("description").and_then(Value::as_str).map(str::to_owned);
                    buckets.push(QuotaBucket {
                        id,
                        group: group_name.clone(),
                        name,
                        window,
                        remaining_fraction,
                        reset_time,
                        description,
                    });
                }
            }
        }
    }
    // Text alone is no known quota.
    let known = buckets.iter().any(|b| b.remaining_fraction.is_some());
    known.then_some(ProviderQuotaSummary { updated_at_ms: now_ms, summary_text, buckets })
}

#[derive(Default)]
struct CodexAuthMeta {
    email: Option<String>,
    plan_tier: Option<String>,
    expires_at_ms: Option<u64>,
}

fn inspect_codex_auth_metadata(path: Option<&Path>) -> CodexAuthMeta {
    let Some(path) = path.filter(|p| p.is_file()) else {
        return CodexAuthMeta::default();
    };
    let Ok(bytes) = fs::read(path) else { return CodexAuthMeta::default() };
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else { return CodexAuthMeta::default() };

    let mut meta = CodexAuthMeta::default();
    if let Some(tokens) = v.get("tokens").and_then(Value::as_object) {
        if let Some(exp) = tokens.get("expires_at_ms").and_then(Value::as_u64) {
            meta.expires_at_ms = Some(exp);
        }
        if let Some(id_tok) = tokens.get("id_token").and_then(Value::as_str)
            && let Some(claims) = decode_jwt_claims(id_tok)
        {
            meta.email = claims.get("email").and_then(Value::as_str).map(str::to_owned);
            meta.plan_tier = claims
                .pointer("/https:~1~1api.openai.com~1auth/chatgpt_plan_type")
                .and_then(Value::as_str)
                .map(|p| format!("ChatGPT {}", capitalize(p)));
        }
        if meta.expires_at_ms.is_none()
            && let Some(acc) = tokens.get("access_token").and_then(Value::as_str)
            && let Some(claims) = decode_jwt_claims(acc)
        {
            meta.expires_at_ms = claims.get("exp").and_then(Value::as_u64).map(|s| s.saturating_mul(1000));
        }
    }
    meta
}

#[derive(Default)]
struct ClaudeCredMeta {
    expires_at_ms: Option<u64>,
    subscription_type: Option<String>,
}

fn inspect_claude_credentials_metadata(path: Option<&Path>) -> Option<ClaudeCredMeta> {
    let bytes = fs::read(path?).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    Some(ClaudeCredMeta {
        expires_at_ms: v.pointer("/claudeAiOauth/expiresAt").and_then(Value::as_u64),
        subscription_type: v
            .pointer("/claudeAiOauth/subscriptionType")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn decode_jwt_claims(token: &str) -> Option<Value> {
    let payload_b64 = token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice(&decoded).ok()
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn parses_agy_login_status_and_usage_json() {
        let (who, method) = parse_agy_login_status("Signed in as alice@example.com (Google OAuth).\n");
        assert_eq!(who.as_deref(), Some("alice@example.com"));
        assert_eq!(method.as_deref(), Some("Google OAuth"));

        let sample = r#"{
            "status":"SUCCESS",
            "response":"Gemini Models\tWeekly\t91%",
            "command":{"name":"usage","data":{"groups":[{
                "name":"Gemini Models",
                "buckets":[
                    {"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.91,"reset_time":"2027-01-04T15:14:31Z"},
                    {"id":"gemini-5h","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":0.67,"reset_time":"2026-12-29T16:35:14Z"}
                ]
            }]}}
        }"#;
        let parsed = parse_agy_usage_json(sample, 12345).unwrap();
        assert_eq!(parsed.buckets.len(), 2);
        assert_eq!(parsed.buckets[0].window, "weekly");
        assert_eq!(parsed.buckets[1].window, "5h");
        assert!((parsed.buckets[1].remaining_fraction.unwrap() - 0.67).abs() < 1e-6);
    }

    struct Host {
        tmp: tempfile::TempDir,
        mgr: ProviderAuthManager,
        rx: tokio::sync::broadcast::Receiver<crate::local_v1::LocalEvent>,
    }

    /// Stand-ins for the three programs. Each runs its `body` with `$D` as scratch directory.
    fn host(agy: &str, codex: &str, claude: &str) -> Host {
        let tmp = tempfile::tempdir().unwrap();
        let mut found = HashMap::new();
        for (name, body) in [("antigravity", agy), ("codex", codex), ("claude", claude)] {
            let path = tmp.path().join(name);
            let script = format!("#!/bin/sh\nD='{}'\n{body}\n", tmp.path().display());
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            found.insert(name, (path, Some("9.9".to_owned())));
        }
        let bus = Arc::new(EventBus::new());
        let rx = bus.subscribe();
        let credentials = HostCredentials {
            codex_auth: Some(tmp.path().join("auth.json")),
            claude_credentials: None,
            antigravity_tokens: vec![],
            api_key: Arc::new(|_| None),
        };
        let mgr = ProviderAuthManager::with(bus, Arc::new(move || found.clone()), credentials);
        Host { tmp, mgr, rx }
    }

    fn until(what: &str, mut ok: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ok() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    const AGY: &str = r#"
case "$1 $2" in
  "login --status") [ -f "$D/who" ] || exit 1; echo "Signed in as $(cat "$D/who") (Google OAuth)." ;;
  "usage --json") [ -f "$D/broken" ] && { echo oops; exit 1; }
    echo "{\"command\":{\"data\":{\"groups\":[{\"name\":\"G\",\"buckets\":[{\"id\":\"w\",\"window\":\"weekly\",\"remaining_fraction\":$(cat "$D/left")}]}]}}}" ;;
  "logout ") rm -f "$D/who"; [ -f "$D/logout_fails" ] && { echo "network error for token ya29.SECRET-VALUE at https://x.example/?t=SECRET" >&2; exit 7; }; exit 0 ;;
esac"#;

    fn left(s: &ProviderStatus) -> Option<f64> {
        s.quota.as_ref().and_then(|q| q.buckets[0].remaining_fraction)
    }

    #[test]
    fn a_quota_belongs_to_one_account_and_is_forgotten_with_it() {
        let h = host(AGY, "exit 1", "echo '{\"loggedIn\":false}'");
        let write = |name: &str, v: &str| fs::write(h.tmp.path().join(name), v).unwrap();
        let agy = |quota| h.mgr.probe_all(quota).remove(0);
        write("who", "alice@example.com");
        write("left", "0.75");
        let s = agy(false);
        assert_eq!((s.quota_status, s.quota_reason.as_deref()), (QuotaStatus::Unknown, Some("not_queried")));
        assert_eq!(left(&agy(true)), Some(0.75));
        // Kept between refreshes for the same account.
        assert_eq!((left(&agy(false)), agy(false).quota_status), (Some(0.75), QuotaStatus::Known));
        assert_eq!(left(&h.mgr.status("antigravity").unwrap()), Some(0.75));

        // Another account signed in outside of Wovra: nothing of the first one is shown.
        write("who", "bob@example.com");
        let bob = agy(false);
        assert_eq!((bob.account_label.as_deref(), left(&bob)), (Some("bob@example.com"), None));
        write("who", "alice@example.com");
        assert_eq!(left(&agy(false)), None, "nor is it revived later");

        // A failing question makes the quota unknown instead of old.
        assert_eq!(left(&agy(true)), Some(0.75));
        write("broken", "");
        let s = agy(true);
        assert_eq!((left(&s), s.quota_reason.as_deref()), (None, Some("query_failed")));
        assert_eq!(left(&agy(false)), None);
        fs::remove_file(h.tmp.path().join("broken")).unwrap();

        agy(true);
        let out = h.mgr.logout("antigravity").unwrap();
        assert!(!out.authenticated && out.account_label.is_none());
        assert_eq!((left(&out), out.quota_reason.as_deref()), (None, Some("not_signed_in")));
        assert!(h.mgr.state().quotas.is_empty());
    }

    #[test]
    fn providers_without_a_quota_command_say_so() {
        let h = host(
            "exit 1",
            "echo 'Logged in using ChatGPT'",
            r#"echo '{"loggedIn":true,"email":"c@example.com"}'"#,
        );
        for s in &h.mgr.refresh_quota(None).unwrap()[1..] {
            assert!(s.authenticated, "{s:?}");
            assert_eq!((s.quota_status, left(s)), (QuotaStatus::Unknown, None));
            assert_eq!(s.quota_reason.as_deref(), Some("cli_does_not_expose_quota"));
        }
    }

    #[test]
    fn a_failed_logout_reports_a_code_and_nothing_the_program_said() {
        let h = host(AGY, "exit 1", "exit 1");
        fs::write(h.tmp.path().join("who"), "a@example.com").unwrap();
        fs::write(h.tmp.path().join("logout_fails"), "").unwrap();
        let e = h.mgr.logout("antigravity").unwrap_err().to_string();
        assert!(e.contains("ERR_PROVIDER_LOGOUT_FAILED: antigravity; exit=7; reason=network"), "{e}");
        assert!(!e.contains("SECRET") && !e.contains("https://"), "{e}");
        assert!(!h.mgr.status("antigravity").unwrap().authenticated, "the state is what is true now");
    }

    /// Signs in as whatever `$D/next` says, once `$D/go` exists.
    const CODEX: &str = r#"
if [ "$2" = status ]; then [ -f "$D/in" ] && echo "Logged in using ChatGPT" || { echo "Not logged in"; exit 1; }; exit; fi
echo $$ >> "$D/pids"
echo "Open https://auth.openai.com/oauth/authorize?state=STATE-SECRET"
echo "see https://evil.example/phish"
until [ -f "$D/go" ]; do sleep 0.05; done
[ -f "$D/fail" ] && exit 1
touch "$D/in""#;

    #[test]
    fn a_login_page_goes_to_whoever_holds_the_attempt_and_into_no_event() {
        let mut h = host("exit 1", CODEX, "exit 1");
        let s = h.mgr.start_login("codex", false).unwrap();
        assert!(s.auth_in_progress && s.login_state == LoginState::InProgress);
        let id = s.login_attempt_id.unwrap();
        let mut page = None;
        until("the page", || {
            page = h.mgr.login_page("codex", &id).unwrap().url;
            page.is_some()
        });
        assert!(page.unwrap().starts_with("https://auth.openai.com/oauth/authorize"));
        assert_eq!(h.mgr.login_page("codex", "login-guess").err().unwrap().code(), ErrorCode::NotFound);
        assert!(h.mgr.current("codex").login_page_ready);

        fs::write(h.tmp.path().join("go"), "").unwrap();
        until("the end", || h.mgr.current("codex").login_state == LoginState::Succeeded);
        let done = h.mgr.status("codex").unwrap();
        assert!(done.authenticated && !done.auth_in_progress && !done.login_page_ready);
        assert!(h.mgr.login_page("codex", &id).is_err());
        let mut states = vec![];
        while let Ok(ev) = h.rx.try_recv() {
            assert!(!ev.payload_json.contains("http") && !ev.payload_json.contains("SECRET"), "{ev:?}");
            let v: Value = serde_json::from_str(&ev.payload_json).unwrap();
            states.push(v["login_state"].as_str().unwrap().to_owned());
        }
        assert_eq!(states, ["in_progress", "in_progress", "succeeded"]);
    }

    #[test]
    fn a_new_login_replaces_the_old_one_without_being_touched_by_its_end() {
        let h = host("exit 1", CODEX, "exit 1");
        let pids = || fs::read_to_string(h.tmp.path().join("pids")).unwrap_or_default();
        let first = h.mgr.start_login("codex", false).unwrap().login_attempt_id.unwrap();
        until("the first program", || pids().lines().count() == 1);
        let second = h.mgr.start_login("codex", false).unwrap().login_attempt_id.unwrap();
        assert_ne!(first, second);
        until("the second program", || pids().lines().count() == 2);
        let alive = |n: usize| {
            let pid = pids().lines().nth(n).unwrap().to_owned();
            Command::new("kill").args(["-0", &pid]).stderr(Stdio::null()).status().unwrap().success()
        };
        assert!(!alive(0) && alive(1), "only the replaced program was ended");
        // Neither the end of the first run nor a late cancel of it reaches the second.
        thread::sleep(Duration::from_millis(300));
        assert!(!h.mgr.cancel_login("codex", Some(&first)).unwrap().0);
        let s = h.mgr.current("codex");
        assert_eq!((s.login_attempt_id.as_deref(), s.login_state), (Some(&*second), LoginState::InProgress));

        let (cancelled, s) = h.mgr.cancel_login("codex", Some(&second)).unwrap();
        assert!(cancelled && !s.auth_in_progress && s.login_state == LoginState::Cancelled);
        assert!(!alive(1), "reaped when the answer arrives");
    }

    #[test]
    fn a_login_that_fails_or_is_not_confirmed_is_reported_as_failed() {
        for (file, expected) in [("fail", "ERR_LOGIN_FAILED"), ("nothing", "ERR_LOGIN_NOT_CONFIRMED")] {
            let script = CODEX.replace("touch \"$D/in\"", "exit 0");
            let h = host("exit 1", &script, "exit 1");
            fs::write(h.tmp.path().join(file), "").unwrap();
            fs::write(h.tmp.path().join("go"), "").unwrap();
            h.mgr.start_login("codex", false).unwrap();
            until("the end", || !h.mgr.current("codex").auth_in_progress);
            let s = h.mgr.status("codex").unwrap();
            assert_eq!((s.login_state, s.login_error.as_deref()), (LoginState::Failed, Some(expected)));
            assert!(!s.authenticated);
        }
    }

    #[test]
    fn only_official_pages_and_plain_codes_are_taken_from_the_output() {
        assert!(is_login_page("claude", "https://claude.ai/oauth/authorize?x=1"));
        for bad in [
            "http://claude.ai/",
            "https://claude.ai.evil.example/",
            "https://claude.ai@evil.example/",
            "https://claude.ai:8443/",
            "https://auth.openai.com/",
        ] {
            assert!(!is_login_page("claude", bad), "{bad}");
        }
        assert_eq!(strip_ansi("\u{1b}[94mhttps://a.b/c\u{1b}[0m"), "https://a.b/c");
        assert_eq!(extract_user_code("   AB12-CD345  ").as_deref(), Some("AB12-CD345"));
        assert_eq!(extract_user_code("one-time code, UTF-8, sk-ABCDE"), None);
    }
}
