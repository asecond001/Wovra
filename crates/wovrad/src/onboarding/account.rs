//! Account services: who somebody is and which devices they have.
//!
//! One is reached over HTTPS, the other is a directory on this computer that needs no server.
//! Both get the same questions:
//!
//! ```text
//! POST /v1/auth/email/start    {email, state, code_challenge, code_challenge_method, redirect_uri}
//!                              -> {challenge_id, expires_in_secs}
//! GET  /v1/auth/authorize      in the browser; comes back to wovra://auth/callback?code&state
//! POST /v1/auth/token          {grant_type: email_code | authorization_code | refresh_token, ...}
//!                              -> {access_token, refresh_token?, expires_in_secs?,
//!                                  account: {account_id, email?, display_name?}}
//! POST /v1/auth/sign_out
//! GET  /v1/devices             -> {v: 1, devices: [DeviceEntry]}
//! POST /v1/devices/register    DeviceEntry
//! POST /v1/devices/revoke_conditional {device_id, expected_ed25519_pubkey} -> {found, key_matched}
//! ```
//!
//! What a service answers is checked before it is used, and its words are never repeated in an
//! error: they could contain what was sent.

use super::{REDIRECT_URI, clean_name, random_b64, random_hex};
use crate::home_relay::checked_origin;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::TcpStream;
use wovra_m1::{
    ErrorCode, M1Error, now_wall_ms,
    util::{ensure_private_dir, lock_exclusive_path, sha256_hex, validate_id},
};
use wovra_net::{
    DeviceDirectory, DeviceEntry, Origin,
    http1::{HttpResponse, send_http_request},
    pki::{constant_time_eq, server_name_for_addr},
};

const PROVIDERS: [&str; 2] = ["github", "google"];
const CLIENT_ID: &str = "wovra-desktop";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ANSWER: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccountServiceConfig {
    Http {
        url: String,
        /// Plain HTTP to this computer, for tests.
        #[serde(default)]
        allow_insecure_loopback: bool,
    },
    /// Accounts kept in a private directory, for people who run everything themselves.
    LocalDirectory { path: PathBuf },
}

#[derive(Debug)]
pub enum ServiceError {
    /// The code, the verifier or the token was not accepted.
    Rejected,
    /// The session is not or no longer valid.
    Unauthorized,
    RateLimited,
    Unavailable(&'static str),
    Local(M1Error),
}

impl From<M1Error> for ServiceError {
    fn from(e: M1Error) -> Self {
        Self::Local(e)
    }
}

impl From<ServiceError> for M1Error {
    fn from(e: ServiceError) -> Self {
        let (code, text) = match e {
            ServiceError::Local(e) => return e,
            ServiceError::Rejected => {
                (ErrorCode::PolicyDenied, "ERR_AUTH_REJECTED: the account service did not accept this".into())
            }
            ServiceError::Unauthorized => {
                (ErrorCode::PolicyDenied, "ERR_ACCOUNT_SESSION_EXPIRED: sign in again".into())
            }
            ServiceError::RateLimited => {
                (ErrorCode::PolicyDenied, "ERR_RATE_LIMITED: too many attempts; wait a moment".to_owned())
            }
            ServiceError::Unavailable(why) => (
                ErrorCode::UpstreamUnavailable,
                format!("ERR_ACCOUNT_SERVICE_UNAVAILABLE: {why}; working offline is still possible"),
            ),
        };
        M1Error::new(code, text)
    }
}

type Answer<T> = Result<T, ServiceError>;

pub struct Session {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at_ms: Option<u64>,
    pub account_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

pub struct EmailChallenge {
    pub challenge_id: String,
    pub expires_in: Duration,
    /// How the code gets to the user.
    pub delivery: Value,
}

/// What proves that the sign-in started here and was completed by the user.
pub struct Grant<'a> {
    pub code: &'a str,
    pub challenge_id: Option<&'a str>,
    pub state: &'a str,
    pub verifier: &'a str,
}

pub fn normalize_email(text: &str) -> Result<String, M1Error> {
    let email = text.trim().to_lowercase();
    let fits = email.len() <= 254
        && email.split_once('@').is_some_and(|(user, host)| {
            !user.is_empty() && host.contains('.') && !host.contains('@') && !host.starts_with('.')
        })
        && !email.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | '"'));
    if fits { Ok(email) } else { Err(super::invalid("ERR_EMAIL_INVALID: enter an email address")) }
}

impl AccountServiceConfig {
    pub fn validate(&self) -> Result<(), M1Error> {
        match self {
            Self::Http { url, allow_insecure_loopback } => {
                checked_origin(url, ["https", "http"], *allow_insecure_loopback).map(|_| ())
            }
            Self::LocalDirectory { path } if path.is_absolute() => Ok(()),
            Self::LocalDirectory { .. } => {
                Err(super::invalid("ERR_ACCOUNT_DIRECTORY_INVALID: name an absolute path"))
            }
        }
    }

    pub fn methods(&self) -> Vec<&'static str> {
        match self {
            Self::Http { .. } => vec!["email", "oauth"],
            Self::LocalDirectory { .. } => vec!["email"],
        }
    }

    pub async fn start_email(&self, email: &str, state: &str, challenge: &str) -> Answer<EmailChallenge> {
        #[derive(Deserialize)]
        struct Sent {
            challenge_id: String,
            expires_in_secs: u64,
        }
        match self {
            Self::Http { .. } => {
                let body = json!({
                    "email": email, "state": state, "code_challenge": challenge,
                    "code_challenge_method": "S256", "redirect_uri": REDIRECT_URI, "client_id": CLIENT_ID,
                });
                let sent: Sent = self.ask("POST", "/v1/auth/email/start", None, Some(&body)).await?;
                validate_id("challenge", &sent.challenge_id).map_err(|_| malformed())?;
                Ok(EmailChallenge {
                    challenge_id: sent.challenge_id,
                    expires_in: Duration::from_secs(sent.expires_in_secs.clamp(1, 3600)),
                    delivery: json!({ "channel": "email" }),
                })
            }
            Self::LocalDirectory { path } => {
                let (email, state, challenge) = (email.to_owned(), state.to_owned(), challenge.to_owned());
                local(path, move |d, dir| d.start_email(dir, &email, &state, &challenge)).await
            }
        }
    }

    /// The page to open in the browser. It holds nothing that lets others sign in.
    pub fn authorize_url(&self, provider: &str, state: &str, challenge: &str) -> Result<String, M1Error> {
        let Self::Http { url, .. } = self else {
            return Err(super::invalid("ERR_AUTH_METHOD_UNSUPPORTED: a local directory has no sign-in page"));
        };
        if !PROVIDERS.contains(&provider) {
            return Err(super::invalid("ERR_AUTH_PROVIDER_INVALID: use github or google"));
        }
        Ok(format!(
            "{}/v1/auth/authorize?response_type=code&client_id={CLIENT_ID}&provider={provider}&state={state}\
             &code_challenge={challenge}&code_challenge_method=S256&redirect_uri=wovra%3A%2F%2Fauth%2Fcallback",
            url.trim_end_matches('/')
        ))
    }

    pub async fn exchange(&self, g: Grant<'_>) -> Answer<Session> {
        match self {
            Self::Http { .. } => {
                let mut body = json!({
                    "grant_type": if g.challenge_id.is_some() { "email_code" } else { "authorization_code" },
                    "code": g.code, "state": g.state, "code_verifier": g.verifier,
                    "redirect_uri": REDIRECT_URI, "client_id": CLIENT_ID,
                });
                if let Some(id) = g.challenge_id {
                    body["challenge_id"] = id.into();
                }
                self.token(&body).await
            }
            Self::LocalDirectory { path } => {
                let id = g.challenge_id.unwrap_or_default().to_owned();
                let (code, state, verifier) = (g.code.to_owned(), g.state.to_owned(), g.verifier.to_owned());
                local(path, move |d, dir| d.exchange(dir, &id, &code, &state, &verifier)).await
            }
        }
    }

    pub async fn refresh(&self, refresh_token: &str) -> Answer<Session> {
        match self {
            Self::Http { .. } => {
                let body = json!({ "grant_type": "refresh_token", "refresh_token": refresh_token,
                                   "client_id": CLIENT_ID });
                self.token(&body).await
            }
            Self::LocalDirectory { .. } => Err(ServiceError::Rejected),
        }
    }

    async fn token(&self, body: &Value) -> Answer<Session> {
        #[derive(Deserialize)]
        struct Granted {
            access_token: String,
            refresh_token: Option<String>,
            expires_in_secs: Option<u64>,
            account: Account,
        }
        #[derive(Deserialize)]
        struct Account {
            account_id: String,
            email: Option<String>,
            display_name: Option<String>,
        }
        let g: Granted = match self.ask("POST", "/v1/auth/token", None, Some(body)).await {
            Err(ServiceError::Unauthorized) => return Err(ServiceError::Rejected),
            other => other?,
        };
        // It goes into a header later.
        let token_ok = |t: &str| (16..=8192).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic());
        if !token_ok(&g.access_token) || g.refresh_token.as_deref().is_some_and(|t| !token_ok(t)) {
            return Err(malformed());
        }
        validate_id("account", &g.account.account_id).map_err(|_| malformed())?;
        Ok(Session {
            access_token: g.access_token,
            refresh_token: g.refresh_token,
            expires_at_ms: g.expires_in_secs.map(|s| now_wall_ms().saturating_add(s.saturating_mul(1000))),
            account_id: g.account.account_id,
            email: g.account.email.and_then(|e| normalize_email(&e).ok()),
            display_name: g.account.display_name.map(|n| clean_name(&n)).filter(|n| !n.is_empty()),
        })
    }

    pub async fn devices(&self, token: &str) -> Answer<Vec<DeviceEntry>> {
        match self {
            Self::Http { .. } => {
                let v: Value = self.ask("GET", "/v1/devices", Some(token), None).await?;
                Ok(DeviceDirectory::parse(&v.to_string()).map_err(|_| malformed())?.devices)
            }
            Self::LocalDirectory { path } => {
                let token = token.to_owned();
                local(path, move |d, _| Ok(d.signed_in(&token)?.listed())).await
            }
        }
    }

    pub async fn register(&self, token: &str, entry: &DeviceEntry) -> Answer<()> {
        match self {
            Self::Http { .. } => {
                let body = serde_json::to_value(entry).map_err(M1Error::from)?;
                let _: Value = self.ask("POST", "/v1/devices/register", Some(token), Some(&body)).await?;
                Ok(())
            }
            Self::LocalDirectory { path } => {
                let (token, entry) = (token.to_owned(), entry.clone());
                local(path, move |d, _| d.signed_in(&token)?.register(entry)).await
            }
        }
    }

    /// Whether the account had a device matching both `device_id` and `expected_key` (either exact
    /// Ed25519 public key or explicit `None` for keyless entries) and revoked it atomically.
    /// HTTP calls the dedicated `/v1/devices/revoke_conditional` endpoint (which legacy ID-only
    /// servers do not implement, so they return 404 without mutating any device) and still requires
    /// explicit `key_matched` confirmation in the response; it never falls back to `/v1/devices/revoke`.
    pub async fn revoke(&self, token: &str, device_id: &str, expected_key: Option<&str>) -> Answer<bool> {
        match self {
            Self::Http { .. } => {
                #[derive(Deserialize)]
                struct Revoked {
                    found: bool,
                    #[serde(default)]
                    key_matched: Option<bool>,
                }
                let body = json!({
                    "device_id": device_id,
                    "expected_ed25519_pubkey": expected_key,
                });
                let r: Revoked =
                    self.ask("POST", "/v1/devices/revoke_conditional", Some(token), Some(&body)).await?;
                match (r.found, r.key_matched) {
                    (true, Some(true)) => Ok(true),
                    (false, Some(_)) => Ok(false),
                    _ => Err(ServiceError::Unavailable("conditional device key revocation not confirmed")),
                }
            }
            Self::LocalDirectory { path } => {
                let (token, id, expected_key) =
                    (token.to_owned(), device_id.to_owned(), expected_key.map(ToOwned::to_owned));
                local(path, move |d, _| Ok(d.signed_in(&token)?.revoke(&id, expected_key.as_deref()))).await
            }
        }
    }

    /// Ends a session as far as possible. It is already forgotten here.
    pub async fn sign_out(&self, token: &str) {
        match self {
            Self::Http { .. } => {
                let _: Answer<Value> =
                    self.ask("POST", "/v1/auth/sign_out", Some(token), Some(&json!({}))).await;
            }
            Self::LocalDirectory { path } => {
                let token = token.to_owned();
                let _ = local(path, move |d, _| {
                    d.sign_out(&token);
                    Ok(())
                })
                .await;
            }
        }
    }

    async fn ask<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Answer<T> {
        let Self::Http { url, allow_insecure_loopback } = self else { return Err(malformed()) };
        let origin = checked_origin(url, ["https", "http"], *allow_insecure_loopback)?;
        let answer = tokio::time::timeout(HTTP_TIMEOUT, send(&origin, method, path, token, body))
            .await
            .map_err(|_| ServiceError::Unavailable("it did not answer in time"))??;
        // A redirect is not followed: it could carry a code or a token somewhere else.
        match answer.status {
            200..=299 if answer.body.is_empty() => serde_json::from_str("{}").map_err(|_| malformed()),
            200..=299 => serde_json::from_slice(&answer.body).map_err(|_| malformed()),
            401 => Err(ServiceError::Unauthorized),
            400 | 403 | 404 | 422 => Err(ServiceError::Rejected),
            429 => Err(ServiceError::RateLimited),
            _ => Err(ServiceError::Unavailable("it reported an error")),
        }
    }
}

fn malformed() -> ServiceError {
    ServiceError::Unavailable("its answer was not understood")
}

async fn send(
    origin: &Origin,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Answer<HttpResponse> {
    let body = body.map(Value::to_string).unwrap_or_default();
    let bearer = token.map(|t| format!("Bearer {t}"));
    let mut headers = vec![("Accept", "application/json"), ("Content-Type", "application/json")];
    headers.extend(bearer.as_deref().map(|b| ("Authorization", b)));
    let unreachable = |_| ServiceError::Unavailable("it cannot be reached");
    let tcp = TcpStream::connect((origin.host.as_str(), origin.port)).await.map_err(unreachable)?;
    let host = origin.authority();
    let answer = if origin.secure {
        let config = crate::egress::tls_config()
            .map_err(|_| ServiceError::Unavailable("this computer has no trusted root certificates"))?;
        let name = server_name_for_addr(&host).map_err(|_| malformed())?;
        let mut tls = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(|_| ServiceError::Unavailable("its certificate could not be verified"))?;
        send_http_request(&mut tls, method, path, &host, &headers, body.as_bytes(), MAX_ANSWER).await
    } else {
        let mut tcp = tcp;
        send_http_request(&mut tcp, method, path, &host, &headers, body.as_bytes(), MAX_ANSWER).await
    };
    answer.map_err(|_| ServiceError::Unavailable("its answer was incomplete"))
}

// ---------------------------------------------------------------------------- Local directory

const FILE: &str = "directory.json";
const CODE_TTL_MS: u64 = 600_000;
const SESSION_TTL_MS: u64 = 90 * 24 * 3600 * 1000;
const MAX_OPEN_CODES: usize = 5;
const MAX_WRONG: u32 = 5;
const MAX_DEVICES: usize = 256;
/// Devices report every minute.
const ONLINE_FOR_MS: u64 = 150_000;

/// Contents of the directory file. Codes and tokens are kept as digests only.
#[derive(Default, Serialize, Deserialize)]
struct Directory {
    version: u32,
    accounts: Vec<LocalAccount>,
    challenges: Vec<Challenge>,
}

#[derive(Serialize, Deserialize)]
struct LocalAccount {
    account_id: String,
    email: String,
    created_at_ms: u64,
    sessions: Vec<LocalSession>,
    devices: Vec<DeviceEntry>,
}

#[derive(Serialize, Deserialize)]
struct LocalSession {
    token_sha256: String,
    expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct Challenge {
    challenge_id: String,
    email: String,
    code_sha256: String,
    state_sha256: String,
    code_challenge: String,
    expires_at_ms: u64,
    wrong: u32,
}

/// Runs `f` on the directory while no other daemon uses it. Changes are kept also if `f` fails,
/// so that a wrong code counts.
async fn local<T: Send + 'static>(
    path: &Path,
    f: impl FnOnce(&mut Directory, &Path) -> Answer<T> + Send + 'static,
) -> Answer<T> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let dir = ensure_private_dir(&path)?;
        let Some(_lock) = lock_exclusive_path(&dir.join("directory.lock")).map_err(M1Error::from)? else {
            return Err(ServiceError::Unavailable("another program is using the account directory"));
        };
        let file = dir.join(FILE);
        let mut d: Directory = match fs::read(&file) {
            Ok(raw) => serde_json::from_slice(&raw).map_err(M1Error::from)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Directory { version: 1, ..Default::default() }
            }
            Err(e) => return Err(M1Error::from(e).into()),
        };
        if d.version != 1 {
            return Err(ServiceError::Unavailable("the account directory was made by a newer version"));
        }
        d.forget_expired(&dir);
        let out = f(&mut d, &dir);
        write_private(&dir, &file, &serde_json::to_vec(&d).map_err(M1Error::from)?)?;
        out
    })
    .await
    .map_err(|e| M1Error::new(ErrorCode::Internal, e.to_string()))?
}

/// `NamedTempFile` makes files only the user can read.
fn write_private(dir: &Path, file: &Path, bytes: &[u8]) -> Result<(), M1Error> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(file).map_err(|e| M1Error::from(e.error))?;
    Ok(())
}

fn code_file(dir: &Path, challenge_id: &str) -> PathBuf {
    dir.join(format!("{challenge_id}.code.txt"))
}

impl Directory {
    fn forget_expired(&mut self, dir: &Path) {
        let now = now_wall_ms();
        self.challenges.retain(|c| {
            let keep = now < c.expires_at_ms && c.wrong < MAX_WRONG;
            if !keep {
                let _ = fs::remove_file(code_file(dir, &c.challenge_id));
            }
            keep
        });
        for a in &mut self.accounts {
            a.sessions.retain(|s| now < s.expires_at_ms);
        }
    }

    /// Nobody can send mail here. The code is left in the directory: whoever can read it has the
    /// right to use the directory anyway.
    fn start_email(
        &mut self,
        dir: &Path,
        email: &str,
        state: &str,
        challenge: &str,
    ) -> Answer<EmailChallenge> {
        if self.challenges.iter().filter(|c| c.email == email).count() >= MAX_OPEN_CODES {
            return Err(ServiceError::RateLimited);
        }
        let id = format!("code-{}", random_hex(8)?);
        let raw = random_hex(8)?;
        let code = u64::from_str_radix(&raw, 16).map_err(|_| malformed())? % 100_000_000;
        let code = format!("{code:08}");
        let file = code_file(dir, &id);
        write_private(dir, &file, format!("Wovra sign-in code for {email}: {code}\n").as_bytes())?;
        self.challenges.push(Challenge {
            code_sha256: sha256_hex(format!("{id}:{code}").as_bytes()),
            state_sha256: sha256_hex(state.as_bytes()),
            challenge_id: id.clone(),
            email: email.to_owned(),
            code_challenge: challenge.to_owned(),
            expires_at_ms: now_wall_ms() + CODE_TTL_MS,
            wrong: 0,
        });
        Ok(EmailChallenge {
            challenge_id: id,
            expires_in: Duration::from_millis(CODE_TTL_MS),
            delivery: json!({ "channel": "local_file", "path": file }),
        })
    }

    fn exchange(&mut self, dir: &Path, id: &str, code: &str, state: &str, verifier: &str) -> Answer<Session> {
        let same = |a: &str, b: &str| constant_time_eq(a.as_bytes(), b.as_bytes());
        let at = self.challenges.iter().position(|c| c.challenge_id == id).ok_or(ServiceError::Rejected)?;
        let c = &mut self.challenges[at];
        if !same(&c.code_sha256, &sha256_hex(format!("{id}:{code}").as_bytes()))
            || !same(&c.state_sha256, &sha256_hex(state.as_bytes()))
            || !same(&c.code_challenge, &super::pkce_challenge(verifier))
        {
            c.wrong += 1;
            return Err(ServiceError::Rejected);
        }
        let email = self.challenges.remove(at).email;
        let _ = fs::remove_file(code_file(dir, id));
        let now = now_wall_ms();
        let at = match self.accounts.iter().position(|a| a.email == email) {
            Some(at) => at,
            None => {
                self.accounts.push(LocalAccount {
                    account_id: format!("local-{}", random_hex(8)?),
                    email: email.clone(),
                    created_at_ms: now,
                    sessions: vec![],
                    devices: vec![],
                });
                self.accounts.len() - 1
            }
        };
        let (token, expires_at_ms) = (random_b64(32)?, now + SESSION_TTL_MS);
        self.accounts[at]
            .sessions
            .push(LocalSession { token_sha256: sha256_hex(token.as_bytes()), expires_at_ms });
        Ok(Session {
            access_token: token,
            refresh_token: None,
            expires_at_ms: Some(expires_at_ms),
            account_id: self.accounts[at].account_id.clone(),
            email: Some(email),
            display_name: None,
        })
    }

    fn signed_in(&mut self, token: &str) -> Answer<&mut LocalAccount> {
        let digest = sha256_hex(token.as_bytes());
        self.accounts
            .iter_mut()
            .find(|a| {
                a.sessions.iter().any(|s| constant_time_eq(s.token_sha256.as_bytes(), digest.as_bytes()))
            })
            .ok_or(ServiceError::Unauthorized)
    }

    fn sign_out(&mut self, token: &str) {
        let digest = sha256_hex(token.as_bytes());
        for a in &mut self.accounts {
            a.sessions.retain(|s| s.token_sha256 != digest);
        }
    }
}

impl LocalAccount {
    fn listed(&self) -> Vec<DeviceEntry> {
        let now = now_wall_ms();
        let online = |d: &DeviceEntry| {
            !d.revoked && d.last_seen_ms.is_some_and(|t| now.saturating_sub(t) < ONLINE_FOR_MS)
        };
        self.devices.iter().map(|d| DeviceEntry { online: online(d), ..d.clone() }).collect()
    }

    fn register(&mut self, mut entry: DeviceEntry) -> Answer<()> {
        entry.validate().map_err(|_| ServiceError::Rejected)?;
        entry.last_seen_ms = Some(now_wall_ms());
        let full = self.devices.len() >= MAX_DEVICES;
        match self.devices.iter_mut().find(|d| d.device_id == entry.device_id) {
            // A revoked device does not come back by reporting again.
            Some(d) if d.revoked => return Err(ServiceError::Rejected),
            Some(d) => *d = entry,
            None if full => return Err(ServiceError::Rejected),
            None => self.devices.push(entry),
        }
        Ok(())
    }

    fn revoke(&mut self, device_id: &str, expected_key: Option<&str>) -> bool {
        let found = self
            .devices
            .iter_mut()
            .find(|d| d.device_id == device_id && d.ed25519_pubkey.as_deref() == expected_key);
        found.map(|d| (d.revoked, d.relay_ticket_id) = (true, None)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use wovra_net::{DevicePlatform, DeviceRole};

    #[test]
    fn addresses_of_people() {
        assert_eq!(normalize_email(" Me@Example.COM ").unwrap(), "me@example.com");
        for bad in ["", "me", "me@", "@x.y", "a b@x.y", "a@b@x.y", "a@xy", "<a@x.y>", "a@x.y\r\nBcc: b@x.y"] {
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn a_local_directory_asks_for_code_state_and_verifier_and_keeps_only_digests() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("accounts");
        let s = AccountServiceConfig::LocalDirectory { path: path.clone() };
        let sent = s.start_email("me@x.y", "st", &super::super::pkce_challenge("ver")).await.unwrap();
        let file = sent.delivery["path"].as_str().unwrap().to_owned();
        let text = fs::read_to_string(&file).unwrap();
        let code = text.trim().rsplit(' ').next().unwrap().to_owned();
        let id = sent.challenge_id.as_str();
        let grant = |code, state, verifier| Grant { code, challenge_id: Some(id), state, verifier };
        for (c, st, v) in [("00000000x", "st", "ver"), (&code, "other", "ver"), (&code, "st", "other")] {
            assert!(matches!(s.exchange(grant(c, st, v)).await, Err(ServiceError::Rejected)));
        }
        let session = s.exchange(grant(&code, "st", "ver")).await.unwrap();
        assert!(!Path::new(&file).exists());
        assert!(matches!(s.exchange(grant(&code, "st", "ver")).await, Err(ServiceError::Rejected)), "once");
        let kept = fs::read_to_string(path.join(FILE)).unwrap();
        assert!(!kept.contains(&session.access_token) && !kept.contains(&code));
        s.sign_out(&session.access_token).await;
        assert!(matches!(s.devices(&session.access_token).await, Err(ServiceError::Unauthorized)));
    }

    #[tokio::test]
    async fn guessing_a_local_code_ends_after_a_few_attempts() {
        let tmp = tempfile::tempdir().unwrap();
        let s = AccountServiceConfig::LocalDirectory { path: tmp.path().join("accounts") };
        let sent = s.start_email("me@x.y", "st", &super::super::pkce_challenge("ver")).await.unwrap();
        let text = fs::read_to_string(sent.delivery["path"].as_str().unwrap()).unwrap();
        let code = text.trim().rsplit(' ').next().unwrap();
        let grant =
            |code| Grant { code, challenge_id: Some(&sent.challenge_id), state: "st", verifier: "ver" };
        for _ in 0..MAX_WRONG {
            assert!(s.exchange(grant("wrong")).await.is_err());
        }
        assert!(matches!(s.exchange(grant(code)).await, Err(ServiceError::Rejected)));
        for _ in 0..MAX_OPEN_CODES {
            s.start_email("me@x.y", "st", "c").await.unwrap();
        }
        assert!(matches!(s.start_email("me@x.y", "st", "c").await, Err(ServiceError::RateLimited)));
    }

    #[tokio::test]
    async fn local_directory_revoke_checks_ed25519_pubkey_under_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let s = AccountServiceConfig::LocalDirectory { path: tmp.path().join("accounts") };
        let sent = s.start_email("me@x.y", "st", &super::super::pkce_challenge("ver")).await.unwrap();
        let text = fs::read_to_string(sent.delivery["path"].as_str().unwrap()).unwrap();
        let code = text.trim().rsplit(' ').next().unwrap();
        let session = s
            .exchange(Grant { code, challenge_id: Some(&sent.challenge_id), state: "st", verifier: "ver" })
            .await
            .unwrap();
        let mk = |key: Option<&str>| DeviceEntry {
            device_id: "phone".into(),
            display_name: "Phone".into(),
            platform: DevicePlatform::Ios,
            role: DeviceRole::IosCompanion,
            online: true,
            last_seen_ms: None,
            lan_addrs: vec![],
            relay_ticket_id: None,
            ed25519_pubkey: key.map(ToOwned::to_owned),
            revoked: false,
        };
        let k1 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([11u8; 32]);
        let k2 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([22u8; 32]);
        s.register(&session.access_token, &mk(Some(&k1))).await.unwrap();
        // Same ID replaced with K2 before revoke runs:
        s.register(&session.access_token, &mk(Some(&k2))).await.unwrap();
        // Revoking K1 or keyless None MUST NOT revoke K2!
        assert!(!s.revoke(&session.access_token, "phone", Some(&k1)).await.unwrap());
        assert!(!s.revoke(&session.access_token, "phone", None).await.unwrap());
        let list = s.devices(&session.access_token).await.unwrap();
        assert!(!list[0].revoked, "K2 must stay active when revoking K1/None");
        // Exact K2 revoke succeeds:
        assert!(s.revoke(&session.access_token, "phone", Some(&k2)).await.unwrap());
        let list = s.devices(&session.access_token).await.unwrap();
        assert!(list[0].revoked);
    }
}
