//! APNs provider tokens, the background-push request and the transport boundary.

use crate::{AppEnvironment, OpaqueWakePayload, PushError, RedactedToken, Result};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http::{HeaderValue, Method, Request, Version, header};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use serde::Serialize;
use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    sync::{Mutex, PoisonError},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// APNs rejects provider tokens older than 60 minutes; refresh before that.
pub const TOKEN_REFRESH_SECS: u64 = 50 * 60;
/// APNs throttles providers that replace their token more often than every 20 minutes.
pub const TOKEN_MIN_REFRESH_SECS: u64 = 20 * 60;
/// How long APNs may hold a wake for an offline phone. After that the next sync covers it.
const WAKE_EXPIRY_SECS: u64 = 60 * 60;

/// APNs server credentials: team id, key id and the `.p8` P-256 signing key.
///
/// The PKCS#8 bytes are zeroized on drop. `ring` does not wipe its own parsed key, so it is
/// only built while signing and never kept.
pub struct ApnsCredentials {
    team_id: String,
    key_id: String,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl ZeroizeOnDrop for ApnsCredentials {}

impl fmt::Debug for ApnsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApnsCredentials")
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("pkcs8", &"<redacted>")
            .finish()
    }
}

impl ApnsCredentials {
    /// Parses the text of an Apple `AuthKey_<KEYID>.p8` file.
    pub fn from_p8_pem(team_id: &str, key_id: &str, pem: &str) -> Result<Self> {
        let body = pem
            .split_once("-----BEGIN PRIVATE KEY-----")
            .and_then(|(_, rest)| rest.split_once("-----END PRIVATE KEY-----"))
            .map(|(body, _)| body)
            .ok_or(PushError::InvalidSigningKey)?;
        let mut compact = Zeroizing::new(String::with_capacity(body.len()));
        compact.extend(body.chars().filter(|c| !c.is_ascii_whitespace()));
        let der =
            Zeroizing::new(STANDARD.decode(compact.as_bytes()).map_err(|_| PushError::InvalidSigningKey)?);
        Self::from_pkcs8_der(team_id, key_id, der)
    }

    pub fn from_pkcs8_der(team_id: &str, key_id: &str, pkcs8: Zeroizing<Vec<u8>>) -> Result<Self> {
        for (id, field) in [(team_id, "team_id"), (key_id, "key_id")] {
            if id.len() != 10 || !id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
                return Err(PushError::InvalidField(field));
            }
        }
        let credentials = Self { team_id: team_id.to_owned(), key_id: key_id.to_owned(), pkcs8 };
        credentials.key_pair(&SystemRandom::new())?;
        Ok(credentials)
    }

    fn key_pair(&self, rng: &SystemRandom) -> Result<EcdsaKeyPair> {
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.pkcs8, rng)
            .map_err(|_| PushError::InvalidSigningKey)
    }

    fn sign_jwt(&self, issued_at_s: u64) -> Result<Zeroizing<String>> {
        #[derive(Serialize)]
        struct Header<'a> {
            alg: &'a str,
            kid: &'a str,
        }
        #[derive(Serialize)]
        struct Claims<'a> {
            iss: &'a str,
            iat: u64,
        }
        let header = serde_json::to_vec(&Header { alg: "ES256", kid: &self.key_id })?;
        let claims = serde_json::to_vec(&Claims { iss: &self.team_id, iat: issued_at_s })?;
        let signing_input = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(claims));
        let rng = SystemRandom::new();
        let signature = self
            .key_pair(&rng)?
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| PushError::SigningFailed)?;
        Ok(Zeroizing::new(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))))
    }
}

struct CachedToken {
    jwt: Zeroizing<String>,
    issued_at_s: u64,
}

/// Issues provider tokens and reuses each one for [`TOKEN_REFRESH_SECS`].
pub struct ProviderTokenSigner {
    credentials: ApnsCredentials,
    cached: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for ProviderTokenSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderTokenSigner")
            .field("credentials", &self.credentials)
            .field("cached", &"<redacted>")
            .finish()
    }
}

impl ProviderTokenSigner {
    pub fn new(credentials: ApnsCredentials) -> Self {
        Self { credentials, cached: Mutex::new(None) }
    }

    /// Current token for wall-clock time `now_s` (Unix seconds). A token dated in the future,
    /// after the clock was set back, is replaced because APNs would reject it.
    pub fn token(&self, now_s: u64) -> Result<Zeroizing<String>> {
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = &*cached
            && now_s.checked_sub(c.issued_at_s).is_some_and(|age| age < TOKEN_REFRESH_SECS)
        {
            return Ok(c.jwt.clone());
        }
        let jwt = self.credentials.sign_jwt(now_s)?;
        *cached = Some(CachedToken { jwt: jwt.clone(), issued_at_s: now_s });
        Ok(jwt)
    }

    /// Drops a token APNs called expired, but not so often that APNs throttles us.
    pub fn invalidate(&self, now_s: u64) {
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if cached.as_ref().is_some_and(|c| now_s.saturating_sub(c.issued_at_s) >= TOKEN_MIN_REFRESH_SECS) {
            *cached = None;
        }
    }
}

/// The app bundle id used as `apns-topic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsTopic(String);

impl ApnsTopic {
    pub fn new(bundle_id: &str) -> Result<Self> {
        if bundle_id.is_empty()
            || bundle_id.len() > 155
            || !bundle_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(PushError::InvalidField("apns_topic"));
        }
        Ok(Self(bundle_id.to_owned()))
    }
}

/// One background push. It can only be built from an [`OpaqueWakePayload`], so there is no way
/// to attach an alert, title or body.
pub struct ApnsRequest {
    host: &'static str,
    device_token: RedactedToken,
    provider_token: Zeroizing<String>,
    topic: String,
    collapse_id: String,
    expiration_s: u64,
    body: Vec<u8>,
}

impl fmt::Debug for ApnsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApnsRequest")
            .field("host", &self.host)
            .field("device_token", &self.device_token)
            .field("provider_token", &"<redacted>")
            .field("topic", &self.topic)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl ApnsRequest {
    pub fn background_wake(
        env: AppEnvironment,
        device_token: RedactedToken,
        provider_token: Zeroizing<String>,
        topic: &ApnsTopic,
        payload: &OpaqueWakePayload,
    ) -> Result<Self> {
        #[derive(Serialize)]
        struct Aps {
            #[serde(rename = "content-available")]
            content_available: u8,
        }
        #[derive(Serialize)]
        struct Body<'a> {
            aps: Aps,
            wovra: &'a OpaqueWakePayload,
        }
        Ok(Self {
            host: env.apns_host().ok_or(PushError::PushUnavailable)?,
            device_token,
            provider_token,
            topic: topic.0.clone(),
            collapse_id: payload.workspace_hash_prefix.as_str().to_owned(),
            expiration_s: (payload.issued_at_ms / 1000).saturating_add(WAKE_EXPIRY_SECS),
            body: serde_json::to_vec(&Body { aps: Aps { content_available: 1 }, wovra: payload })?,
        })
    }

    pub fn host(&self) -> &'static str {
        self.host
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The exact HTTP/2 request for a network transport.
    ///
    /// The URI contains the device token, so do not log the result.
    pub fn to_http_request(&self) -> Result<Request<Vec<u8>>> {
        let mut auth =
            HeaderValue::from_str(&Zeroizing::new(format!("bearer {}", self.provider_token.as_str())))
                .map_err(|_| PushError::InvalidField("provider_token"))?;
        auth.set_sensitive(true);
        Request::builder()
            .method(Method::POST)
            .version(Version::HTTP_2)
            .uri(format!("https://{}/3/device/{}", self.host, self.device_token.expose()))
            .header(header::AUTHORIZATION, auth)
            .header("apns-topic", &self.topic)
            .header("apns-push-type", "background")
            // APNs requires priority 5 for background pushes.
            .header("apns-priority", "5")
            .header("apns-expiration", self.expiration_s)
            .header("apns-collapse-id", &self.collapse_id)
            .header(header::CONTENT_TYPE, "application/json")
            .body(self.body.clone())
            .map_err(|_| PushError::InvalidField("apns_request"))
    }
}

/// Status and `reason` of an APNs response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsResponse {
    pub status: u16,
    pub reason: Option<String>,
}

impl ApnsResponse {
    pub fn ok() -> Self {
        Self { status: 200, reason: None }
    }

    pub fn error(status: u16, reason: &str) -> Self {
        Self { status, reason: Some(reason.to_owned()) }
    }

    /// The token will never work again. `DeviceTokenNotForTopic` is excluded because a
    /// misconfigured gateway topic would otherwise wipe every registration.
    pub(crate) fn token_is_dead(&self) -> bool {
        self.status == 410 || (self.status == 400 && self.reason.as_deref() == Some("BadDeviceToken"))
    }

    pub(crate) fn provider_token_expired(&self) -> bool {
        self.status == 403 && self.reason.as_deref() == Some("ExpiredProviderToken")
    }
}

/// The connection to APNs failed. Carries no request detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("APNs transport unavailable")]
pub struct TransportError;

/// Sends a prepared request to APNs. A network implementation sends
/// [`ApnsRequest::to_http_request`] over TLS and HTTP/2.
///
/// `send` and the first poll of its future run under the registration lock, so they must not
/// call back into the same [`crate::PushService`] or block.
pub trait ApnsTransport: Send + Sync + 'static {
    fn send(
        &self,
        request: ApnsRequest,
    ) -> impl Future<Output = std::result::Result<ApnsResponse, TransportError>> + Send;
}

/// Records requests and replays scripted responses (then `200`). For tests and local runs.
#[derive(Debug, Default)]
pub struct InMemoryApnsTransport {
    sent: Mutex<Vec<ApnsRequest>>,
    script: Mutex<VecDeque<std::result::Result<ApnsResponse, TransportError>>>,
}

impl InMemoryApnsTransport {
    pub fn respond_next(&self, response: std::result::Result<ApnsResponse, TransportError>) {
        self.script.lock().unwrap_or_else(PoisonError::into_inner).push_back(response);
    }

    /// Takes every request recorded so far.
    pub fn take_sent(&self) -> Vec<ApnsRequest> {
        std::mem::take(&mut *self.sent.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl ApnsTransport for InMemoryApnsTransport {
    async fn send(&self, request: ApnsRequest) -> std::result::Result<ApnsResponse, TransportError> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner).push(request);
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(Ok(ApnsResponse::ok()))
    }
}
