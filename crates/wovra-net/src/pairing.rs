//! Two-minute single-use QR pairing protocol (ADR §6.1).
//!
//! Security properties:
//! - 256-bit CSPRNG invite token; Home stores ONLY SHA-256(token) in `HomeDb`.
//! - Joining device pins Home's TLS 1.3 leaf cert SHA-256 fingerprint (`home_cert_fp`) from QR.
//! - Joining device generates its Ed25519 key pair locally and proves possession via both
//!   PKCS#10 CSR and a domain-separated Proof-of-Possession signature over
//!   `(workspace, token, home_cert_fp, client_pubkey)`.
//! - Both sides independently derive the 6-digit SAS short code:
//!   `SHA-256("wovra-pair-v1" || workspace || home_cert_fp || client_pubkey || pairing_nonce)`.
//! - Approval consumes the invite and inserts the device in ONE atomic SQLite transaction.

pub use crate::relay_transport::RelayRoute as PairingRelayEndpoint;
use crate::relay_transport::{RelayCredential, RouteSelector, Transport};
use crate::{
    error::{NetError, Result},
    http1::{MAX_PAIRING_BODY_BYTES, send_http_request},
    origin::is_host_port,
    pki::{
        constant_time_eq, ed25519_pubkey_from_pem, ed25519_sign_pem, generate_client_keypair_and_csr,
        pairing_client_config, random_bytes, server_name_for_addr,
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wovra_protocol::{hex, sha256};
use wovra_relay::TicketPurpose;

pub const DEFAULT_INVITE_TTL_SECS: u64 = 120;
pub const MAX_INVITE_TTL_SECS: u64 = 120;
pub const MIN_INVITE_TTL_SECS: u64 = 10;

pub fn now_wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// JSON payload encoded into Home's pairing QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrPairingPayload {
    pub v: u32,
    pub workspace: String,
    pub pairing_addr: String,
    pub sync_addr: String,
    pub home_cert_fp: String,
    pub token: String,
    pub expires_at_ms: u64,
}

impl QrPairingPayload {
    pub fn validate(&self, now_ms: u64) -> Result<()> {
        if self.v != 1 {
            return Err(NetError::PairingFailed(format!("unsupported pairing QR version {}", self.v)));
        }
        if self.workspace.trim().is_empty()
            || self.pairing_addr.trim().is_empty()
            || self.sync_addr.trim().is_empty()
            || self.token.trim().is_empty()
        {
            return Err(NetError::PairingFailed("incomplete pairing QR payload".into()));
        }
        if !is_host_port(&self.pairing_addr) || !is_host_port(&self.sync_addr) {
            return Err(NetError::PairingFailed("invalid address in pairing QR".into()));
        }
        let fp = self.home_cert_fp.trim();
        if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NetError::PairingFailed("malformed home_cert_fp in QR".into()));
        }
        if now_ms >= self.expires_at_ms {
            return Err(NetError::PairingFailed("pairing invite has expired".into()));
        }
        Ok(())
    }
}

/// The direct TLS addresses and optional outer relay route advertised by Home.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingEndpoints {
    pub pairing_addr: String,
    pub sync_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<PairingRelayEndpoint>,
}

/// QR v2 carries an inner pairing invite and an independently scoped outer route ticket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrPayloadV2 {
    pub v: u32,
    pub workspace_id: String,
    pub endpoints: PairingEndpoints,
    pub home_cert_fp: String,
    pub invite_token: String,
    pub expires_at_ms: u64,
    pub pairing_route_ticket: Option<String>,
}

impl QrPayloadV2 {
    pub fn validate(&self, now_ms: u64) -> Result<()> {
        if self.v != 2 {
            return Err(NetError::PairingFailed("expected a v2 pairing QR".into()));
        }
        self.direct().validate(now_ms)?;
        match (&self.endpoints.relay, &self.pairing_route_ticket) {
            (None, None) => Ok(()),
            (Some(relay), Some(ticket)) if !ticket.trim().is_empty() && ticket != &self.invite_token => {
                relay.validate()
            }
            _ => Err(NetError::PairingFailed("invalid or conflated pairing relay credentials".into())),
        }
    }

    pub fn relay_credential(&self) -> Option<RelayCredential> {
        self.endpoints
            .relay
            .clone()
            .zip(self.pairing_route_ticket.clone())
            .map(|(route, ticket)| RelayCredential::new(route, ticket))
    }

    fn direct(&self) -> QrPairingPayload {
        QrPairingPayload {
            v: 1,
            workspace: self.workspace_id.clone(),
            pairing_addr: self.endpoints.pairing_addr.clone(),
            sync_addr: self.endpoints.sync_addr.clone(),
            home_cert_fp: self.home_cert_fp.clone(),
            token: self.invite_token.clone(),
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// Credentials handed to the caller's secure persistence callback before pickup is acknowledged.
#[derive(Clone, Serialize, Deserialize)]
pub struct PairedCredentialsV2 {
    pub identity: PairedIdentity,
    pub device_route_ticket: Option<String>,
}

/// Created by Home when the operator requests a new 2-minute pairing QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedInvite {
    pub invite_id: String,
    pub qr_payload: String,
    pub expires_at_ms: u64,
    pub home_cert_fp: String,
    pub pairing_addr: String,
    pub sync_addr: String,
}

/// Client-side pairing session returned by `pair_begin` and passed to `pair_finish`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingSession {
    pub pairing_id: String,
    pub workspace: String,
    pub home_cert_fp: String,
    pub short_code: String,
    pub pairing_addr: String,
    pub sync_addr: String,
    pub client_key_pem: String,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub relay: Option<RelayCredential>,
}

/// Completed mTLS identity returned by `pair_finish` and stored in client Keychain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedIdentity {
    pub workspace: String,
    pub device_id: String,
    pub home_cert_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub sync_addr: String,
    pub home_cert_fp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayCredential>,
}

/// Wire request for `POST /v1/pair/begin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PairBeginRequest {
    #[serde(default)]
    pub receipt_ack: bool,
    pub workspace: String,
    pub token: String,
    pub device_name: String,
    pub client_pubkey_b64: String,
    pub csr_pem: String,
    pub pop_sig_b64: String,
}

/// Wire response for `POST /v1/pair/begin`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PairBeginResponse {
    pub pairing_id: String,
    pub pairing_nonce: String,
    pub expires_at_ms: u64,
}

/// Wire request for `POST /v1/pair/finish`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PairFinishRequest {
    pub pairing_id: String,
    pub short_code: String,
    pub finish_sig_b64: String,
}

/// Wire response for `POST /v1/pair/finish`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PairFinishResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_route_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<PairingRelayEndpoint>,
    pub status: String, // "pending" | "approved" | "rejected" | "expired"
    pub device_id: Option<String>,
    pub home_cert_pem: Option<String>,
    pub client_cert_pem: Option<String>,
    pub sync_addr: Option<String>,
    pub home_cert_fp: Option<String>,
    pub workspace: Option<String>,
    pub error: Option<String>,
}

/// Public summary of a pending pairing request shown on Home's trusted UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPairingSummary {
    pub pairing_id: String,
    pub invite_id: String,
    pub device_name: String,
    pub short_code: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Generates a 256-bit CSPRNG invite token and its SHA-256 hex digest.
pub fn generate_invite_token() -> Result<(String, String)> {
    let raw = random_bytes(32)?;
    let token = URL_SAFE_NO_PAD.encode(&raw);
    let token_hash = hash_invite_token(&token);
    Ok((token, token_hash))
}

pub fn hash_invite_token(token: &str) -> String {
    hex(&sha256(token.as_bytes()))
}

/// Computes the canonical 6-digit SAS short code independently on both client and Home.
pub fn compute_short_code(
    workspace: &str,
    home_cert_fp: &str,
    client_pubkey_raw: &[u8],
    pairing_nonce: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"wovra-pair-v1");
    h.update(workspace.as_bytes());
    h.update(home_cert_fp.to_ascii_lowercase().as_bytes());
    h.update(client_pubkey_raw);
    h.update(pairing_nonce.as_bytes());
    let digest = h.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{val:06}")
}

/// Canonical Proof-of-Possession bytes signed during `pair_begin`.
pub fn pop_begin_message(
    workspace: &str,
    token: &str,
    home_cert_fp: &str,
    client_pubkey_raw: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"wovra-pop-v1\0");
    msg.extend_from_slice(workspace.as_bytes());
    msg.push(0);
    msg.extend_from_slice(token.as_bytes());
    msg.push(0);
    msg.extend_from_slice(home_cert_fp.to_ascii_lowercase().as_bytes());
    msg.push(0);
    msg.extend_from_slice(client_pubkey_raw);
    msg
}

/// Canonical Proof-of-Possession bytes signed during `pair_finish`.
pub fn pop_finish_message(
    pairing_id: &str,
    workspace: &str,
    home_cert_fp: &str,
    short_code: &str,
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"wovra-pair-finish-v1\0");
    msg.extend_from_slice(pairing_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(workspace.as_bytes());
    msg.push(0);
    msg.extend_from_slice(home_cert_fp.to_ascii_lowercase().as_bytes());
    msg.push(0);
    msg.extend_from_slice(short_code.as_bytes());
    msg
}

/// Per-source and global token-bucket rate limiter protecting the public pairing port.
#[derive(Serialize, Deserialize)]
pub(crate) struct PairAckRequest {
    pub pairing_id: String,
    pub short_code: String,
    pub signature_b64: String,
}

pub(crate) fn pop_ack_message(
    pairing_id: &str,
    workspace: &str,
    fingerprint: &str,
    short_code: &str,
) -> Vec<u8> {
    let mut message = b"wovra:pair:ack:v2\0".to_vec();
    message.extend(pop_finish_message(pairing_id, workspace, fingerprint, short_code));
    message
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub per_ip_capacity: f64,
    pub per_ip_refill_per_sec: f64,
    pub global_capacity: f64,
    pub global_refill_per_sec: f64,
    pub max_concurrent: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_ip_capacity: 20.0,
            per_ip_refill_per_sec: 2.0,
            global_capacity: 100.0,
            global_refill_per_sec: 10.0,
            max_concurrent: 16,
        }
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(cap: f64, now: Instant) -> Self {
        Self { tokens: cap, last: now }
    }

    fn take(&mut self, cap: f64, refill_per_sec: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(cap);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    cfg: RateLimitConfig,
    global: Bucket,
    per_ip: HashMap<IpAddr, Bucket>,
}

impl RateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        let now = Instant::now();
        let global = Bucket::new(cfg.global_capacity, now);
        Self { cfg, global, per_ip: HashMap::new() }
    }

    pub fn allow(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        // Keep per-IP map bounded against source-IP exhaustion.
        if self.per_ip.len() > 4096 {
            self.per_ip.retain(|_, b| now.saturating_duration_since(b.last) < Duration::from_secs(300));
        }
        let ip_bucket = self.per_ip.entry(ip).or_insert_with(|| Bucket::new(self.cfg.per_ip_capacity, now));
        if !ip_bucket.take(self.cfg.per_ip_capacity, self.cfg.per_ip_refill_per_sec, now) {
            return false;
        }
        self.global.take(self.cfg.global_capacity, self.cfg.global_refill_per_sec, now)
    }
}

/// Client step 1: parses QR JSON, pins `home_cert_fp` over Server-Auth TLS 1.3, generates
/// a local Ed25519 key pair + PoP signature, submits `/v1/pair/begin`, and independently
/// derives the 6-digit SAS short code.
pub async fn pair_begin(qr_payload: &str, device_name: &str) -> Result<PairingSession> {
    let qr: QrPairingPayload = serde_json::from_str(qr_payload)
        .map_err(|e| NetError::PairingFailed(format!("invalid QR JSON: {e}")))?;
    qr.validate(now_wall_ms())?;
    begin_with_transport(qr, device_name, false, None).await
}

pub async fn pair_begin_v2(
    qr_payload: &str,
    device_name: &str,
    routes: Option<&RouteSelector>,
) -> Result<PairingSession> {
    let qr: QrPayloadV2 = serde_json::from_str(qr_payload)?;
    qr.validate(now_wall_ms())?;
    if let Some(routes) = routes
        && !qr.endpoints.relay.as_ref().zip(qr.pairing_route_ticket.as_deref()).is_some_and(
            |(endpoint, ticket)| routes.matches_pairing_credential(&endpoint.home_route_id, ticket),
        )
    {
        return Err(NetError::PairingFailed("relay does not match the v2 QR pairing credential".into()));
    }
    let credential = qr.relay_credential();
    let configured = if routes.is_none() { pairing_selector(credential.as_ref())? } else { None };
    let mut session =
        begin_with_transport(qr.direct(), device_name, true, routes.or(configured.as_ref())).await?;
    session.relay = credential;
    Ok(session)
}

fn pairing_selector(credential: Option<&RelayCredential>) -> Result<Option<RouteSelector>> {
    credential
        .cloned()
        .map(|credential| RouteSelector::configured(credential, TicketPurpose::Pairing, None))
        .transpose()
}

async fn begin_with_transport(
    qr: QrPairingPayload,
    device_name: &str,
    receipt_ack: bool,
    routes: Option<&RouteSelector>,
) -> Result<PairingSession> {
    let device_name = device_name.trim();
    if device_name.is_empty() || device_name.len() > 120 {
        return Err(NetError::PairingFailed("device_name must be 1..=120 characters".into()));
    }
    let (client_key_pem, csr_pem, pubkey_raw) = generate_client_keypair_and_csr(device_name)?;
    let pop_msg = pop_begin_message(&qr.workspace, &qr.token, &qr.home_cert_fp, &pubkey_raw);
    let pop_sig = ed25519_sign_pem(&client_key_pem, &pop_msg)?;

    let req = PairBeginRequest {
        receipt_ack,
        workspace: qr.workspace.clone(),
        token: qr.token.clone(),
        device_name: device_name.to_owned(),
        client_pubkey_b64: URL_SAFE_NO_PAD.encode(&pubkey_raw),
        csr_pem,
        pop_sig_b64: URL_SAFE_NO_PAD.encode(&pop_sig),
    };
    let body = serde_json::to_vec(&req)?;

    let mut tls = connect_pairing(&qr.pairing_addr, &qr.home_cert_fp, routes).await.map_err(|error| {
        if let NetError::TlsUntrusted(message) = error { NetError::PairingFailed(message) } else { error }
    })?;

    let resp = send_http_request(
        &mut tls,
        "POST",
        "/v1/pair/begin",
        &qr.pairing_addr,
        &[("Content-Type", "application/json")],
        &body,
        MAX_PAIRING_BODY_BYTES,
    )
    .await?;

    if resp.status == 429 {
        return Err(NetError::RateLimited("pairing rate limit exceeded".into()));
    }
    if resp.status != 200 {
        let msg = extract_error_msg(&resp.body);
        return Err(NetError::PairingFailed(format!("pair_begin rejected (HTTP {}): {msg}", resp.status)));
    }
    let parsed: PairBeginResponse = serde_json::from_slice(&resp.body)
        .map_err(|e| NetError::PairingFailed(format!("invalid pair_begin response: {e}")))?;

    let short_code = compute_short_code(&qr.workspace, &qr.home_cert_fp, &pubkey_raw, &parsed.pairing_nonce);

    Ok(PairingSession {
        pairing_id: parsed.pairing_id,
        workspace: qr.workspace,
        home_cert_fp: qr.home_cert_fp.to_ascii_lowercase(),
        short_code,
        pairing_addr: qr.pairing_addr,
        sync_addr: qr.sync_addr,
        client_key_pem,
        expires_at_ms: parsed.expires_at_ms,
        relay: None,
    })
}

/// Client step 2: polls Home's pairing port over TLS 1.3 (pinned to `home_cert_fp`) with
/// a PoP signature until the Home operator approves or rejects the pairing, or it expires.
pub async fn pair_finish(session: &PairingSession) -> Result<PairedIdentity> {
    pair_finish_with_timeout(session, Duration::from_secs(120)).await
}

pub async fn pair_finish_with_timeout(
    session: &PairingSession,
    max_wait: Duration,
) -> Result<PairedIdentity> {
    Ok(finish_with_transport(session, max_wait, None).await?.identity)
}

/// Acknowledges pickup only after the caller has durably stored both the identity and route ticket.
pub async fn pair_finish_v2(
    session: &PairingSession,
    max_wait: Duration,
    routes: Option<&RouteSelector>,
    persist: impl FnOnce(&PairedCredentialsV2) -> Result<()>,
) -> Result<PairedCredentialsV2> {
    let configured = if routes.is_none() { pairing_selector(session.relay.as_ref())? } else { None };
    let routes = routes.or(configured.as_ref());
    let credentials = finish_with_transport(session, max_wait, routes).await?;
    persist(&credentials)?;
    pair_ack_v2(session, routes).await?;
    Ok(credentials)
}

/// Picks up v2 credentials without acknowledging them. Use this when the caller's secure
/// storage lives across an FFI boundary, then call `pair_ack_v2` after it commits.
pub async fn pair_pickup_v2(
    session: &PairingSession,
    max_wait: Duration,
    routes: Option<&RouteSelector>,
) -> Result<PairedCredentialsV2> {
    let configured = if routes.is_none() { pairing_selector(session.relay.as_ref())? } else { None };
    finish_with_transport(session, max_wait, routes.or(configured.as_ref())).await
}

/// Retries a lost ACK after the caller has saved the credentials.
pub async fn pair_ack_v2(session: &PairingSession, routes: Option<&RouteSelector>) -> Result<()> {
    let configured = if routes.is_none() { pairing_selector(session.relay.as_ref())? } else { None };
    let routes = routes.or(configured.as_ref());
    let message =
        pop_ack_message(&session.pairing_id, &session.workspace, &session.home_cert_fp, &session.short_code);
    let request = PairAckRequest {
        pairing_id: session.pairing_id.clone(),
        short_code: session.short_code.clone(),
        signature_b64: URL_SAFE_NO_PAD.encode(ed25519_sign_pem(&session.client_key_pem, &message)?),
    };
    let mut tls = connect_pairing(&session.pairing_addr, &session.home_cert_fp, routes).await?;
    let response = send_http_request(
        &mut tls,
        "POST",
        "/v1/pair/ack",
        &session.pairing_addr,
        &[("Content-Type", "application/json")],
        &serde_json::to_vec(&request)?,
        MAX_PAIRING_BODY_BYTES,
    )
    .await?;
    if response.status != 200 {
        return Err(NetError::PairingFailed(format!("pickup ACK rejected (HTTP {})", response.status)));
    }
    Ok(())
}

async fn connect_pairing(
    addr: &str,
    fingerprint: &str,
    routes: Option<&RouteSelector>,
) -> Result<tokio_rustls::client::TlsStream<Transport>> {
    let tls_cfg = pairing_client_config(fingerprint)?;
    let sni = server_name_for_addr(addr)?;
    let handshake = |stream| {
        let connector = TlsConnector::from(tls_cfg.clone());
        let sni = sni.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, stream))
                .await
                .map_err(|_| NetError::Network("pairing TLS handshake timed out".into()))?
                .map_err(|e| NetError::TlsUntrusted(format!("pairing TLS handshake failed: {e}")))
        }
    };
    if let Some(routes) = routes {
        return routes.connect(addr, TicketPurpose::Pairing, handshake).await;
    }
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| NetError::Network("pairing connection timed out".into()))??;
    handshake(Transport::Tcp(tcp)).await
}

async fn finish_with_transport(
    session: &PairingSession,
    max_wait: Duration,
    routes: Option<&RouteSelector>,
) -> Result<PairedCredentialsV2> {
    let deadline = Instant::now() + max_wait;
    let msg = pop_finish_message(
        &session.pairing_id,
        &session.workspace,
        &session.home_cert_fp,
        &session.short_code,
    );
    let sig = ed25519_sign_pem(&session.client_key_pem, &msg)?;
    let _ = ed25519_pubkey_from_pem(&session.client_key_pem)?;
    let req = PairFinishRequest {
        pairing_id: session.pairing_id.clone(),
        short_code: session.short_code.clone(),
        finish_sig_b64: URL_SAFE_NO_PAD.encode(&sig),
    };
    let body = serde_json::to_vec(&req)?;
    let mut backoff_ms: u64 = 400;
    loop {
        if now_wall_ms() >= session.expires_at_ms || Instant::now() >= deadline {
            return Err(NetError::PairingFailed("pairing timed out or expired".into()));
        }
        let mut tls = match connect_pairing(&session.pairing_addr, &session.home_cert_fp, routes).await {
            Ok(tls) => tls,
            Err(NetError::Network(_) | NetError::Io(_)) => {
                let delay =
                    Duration::from_millis(backoff_ms).min(deadline.saturating_duration_since(Instant::now()));
                if delay.is_zero() {
                    return Err(NetError::Network("pairing finish connect timed out".into()));
                }
                tokio::time::sleep(delay).await;
                backoff_ms = (backoff_ms * 2).min(1500);
                continue;
            }
            Err(error) => return Err(error),
        };

        let resp = match send_http_request(
            &mut tls,
            "POST",
            "/v1/pair/finish",
            &session.pairing_addr,
            &[("Content-Type", "application/json")],
            &body,
            64 * 1024,
        )
        .await
        {
            Ok(r) => r,
            Err(NetError::Network(_)) | Err(NetError::Io(_)) => {
                // Lost response after approval: retry idempotently while unexpired.
                let sleep_dur =
                    Duration::from_millis(backoff_ms).min(deadline.saturating_duration_since(Instant::now()));
                if sleep_dur.is_zero() {
                    return Err(NetError::Network("pairing finish timed out".into()));
                }
                tokio::time::sleep(sleep_dur).await;
                backoff_ms = (backoff_ms * 2).min(1500);
                continue;
            }
            Err(e) => return Err(e),
        };

        if matches!(resp.status, 429 | 503) {
            let retry_after_secs = resp
                .header("retry-after")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(1)
                .clamp(1, 5);
            let wait = Duration::from_secs(retry_after_secs).max(Duration::from_millis(backoff_ms));
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || now_wall_ms() >= session.expires_at_ms {
                return Err(NetError::RateLimited("pairing rate limit exceeded".into()));
            }
            tokio::time::sleep(wait.min(remaining)).await;
            backoff_ms = (backoff_ms * 2).min(1500);
            continue;
        }
        if resp.status != 200 {
            let msg = extract_error_msg(&resp.body);
            return Err(NetError::PairingFailed(format!(
                "pair_finish rejected (HTTP {}): {msg}",
                resp.status
            )));
        }

        let parsed: PairFinishResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| NetError::PairingFailed(format!("invalid pair_finish response: {e}")))?;

        match parsed.status.as_str() {
            "approved" => {
                let device_id =
                    parsed.device_id.ok_or_else(|| NetError::PairingFailed("missing device_id".into()))?;
                let home_cert_pem = parsed
                    .home_cert_pem
                    .ok_or_else(|| NetError::PairingFailed("missing home_cert_pem".into()))?;
                let client_cert_pem = parsed
                    .client_cert_pem
                    .ok_or_else(|| NetError::PairingFailed("missing client_cert_pem".into()))?;
                let sync_addr = parsed.sync_addr.unwrap_or_else(|| session.sync_addr.clone());
                let home_cert_fp = parsed.home_cert_fp.unwrap_or_else(|| session.home_cert_fp.clone());
                if !constant_time_eq(
                    home_cert_fp.to_ascii_lowercase().as_bytes(),
                    session.home_cert_fp.to_ascii_lowercase().as_bytes(),
                ) {
                    return Err(NetError::TlsUntrusted("home_cert_fp mismatch in approved pairing".into()));
                }
                let scanned = session.relay.as_ref().map(|pairing| &pairing.route);
                if let Some((issued, scanned)) = parsed.relay.as_ref().zip(scanned)
                    && issued != scanned
                {
                    return Err(NetError::PairingFailed("approved relay differs from the pairing QR".into()));
                }
                let relay = parsed
                    .relay
                    .as_ref()
                    .or(scanned)
                    .zip(parsed.device_route_ticket.as_ref())
                    .map(|(route, ticket)| RelayCredential::new(route.clone(), ticket.clone()));
                return Ok(PairedCredentialsV2 {
                    device_route_ticket: parsed.device_route_ticket.clone(),
                    identity: PairedIdentity {
                        workspace: session.workspace.clone(),
                        device_id,
                        home_cert_pem,
                        client_cert_pem,
                        client_key_pem: session.client_key_pem.clone(),
                        sync_addr,
                        home_cert_fp: session.home_cert_fp.clone(),
                        relay,
                    },
                });
            }
            "pending" => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(NetError::PairingFailed("pairing timed out or expired".into()));
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms).min(remaining)).await;
                backoff_ms = (backoff_ms * 2).min(1500);
            }
            "rejected" => {
                return Err(NetError::PairingFailed(
                    parsed.error.unwrap_or_else(|| "pairing rejected by Home".into()),
                ));
            }
            "expired" => {
                return Err(NetError::PairingFailed("pairing expired".into()));
            }
            other => {
                return Err(NetError::PairingFailed(format!("unexpected pairing status {other}")));
            }
        }
    }
}

fn extract_error_msg(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned())
}
