//! Zero-trust separated credentials for `wovra-relay` (ADR-002 §3.2).
//!
//! Invariants:
//! - The relay NEVER holds any workspace CA key, TLS private key, or plaintext encryption key.
//! - Home authenticates route ownership via Ed25519 (`ring::signature::Ed25519KeyPair`) signing
//!   `(home_route_id, route_gen, home_ed25519_pubkey, timestamp_ms, nonce)` with replay protection.
//! - Per-device `device_route_ticket` and temporary `pairing_route_ticket` are strictly separated:
//!   * The relay stores ONLY SHA-256 digests of ticket secrets, compared in constant time.
//!   * Tickets are passed ONLY via `X-Wovra-Route-Ticket` header or first control frame, NEVER in URL queries.
//!   * `RedactedTicket` zeroizes secret material on drop and NEVER exposes plaintext in Display/Debug.
//!   * `pairing_route_ticket` has mandatory bounded TTL and can NEVER open a `DeviceStream`.
//!   * Revoking a single `ticket_id` affects ONLY that device; other online/offline devices are unaffected.
//!   * Planned rotation uses `(route_gen, durable_ack, bounded_overlap_window)`.

use crate::error::{RelayError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(unix)]
use std::{fs::File, io::Write};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// HTTP header used to carry a route ticket during WebSocket upgrade (never URL query!).
pub const HEADER_ROUTE_TICKET: &str = "x-wovra-route-ticket";

/// Optional HTTP header indicating ticket purpose (`device` or `pairing`). Defaults to `device`.
pub const HEADER_TICKET_PURPOSE: &str = "x-wovra-ticket-purpose";

/// Maximum allowed TTL for a `pairing_route_ticket` (2 minutes, aligned with QR v2).
pub const MAX_PAIRING_TICKET_TTL_MS: u64 = 120_000;

/// Maximum bounded overlap window during planned `route_gen` rotation (5 minutes).
pub const MAX_ROUTE_ROTATION_OVERLAP_MS: u64 = 300_000;

/// Default allowed clock skew for Home registration timestamps (±60 seconds).
pub const DEFAULT_REG_TIMESTAMP_SKEW_MS: u64 = 60_000;

/// Maximum entries retained in the registration replay cache.
const MAX_REPLAY_CACHE_ENTRIES: usize = 4096;

/// Domain separation prefix for Home Ed25519 registration proofs.
const HOME_REG_DOMAIN: &[u8] = b"wovra-relay-home-reg-v1\0";

/// Current wall-clock timestamp in milliseconds since Unix epoch.
pub fn now_wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// Generate `n` cryptographically random bytes using `ring::rand::SystemRandom`.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut out = vec![0u8; n];
    rng.fill(&mut out).map_err(|_| RelayError::Protocol("CSPRNG failure".into()))?;
    Ok(out)
}

/// Generate a URL-safe base64 high-entropy random token (`num_bytes` of entropy).
pub fn random_token_b64(num_bytes: usize) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes(num_bytes)?))
}

/// Compute lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns a safe redacted log label for a raw ticket secret.
///
/// Uses only the first 8 hex characters of SHA-256(ticket), NEVER any substring of the secret.
pub fn redact_ticket_for_log(raw: &str) -> String {
    let hash = sha256_hex(raw.as_bytes());
    format!("ticket#{}..", &hash[..8])
}

/// Secret route ticket wrapper that zeroizes memory on drop and NEVER exposes
/// the raw secret in `Display` or `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedTicket {
    secret: String,
}

impl RedactedTicket {
    pub fn new(secret: impl Into<String>) -> Self {
        Self { secret: secret.into() }
    }

    /// Access the raw secret strictly for hashing or outbound header/frame encoding.
    pub fn expose_secret(&self) -> &str {
        &self.secret
    }

    /// Lowercase hex SHA-256 digest stored by the blind relay.
    pub fn sha256_hex(&self) -> String {
        sha256_hex(self.secret.as_bytes())
    }

    /// Short non-reversible identifier safe for logs and diagnostics.
    pub fn redacted_tag(&self) -> String {
        redact_ticket_for_log(&self.secret)
    }
}

impl Drop for RedactedTicket {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Display for RedactedTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RedactedTicket({})", self.redacted_tag())
    }
}

impl fmt::Debug for RedactedTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RedactedTicket({})", self.redacted_tag())
    }
}

/// Strictly rejects any ticket/credential passed in a URL query string.
///
/// Per ADR-002 §3.2, route tickets must ONLY be passed via `X-Wovra-Route-Ticket` header
/// or the first WebSocket control frame — NEVER in URL query parameters.
pub fn reject_ticket_in_query(uri: &http::Uri) -> Result<()> {
    let Some(query) = uri.query() else {
        return Ok(());
    };
    if query.is_empty() {
        return Ok(());
    }
    for pair in query.split('&') {
        let key = pair.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        if key.contains("ticket")
            || key.contains("token")
            || key.contains("auth")
            || key.contains("secret")
            || key.contains("key")
        {
            return Err(RelayError::TicketInQueryString);
        }
    }
    Err(RelayError::Protocol("query parameters are not permitted on relay endpoints".into()))
}

/// Strict scope separation between per-device stream tickets and temporary QR v2 pairing tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketPurpose {
    /// Post-pairing per-device revocable route ticket (`device_route_ticket`).
    DeviceStream,
    /// Temporary outer relay addressing ticket for QR v2 pairing (`pairing_route_ticket`).
    /// Bounded TTL + rate limited; NEVER usable as device auth or post-pairing stream ticket.
    Pairing,
}

impl TicketPurpose {
    pub fn as_header_value(self) -> &'static str {
        match self {
            Self::DeviceStream => "device",
            Self::Pairing => "pairing",
        }
    }

    pub fn from_header_value(v: &str) -> Result<Self> {
        match v.trim().to_ascii_lowercase().as_str() {
            "device" | "device_stream" => Ok(Self::DeviceStream),
            "pairing" => Ok(Self::Pairing),
            other => Err(RelayError::Protocol(format!("invalid {HEADER_TICKET_PURPOSE} value '{other}'"))),
        }
    }
}

/// Home-side Ed25519 registration identity.
///
/// Held ONLY on Home — the relay only ever observes the public key.
pub struct HomeRegistrationKey {
    pkcs8_der: Vec<u8>,
    keypair: Ed25519KeyPair,
}

impl Drop for HomeRegistrationKey {
    fn drop(&mut self) {
        self.pkcs8_der.zeroize();
    }
}

impl fmt::Debug for HomeRegistrationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeRegistrationKey").field("pubkey_b64", &self.public_key_b64()).finish()
    }
}

impl HomeRegistrationKey {
    /// Generate a fresh Ed25519 Home registration key pair.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| RelayError::Protocol("failed to generate Ed25519 keypair".into()))?;
        Self::from_pkcs8(doc.as_ref().to_vec())
    }

    /// Load an Ed25519 Home registration key pair from PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8_der: Vec<u8>) -> Result<Self> {
        let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8_der)
            .map_err(|_| RelayError::AuthFailed("invalid Ed25519 PKCS#8 key".into()))?;
        Ok(Self { pkcs8_der, keypair })
    }

    /// Raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        let raw = self.keypair.public_key().as_ref();
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        out
    }

    /// Base64url-encoded (no padding) Ed25519 public key.
    pub fn public_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.keypair.public_key().as_ref())
    }

    /// Sign a registration proof binding `(home_route_id, route_gen, home_ed25519_pubkey, timestamp_ms, nonce)`.
    pub fn sign_registration(
        &self,
        home_route_id: impl Into<String>,
        route_gen: u64,
        timestamp_ms: u64,
        nonce: impl Into<String>,
    ) -> HomeRegistrationProof {
        let home_route_id = home_route_id.into();
        let nonce = nonce.into();
        let pubkey_bytes = self.public_key_bytes();
        let pubkey_b64 = URL_SAFE_NO_PAD.encode(pubkey_bytes);
        let msg = canonical_home_reg_bytes(&home_route_id, route_gen, &pubkey_bytes, timestamp_ms, &nonce);
        let sig = self.keypair.sign(&msg);
        HomeRegistrationProof {
            home_route_id,
            route_gen,
            home_ed25519_pubkey_b64: pubkey_b64,
            timestamp_ms,
            nonce,
            signature_b64: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        }
    }
}

/// Ed25519-signed Home registration proof sent to the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeRegistrationProof {
    pub home_route_id: String,
    pub route_gen: u64,
    pub home_ed25519_pubkey_b64: String,
    pub timestamp_ms: u64,
    pub nonce: String,
    pub signature_b64: String,
}

fn canonical_home_reg_bytes(
    home_route_id: &str,
    route_gen: u64,
    pubkey_bytes: &[u8; 32],
    timestamp_ms: u64,
    nonce: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HOME_REG_DOMAIN.len() + home_route_id.len() + nonce.len() + 64);
    out.extend_from_slice(HOME_REG_DOMAIN);
    out.extend_from_slice(&(home_route_id.len() as u32).to_be_bytes());
    out.extend_from_slice(home_route_id.as_bytes());
    out.extend_from_slice(&route_gen.to_be_bytes());
    out.extend_from_slice(pubkey_bytes);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(&(nonce.len() as u32).to_be_bytes());
    out.extend_from_slice(nonce.as_bytes());
    out
}

/// Bounded nonce replay-protection cache for Home registration proofs.
#[derive(Debug, Default)]
pub struct ReplayProtector {
    seen: HashMap<String, u64>,
    ttl_ms: u64,
}

impl ReplayProtector {
    pub fn new(ttl_ms: u64) -> Self {
        Self { seen: HashMap::new(), ttl_ms }
    }

    /// Record `nonce` at `now_ms`, returning `Err(ReplayDetected)` if already seen.
    pub fn check_and_record(&mut self, nonce: &str, now_ms: u64) -> Result<()> {
        let cutoff = now_ms.saturating_sub(self.ttl_ms);
        self.seen.retain(|_, ts| *ts >= cutoff);
        if self.seen.contains_key(nonce) {
            return Err(RelayError::ReplayDetected);
        }
        if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            // Evict oldest entry to keep memory strictly bounded.
            if let Some(oldest_key) = self.seen.iter().min_by_key(|(_, ts)| *ts).map(|(k, _)| k.clone()) {
                self.seen.remove(&oldest_key);
            }
        }
        self.seen.insert(nonce.to_string(), now_ms);
        Ok(())
    }
}

/// Parameters required to verify a Home Ed25519 registration proof.
#[derive(Debug, Clone, Copy)]
pub struct HomeRegistrationVerifyContext<'a> {
    pub expected_home_route_id: &'a str,
    pub expected_challenge_nonce: &'a str,
    pub pinned_pubkey: Option<&'a [u8; 32]>,
    pub min_route_gen: u64,
    pub now_ms: u64,
    pub max_skew_ms: u64,
}

/// Verify an Ed25519 Home registration proof against challenge nonce, clock skew,
/// replay cache, pinned public key, and `route_gen` monotonicity.
pub fn verify_home_registration(
    proof: &HomeRegistrationProof,
    ctx: &HomeRegistrationVerifyContext<'_>,
    replay: &mut ReplayProtector,
) -> Result<[u8; 32]> {
    if proof.home_route_id != ctx.expected_home_route_id {
        return Err(RelayError::AuthFailed("home_route_id mismatch in registration proof".into()));
    }
    if proof.route_gen == 0 || proof.route_gen < ctx.min_route_gen {
        return Err(RelayError::AuthFailed(format!(
            "stale route_gen {} (expected >= {})",
            proof.route_gen,
            ctx.min_route_gen.max(1)
        )));
    }
    if proof.nonce.is_empty() || proof.nonce != ctx.expected_challenge_nonce {
        return Err(RelayError::AuthFailed("registration challenge nonce mismatch".into()));
    }
    let skew = ctx.now_ms.abs_diff(proof.timestamp_ms);
    if skew > ctx.max_skew_ms {
        return Err(RelayError::AuthFailed(format!(
            "registration timestamp skew {skew}ms exceeds max {}ms",
            ctx.max_skew_ms
        )));
    }

    let pubkey_vec = URL_SAFE_NO_PAD
        .decode(&proof.home_ed25519_pubkey_b64)
        .map_err(|_| RelayError::AuthFailed("malformed home_ed25519_pubkey_b64".into()))?;
    let pubkey: [u8; 32] = pubkey_vec
        .try_into()
        .map_err(|_| RelayError::AuthFailed("home Ed25519 pubkey must be 32 bytes".into()))?;

    if let Some(expected) = ctx.pinned_pubkey
        && !bool::from(expected.ct_eq(&pubkey))
    {
        return Err(RelayError::AuthFailed(
            "home Ed25519 public key does not match pinned route owner".into(),
        ));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(&proof.signature_b64)
        .map_err(|_| RelayError::AuthFailed("malformed registration signature_b64".into()))?;

    let msg = canonical_home_reg_bytes(
        &proof.home_route_id,
        proof.route_gen,
        &pubkey,
        proof.timestamp_ms,
        &proof.nonce,
    );
    UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(&msg, &sig_bytes)
        .map_err(|_| RelayError::AuthFailed("Ed25519 registration signature invalid".into()))?;

    replay.check_and_record(&proof.nonce, ctx.now_ms)?;
    Ok(pubkey)
}

/// Ticket record registered by Home on the blind relay.
///
/// Notice that ONLY `ticket_hash_sha256` (never the raw secret) is transmitted to or stored on the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedTicketRecord {
    pub ticket_id: String,
    pub purpose: TicketPurpose,
    /// Lowercase 64-char hex SHA-256 of the raw secret ticket.
    pub ticket_hash_sha256: String,
    pub route_gen: u64,
    /// Mandatory for `TicketPurpose::Pairing` (bounded by `MAX_PAIRING_TICKET_TTL_MS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// Maximum simultaneous active streams for this ticket.
    pub max_concurrent_streams: u32,
}

impl IssuedTicketRecord {
    pub fn validate(&self, now_ms: u64) -> Result<()> {
        if self.ticket_id.trim().is_empty() || self.ticket_id.len() > 128 {
            return Err(RelayError::Protocol("invalid ticket_id".into()));
        }
        if self.ticket_hash_sha256.len() != 64
            || !self.ticket_hash_sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(RelayError::Protocol("ticket_hash_sha256 must be 64 lowercase hex chars".into()));
        }
        if self.route_gen == 0 {
            return Err(RelayError::Protocol("ticket route_gen must be >= 1".into()));
        }
        if self.max_concurrent_streams == 0 {
            return Err(RelayError::Protocol("max_concurrent_streams must be >= 1".into()));
        }
        if self.purpose == TicketPurpose::Pairing {
            let Some(exp) = self.expires_at_ms else {
                return Err(RelayError::TicketScopeViolation(
                    "pairing_route_ticket must carry a bounded expires_at_ms".into(),
                ));
            };
            if exp > now_ms.saturating_add(MAX_PAIRING_TICKET_TTL_MS + 5_000) {
                return Err(RelayError::TicketScopeViolation(format!(
                    "pairing_route_ticket TTL exceeds max {MAX_PAIRING_TICKET_TTL_MS}ms"
                )));
            }
        }
        Ok(())
    }
}

/// Home-side helper for issuing separated per-device and pairing route tickets.
pub struct TicketIssuer;

impl TicketIssuer {
    /// Issue a per-device revocable `device_route_ticket` (256-bit CSPRNG secret).
    pub fn issue_device_ticket(
        ticket_id: impl Into<String>,
        route_gen: u64,
        expires_at_ms: Option<u64>,
        max_concurrent_streams: u32,
    ) -> Result<(RedactedTicket, IssuedTicketRecord)> {
        let raw = format!("wvr_dev_{}", random_token_b64(32)?);
        let secret = RedactedTicket::new(raw);
        let record = IssuedTicketRecord {
            ticket_id: ticket_id.into(),
            purpose: TicketPurpose::DeviceStream,
            ticket_hash_sha256: secret.sha256_hex(),
            route_gen,
            expires_at_ms,
            max_concurrent_streams: max_concurrent_streams.max(1),
        };
        Ok((secret, record))
    }

    /// Issue a bounded-TTL `pairing_route_ticket` strictly for QR v2 outer relay addressing.
    pub fn issue_pairing_ticket(
        ticket_id: impl Into<String>,
        route_gen: u64,
        ttl_ms: u64,
        now_ms: u64,
        max_concurrent_streams: u32,
    ) -> Result<(RedactedTicket, IssuedTicketRecord)> {
        if ttl_ms == 0 || ttl_ms > MAX_PAIRING_TICKET_TTL_MS {
            return Err(RelayError::TicketScopeViolation(format!(
                "pairing_route_ticket TTL {ttl_ms}ms must be within 1..={MAX_PAIRING_TICKET_TTL_MS}ms"
            )));
        }
        let raw = format!("wvr_pair_{}", random_token_b64(32)?);
        let secret = RedactedTicket::new(raw);
        let record = IssuedTicketRecord {
            ticket_id: ticket_id.into(),
            purpose: TicketPurpose::Pairing,
            ticket_hash_sha256: secret.sha256_hex(),
            route_gen,
            expires_at_ms: Some(now_ms.saturating_add(ttl_ms)),
            max_concurrent_streams: max_concurrent_streams.clamp(1, 4),
        };
        Ok((secret, record))
    }
}

/// Verified ticket identity returned by `TicketRegistry::authenticate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedTicket {
    pub ticket_id: String,
    pub purpose: TicketPurpose,
    pub route_gen: u64,
    pub max_concurrent_streams: u32,
}

/// Result of planned `route_gen` rotation on the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRotationResult {
    pub active_route_gen: u64,
    pub previous_route_gen: Option<u64>,
    pub overlap_until_ms: u64,
    pub durable_ack_id: String,
}

/// Immutable receipt of the latest planned route rotation for idempotent lost-ACK replay.
///
/// Stored independently of mutable active-overlap eligibility so pruning an expired overlap
/// never mutates the receipt, and replaying the receipt after `overlap_until_ms` never
/// reactivates the expired overlap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationReceipt {
    pub new_route_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_route_gen: Option<u64>,
    pub overlap_until_ms: u64,
    pub durable_ack_id: String,
}

/// Durable non-secret route metadata persisted across server restart or DO hibernation.
///
/// Never stores workspace CA keys, TLS keys, plaintext secrets, or raw tickets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableRouteMetadata {
    pub home_route_id: String,
    /// Strictly monotonic durable revision number guarding against stale delayed saves.
    #[serde(default)]
    pub durable_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_home_pubkey_b64: Option<String>,
    pub current_route_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_route_gen: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_durable_ack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rotation_receipt: Option<RotationReceipt>,
}

/// Pluggable durable storage for non-secret route ownership and planned rotation metadata.
///
/// Implementations enforce strictly monotonic `durable_rev` (and non-decreasing `current_route_gen`)
/// so a stale delayed write can never overwrite a newer acknowledged registration or rotation.
pub trait RouteMetadataStore: Send + Sync {
    fn load(&self, home_route_id: &str) -> Result<Option<DurableRouteMetadata>>;
    fn save(&self, meta: &DurableRouteMetadata) -> Result<()>;
}

fn check_monotonic_durable_update(
    existing: Option<&DurableRouteMetadata>,
    incoming: &DurableRouteMetadata,
) -> Result<()> {
    if let Some(prev) = existing {
        if incoming.durable_rev <= prev.durable_rev {
            return Err(RelayError::Storage(format!(
                "stale durable_rev {} <= existing {} for route '{}'",
                incoming.durable_rev, prev.durable_rev, incoming.home_route_id
            )));
        }
        if incoming.current_route_gen < prev.current_route_gen {
            return Err(RelayError::Storage(format!(
                "stale current_route_gen {} < existing {} for route '{}'",
                incoming.current_route_gen, prev.current_route_gen, incoming.home_route_id
            )));
        }
    }
    Ok(())
}

/// In-memory `RouteMetadataStore` (default for embedded tests and DO-like durable storage simulation).
#[derive(Debug, Default)]
pub struct InMemoryRouteMetadataStore {
    entries: Mutex<HashMap<String, DurableRouteMetadata>>,
}

impl InMemoryRouteMetadataStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RouteMetadataStore for InMemoryRouteMetadataStore {
    fn load(&self, home_route_id: &str) -> Result<Option<DurableRouteMetadata>> {
        let map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Ok(map.get(home_route_id).cloned())
    }

    fn save(&self, meta: &DurableRouteMetadata) -> Result<()> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        check_monotonic_durable_update(map.get(&meta.home_route_id), meta)?;
        map.insert(meta.home_route_id.clone(), meta.clone());
        Ok(())
    }
}

/// Cross-platform crash-safe atomic `RouteMetadataStore` backed by SQLite
/// (`PRAGMA synchronous = FULL`, `BEGIN IMMEDIATE` transactions, monotonic `durable_rev` guard).
///
/// Works identically on macOS, Linux, and Windows with `#![forbid(unsafe_code)]`.
pub struct SqliteRouteMetadataStore {
    conn: Mutex<rusqlite::Connection>,
}

impl fmt::Debug for SqliteRouteMetadataStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteRouteMetadataStore").finish()
    }
}

impl SqliteRouteMetadataStore {
    /// Open or create a crash-safe SQLite durable route metadata store at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let conn = rusqlite::Connection::open(path)
            .map_err(|e| RelayError::Storage(format!("open sqlite metadata store: {e}")))?;
        Self::init_conn(conn)
    }

    /// Open an in-memory SQLite store (primarily for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = rusqlite::Connection::open_in_memory()
            .map_err(|e| RelayError::Storage(format!("open in-memory sqlite store: {e}")))?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: rusqlite::Connection) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS route_metadata (
                 home_route_id TEXT PRIMARY KEY NOT NULL,
                 durable_rev INTEGER NOT NULL,
                 current_route_gen INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             ) STRICT;",
        )
        .map_err(|e| RelayError::Storage(format!("init sqlite metadata schema: {e}")))?;
        Ok(Self { conn: Mutex::new(conn) })
    }
}

impl RouteMetadataStore for SqliteRouteMetadataStore {
    fn load(&self, home_route_id: &str) -> Result<Option<DurableRouteMetadata>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare_cached("SELECT payload_json FROM route_metadata WHERE home_route_id = ?1")
            .map_err(|e| RelayError::Storage(format!("prepare sqlite load: {e}")))?;
        let mut rows = stmt
            .query(rusqlite::params![home_route_id])
            .map_err(|e| RelayError::Storage(format!("query sqlite load: {e}")))?;
        let Some(row) = rows.next().map_err(|e| RelayError::Storage(format!("read sqlite row: {e}")))? else {
            return Ok(None);
        };
        let payload: String =
            row.get(0).map_err(|e| RelayError::Storage(format!("read sqlite payload column: {e}")))?;
        let meta: DurableRouteMetadata = serde_json::from_str(&payload)
            .map_err(|e| RelayError::Protocol(format!("corrupt sqlite route metadata: {e}")))?;
        if meta.home_route_id != home_route_id {
            return Err(RelayError::Protocol("route metadata home_route_id mismatch".into()));
        }
        Ok(Some(meta))
    }

    fn save(&self, meta: &DurableRouteMetadata) -> Result<()> {
        let payload = serde_json::to_string(meta)
            .map_err(|e| RelayError::Protocol(format!("serialize route metadata: {e}")))?;
        let rev_i64 = i64::try_from(meta.durable_rev)
            .map_err(|_| RelayError::Storage("durable_rev exceeds SQLite INTEGER range".into()))?;
        let gen_i64 = i64::try_from(meta.current_route_gen)
            .map_err(|_| RelayError::Storage("current_route_gen exceeds SQLite INTEGER range".into()))?;

        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| RelayError::Storage(format!("begin sqlite transaction: {e}")))?;

        let existing: Option<(i64, i64)> = {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT durable_rev, current_route_gen FROM route_metadata WHERE home_route_id = ?1",
                )
                .map_err(|e| RelayError::Storage(format!("prepare sqlite check: {e}")))?;
            let mut rows = stmt
                .query(rusqlite::params![&meta.home_route_id])
                .map_err(|e| RelayError::Storage(format!("query sqlite check: {e}")))?;
            match rows.next().map_err(|e| RelayError::Storage(format!("read sqlite check row: {e}")))? {
                Some(r) => {
                    let prev_rev: i64 =
                        r.get(0).map_err(|e| RelayError::Storage(format!("read prev durable_rev: {e}")))?;
                    let prev_gen: i64 =
                        r.get(1).map_err(|e| RelayError::Storage(format!("read prev route_gen: {e}")))?;
                    Some((prev_rev, prev_gen))
                }
                None => None,
            }
        };

        if let Some((prev_rev, prev_gen)) = existing {
            if rev_i64 <= prev_rev {
                return Err(RelayError::Storage(format!(
                    "stale durable_rev {} <= existing {} for route '{}'",
                    meta.durable_rev, prev_rev, meta.home_route_id
                )));
            }
            if gen_i64 < prev_gen {
                return Err(RelayError::Storage(format!(
                    "stale current_route_gen {} < existing {} for route '{}'",
                    meta.current_route_gen, prev_gen, meta.home_route_id
                )));
            }
        }

        tx.execute(
            "INSERT INTO route_metadata (home_route_id, durable_rev, current_route_gen, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(home_route_id) DO UPDATE SET
                 durable_rev = excluded.durable_rev,
                 current_route_gen = excluded.current_route_gen,
                 payload_json = excluded.payload_json",
            rusqlite::params![&meta.home_route_id, rev_i64, gen_i64, &payload],
        )
        .map_err(|e| RelayError::Storage(format!("upsert sqlite route metadata: {e}")))?;

        tx.commit().map_err(|e| RelayError::Storage(format!("commit sqlite route metadata: {e}")))?;
        Ok(())
    }
}

/// Atomic file-backed JSON + `fsync` + POSIX rename `RouteMetadataStore` (Unix only).
///
/// On non-Unix platforms (e.g. Windows), `save()` explicitly fails closed because POSIX atomic
/// overwrite via `rename` is unavailable; use [`SqliteRouteMetadataStore`] for cross-platform
/// crash-safe durability.
#[derive(Debug)]
pub struct FileRouteMetadataStore {
    dir: PathBuf,
    write_lock: Mutex<()>,
    #[cfg(unix)]
    tmp_counter: AtomicU64,
}

impl FileRouteMetadataStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            write_lock: Mutex::new(()),
            #[cfg(unix)]
            tmp_counter: AtomicU64::new(1),
        })
    }

    fn path_for(&self, home_route_id: &str) -> PathBuf {
        let hash = sha256_hex(home_route_id.as_bytes());
        self.dir.join(format!("route-{}.json", &hash[..32]))
    }

    fn load_unlocked(&self, home_route_id: &str) -> Result<Option<DurableRouteMetadata>> {
        let path = self.path_for(home_route_id);
        match fs::read(&path) {
            Ok(bytes) => {
                let meta: DurableRouteMetadata = serde_json::from_slice(&bytes)
                    .map_err(|e| RelayError::Protocol(format!("corrupt route metadata file: {e}")))?;
                if meta.home_route_id != home_route_id {
                    return Err(RelayError::Protocol("route metadata home_route_id mismatch".into()));
                }
                Ok(Some(meta))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(RelayError::Io(e)),
        }
    }
}

impl RouteMetadataStore for FileRouteMetadataStore {
    fn load(&self, home_route_id: &str) -> Result<Option<DurableRouteMetadata>> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load_unlocked(home_route_id)
    }

    #[cfg(unix)]
    fn save(&self, meta: &DurableRouteMetadata) -> Result<()> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let existing = self.load_unlocked(&meta.home_route_id)?;
        check_monotonic_durable_update(existing.as_ref(), meta)?;

        let final_path = self.path_for(&meta.home_route_id);
        let seq = self.tmp_counter.fetch_add(1, Ordering::Relaxed);
        let tmp_path = final_path.with_extension(format!("json.tmp.{seq}"));

        let payload = serde_json::to_vec_pretty(meta)
            .map_err(|e| RelayError::Protocol(format!("serialize route metadata: {e}")))?;

        let write_res = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(RelayError::Io(err));
        }

        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(RelayError::Io(err));
        }
        // Propagate parent directory fsync failure cleanly!
        let dir_file = File::open(&self.dir)?;
        dir_file.sync_all()?;
        Ok(())
    }

    #[cfg(not(unix))]
    fn save(&self, _meta: &DurableRouteMetadata) -> Result<()> {
        Err(RelayError::Storage(
            "atomic file metadata replacement requires Unix; use SqliteRouteMetadataStore on non-Unix platforms"
                .into(),
        ))
    }
}

/// Deterministic canonical SHA-256 digest of a complete `RevocationSync` snapshot
/// used to validate multi-chunk atomic revocation syncs.
pub fn compute_revocation_snapshot_digest(
    home_route_id: &str,
    route_gen: u64,
    sync_seq: u64,
    active_overlap: Option<(u64, u64)>,
    revoked_ticket_ids: &[String],
    active_tickets: &[IssuedTicketRecord],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"wovra-relay-revocation-sync-v1\0");
    hasher.update((home_route_id.len() as u32).to_be_bytes());
    hasher.update(home_route_id.as_bytes());
    hasher.update(route_gen.to_be_bytes());
    hasher.update(sync_seq.to_be_bytes());
    match active_overlap {
        Some((prev, exp)) => {
            hasher.update([1u8]);
            hasher.update(prev.to_be_bytes());
            hasher.update(exp.to_be_bytes());
        }
        None => hasher.update([0u8]),
    }
    hasher.update((revoked_ticket_ids.len() as u32).to_be_bytes());
    for id in revoked_ticket_ids {
        hasher.update((id.len() as u32).to_be_bytes());
        hasher.update(id.as_bytes());
    }
    hasher.update((active_tickets.len() as u32).to_be_bytes());
    for t in active_tickets {
        hasher.update((t.ticket_id.len() as u32).to_be_bytes());
        hasher.update(t.ticket_id.as_bytes());
        hasher.update([match t.purpose {
            TicketPurpose::DeviceStream => 1u8,
            TicketPurpose::Pairing => 2u8,
        }]);
        hasher.update(t.ticket_hash_sha256.as_bytes());
        hasher.update(t.route_gen.to_be_bytes());
        match t.expires_at_ms {
            Some(exp) => {
                hasher.update([1u8]);
                hasher.update(exp.to_be_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update(t.max_concurrent_streams.to_be_bytes());
    }
    hex_encode(&hasher.finalize())
}

/// Validated next rotation/receipt state computed by `TicketRegistry::validate_revocation_sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSyncRotationState {
    pub previous_route_gen: Option<(u64, u64)>,
    pub last_rotation_receipt: Option<RotationReceipt>,
}

/// Relay-side ticket hash registry with single-device revocation and planned route rotation.
#[derive(Debug, Default)]
pub struct TicketRegistry {
    /// Active (and historically known) tickets keyed by `ticket_id`.
    tickets: HashMap<String, IssuedTicketRecord>,
    /// Authoritative revoked `ticket_id` set synced from Home.
    revoked: HashSet<String>,
    /// Current active route generation.
    current_route_gen: u64,
    /// Mutable active overlap eligibility `(old_gen, overlap_until_ms)`.
    /// Pruned once expired without mutating `last_rotation_receipt`.
    previous_route_gen: Option<(u64, u64)>,
    /// Immutable receipt of the latest planned rotation for idempotent lost-ACK replay.
    last_rotation_receipt: Option<RotationReceipt>,
    /// Monotonic revocation sync sequence number.
    last_sync_seq: u64,
}

impl TicketRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn current_route_gen(&self) -> u64 {
        self.current_route_gen
    }

    pub fn previous_route_gen(&self) -> Option<(u64, u64)> {
        self.previous_route_gen
    }

    pub fn rotation_durable_ack_id(&self) -> Option<&str> {
        self.last_rotation_receipt.as_ref().map(|r| r.durable_ack_id.as_str())
    }

    pub fn last_rotation_receipt(&self) -> Option<&RotationReceipt> {
        self.last_rotation_receipt.as_ref()
    }

    pub fn last_sync_seq(&self) -> u64 {
        self.last_sync_seq
    }

    pub fn is_revoked(&self, ticket_id: &str) -> bool {
        self.revoked.contains(ticket_id)
    }

    /// Clear volatile in-memory ticket & revocation state (modeling DO hibernation eviction),
    /// while preserving durable rotation metadata (`current_route_gen`, `previous_route_gen`,
    /// `last_rotation_receipt`) just like DO durable storage.
    pub fn clear_for_hibernation(&mut self) {
        self.tickets.clear();
        self.revoked.clear();
        self.last_sync_seq = 0;
    }

    /// Restore durable rotation metadata loaded from `RouteMetadataStore` on restart/wake.
    ///
    /// Always preserves `last_rotation_receipt` verbatim (even if its overlap has expired),
    /// while populating mutable `previous_route_gen` ONLY if `now_ms <= overlap_expires_at_ms`.
    pub fn restore_durable_rotation(&mut self, meta: &DurableRouteMetadata, now_ms: u64) {
        self.current_route_gen = meta.current_route_gen;
        self.last_rotation_receipt = meta.last_rotation_receipt.clone().or_else(|| {
            meta.rotation_durable_ack_id.as_ref().map(|ack_id| RotationReceipt {
                new_route_gen: meta.current_route_gen,
                previous_route_gen: meta.previous_route_gen,
                overlap_until_ms: meta.overlap_expires_at_ms.unwrap_or(0),
                durable_ack_id: ack_id.clone(),
            })
        });
        self.previous_route_gen = match (meta.previous_route_gen, meta.overlap_expires_at_ms) {
            (Some(prev), Some(until)) if prev > 0 && prev < meta.current_route_gen && now_ms <= until => {
                Some((prev, until))
            }
            _ => None,
        };
    }

    /// Validate a `RevocationSync` without mutating state and return the resulting rotation
    /// and receipt state for pre-commit persistence.
    pub fn validate_revocation_sync(
        &self,
        route_gen: u64,
        sync_seq: u64,
        active_overlap: Option<(u64, u64)>,
        active_tickets: &[IssuedTicketRecord],
        now_ms: u64,
    ) -> Result<ValidatedSyncRotationState> {
        if route_gen < self.current_route_gen {
            return Err(RelayError::AuthFailed(format!(
                "stale route_gen {route_gen} in RevocationSync (current {})",
                self.current_route_gen
            )));
        }
        if sync_seq < self.last_sync_seq {
            return Err(RelayError::Protocol(format!(
                "stale RevocationSync seq {sync_seq} < {}",
                self.last_sync_seq
            )));
        }
        if let Some((prev_gen, until_ms)) = active_overlap {
            if prev_gen == 0 || prev_gen >= route_gen {
                return Err(RelayError::Protocol(format!(
                    "invalid active_overlap previous_route_gen {prev_gen} for route_gen {route_gen}"
                )));
            }
            if until_ms > now_ms.saturating_add(MAX_ROUTE_ROTATION_OVERLAP_MS + 5_000) {
                return Err(RelayError::Protocol(format!(
                    "active_overlap window exceeds max {MAX_ROUTE_ROTATION_OVERLAP_MS}ms"
                )));
            }
        }
        for t in active_tickets {
            t.validate(now_ms)?;
        }

        // Preserve immutable `last_rotation_receipt` unless route_gen moved past it.
        let next_receipt = self.last_rotation_receipt.clone().filter(|r| r.new_route_gen == route_gen);

        let next_overlap = match active_overlap {
            Some((prev_gen, until_ms)) if now_ms <= until_ms => Some((prev_gen, until_ms)),
            Some(_) => None,
            None => self
                .previous_route_gen
                .filter(|&(prev_gen, until_ms)| prev_gen > 0 && prev_gen < route_gen && now_ms <= until_ms),
        };

        Ok(ValidatedSyncRotationState {
            previous_route_gen: next_overlap,
            last_rotation_receipt: next_receipt,
        })
    }

    /// Apply Home's authoritative `RevocationSync` snapshot and optional active overlap window.
    pub fn apply_revocation_sync(
        &mut self,
        route_gen: u64,
        sync_seq: u64,
        active_overlap: Option<(u64, u64)>,
        revoked_ticket_ids: Vec<String>,
        active_tickets: Vec<IssuedTicketRecord>,
        now_ms: u64,
    ) -> Result<()> {
        let validated =
            self.validate_revocation_sync(route_gen, sync_seq, active_overlap, &active_tickets, now_ms)?;

        self.current_route_gen = route_gen;
        self.last_sync_seq = sync_seq;
        self.previous_route_gen = validated.previous_route_gen;
        self.last_rotation_receipt = validated.last_rotation_receipt;
        self.revoked = revoked_ticket_ids.into_iter().collect();
        self.tickets.clear();
        for t in active_tickets {
            self.tickets.insert(t.ticket_id.clone(), t);
        }
        Ok(())
    }

    /// Register a newly issued ticket hash dynamically while active.
    pub fn issue_ticket(&mut self, record: IssuedTicketRecord, now_ms: u64) -> Result<()> {
        record.validate(now_ms)?;
        if self.revoked.contains(&record.ticket_id) {
            return Err(RelayError::TicketRevoked { ticket_id: record.ticket_id });
        }
        self.tickets.insert(record.ticket_id.clone(), record);
        Ok(())
    }

    /// Revoke ONLY the specified `ticket_id`. Other online and offline devices stay unaffected.
    pub fn revoke_ticket(&mut self, ticket_id: &str) {
        self.revoked.insert(ticket_id.to_string());
    }

    /// Prepare a planned rotation without mutating in-memory state yet so callers can persist
    /// `DurableRouteMetadata` to `RouteMetadataStore` BEFORE committing & acknowledging.
    ///
    /// Supports idempotent lost-ACK replay via immutable `last_rotation_receipt`: if
    /// `new_route_gen == receipt.new_route_gen`, returns the EXACT original
    /// `(previous_route_gen, overlap_until_ms, durable_ack_id)` even if the overlap has since
    /// expired — WITHOUT reactivating the expired overlap!
    pub fn plan_rotate_route_gen(
        &self,
        new_route_gen: u64,
        overlap_window_ms: u64,
        now_ms: u64,
    ) -> Result<(RouteRotationResult, bool)> {
        if overlap_window_ms > MAX_ROUTE_ROTATION_OVERLAP_MS {
            return Err(RelayError::Protocol(format!(
                "overlap_window_ms {overlap_window_ms} exceeds max {MAX_ROUTE_ROTATION_OVERLAP_MS}"
            )));
        }
        if let Some(receipt) = &self.last_rotation_receipt
            && receipt.new_route_gen == new_route_gen
        {
            return Ok((
                RouteRotationResult {
                    active_route_gen: receipt.new_route_gen,
                    previous_route_gen: receipt.previous_route_gen,
                    overlap_until_ms: receipt.overlap_until_ms,
                    durable_ack_id: receipt.durable_ack_id.clone(),
                },
                true,
            ));
        }
        if new_route_gen <= self.current_route_gen {
            return Err(RelayError::Protocol(format!(
                "new_route_gen {new_route_gen} must exceed current {}",
                self.current_route_gen
            )));
        }
        let old_gen = if self.current_route_gen > 0 { Some(self.current_route_gen) } else { None };
        let overlap_until_ms = now_ms.saturating_add(overlap_window_ms);
        let durable_ack_id = format!("rot-{new_route_gen}-{}", random_token_b64(12)?);
        Ok((
            RouteRotationResult {
                active_route_gen: new_route_gen,
                previous_route_gen: old_gen,
                overlap_until_ms,
                durable_ack_id,
            },
            false,
        ))
    }

    /// Commit a previously planned (and durably persisted) route rotation in memory.
    pub fn commit_rotate_route_gen(&mut self, res: &RouteRotationResult) {
        self.current_route_gen = res.active_route_gen;
        self.previous_route_gen = res.previous_route_gen.map(|g| (g, res.overlap_until_ms));
        self.last_rotation_receipt = Some(RotationReceipt {
            new_route_gen: res.active_route_gen,
            previous_route_gen: res.previous_route_gen,
            overlap_until_ms: res.overlap_until_ms,
            durable_ack_id: res.durable_ack_id.clone(),
        });
    }

    /// Planned rotation to `new_route_gen` with bounded overlap window (convenience wrapper
    /// for in-memory/unit use; server persists via `plan_rotate_route_gen` + `RouteMetadataStore::save`
    /// + `commit_rotate_route_gen`).
    pub fn rotate_route_gen(
        &mut self,
        new_route_gen: u64,
        overlap_window_ms: u64,
        now_ms: u64,
    ) -> Result<RouteRotationResult> {
        let (res, is_replay) = self.plan_rotate_route_gen(new_route_gen, overlap_window_ms, now_ms)?;
        if !is_replay {
            self.commit_rotate_route_gen(&res);
        }
        Ok(res)
    }

    /// Authenticate a presented secret ticket in constant time against registered SHA-256 digests.
    pub fn authenticate(
        &self,
        ticket: &RedactedTicket,
        required_purpose: TicketPurpose,
        now_ms: u64,
    ) -> Result<AuthenticatedTicket> {
        let presented_hash = ticket.sha256_hex();
        let presented_bytes = presented_hash.as_bytes();

        // Scan all entries using constant-time equality to avoid timing side-channels.
        let mut matched: Option<&IssuedTicketRecord> = None;
        for record in self.tickets.values() {
            if bool::from(record.ticket_hash_sha256.as_bytes().ct_eq(presented_bytes)) {
                matched = Some(record);
            }
        }

        let Some(record) = matched else {
            return Err(RelayError::AuthFailed(format!(
                "unrecognized route ticket ({})",
                ticket.redacted_tag()
            )));
        };

        if self.revoked.contains(&record.ticket_id) {
            return Err(RelayError::TicketRevoked { ticket_id: record.ticket_id.clone() });
        }

        if record.purpose != required_purpose {
            return Err(RelayError::TicketScopeViolation(format!(
                "ticket '{}' has purpose {:?}, cannot be used for {:?}",
                record.ticket_id, record.purpose, required_purpose
            )));
        }

        if let Some(exp) = record.expires_at_ms
            && now_ms >= exp
        {
            return Err(RelayError::AuthFailed(format!("ticket '{}' expired", record.ticket_id)));
        }

        // Check route_gen against current or bounded overlap window.
        let gen_allowed = record.route_gen == self.current_route_gen
            || matches!(
                self.previous_route_gen,
                Some((prev_gen, until_ms)) if record.route_gen == prev_gen && now_ms <= until_ms
            );
        if !gen_allowed {
            return Err(RelayError::AuthFailed(format!(
                "ticket '{}' route_gen {} outside active {} and overlap window",
                record.ticket_id, record.route_gen, self.current_route_gen
            )));
        }

        Ok(AuthenticatedTicket {
            ticket_id: record.ticket_id.clone(),
            purpose: record.purpose,
            route_gen: record.route_gen,
            max_concurrent_streams: record.max_concurrent_streams,
        })
    }
}

/// Validates outer QR v2 relay addressing fields per ADR-002 §3.2:
/// - Key material in QR is ONLY `home_cert_fp` (64 hex chars).
/// - Inner `invite_token` and outer `pairing_route_ticket` are strictly distinct.
pub fn validate_qr_v2_relay_separation(
    home_cert_fp: &str,
    invite_token: &str,
    pairing_route_ticket: &RedactedTicket,
    expires_at_ms: u64,
    now_ms: u64,
) -> Result<()> {
    let fp = home_cert_fp.trim();
    if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RelayError::Protocol("invalid QR v2 home_cert_fp".into()));
    }
    if invite_token.trim().is_empty() || pairing_route_ticket.expose_secret().trim().is_empty() {
        return Err(RelayError::Protocol(
            "QR v2 invite_token and pairing_route_ticket must be non-empty".into(),
        ));
    }
    if bool::from(invite_token.as_bytes().ct_eq(pairing_route_ticket.expose_secret().as_bytes())) {
        return Err(RelayError::TicketScopeViolation(
            "QR v2 invite_token and pairing_route_ticket must be strictly separated".into(),
        ));
    }
    if now_ms >= expires_at_ms || expires_at_ms > now_ms.saturating_add(MAX_PAIRING_TICKET_TTL_MS + 5_000) {
        return Err(RelayError::TicketScopeViolation(
            "QR v2 pairing expiry out of bounded TTL window".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_ticket_never_leaks_plaintext() {
        let raw = "wvr_dev_ABCDEF1234567890_SECRET_VALUE";
        let ticket = RedactedTicket::new(raw);
        let disp = format!("{ticket}");
        let dbg = format!("{ticket:?}");
        for s in [&disp, &dbg] {
            assert!(!s.contains(raw));
            assert!(!s.contains("ABCDEF"));
            assert!(!s.contains("SECRET"));
            assert!(s.contains("ticket#"));
        }
    }

    #[test]
    fn url_query_string_ticket_rejected() {
        let uri: http::Uri = "/v1/relay/client/home-1?ticket=secret123".parse().unwrap();
        assert!(matches!(reject_ticket_in_query(&uri), Err(RelayError::TicketInQueryString)));

        let uri2: http::Uri = "/v1/relay/client/home-1?pairing_route_ticket=abc".parse().unwrap();
        assert!(matches!(reject_ticket_in_query(&uri2), Err(RelayError::TicketInQueryString)));

        let clean: http::Uri = "/v1/relay/client/home-1".parse().unwrap();
        assert!(reject_ticket_in_query(&clean).is_ok());
    }

    #[test]
    fn ed25519_home_registration_and_replay_protection() {
        let key = HomeRegistrationKey::generate().unwrap();
        let now = 1_700_000_000_000u64;
        let challenge = "chal-nonce-12345";
        let proof = key.sign_registration("home-a", 1, now, challenge);

        let mut replay = ReplayProtector::new(60_000);
        let pk = verify_home_registration(
            &proof,
            &HomeRegistrationVerifyContext {
                expected_home_route_id: "home-a",
                expected_challenge_nonce: challenge,
                pinned_pubkey: None,
                min_route_gen: 1,
                now_ms: now + 500,
                max_skew_ms: DEFAULT_REG_TIMESTAMP_SKEW_MS,
            },
            &mut replay,
        )
        .expect("valid registration");
        assert_eq!(pk, key.public_key_bytes());

        // Replay of the exact same nonce must be rejected!
        let err = verify_home_registration(
            &proof,
            &HomeRegistrationVerifyContext {
                expected_home_route_id: "home-a",
                expected_challenge_nonce: challenge,
                pinned_pubkey: Some(&pk),
                min_route_gen: 1,
                now_ms: now + 600,
                max_skew_ms: DEFAULT_REG_TIMESTAMP_SKEW_MS,
            },
            &mut replay,
        )
        .unwrap_err();
        assert!(matches!(err, RelayError::ReplayDetected));

        // Different key trying to hijack pinned home_route_id must be rejected!
        let attacker = HomeRegistrationKey::generate().unwrap();
        let chal2 = "chal-nonce-99999";
        let bad_proof = attacker.sign_registration("home-a", 2, now + 1000, chal2);
        let err2 = verify_home_registration(
            &bad_proof,
            &HomeRegistrationVerifyContext {
                expected_home_route_id: "home-a",
                expected_challenge_nonce: chal2,
                pinned_pubkey: Some(&pk),
                min_route_gen: 1,
                now_ms: now + 1000,
                max_skew_ms: DEFAULT_REG_TIMESTAMP_SKEW_MS,
            },
            &mut replay,
        )
        .unwrap_err();
        assert!(matches!(err2, RelayError::AuthFailed(_)));
    }

    #[test]
    fn pairing_ticket_cannot_authenticate_device_stream_and_rotation_overlap_works() {
        let now = 1_700_000_000_000u64;
        let (dev_secret, dev_rec) = TicketIssuer::issue_device_ticket("dev-1", 1, None, 8).unwrap();
        let (pair_secret, pair_rec) =
            TicketIssuer::issue_pairing_ticket("pair-1", 1, 60_000, now, 2).unwrap();

        let mut reg = TicketRegistry::new();
        reg.apply_revocation_sync(1, 1, None, vec![], vec![dev_rec, pair_rec], now).unwrap();

        // Pairing ticket rejected for DeviceStream!
        assert!(matches!(
            reg.authenticate(&pair_secret, TicketPurpose::DeviceStream, now),
            Err(RelayError::TicketScopeViolation(_))
        ));
        // Pairing ticket accepted for Pairing before TTL!
        assert!(reg.authenticate(&pair_secret, TicketPurpose::Pairing, now).is_ok());
        // Pairing ticket rejected after TTL!
        assert!(reg.authenticate(&pair_secret, TicketPurpose::Pairing, now + 60_001).is_err());

        // Planned rotation from gen 1 -> gen 2 with 10s overlap window:
        let rot = reg.rotate_route_gen(2, 10_000, now).unwrap();
        assert_eq!(rot.active_route_gen, 2);
        assert_eq!(rot.previous_route_gen, Some(1));
        assert!(reg.authenticate(&dev_secret, TicketPurpose::DeviceStream, now + 5_000).is_ok());
        // After overlap expires, gen 1 ticket is rejected!
        assert!(reg.authenticate(&dev_secret, TicketPurpose::DeviceStream, now + 10_001).is_err());
    }
}
