//! `BrokeredStrict` per-attempt reverse-proxy & host credential isolation (ADR-002 §2.3, §1.4).
//!
//! Security invariants:
//! - Long-lived real API keys / refresh tokens live ONLY in the host-side [`CredentialVault`]
//!   (wrapped in `zeroize::Zeroizing` with `ZeroizeOnDrop` and redacted `Debug`).
//! - Each attempt receives a single ephemeral [`AttemptChannelToken`] bound to
//!   `(attempt_id, fence, policy_generation, allowed_models, sub_allowance)` over an
//!   attempt-exclusive UDS (Unix) or loopback bridge (Windows), NEVER written to shared `$HOME`.
//! - [`SanitizedToolEnv`] strips all proxy tokens, API keys, and proxy URLs before spawning any
//!   child tool subprocess inside the sandbox.
//! - The reverse proxy validates token, active state, fence, policy generation, pinned HTTP
//!   method + path, JSON `model` field, and per-request `request_id` budget sub-allowance before
//!   forwarding; rejects 3xx redirects (never follows them); injects the real API key ONLY on the
//!   outbound upstream leg; and immediately kills all active streams on revocation, stop-line, or
//!   policy-generation bump.

use crate::{
    error::{ProxyError, Result},
    policy::{McpToolAccess, McpToolPolicy},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    net::SocketAddr,
    path::PathBuf,
    process::Command,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_BUFFERED_USAGE_BODY_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Zeroized Secrets & Host-Side CredentialVault
// ---------------------------------------------------------------------------

/// A secret string that is zeroized on drop and ALWAYS redacted in `Debug` / `Display`.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl ZeroizeOnDrop for SecretString {}

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Exposes the raw secret string strictly for host-side outbound injection or constant-time
    /// verification. Never log or place into sandbox environments.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Constant-time equality comparison to prevent timing side channels on token checks.
    pub fn ct_eq(&self, other: &str) -> bool {
        let a = self.0.as_bytes();
        let b = other.as_bytes();
        a.len() == b.len() && a.ct_eq(b).unwrap_u8() == 1
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Host-side upstream provider authentication method.
#[derive(Clone)]
pub enum ProviderAuth {
    /// Injects `Authorization: Bearer <secret>` on outbound upstream requests.
    Bearer(SecretString),
    /// Injects `x-api-key: <secret>` on outbound upstream requests (Anthropic).
    AnthropicApiKey(SecretString),
    /// Injects `<header_name>: <secret>` on outbound upstream requests.
    CustomHeader {
        header_name: String,
        value: SecretString,
    },
}

impl ZeroizeOnDrop for ProviderAuth {}

impl ProviderAuth {
    fn outbound_header(&self) -> (&str, Zeroizing<String>) {
        match self {
            Self::Bearer(s) => (
                "Authorization",
                Zeroizing::new(format!("Bearer {}", s.expose_secret())),
            ),
            Self::AnthropicApiKey(s) => ("x-api-key", Zeroizing::new(s.expose_secret().to_owned())),
            Self::CustomHeader { header_name, value } => (
                header_name.as_str(),
                Zeroizing::new(value.expose_secret().to_owned()),
            ),
        }
    }

    fn secret_value(&self) -> &str {
        match self {
            Self::Bearer(s) | Self::AnthropicApiKey(s) | Self::CustomHeader { value: s, .. } => {
                s.expose_secret()
            }
        }
    }
}

impl fmt::Debug for ProviderAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("ProviderAuth::Bearer([REDACTED])"),
            Self::AnthropicApiKey(_) => f.write_str("ProviderAuth::AnthropicApiKey([REDACTED])"),
            Self::CustomHeader { header_name, .. } => f
                .debug_struct("ProviderAuth::CustomHeader")
                .field("header_name", header_name)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Host-side only vault holding real long-lived API keys / refresh tokens.
/// Never enters the sandbox; zeroizes all stored secrets on drop; `Debug` is fully redacted.
#[derive(Default)]
pub struct CredentialVault {
    entries: BTreeMap<String, ProviderAuth>,
}

impl ZeroizeOnDrop for CredentialVault {}

impl Drop for CredentialVault {
    fn drop(&mut self) {
        self.entries.clear();
    }
}

impl fmt::Debug for CredentialVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialVault")
            .field("provider_count", &self.entries.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl CredentialVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, provider_id: impl Into<String>, auth: ProviderAuth) {
        self.entries.insert(provider_id.into(), auth);
    }

    pub fn remove(&mut self, provider_id: &str) -> bool {
        self.entries.remove(provider_id).is_some()
    }

    pub fn contains(&self, provider_id: &str) -> bool {
        self.entries.contains_key(provider_id)
    }

    pub(crate) fn get(&self, provider_id: &str) -> Option<&ProviderAuth> {
        self.entries.get(provider_id)
    }

    /// Redacts every secret stored in the vault (plus common credential shapes) from `text`.
    pub fn redact_text(&self, text: &str) -> String {
        let secrets: Vec<&str> = self
            .entries
            .values()
            .map(ProviderAuth::secret_value)
            .collect();
        redact_secrets(text, &secrets)
    }
}

/// Redacts all supplied secret values as well as well-known credential token shapes from log text.
pub fn redact_secrets(text: &str, known_secrets: &[&str]) -> String {
    let mut out = text.to_owned();
    for secret in known_secrets {
        if secret.len() >= 6 {
            let slashed = secret.replace('/', "\\/");
            out = out
                .replace(*secret, "[REDACTED]")
                .replace(&slashed, "[REDACTED]");
        }
    }
    // Redact common API key / JWT / Bearer token shapes as defense-in-depth.
    for prefix in [
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "AKIA",
        "eyJ",
        "wovra_att_",
    ] {
        let mut start_search = 0;
        while let Some(rel) = out[start_search..].find(prefix) {
            let start = start_search + rel;
            let rest = &out[start + prefix.len()..];
            let token_len = rest
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/')
                })
                .count();
            if token_len >= 8 {
                let end = start + prefix.len() + token_len;
                out.replace_range(start..end, "[REDACTED]");
                start_search = start + "[REDACTED]".len();
            } else {
                start_search = start + prefix.len();
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// SanitizedToolEnv — Strips all proxy tokens & API keys from child tool processes
// ---------------------------------------------------------------------------

/// Exact environment variable names that MUST NEVER be inherited by child tool subprocesses.
const FORBIDDEN_EXACT_ENV_KEYS: &[&str] = &[
    "WOVRA_PROXY_TOKEN",
    "WOVRA_ATTEMPT_TOKEN",
    "WOVRA_PROXY_SOCKET",
    "WOVRA_PROXY_URL",
    "WOVRA_BRIDGE_ADDR",
    "WOVRA_BRIDGE_TOKEN",
    "WOVRA_SUBSCRIPTION_TOKEN",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_ORG_ID",
    "OPENAI_PROJECT_ID",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_API_KEY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
];

/// Suffixes that indicate credentials or proxy tokens (matched case-insensitively).
const FORBIDDEN_ENV_SUFFIXES: &[&str] = &[
    "_API_KEY",
    "_APIKEY",
    "_AUTH_TOKEN",
    "_ACCESS_TOKEN",
    "_REFRESH_TOKEN",
    "_PROXY_TOKEN",
    "_SECRET_KEY",
    "_PRIVATE_KEY",
    "_CREDENTIALS",
    "_PROXY",
];

/// Helper that strips all proxy tokens, API keys, and proxy routing env vars before spawning
/// any child tool subprocess inside an attempt sandbox (ADR-002 §2.3).
#[derive(Debug, Clone)]
pub struct SanitizedToolEnv {
    home_dir: PathBuf,
    tmp_dir: PathBuf,
    path_allowlist: String,
    extra_safe: BTreeMap<String, String>,
}

impl SanitizedToolEnv {
    pub fn new(home_dir: impl Into<PathBuf>, tmp_dir: impl Into<PathBuf>) -> Self {
        let path_allowlist = if cfg!(windows) {
            r"C:\Windows\System32;C:\Windows".to_owned()
        } else {
            "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin".to_owned()
        };
        Self {
            home_dir: home_dir.into(),
            tmp_dir: tmp_dir.into(),
            path_allowlist,
            extra_safe: BTreeMap::new(),
        }
    }

    /// Returns `true` if `key` is a forbidden credential or proxy environment variable.
    pub fn is_forbidden_key(key: &str) -> bool {
        let upper = key.to_ascii_uppercase();
        if FORBIDDEN_EXACT_ENV_KEYS.contains(&upper.as_str()) {
            return true;
        }
        FORBIDDEN_ENV_SUFFIXES
            .iter()
            .any(|suffix| upper.ends_with(suffix))
    }

    /// Adds an extra environment variable ONLY if its key is not forbidden.
    /// Returns `Err` if a caller tries to inject a forbidden credential/proxy key.
    pub fn insert_safe(&mut self, key: impl Into<String>, value: impl Into<String>) -> Result<()> {
        let key = key.into();
        if Self::is_forbidden_key(&key) {
            return Err(ProxyError::InvalidConfig(format!(
                "refused to pass forbidden credential/proxy env var '{key}' to child tool"
            )));
        }
        self.extra_safe.insert(key, value.into());
        Ok(())
    }

    /// Strips every forbidden key from an arbitrary environment map.
    pub fn sanitize_map(
        env_vars: impl IntoIterator<Item = (String, String)>,
    ) -> BTreeMap<String, String> {
        env_vars
            .into_iter()
            .filter(|(k, _)| !Self::is_forbidden_key(k))
            .collect()
    }

    /// Builds the complete clean environment map for a child tool subprocess.
    pub fn build_env_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert("PATH".into(), self.path_allowlist.clone());
        map.insert("HOME".into(), self.home_dir.display().to_string());
        map.insert("TMPDIR".into(), self.tmp_dir.display().to_string());
        map.insert("LC_ALL".into(), "C.UTF-8".into());
        map.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        map.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
        map.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
        map.insert("PYTHONDONTWRITEBYTECODE".into(), "1".into());
        for (k, v) in &self.extra_safe {
            if !Self::is_forbidden_key(k) {
                map.insert(k.clone(), v.clone());
            }
        }
        map
    }

    /// Clears the child command's inherited environment and installs ONLY the sanitized env map.
    pub fn apply_to_command(&self, cmd: &mut Command) {
        cmd.env_clear();
        for (k, v) in self.build_env_map() {
            cmd.env(k, v);
        }
    }
}

// ---------------------------------------------------------------------------
// Budget Sub-Allowance & Per-Request Cost Accounting (ADR-002 §1.4)
// ---------------------------------------------------------------------------

/// Exclusive bounded budget sub-allowance allocated to a single attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSubAllowance {
    pub total_units: u64,
    pub default_request_reserve: u64,
    pub max_per_request_reserve: u64,
}

impl BudgetSubAllowance {
    pub fn new(
        total_units: u64,
        default_request_reserve: u64,
        max_per_request_reserve: u64,
    ) -> Result<Self> {
        if total_units == 0
            || default_request_reserve == 0
            || max_per_request_reserve == 0
            || default_request_reserve > max_per_request_reserve
        {
            return Err(ProxyError::InvalidConfig(
                "invalid BudgetSubAllowance bounds".into(),
            ));
        }
        Ok(Self {
            total_units,
            default_request_reserve,
            max_per_request_reserve,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestBudgetState {
    Reserved { amount: u64 },
    Committed { actual_cost: u64 },
    Released,
    CostUnknown { reserved: u64, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub total_units: u64,
    pub spent_units: u64,
    pub reserved_in_flight_units: u64,
    pub locked_unknown_units: u64,
    pub remaining_units: u64,
    pub requests: BTreeMap<String, RequestBudgetState>,
}

#[derive(Debug)]
struct AttemptBudgetLedger {
    config: BudgetSubAllowance,
    spent_units: u64,
    reserved_in_flight_units: u64,
    locked_unknown_units: u64,
    requests: BTreeMap<String, RequestBudgetState>,
}

impl AttemptBudgetLedger {
    fn new(config: BudgetSubAllowance) -> Self {
        Self {
            config,
            spent_units: 0,
            reserved_in_flight_units: 0,
            locked_unknown_units: 0,
            requests: BTreeMap::new(),
        }
    }

    fn remaining(&self) -> u64 {
        self.config
            .total_units
            .saturating_sub(self.spent_units)
            .saturating_sub(self.reserved_in_flight_units)
            .saturating_sub(self.locked_unknown_units)
    }

    fn reserve(&mut self, request_id: &str, amount: u64) -> Result<u64> {
        if let Some(existing) = self.requests.get(request_id) {
            return match existing {
                RequestBudgetState::CostUnknown { .. } => {
                    Err(ProxyError::CostUnknownRetryRefused {
                        request_id: request_id.to_owned(),
                    })
                }
                RequestBudgetState::Reserved { .. } => Err(ProxyError::DuplicateInFlightRequest {
                    request_id: request_id.to_owned(),
                }),
                RequestBudgetState::Committed { .. } => {
                    Err(ProxyError::DuplicateCommittedRequest {
                        request_id: request_id.to_owned(),
                    })
                }
                RequestBudgetState::Released => {
                    // Cleanly released prior to upstream dispatch; allow fresh reservation.
                    self.reserve_fresh(request_id, amount)
                }
            };
        }
        self.reserve_fresh(request_id, amount)
    }

    fn reserve_fresh(&mut self, request_id: &str, amount: u64) -> Result<u64> {
        if amount == 0 || amount > self.config.max_per_request_reserve {
            return Err(ProxyError::BudgetExceeded {
                requested: amount,
                remaining: self.remaining().min(self.config.max_per_request_reserve),
            });
        }
        let rem = self.remaining();
        if amount > rem {
            return Err(ProxyError::BudgetExceeded {
                requested: amount,
                remaining: rem,
            });
        }
        self.reserved_in_flight_units = self.reserved_in_flight_units.saturating_add(amount);
        self.requests
            .insert(request_id.to_owned(), RequestBudgetState::Reserved { amount });
        Ok(amount)
    }

    fn commit(&mut self, request_id: &str, actual_cost: u64) {
        if let Some(RequestBudgetState::Reserved { amount }) =
            self.requests.get(request_id).cloned()
        {
            self.reserved_in_flight_units = self.reserved_in_flight_units.saturating_sub(amount);
            self.spent_units = self.spent_units.saturating_add(actual_cost);
            self.requests.insert(
                request_id.to_owned(),
                RequestBudgetState::Committed { actual_cost },
            );
        }
    }

    fn release(&mut self, request_id: &str) {
        if let Some(RequestBudgetState::Reserved { amount }) =
            self.requests.get(request_id).cloned()
        {
            self.reserved_in_flight_units = self.reserved_in_flight_units.saturating_sub(amount);
            self.requests
                .insert(request_id.to_owned(), RequestBudgetState::Released);
        }
    }

    fn mark_cost_unknown(&mut self, request_id: &str, reason: impl Into<String>) {
        if let Some(RequestBudgetState::Reserved { amount }) =
            self.requests.get(request_id).cloned()
        {
            self.reserved_in_flight_units = self.reserved_in_flight_units.saturating_sub(amount);
            self.locked_unknown_units = self.locked_unknown_units.saturating_add(amount);
            self.requests.insert(
                request_id.to_owned(),
                RequestBudgetState::CostUnknown {
                    reserved: amount,
                    reason: reason.into(),
                },
            );
        }
    }

    fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            total_units: self.config.total_units,
            spent_units: self.spent_units,
            reserved_in_flight_units: self.reserved_in_flight_units,
            locked_unknown_units: self.locked_unknown_units,
            remaining_units: self.remaining(),
            requests: self.requests.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Attempt Channel Token & Registration
// ---------------------------------------------------------------------------

/// Specification used by the host to mint a per-attempt ephemeral channel token.
#[derive(Debug, Clone)]
pub struct AttemptRegistration {
    pub attempt_id: String,
    pub workspace_id: String,
    pub provider_id: String,
    pub fence: u64,
    pub policy_generation: u64,
    pub allowed_models: BTreeSet<String>,
    pub sub_allowance: BudgetSubAllowance,
}

/// Per-attempt ephemeral channel token bound to `(attempt_id, fence, policy_generation,
/// allowed_models, sub_allowance)`.
///
/// Delivered ONLY over the attempt-exclusive UDS/bridge; NEVER written to shared `$HOME` files
/// and stripped from child tool processes via [`SanitizedToolEnv`].
#[derive(Clone)]
pub struct AttemptChannelToken {
    token: SecretString,
    pub attempt_id: String,
    pub workspace_id: String,
    pub provider_id: String,
    pub fence: u64,
    pub policy_generation: u64,
    pub allowed_models: BTreeSet<String>,
    pub sub_allowance: BudgetSubAllowance,
}

impl ZeroizeOnDrop for AttemptChannelToken {}

impl AttemptChannelToken {
    /// Exposes the ephemeral channel token strictly for passing over the attempt-exclusive bridge.
    pub fn expose_channel_token(&self) -> &str {
        self.token.expose_secret()
    }
}

impl fmt::Debug for AttemptChannelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttemptChannelToken")
            .field("token", &"[REDACTED]")
            .field("attempt_id", &self.attempt_id)
            .field("workspace_id", &self.workspace_id)
            .field("provider_id", &self.provider_id)
            .field("fence", &self.fence)
            .field("policy_generation", &self.policy_generation)
            .field("allowed_models", &self.allowed_models)
            .field("sub_allowance", &self.sub_allowance)
            .finish()
    }
}

fn generate_ephemeral_token() -> Result<SecretString> {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    let mut encoded = format!("wovra_att_{}", URL_SAFE_NO_PAD.encode(raw));
    raw.zeroize();
    let secret = SecretString::new(std::mem::take(&mut encoded));
    Ok(secret)
}

fn generate_request_id() -> String {
    let mut raw = [0u8; 16];
    rand::rng().fill_bytes(&mut raw);
    format!("req_{}", URL_SAFE_NO_PAD.encode(raw))
}

// ---------------------------------------------------------------------------
// Pinned Upstream Routes & Target Configuration
// ---------------------------------------------------------------------------

/// Official pinned HTTP method & exact path pair allowed by `BrokeredStrict`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AllowedRoute {
    pub method: String,
    pub path: String,
}

impl AllowedRoute {
    pub fn post(path: impl Into<String>) -> Self {
        Self {
            method: "POST".into(),
            path: path.into(),
        }
    }
}

/// Default official LLM inference routes pinned by `BrokeredStrict`.
pub fn default_official_routes() -> Vec<AllowedRoute> {
    vec![
        AllowedRoute::post("/v1/responses"),
        AllowedRoute::post("/v1/chat/completions"),
        AllowedRoute::post("/v1/messages"),
    ]
}

/// Pinned upstream endpoint for `BrokeredStrict`.
#[derive(Clone)]
pub enum UpstreamTarget {
    /// Production pinned HTTPS upstream with explicit TLS `ClientConfig` (official root CAs).
    HttpsPinned {
        host: String,
        port: u16,
        tls_config: Arc<ClientConfig>,
    },
    /// Local loopback HTTP upstream strictly restricted to `127.0.0.1` / `::1` for offline tests.
    HttpLocalTestOnly {
        addr: SocketAddr,
        host_header: String,
    },
}

impl fmt::Debug for UpstreamTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpsPinned { host, port, .. } => f
                .debug_struct("UpstreamTarget::HttpsPinned")
                .field("host", host)
                .field("port", port)
                .finish(),
            Self::HttpLocalTestOnly { addr, host_header } => f
                .debug_struct("UpstreamTarget::HttpLocalTestOnly")
                .field("addr", addr)
                .field("host_header", host_header)
                .finish(),
        }
    }
}

impl UpstreamTarget {
    fn host_header(&self) -> String {
        match self {
            Self::HttpsPinned { host, port, .. } => {
                if *port == 443 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                }
            }
            Self::HttpLocalTestOnly { host_header, .. } => host_header.clone(),
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::HttpsPinned { host, port, .. } => {
                if host.trim().is_empty() || *port == 0 {
                    return Err(ProxyError::InvalidConfig(
                        "HttpsPinned requires non-empty host and non-zero port".into(),
                    ));
                }
                Ok(())
            }
            Self::HttpLocalTestOnly { addr, .. } => {
                if !addr.ip().is_loopback() {
                    return Err(ProxyError::InvalidConfig(format!(
                        "HttpLocalTestOnly only permits loopback addresses, got {}",
                        addr.ip()
                    )));
                }
                Ok(())
            }
        }
    }
}

/// Configuration for [`StrictBrokerProxy`].
pub struct StrictBrokerConfig {
    pub vault: CredentialVault,
    pub upstream: UpstreamTarget,
    pub allowed_routes: Vec<AllowedRoute>,
    pub initial_policy_generation: u64,
    pub mcp_policy: McpToolPolicy,
    pub upstream_connect_timeout: Duration,
    pub upstream_io_timeout: Duration,
}

impl StrictBrokerConfig {
    pub fn new(vault: CredentialVault, upstream: UpstreamTarget) -> Self {
        Self {
            vault,
            upstream,
            allowed_routes: default_official_routes(),
            initial_policy_generation: 1,
            mcp_policy: McpToolPolicy::new(),
            upstream_connect_timeout: Duration::from_secs(10),
            upstream_io_timeout: Duration::from_secs(60),
        }
    }
}

/// Bound listener endpoint of a running [`StrictBrokerProxy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerEndpoint {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    Loopback(SocketAddr),
}

impl BrokerEndpoint {
    /// Returns the bound loopback socket address if this endpoint uses TCP loopback.
    pub fn loopback_addr(&self) -> Option<SocketAddr> {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(_) => None,
            Self::Loopback(addr) => Some(*addr),
        }
    }
}

// ---------------------------------------------------------------------------
// StrictBrokerProxy Runtime & Handle
// ---------------------------------------------------------------------------

struct AttemptRuntime {
    token: SecretString,
    attempt_id: String,
    workspace_id: String,
    provider_id: String,
    fence: u64,
    policy_generation: u64,
    allowed_models: BTreeSet<String>,
    revoked: AtomicBool,
    stop_line_triggered: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    ledger: Mutex<AttemptBudgetLedger>,
}

impl AttemptRuntime {
    fn is_active(&self) -> bool {
        !self.revoked.load(Ordering::SeqCst) && !self.stop_line_triggered.load(Ordering::SeqCst)
    }

    fn abort_all_streams(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

struct BrokerInner {
    vault: RwLock<CredentialVault>,
    mcp_policy: RwLock<McpToolPolicy>,
    upstream: UpstreamTarget,
    allowed_routes: Vec<AllowedRoute>,
    upstream_connect_timeout: Duration,
    upstream_io_timeout: Duration,
    policy_gen_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    attempts: Mutex<HashMap<String, Arc<AttemptRuntime>>>,
    active_streams: AtomicUsize,
}

impl BrokerInner {
    fn current_policy_generation(&self) -> u64 {
        *self.policy_gen_tx.borrow()
    }

    fn find_attempt_by_token(&self, candidate: &str) -> Option<Arc<AttemptRuntime>> {
        let map = self.attempts.lock().ok()?;
        let mut matched: Option<Arc<AttemptRuntime>> = None;
        // Scan all attempts with constant-time compare to avoid timing leaks.
        for runtime in map.values() {
            if runtime.token.ct_eq(candidate) {
                matched = Some(Arc::clone(runtime));
            }
        }
        matched
    }

    fn is_route_allowed(&self, method: &str, path: &str) -> bool {
        // Reject query strings, fragments, or path traversal outright.
        if path.contains('?') || path.contains('#') || path.contains("..") || path.contains('\\') {
            return false;
        }
        self.allowed_routes
            .iter()
            .any(|r| r.method == method && r.path == path)
    }
}

/// Control handle to a live [`StrictBrokerProxy`].
#[derive(Clone)]
pub struct StrictBrokerHandle {
    endpoint: BrokerEndpoint,
    inner: Arc<BrokerInner>,
}

impl fmt::Debug for StrictBrokerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrictBrokerHandle")
            .field("endpoint", &self.endpoint)
            .field("policy_generation", &self.current_policy_generation())
            .field("active_streams", &self.active_stream_count())
            .finish()
    }
}

impl StrictBrokerHandle {
    pub fn endpoint(&self) -> &BrokerEndpoint {
        &self.endpoint
    }

    pub fn current_policy_generation(&self) -> u64 {
        self.inner.current_policy_generation()
    }

    pub fn active_stream_count(&self) -> usize {
        self.inner.active_streams.load(Ordering::SeqCst)
    }

    /// Registers a new attempt and mints its ephemeral channel token.
    pub fn register_attempt(&self, reg: AttemptRegistration) -> Result<AttemptChannelToken> {
        if reg.attempt_id.trim().is_empty() {
            return Err(ProxyError::InvalidConfig("attempt_id cannot be empty".into()));
        }
        {
            let vault = self
                .inner
                .vault
                .read()
                .map_err(|_| ProxyError::InvalidConfig("vault lock poisoned".into()))?;
            if !vault.contains(&reg.provider_id) {
                return Err(ProxyError::MissingCredential {
                    provider_id: reg.provider_id,
                });
            }
        }
        let token = generate_ephemeral_token()?;
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let runtime = Arc::new(AttemptRuntime {
            token: token.clone(),
            attempt_id: reg.attempt_id.clone(),
            workspace_id: reg.workspace_id.clone(),
            provider_id: reg.provider_id.clone(),
            fence: reg.fence,
            policy_generation: reg.policy_generation,
            allowed_models: reg.allowed_models.clone(),
            revoked: AtomicBool::new(false),
            stop_line_triggered: AtomicBool::new(false),
            cancel_tx,
            ledger: Mutex::new(AttemptBudgetLedger::new(reg.sub_allowance.clone())),
        });
        {
            let mut attempts = self
                .inner
                .attempts
                .lock()
                .map_err(|_| ProxyError::InvalidConfig("attempts lock poisoned".into()))?;
            attempts.insert(reg.attempt_id.clone(), runtime);
        }
        Ok(AttemptChannelToken {
            token,
            attempt_id: reg.attempt_id,
            workspace_id: reg.workspace_id,
            provider_id: reg.provider_id,
            fence: reg.fence,
            policy_generation: reg.policy_generation,
            allowed_models: reg.allowed_models,
            sub_allowance: reg.sub_allowance,
        })
    }

    /// Immediately revokes an attempt, aborting ALL active in-flight streams and rejecting new ones.
    pub fn revoke_attempt(&self, attempt_id: &str) -> bool {
        if let Ok(attempts) = self.inner.attempts.lock()
            && let Some(rt) = attempts.get(attempt_id)
        {
            rt.revoked.store(true, Ordering::SeqCst);
            rt.abort_all_streams();
            return true;
        }
        false
    }

    /// Immediately triggers the attempt stop-line, aborting ALL active streams and rejecting new ones.
    pub fn trigger_stop_line(&self, attempt_id: &str) -> bool {
        if let Ok(attempts) = self.inner.attempts.lock()
            && let Some(rt) = attempts.get(attempt_id)
        {
            rt.stop_line_triggered.store(true, Ordering::SeqCst);
            rt.abort_all_streams();
            return true;
        }
        false
    }

    /// Bumps the broker's global `policy_generation`, immediately aborting any active streams
    /// bound to an older generation and rejecting subsequent requests from stale attempts.
    pub fn bump_policy_generation(&self, new_generation: u64) {
        let _ = self.inner.policy_gen_tx.send(new_generation);
    }

    /// Authorizes an external MCP tool invocation on the proxy path.
    pub fn authorize_external_mcp_tool(
        &self,
        workspace_id: &str,
        server: &str,
        tool: &str,
        access: McpToolAccess,
    ) -> Result<()> {
        let policy = self
            .inner
            .mcp_policy
            .read()
            .map_err(|_| ProxyError::InvalidConfig("mcp_policy lock poisoned".into()))?;
        policy.authorize_external_tool(workspace_id, server, tool, access)
    }

    /// Updates the broker's MCP tool allowlist policy.
    pub fn set_mcp_policy(&self, policy: McpToolPolicy) {
        if let Ok(mut guard) = self.inner.mcp_policy.write() {
            *guard = policy;
        }
    }

    /// Returns a snapshot of an attempt's budget accounting ledger.
    pub fn budget_snapshot(&self, attempt_id: &str) -> Option<BudgetSnapshot> {
        let attempts = self.inner.attempts.lock().ok()?;
        let rt = attempts.get(attempt_id)?;
        let ledger = rt.ledger.lock().ok()?;
        Some(ledger.snapshot())
    }

    /// Redacts all vault secrets from `text`.
    pub fn redact_text(&self, text: &str) -> String {
        self.inner
            .vault
            .read()
            .map(|v| v.redact_text(text))
            .unwrap_or_else(|_| redact_secrets(text, &[]))
    }

    /// Shuts down the broker listener and aborts all active streams.
    pub fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        if let Ok(attempts) = self.inner.attempts.lock() {
            for rt in attempts.values() {
                rt.abort_all_streams();
            }
        }
    }
}

/// Host-side `BrokeredStrict` reverse proxy server.
pub struct StrictBrokerProxy;

impl StrictBrokerProxy {
    fn build_inner(config: StrictBrokerConfig) -> Result<Arc<BrokerInner>> {
        config.upstream.validate()?;
        if config.allowed_routes.is_empty() {
            return Err(ProxyError::InvalidConfig(
                "allowed_routes must not be empty".into(),
            ));
        }
        let (policy_gen_tx, _) = watch::channel(config.initial_policy_generation);
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Arc::new(BrokerInner {
            vault: RwLock::new(config.vault),
            mcp_policy: RwLock::new(config.mcp_policy),
            upstream: config.upstream,
            allowed_routes: config.allowed_routes,
            upstream_connect_timeout: config.upstream_connect_timeout,
            upstream_io_timeout: config.upstream_io_timeout,
            policy_gen_tx,
            shutdown_tx,
            attempts: Mutex::new(HashMap::new()),
            active_streams: AtomicUsize::new(0),
        }))
    }

    /// Starts the strict broker on a Unix domain socket (`0o600` permissions) for attempt-exclusive
    /// sandbox bridging (macOS / Linux).
    #[cfg(unix)]
    pub fn start_uds(
        socket_path: impl AsRef<std::path::Path>,
        config: StrictBrokerConfig,
    ) -> Result<StrictBrokerHandle> {
        use std::os::unix::fs::PermissionsExt;

        let inner = Self::build_inner(config)?;
        let socket_path = socket_path.as_ref().to_path_buf();
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let listener = tokio::net::UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

        let mut shutdown_rx = inner.shutdown_tx.subscribe();
        let inner_bg = Arc::clone(&inner);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let inner_conn = Arc::clone(&inner_bg);
                                tokio::spawn(async move {
                                    handle_client_connection(stream, inner_conn).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(StrictBrokerHandle {
            endpoint: BrokerEndpoint::UnixSocket(socket_path),
            inner,
        })
    }

    /// Starts the strict broker on a local loopback TCP listener (`127.0.0.1:0`), used on Windows
    /// and available cross-platform for testing.
    pub async fn start_loopback(config: StrictBrokerConfig) -> Result<StrictBrokerHandle> {
        let inner = Self::build_inner(config)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;

        let mut shutdown_rx = inner.shutdown_tx.subscribe();
        let inner_bg = Arc::clone(&inner);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let _ = stream.set_nodelay(true);
                                let inner_conn = Arc::clone(&inner_bg);
                                tokio::spawn(async move {
                                    handle_client_connection(stream, inner_conn).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(StrictBrokerHandle {
            endpoint: BrokerEndpoint::Loopback(local_addr),
            inner,
        })
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 Reverse Proxy Connection Handler
// ---------------------------------------------------------------------------

struct ParsedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn read_http_request<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> std::result::Result<ParsedRequest, (u16, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_REQUEST_HEADER_BYTES {
            return Err((431, "request headers too large".into()));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| (400, format!("read error: {e}")))?;
        if n == 0 {
            return Err((400, "unexpected EOF reading request headers".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut headers_arr = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_arr);
    let parsed = req
        .parse(&buf[..header_end])
        .map_err(|e| (400, format!("malformed HTTP request: {e}")))?;
    if !parsed.is_complete() {
        return Err((400, "incomplete HTTP request headers".into()));
    }
    let method = req
        .method
        .ok_or_else(|| (400, "missing HTTP method".to_owned()))?
        .to_owned();
    let path = req
        .path
        .ok_or_else(|| (400, "missing HTTP path".to_owned()))?
        .to_owned();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for h in req.headers.iter() {
        let name = h.name.to_owned();
        let val = std::str::from_utf8(h.value)
            .map_err(|_| (400, "non-UTF-8 header value".to_owned()))?
            .trim()
            .to_owned();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err((
                400,
                "Transfer-Encoding on requests is forbidden to prevent smuggling".into(),
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed_len = val
                .parse::<usize>()
                .map_err(|_| (400, "invalid Content-Length".to_owned()))?;
            if content_length.is_some() {
                return Err((400, "duplicate Content-Length header".into()));
            }
            content_length = Some(parsed_len);
        }
        headers.push((name, val));
    }

    let expected_body_len = content_length.unwrap_or(0);
    if expected_body_len > MAX_REQUEST_BODY_BYTES {
        return Err((413, "request body exceeds maximum allowed size".into()));
    }

    let mut body = buf[header_end..].to_vec();
    if body.len() > expected_body_len {
        body.truncate(expected_body_len);
    }
    while body.len() < expected_body_len {
        let remaining = expected_body_len - body.len();
        let to_read = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|e| (400, format!("read error reading body: {e}")))?;
        if n == 0 {
            return Err((400, "unexpected EOF reading request body".into()));
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(ParsedRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn write_json_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    code: &str,
    message: &str,
) {
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Error");
    let body = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

fn extract_channel_token(req: &ParsedRequest) -> Option<String> {
    if let Some(tok) = req.header("x-wovra-attempt-token")
        && !tok.is_empty()
    {
        return Some(tok.to_owned());
    }
    if let Some(auth) = req.header("authorization")
        && let Some(rest) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
    {
        let trimmed = rest.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    if let Some(key) = req.header("x-api-key")
        && !key.is_empty()
    {
        return Some(key.to_owned());
    }
    None
}

async fn handle_client_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    inner: Arc<BrokerInner>,
) {
    let req = match read_http_request(&mut client).await {
        Ok(r) => r,
        Err((status, msg)) => {
            write_json_error(&mut client, status, "bad_request", &msg).await;
            return;
        }
    };

    // 1. Validate ephemeral channel token (constant-time scan).
    let Some(raw_token) = extract_channel_token(&req) else {
        write_json_error(
            &mut client,
            401,
            "unauthorized_attempt",
            "missing attempt channel token",
        )
        .await;
        return;
    };
    let Some(attempt) = inner.find_attempt_by_token(&raw_token) else {
        write_json_error(
            &mut client,
            401,
            "unauthorized_attempt",
            "invalid attempt channel token",
        )
        .await;
        return;
    };

    // 2. Validate active attempt status (revocation / stop-line).
    if !attempt.is_active() {
        write_json_error(
            &mut client,
            403,
            "attempt_inactive",
            &format!(
                "attempt '{}' in workspace '{}' has been revoked or stop-line triggered",
                attempt.attempt_id, attempt.workspace_id
            ),
        )
        .await;
        return;
    }

    // 3. Validate fence if supplied by client.
    if let Some(fence_hdr) = req.header("x-wovra-fence") {
        match fence_hdr.parse::<u64>() {
            Ok(f) if f == attempt.fence => {}
            _ => {
                write_json_error(&mut client, 403, "fence_mismatch", "attempt fence mismatch")
                    .await;
                return;
            }
        }
    }

    // 4. Validate live policy_generation.
    let current_gen = inner.current_policy_generation();
    if attempt.policy_generation != current_gen {
        write_json_error(
            &mut client,
            403,
            "stale_policy_generation",
            "attempt policy generation is stale",
        )
        .await;
        return;
    }

    // 5. Pin official upstream HTTP method & exact path.
    if !inner.is_route_allowed(&req.method, &req.path) {
        write_json_error(
            &mut client,
            403,
            "disallowed_route",
            &format!("route {} {} is not allowed", req.method, req.path),
        )
        .await;
        return;
    }

    // 6. Parse JSON body & enforce allowed_models.
    let json_body: Value = match serde_json::from_slice::<Value>(&req.body) {
        Ok(v) if v.is_object() => v,
        _ => {
            write_json_error(
                &mut client,
                400,
                "invalid_json_body",
                "request body must be a valid JSON object",
            )
            .await;
            return;
        }
    };
    let Some(model) = json_body
        .get("model")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty())
    else {
        write_json_error(
            &mut client,
            400,
            "missing_model",
            "request JSON body must specify a non-empty 'model' field",
        )
        .await;
        return;
    };
    if !attempt.allowed_models.contains(model) {
        write_json_error(
            &mut client,
            403,
            "disallowed_model",
            &format!("model '{model}' is not permitted for this attempt"),
        )
        .await;
        return;
    }

    // 7. Per-request request_id + bounded sub-allowance pre-reservation.
    let request_id = req
        .header("x-wovra-request-id")
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(generate_request_id);

    let reserve_units = match req.header("x-wovra-reserve-units") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                write_json_error(
                    &mut client,
                    400,
                    "invalid_reserve_units",
                    "X-Wovra-Reserve-Units must be an unsigned integer",
                )
                .await;
                return;
            }
        },
        None => attempt
            .ledger
            .lock()
            .map(|l| l.config.default_request_reserve)
            .unwrap_or(1),
    };

    let reserve_result: Result<u64> = match attempt.ledger.lock() {
        Ok(mut ledger) => ledger.reserve(&request_id, reserve_units),
        Err(_) => Err(ProxyError::InvalidConfig("budget lock poisoned".into())),
    };
    let reserved_amount = match reserve_result {
        Ok(amt) => amt,
        Err(ProxyError::CostUnknownRetryRefused { .. }) => {
            write_json_error(
                &mut client,
                409,
                "cost_unknown_retry_refused",
                "request is in CostUnknown state; automatic retry is refused",
            )
            .await;
            return;
        }
        Err(ProxyError::DuplicateInFlightRequest { .. }) => {
            write_json_error(
                &mut client,
                409,
                "duplicate_in_flight_request",
                "request_id is already in flight",
            )
            .await;
            return;
        }
        Err(ProxyError::DuplicateCommittedRequest { .. }) => {
            write_json_error(
                &mut client,
                409,
                "duplicate_committed_request",
                "request_id was already committed",
            )
            .await;
            return;
        }
        Err(ProxyError::BudgetExceeded {
            requested,
            remaining,
        }) => {
            write_json_error(
                &mut client,
                402,
                "budget_exceeded",
                &format!("sub-allowance exceeded (requested {requested}, remaining {remaining})"),
            )
            .await;
            return;
        }
        Err(e) => {
            write_json_error(&mut client, 500, "budget_error", &e.to_string()).await;
            return;
        }
    };

    // 8. Fetch real credential from host-side CredentialVault (ONLY for outbound upstream leg!).
    let outbound_auth_res: std::result::Result<(String, Zeroizing<String>), (&'static str, &'static str)> =
        match inner.vault.read() {
            Ok(vault) => match vault.get(&attempt.provider_id) {
                Some(auth) => {
                    let (hname, hval) = auth.outbound_header();
                    Ok((hname.to_owned(), hval))
                }
                None => Err((
                    "missing_credential",
                    "provider credential missing from host vault",
                )),
            },
            Err(_) => Err(("internal_error", "vault lock poisoned")),
        };
    let outbound_auth = match outbound_auth_res {
        Ok(pair) => pair,
        Err((code, msg)) => {
            release_reservation(&attempt, &request_id);
            write_json_error(&mut client, 500, code, msg).await;
            return;
        }
    };

    // Build sanitized outbound HTTP/1.1 request bytes (NEVER forwarding client auth/proxy headers!).
    let mut outbound_req = Zeroizing::new(Vec::with_capacity(512 + req.body.len()));
    let head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        req.method,
        req.path,
        inner.upstream.host_header(),
        req.body.len()
    );
    outbound_req.extend_from_slice(head.as_bytes());
    // Inject real API key ONLY on outbound upstream leg.
    outbound_req.extend_from_slice(outbound_auth.0.as_bytes());
    outbound_req.extend_from_slice(b": ");
    outbound_req.extend_from_slice(outbound_auth.1.as_bytes());
    outbound_req.extend_from_slice(b"\r\n");

    // Forward ONLY safe allowlisted non-auth headers.
    for (k, v) in &req.headers {
        if is_safe_forward_request_header(k) {
            outbound_req.extend_from_slice(k.as_bytes());
            outbound_req.extend_from_slice(b": ");
            outbound_req.extend_from_slice(v.as_bytes());
            outbound_req.extend_from_slice(b"\r\n");
        }
    }
    outbound_req.extend_from_slice(b"\r\n");
    outbound_req.extend_from_slice(&req.body);

    // 9. Connect to pinned upstream & stream with instant cutoff supervision.
    let mut cancel_rx = attempt.cancel_tx.subscribe();
    let mut policy_gen_rx = inner.policy_gen_tx.subscribe();
    let mut shutdown_rx = inner.shutdown_tx.subscribe();

    if !attempt.is_active()
        || *cancel_rx.borrow()
        || *policy_gen_rx.borrow() != attempt.policy_generation
        || *shutdown_rx.borrow()
    {
        release_reservation(&attempt, &request_id);
        write_json_error(&mut client, 403, "attempt_cancelled", "attempt cancelled").await;
        return;
    }

    let _stream_guard = ActiveStreamGuard::new(&inner.active_streams);

    let connect_fut = connect_upstream(&inner.upstream, inner.upstream_connect_timeout);
    let upstream_res = tokio::select! {
        biased;
        _ = wait_for_cutoff(&mut cancel_rx, &mut policy_gen_rx, attempt.policy_generation, &mut shutdown_rx) => {
            release_reservation(&attempt, &request_id);
            let _ = client.shutdown().await;
            return;
        }
        res = connect_fut => res,
    };

    let mut upstream = match upstream_res {
        Ok(u) => u,
        Err(msg) => {
            // Failed strictly before transmitting any request bytes -> safe to release reservation.
            release_reservation(&attempt, &request_id);
            write_json_error(&mut client, 502, "upstream_connect_failed", &msg).await;
            return;
        }
    };

    // Transmit request bytes upstream. Once write begins, ambiguous failure => CostUnknown!
    let send_res = tokio::select! {
        biased;
        _ = wait_for_cutoff(&mut cancel_rx, &mut policy_gen_rx, attempt.policy_generation, &mut shutdown_rx) => {
            mark_cost_unknown(&attempt, &request_id, "cancelled during upstream transmit");
            let _ = upstream.shutdown().await;
            let _ = client.shutdown().await;
            return;
        }
        res = async {
            upstream.write_all(&outbound_req).await?;
            upstream.flush().await
        } => res,
    };
    drop(outbound_req);
    drop(outbound_auth);

    if let Err(e) = send_res {
        mark_cost_unknown(
            &attempt,
            &request_id,
            format!("upstream transmit failed ambiguously: {e}"),
        );
        write_json_error(
            &mut client,
            502,
            "upstream_write_failed",
            "upstream request transmission failed ambiguously; cost marked unknown",
        )
        .await;
        return;
    }

    // Read upstream response headers + stream body under instant cutoff supervision.
    let outcome = relay_upstream_response(
        &mut upstream,
        &mut client,
        &mut cancel_rx,
        &mut policy_gen_rx,
        attempt.policy_generation,
        &mut shutdown_rx,
        inner.upstream_io_timeout,
    )
    .await;

    match outcome {
        RelayOutcome::Completed {
            status,
            actual_cost_hint,
        } => {
            let actual_cost = match actual_cost_hint {
                Some(cost) => cost,
                None if (400..500).contains(&status) => 0,
                None => reserved_amount,
            };
            if let Ok(mut ledger) = attempt.ledger.lock() {
                ledger.commit(&request_id, actual_cost);
            }
            let _ = client.flush().await;
            let _ = client.shutdown().await;
        }
        RelayOutcome::RedirectBlocked { status } => {
            // Redirect blocked before model execution -> release reservation cleanly.
            release_reservation(&attempt, &request_id);
            let _ = upstream.shutdown().await;
            write_json_error(
                &mut client,
                502,
                "upstream_redirect_blocked",
                &format!("upstream HTTP {status} redirect is blocked by BrokeredStrict"),
            )
            .await;
        }
        RelayOutcome::Cancelled => {
            // Stream was cut off mid-flight after request was sent -> CostUnknown.
            mark_cost_unknown(
                &attempt,
                &request_id,
                "active stream cut off due to revocation, stop-line, or policy change",
            );
            let _ = upstream.shutdown().await;
            let _ = client.shutdown().await;
        }
        RelayOutcome::AmbiguousUpstreamFailure {
            reason,
            headers_sent_to_client,
        } => {
            mark_cost_unknown(&attempt, &request_id, &reason);
            let _ = upstream.shutdown().await;
            if !headers_sent_to_client {
                write_json_error(&mut client, 502, "upstream_ambiguous_failure", &reason).await;
            } else {
                let _ = client.shutdown().await;
            }
        }
    }
}

fn is_safe_forward_request_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("accept")
        || name.eq_ignore_ascii_case("user-agent")
        || name.eq_ignore_ascii_case("openai-beta")
        || name.eq_ignore_ascii_case("anthropic-version")
        || name.eq_ignore_ascii_case("anthropic-beta")
}

fn is_safe_forward_response_header(name: &str) -> bool {
    !(name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("location")
        || name.eq_ignore_ascii_case("set-cookie"))
}

fn release_reservation(attempt: &AttemptRuntime, request_id: &str) {
    if let Ok(mut ledger) = attempt.ledger.lock() {
        ledger.release(request_id);
    }
}

fn mark_cost_unknown(attempt: &AttemptRuntime, request_id: &str, reason: impl Into<String>) {
    if let Ok(mut ledger) = attempt.ledger.lock() {
        ledger.mark_cost_unknown(request_id, reason);
    }
}

struct ActiveStreamGuard<'a>(&'a AtomicUsize);

impl<'a> ActiveStreamGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for ActiveStreamGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn wait_for_cutoff(
    cancel_rx: &mut watch::Receiver<bool>,
    policy_gen_rx: &mut watch::Receiver<u64>,
    attempt_policy_gen: u64,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    if *cancel_rx.borrow()
        || *policy_gen_rx.borrow() != attempt_policy_gen
        || *shutdown_rx.borrow()
    {
        return;
    }
    loop {
        tokio::select! {
            biased;
            res = cancel_rx.changed() => {
                if res.is_err() || *cancel_rx.borrow() {
                    return;
                }
            }
            res = policy_gen_rx.changed() => {
                if res.is_err() || *policy_gen_rx.borrow() != attempt_policy_gen {
                    return;
                }
            }
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
        }
    }
}

enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn connect_upstream(
    target: &UpstreamTarget,
    timeout: Duration,
) -> std::result::Result<UpstreamStream, String> {
    match target {
        UpstreamTarget::HttpLocalTestOnly { addr, .. } => {
            if !addr.ip().is_loopback() {
                return Err("non-loopback HTTP upstream refused".into());
            }
            let stream = tokio::time::timeout(timeout, TcpStream::connect(*addr))
                .await
                .map_err(|_| "upstream connect timed out".to_owned())?
                .map_err(|e| format!("upstream connect error: {e}"))?;
            let _ = stream.set_nodelay(true);
            Ok(UpstreamStream::Plain(stream))
        }
        UpstreamTarget::HttpsPinned {
            host,
            port,
            tls_config,
        } => {
            let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|_| format!("invalid TLS server name '{host}'"))?;
            let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), *port)))
                .await
                .map_err(|_| "upstream TCP connect timed out".to_owned())?
                .map_err(|e| format!("upstream TCP connect error: {e}"))?;
            let _ = tcp.set_nodelay(true);
            let connector = TlsConnector::from(Arc::clone(tls_config));
            let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| "upstream TLS handshake timed out".to_owned())?
                .map_err(|e| format!("upstream TLS handshake failed: {e}"))?;
            Ok(UpstreamStream::Tls(Box::new(tls)))
        }
    }
}

enum RelayOutcome {
    Completed {
        status: u16,
        actual_cost_hint: Option<u64>,
    },
    RedirectBlocked {
        status: u16,
    },
    Cancelled,
    AmbiguousUpstreamFailure {
        reason: String,
        headers_sent_to_client: bool,
    },
}

enum ResponseFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

async fn relay_upstream_response<U: AsyncRead + Unpin, C: AsyncWrite + Unpin>(
    upstream: &mut U,
    client: &mut C,
    cancel_rx: &mut watch::Receiver<bool>,
    policy_gen_rx: &mut watch::Receiver<u64>,
    attempt_policy_gen: u64,
    shutdown_rx: &mut watch::Receiver<bool>,
    io_timeout: Duration,
) -> RelayOutcome {
    // 1. Read response headers.
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_RESPONSE_HEADER_BYTES {
            return RelayOutcome::AmbiguousUpstreamFailure {
                reason: "upstream response headers exceeded limit".into(),
                headers_sent_to_client: false,
            };
        }
        let read_step = tokio::select! {
            biased;
            _ = wait_for_cutoff(cancel_rx, policy_gen_rx, attempt_policy_gen, shutdown_rx) => {
                return RelayOutcome::Cancelled;
            }
            res = tokio::time::timeout(io_timeout, upstream.read(&mut tmp)) => res,
        };
        match read_step {
            Ok(Ok(0)) => {
                return RelayOutcome::AmbiguousUpstreamFailure {
                    reason: "upstream closed connection before sending response headers".into(),
                    headers_sent_to_client: false,
                };
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => {
                return RelayOutcome::AmbiguousUpstreamFailure {
                    reason: format!("upstream header read error: {e}"),
                    headers_sent_to_client: false,
                };
            }
            Err(_) => {
                return RelayOutcome::AmbiguousUpstreamFailure {
                    reason: "upstream response header timed out".into(),
                    headers_sent_to_client: false,
                };
            }
        }
    };

    let mut headers_arr = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers_arr);
    let parsed = match resp.parse(&buf[..header_end]) {
        Ok(p) if p.is_complete() => p,
        _ => {
            return RelayOutcome::AmbiguousUpstreamFailure {
                reason: "malformed upstream HTTP response".into(),
                headers_sent_to_client: false,
            };
        }
    };
    let _ = parsed;
    let status = match resp.code {
        Some(c) => c,
        None => {
            return RelayOutcome::AmbiguousUpstreamFailure {
                reason: "missing status code in upstream response".into(),
                headers_sent_to_client: false,
            };
        }
    };
    let reason = resp.reason.unwrap_or("OK").to_owned();

    // NEVER follow 3xx redirects!
    if (300..400).contains(&status) {
        return RelayOutcome::RedirectBlocked { status };
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut actual_cost_header: Option<u64> = None;
    let mut forwarded_headers = String::new();
    forwarded_headers.push_str(&format!("HTTP/1.1 {status} {reason}\r\n"));

    for h in resp.headers.iter() {
        let name = h.name;
        let Ok(val) = std::str::from_utf8(h.value) else {
            continue;
        };
        let val = val.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = val.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("x-wovra-actual-cost") {
            actual_cost_header = val.parse::<u64>().ok();
        }
        if is_safe_forward_response_header(name) {
            forwarded_headers.push_str(name);
            forwarded_headers.push_str(": ");
            forwarded_headers.push_str(val);
            forwarded_headers.push_str("\r\n");
        }
    }
    forwarded_headers.push_str("Connection: close\r\n\r\n");

    let framing = if is_chunked {
        ResponseFraming::Chunked
    } else if let Some(len) = content_length {
        ResponseFraming::ContentLength(len)
    } else {
        ResponseFraming::UntilEof
    };

    // Write status + headers to downstream client.
    if client.write_all(forwarded_headers.as_bytes()).await.is_err() {
        return RelayOutcome::AmbiguousUpstreamFailure {
            reason: "downstream write failed sending response headers".into(),
            headers_sent_to_client: true,
        };
    }

    let leftover = &buf[header_end..];
    let mut usage_capture = Vec::new();
    let capture_usage = actual_cost_header.is_none();

    match framing {
        ResponseFraming::ContentLength(total) => {
            let mut forwarded = 0usize;
            if !leftover.is_empty() {
                let take = leftover.len().min(total);
                if client.write_all(&leftover[..take]).await.is_err() {
                    return RelayOutcome::AmbiguousUpstreamFailure {
                        reason: "downstream write failed during body".into(),
                        headers_sent_to_client: true,
                    };
                }
                if capture_usage && usage_capture.len() + take <= MAX_BUFFERED_USAGE_BODY_BYTES {
                    usage_capture.extend_from_slice(&leftover[..take]);
                }
                forwarded += take;
            }
            while forwarded < total {
                let remaining = total - forwarded;
                let to_read = remaining.min(tmp.len());
                let step = tokio::select! {
                    biased;
                    _ = wait_for_cutoff(cancel_rx, policy_gen_rx, attempt_policy_gen, shutdown_rx) => {
                        return RelayOutcome::Cancelled;
                    }
                    res = tokio::time::timeout(io_timeout, upstream.read(&mut tmp[..to_read])) => res,
                };
                match step {
                    Ok(Ok(0)) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: format!(
                                "upstream truncated response body ({forwarded}/{total} bytes)"
                            ),
                            headers_sent_to_client: true,
                        };
                    }
                    Ok(Ok(n)) => {
                        if client.write_all(&tmp[..n]).await.is_err() {
                            return RelayOutcome::AmbiguousUpstreamFailure {
                                reason: "downstream write failed during body".into(),
                                headers_sent_to_client: true,
                            };
                        }
                        let _ = client.flush().await;
                        if capture_usage
                            && usage_capture.len() + n <= MAX_BUFFERED_USAGE_BODY_BYTES
                        {
                            usage_capture.extend_from_slice(&tmp[..n]);
                        }
                        forwarded += n;
                    }
                    Ok(Err(e)) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: format!("upstream read error mid-body: {e}"),
                            headers_sent_to_client: true,
                        };
                    }
                    Err(_) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: "upstream read timed out mid-body".into(),
                            headers_sent_to_client: true,
                        };
                    }
                }
            }
        }
        ResponseFraming::Chunked => {
            let mut chunk_buf = leftover.to_vec();
            let mut finished = false;
            while !finished {
                // Parse & forward as many complete chunks as currently in `chunk_buf`.
                while let Some(line_end) = chunk_buf.windows(2).position(|w| w == b"\r\n") {
                    let Ok(size_line) = std::str::from_utf8(&chunk_buf[..line_end]) else {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: "invalid UTF-8 in chunk size line".into(),
                            headers_sent_to_client: true,
                        };
                    };
                    let size_hex = size_line.split(';').next().unwrap_or("").trim();
                    let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: format!("invalid chunk size '{size_hex}'"),
                            headers_sent_to_client: true,
                        };
                    };
                    if chunk_size == 0 {
                        // Need terminating CRLF after 0\r\n (at least `line_end + 4` bytes).
                        if chunk_buf.len() < line_end + 4 {
                            break;
                        }
                        let frame_len = line_end + 4;
                        if client.write_all(&chunk_buf[..frame_len]).await.is_err() {
                            return RelayOutcome::AmbiguousUpstreamFailure {
                                reason: "downstream write failed on final chunk".into(),
                                headers_sent_to_client: true,
                            };
                        }
                        let _ = client.flush().await;
                        finished = true;
                        break;
                    }
                    let needed = line_end + 2 + chunk_size + 2;
                    if chunk_buf.len() < needed {
                        break;
                    }
                    let payload = &chunk_buf[line_end + 2..line_end + 2 + chunk_size];
                    if capture_usage
                        && usage_capture.len() + payload.len() <= MAX_BUFFERED_USAGE_BODY_BYTES
                    {
                        usage_capture.extend_from_slice(payload);
                    }
                    if client.write_all(&chunk_buf[..needed]).await.is_err() {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: "downstream write failed forwarding chunk".into(),
                            headers_sent_to_client: true,
                        };
                    }
                    let _ = client.flush().await;
                    chunk_buf.drain(..needed);
                }

                if finished {
                    break;
                }

                let step = tokio::select! {
                    biased;
                    _ = wait_for_cutoff(cancel_rx, policy_gen_rx, attempt_policy_gen, shutdown_rx) => {
                        return RelayOutcome::Cancelled;
                    }
                    res = tokio::time::timeout(io_timeout, upstream.read(&mut tmp)) => res,
                };
                match step {
                    Ok(Ok(0)) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: "upstream closed chunked stream before terminal 0-chunk".into(),
                            headers_sent_to_client: true,
                        };
                    }
                    Ok(Ok(n)) => chunk_buf.extend_from_slice(&tmp[..n]),
                    Ok(Err(e)) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: format!("upstream chunked read error: {e}"),
                            headers_sent_to_client: true,
                        };
                    }
                    Err(_) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: "upstream chunked read timed out".into(),
                            headers_sent_to_client: true,
                        };
                    }
                }
            }
        }
        ResponseFraming::UntilEof => {
            if !leftover.is_empty() {
                if client.write_all(leftover).await.is_err() {
                    return RelayOutcome::AmbiguousUpstreamFailure {
                        reason: "downstream write failed".into(),
                        headers_sent_to_client: true,
                    };
                }
                let _ = client.flush().await;
                if capture_usage
                    && usage_capture.len() + leftover.len() <= MAX_BUFFERED_USAGE_BODY_BYTES
                {
                    usage_capture.extend_from_slice(leftover);
                }
            }
            loop {
                let step = tokio::select! {
                    biased;
                    _ = wait_for_cutoff(cancel_rx, policy_gen_rx, attempt_policy_gen, shutdown_rx) => {
                        return RelayOutcome::Cancelled;
                    }
                    res = tokio::time::timeout(io_timeout, upstream.read(&mut tmp)) => res,
                };
                match step {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        if client.write_all(&tmp[..n]).await.is_err() {
                            return RelayOutcome::AmbiguousUpstreamFailure {
                                reason: "downstream write failed during stream".into(),
                                headers_sent_to_client: true,
                            };
                        }
                        let _ = client.flush().await;
                        if capture_usage
                            && usage_capture.len() + n <= MAX_BUFFERED_USAGE_BODY_BYTES
                        {
                            usage_capture.extend_from_slice(&tmp[..n]);
                        }
                    }
                    Ok(Err(e)) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: format!("upstream stream read error: {e}"),
                            headers_sent_to_client: true,
                        };
                    }
                    Err(_) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: "upstream stream read timed out".into(),
                            headers_sent_to_client: true,
                        };
                    }
                }
            }
        }
    }

    // If upstream returned a 5xx server error after accepting the request, usage may be ambiguous
    // unless upstream explicitly signaled actual cost.
    if status >= 500 && actual_cost_header.is_none() {
        return RelayOutcome::AmbiguousUpstreamFailure {
            reason: format!("upstream returned ambiguous HTTP {status}"),
            headers_sent_to_client: true,
        };
    }

    let actual_cost_hint = actual_cost_header.or_else(|| extract_usage_units(&usage_capture));
    RelayOutcome::Completed {
        status,
        actual_cost_hint,
    }
}

fn extract_usage_units(body: &[u8]) -> Option<u64> {
    let val: Value = serde_json::from_slice(body).ok()?;
    let usage = val.get("usage")?;
    if let Some(total) = usage.get("total_tokens").and_then(Value::as_u64) {
        return Some(total);
    }
    let input = usage
        .get("input_tokens")
        .or_else(|| usage.get("prompt_tokens"))
        .and_then(Value::as_u64)?;
    let output = usage
        .get("output_tokens")
        .or_else(|| usage.get("completion_tokens"))
        .and_then(Value::as_u64)?;
    Some(input.saturating_add(output))
}
