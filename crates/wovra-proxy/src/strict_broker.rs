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
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    process::Command,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicUsize, Ordering},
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
    CustomHeader { header_name: String, value: SecretString },
}

impl ZeroizeOnDrop for ProviderAuth {}

impl ProviderAuth {
    fn outbound_header(&self) -> (&str, Zeroizing<String>) {
        match self {
            Self::Bearer(s) => ("Authorization", Zeroizing::new(format!("Bearer {}", s.expose_secret()))),
            Self::AnthropicApiKey(s) => ("x-api-key", Zeroizing::new(s.expose_secret().to_owned())),
            Self::CustomHeader { header_name, value } => {
                (header_name.as_str(), Zeroizing::new(value.expose_secret().to_owned()))
            }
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
        let secrets: Vec<&str> = self.entries.values().map(ProviderAuth::secret_value).collect();
        redact_secrets(text, &secrets)
    }
}

/// Redacts all supplied secret values as well as well-known credential token shapes from log text.
pub fn redact_secrets(text: &str, known_secrets: &[&str]) -> String {
    let mut out = text.to_owned();
    for secret in known_secrets {
        if secret.len() >= 6 {
            let slashed = secret.replace('/', "\\/");
            out = out.replace(*secret, "[REDACTED]").replace(&slashed, "[REDACTED]");
        }
    }
    // Redact common API key / JWT / Bearer token shapes as defense-in-depth.
    for prefix in ["sk-ant-", "sk-proj-", "sk-", "ghp_", "gho_", "github_pat_", "AKIA", "eyJ", "wovra_att_"] {
        let mut start_search = 0;
        while let Some(rel) = out[start_search..].find(prefix) {
            let start = start_search + rel;
            let rest = &out[start + prefix.len()..];
            let token_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/'))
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
        FORBIDDEN_ENV_SUFFIXES.iter().any(|suffix| upper.ends_with(suffix))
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
    pub fn sanitize_map(env_vars: impl IntoIterator<Item = (String, String)>) -> BTreeMap<String, String> {
        env_vars.into_iter().filter(|(k, _)| !Self::is_forbidden_key(k)).collect()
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
// Frozen Pricing Schedule & Strict Typed Per-Route Schemas (ADR-002 §1.4, §2.3)
// ---------------------------------------------------------------------------

/// Per-model frozen pricing rate and output ceiling (integer micro-units per token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPricing {
    /// Cost in budget units per input token.
    pub input_unit_per_token: u64,
    /// Cost in budget units per output token.
    pub output_unit_per_token: u64,
    /// Fixed per-request overhead in budget units.
    pub fixed_request_units: u64,
    /// Hard maximum allowed `max_output_tokens` / `max_tokens` for this model.
    pub max_allowed_output_tokens: u64,
    /// Default output token ceiling materialized into requests that omit an explicit cap.
    pub default_max_output_tokens: u64,
}

impl ModelPricing {
    pub fn validate(&self, model: &str) -> Result<()> {
        if self.max_allowed_output_tokens == 0
            || self.default_max_output_tokens == 0
            || self.default_max_output_tokens > self.max_allowed_output_tokens
        {
            return Err(ProxyError::InvalidConfig(format!(
                "invalid output token bounds in pricing for model '{model}'"
            )));
        }
        if self.input_unit_per_token == 0 && self.output_unit_per_token == 0 && self.fixed_request_units == 0
        {
            return Err(ProxyError::InvalidConfig(format!("model '{model}' pricing cannot be all-zero")));
        }
        Ok(())
    }
}

/// Frozen pricing schedule bound to an immutable `pricing_version` (ADR-002 §1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricingSchedule {
    pub pricing_version: String,
    pub models: BTreeMap<String, ModelPricing>,
}

impl PricingSchedule {
    pub fn new(pricing_version: impl Into<String>, models: BTreeMap<String, ModelPricing>) -> Result<Self> {
        let schedule = Self { pricing_version: pricing_version.into(), models };
        schedule.validate()?;
        Ok(schedule)
    }

    /// Returns the default frozen pricing schedule (`pricing-v1`) covering standard models.
    pub fn default_frozen() -> Self {
        let mut models = BTreeMap::new();
        let standard = ModelPricing {
            input_unit_per_token: 1,
            output_unit_per_token: 4,
            fixed_request_units: 10,
            max_allowed_output_tokens: 16_384,
            default_max_output_tokens: 1_024,
        };
        for model in [
            "gpt-5.4",
            "gpt-6.3-astra",
            "gpt-4.1",
            "claude-sonnet-4-5",
            "claude-opus-4-1",
            "claude-opus-5-5-high",
            "claude-sonnet-5-5-high",
            "gemini-4-neon-low",
            "gemini-4-neon-medium",
            "gemini-4-neon-high",
            "gemini-4-neon-xhigh",
            "gemini-helium-low",
            "gemini-helium-medium",
            "gemini-helium-high",
            "gemini-helium-xhigh",
            "gemini-4-carbon-low",
            "gemini-4-carbon-medium",
            "gemini-4-carbon-high",
            "gemini-4-hydrogen-low",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-high",
            "gemini-4-hydrogen-xhigh",
            "gemini-pro-orchestrator-neon",
            "gemini-pro-orchestrator",
        ] {
            models.insert(model.to_owned(), standard.clone());
        }
        Self { pricing_version: "pricing-v1".into(), models }
    }

    pub fn validate(&self) -> Result<()> {
        if self.pricing_version.trim().is_empty() {
            return Err(ProxyError::InvalidConfig("pricing_version cannot be empty".into()));
        }
        if self.models.is_empty() {
            return Err(ProxyError::InvalidConfig("pricing schedule models cannot be empty".into()));
        }
        for (model, pricing) in &self.models {
            if model.trim().is_empty() {
                return Err(ProxyError::InvalidConfig("model name in pricing schedule is empty".into()));
            }
            pricing.validate(model)?;
        }
        Ok(())
    }

    pub fn model_pricing(&self, model: &str) -> Result<&ModelPricing> {
        self.models.get(model).ok_or_else(|| {
            ProxyError::MissingModelPricing(format!(
                "model '{model}' is not present in frozen pricing schedule '{}'",
                self.pricing_version
            ))
        })
    }

    /// Computes a verifiable worst-case upper-bound budget reservation directly from the
    /// validated typed request and frozen per-model rates using strictly checked arithmetic.
    pub fn compute_upper_bound_cost(&self, req: &ValidatedRouteRequest) -> Result<u64> {
        let pricing = self.model_pricing(req.model())?;
        let input_tokens_upper = req.input_token_upper_bound()?;
        let output_tokens_upper = req.max_output_tokens();
        let input_cost = input_tokens_upper
            .checked_mul(pricing.input_unit_per_token)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("input cost overflow".into()))?;
        let output_cost = output_tokens_upper
            .checked_mul(pricing.output_unit_per_token)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("output cost overflow".into()))?;
        pricing
            .fixed_request_units
            .checked_add(input_cost)
            .and_then(|v| v.checked_add(output_cost))
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("total upper-bound cost overflow".into()))
    }

    /// Computes actual cost from verified upstream usage under the SAME frozen pricing schedule.
    fn compute_actual_cost(&self, model: &str, usage: &ReportedUsage) -> Result<u64> {
        match usage {
            ReportedUsage::DirectUnits(units) => Ok(*units),
            ReportedUsage::Split { input_tokens, output_tokens } => {
                let pricing = self.model_pricing(model)?;
                let input_cost = input_tokens.checked_mul(pricing.input_unit_per_token).ok_or_else(|| {
                    ProxyError::BudgetArithmeticOverflow("actual input cost overflow".into())
                })?;
                let output_cost =
                    output_tokens.checked_mul(pricing.output_unit_per_token).ok_or_else(|| {
                        ProxyError::BudgetArithmeticOverflow("actual output cost overflow".into())
                    })?;
                pricing
                    .fixed_request_units
                    .checked_add(input_cost)
                    .and_then(|v| v.checked_add(output_cost))
                    .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("actual total cost overflow".into()))
            }
            ReportedUsage::TotalTokens(total) => {
                let pricing = self.model_pricing(model)?;
                // Only price a total_tokens-only usage report when input and output rates are
                // identical (so the unknown input/output split cannot change the cost). Under
                // unequal rates, keep the request in CostUnknown pending verified split billing.
                if pricing.input_unit_per_token != pricing.output_unit_per_token {
                    return Err(ProxyError::AmbiguousUsageAccounting(format!(
                        "total_tokens-only usage ({total}) cannot be verified under unequal input/output rates ({}/{}) for model '{model}'",
                        pricing.input_unit_per_token, pricing.output_unit_per_token
                    )));
                }
                let token_cost = total.checked_mul(pricing.input_unit_per_token).ok_or_else(|| {
                    ProxyError::BudgetArithmeticOverflow("actual total token cost overflow".into())
                })?;
                pricing
                    .fixed_request_units
                    .checked_add(token_cost)
                    .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("actual total cost overflow".into()))
            }
        }
    }
}

/// Message item for `/v1/responses` (`ResponsesRequestV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsesMessageV1 {
    pub role: String,
    pub content: String,
}

/// Strict typed input for `/v1/responses` (`ResponsesRequestV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ResponsesInputV1 {
    Text(String),
    Messages(Vec<ResponsesMessageV1>),
}

/// Strict versioned schema for `POST /v1/responses`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsesRequestV1 {
    pub model: String,
    pub input: ResponsesInputV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, String>>,
}

/// Message item for `/v1/chat/completions` (`ChatCompletionsRequestV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatMessageV1 {
    pub role: String,
    pub content: String,
}

/// Strict versioned schema for `POST /v1/chat/completions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatCompletionsRequestV1 {
    pub model: String,
    pub messages: Vec<ChatMessageV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_completion_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<Vec<String>>,
}

/// Message item for `/v1/messages` (`MessagesRequestV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnthropicMessageV1 {
    pub role: String,
    pub content: String,
}

/// Strict versioned schema for `POST /v1/messages` (Anthropic Messages API).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessagesRequestV1 {
    pub model: String,
    pub max_tokens: u64,
    pub messages: Vec<AnthropicMessageV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_sequences: Option<Vec<String>>,
}

/// Validated, normalized request for one of the 3 official `BrokeredStrict` routes.
#[derive(Debug, Clone, PartialEq)]
pub enum ValidatedRouteRequest {
    Responses(ResponsesRequestV1),
    ChatCompletions(ChatCompletionsRequestV1),
    Messages(MessagesRequestV1),
}

fn validate_sampling(temperature: Option<f64>, max_temp: f64, top_p: Option<f64>) -> Result<()> {
    if let Some(t) = temperature
        && (!t.is_finite() || !(0.0..=max_temp).contains(&t))
    {
        return Err(ProxyError::InvalidRequestBody(format!(
            "temperature must be finite and within 0.0..={max_temp}"
        )));
    }
    if let Some(p) = top_p
        && (!p.is_finite() || !(0.0..=1.0).contains(&p))
    {
        return Err(ProxyError::InvalidRequestBody("top_p must be finite and within 0.0..=1.0".into()));
    }
    Ok(())
}

impl ValidatedRouteRequest {
    /// Parses, strictly validates (`#[serde(deny_unknown_fields)]`), and bounds the output token
    /// ceiling of an incoming JSON request against `pricing_schedule`.
    pub fn parse_and_validate(
        path: &str,
        raw_body: &[u8],
        pricing_schedule: &PricingSchedule,
    ) -> Result<Self> {
        match path {
            "/v1/responses" => {
                let mut req: ResponsesRequestV1 = serde_json::from_slice(raw_body).map_err(|e| {
                    ProxyError::InvalidRequestBody(format!("/v1/responses schema invalid: {e}"))
                })?;
                if req.model.trim().is_empty() {
                    return Err(ProxyError::InvalidRequestBody("model must be non-empty".into()));
                }
                match &req.input {
                    ResponsesInputV1::Text(s) if s.is_empty() => {
                        return Err(ProxyError::InvalidRequestBody("input text cannot be empty".into()));
                    }
                    ResponsesInputV1::Messages(msgs) => {
                        if msgs.is_empty() {
                            return Err(ProxyError::InvalidRequestBody(
                                "input messages cannot be empty".into(),
                            ));
                        }
                        for m in msgs {
                            if !matches!(m.role.as_str(), "system" | "developer" | "user" | "assistant") {
                                return Err(ProxyError::InvalidRequestBody(format!(
                                    "unsupported role '{}'",
                                    m.role
                                )));
                            }
                        }
                    }
                    ResponsesInputV1::Text(_) => {}
                }
                validate_sampling(req.temperature, 2.0, req.top_p)?;
                let pricing = pricing_schedule.model_pricing(&req.model)?;
                let cap = req.max_output_tokens.unwrap_or(pricing.default_max_output_tokens);
                if cap == 0 || cap > pricing.max_allowed_output_tokens {
                    return Err(ProxyError::InvalidRequestBody(format!(
                        "max_output_tokens {cap} outside 1..={}",
                        pricing.max_allowed_output_tokens
                    )));
                }
                // Always materialize explicit output cap so upstream enforces the exact reserved ceiling!
                req.max_output_tokens = Some(cap);
                Ok(Self::Responses(req))
            }
            "/v1/chat/completions" => {
                let mut req: ChatCompletionsRequestV1 = serde_json::from_slice(raw_body).map_err(|e| {
                    ProxyError::InvalidRequestBody(format!("/v1/chat/completions schema invalid: {e}"))
                })?;
                if req.model.trim().is_empty() {
                    return Err(ProxyError::InvalidRequestBody("model must be non-empty".into()));
                }
                if req.messages.is_empty() {
                    return Err(ProxyError::InvalidRequestBody("messages cannot be empty".into()));
                }
                for m in &req.messages {
                    if !matches!(m.role.as_str(), "system" | "developer" | "user" | "assistant") {
                        return Err(ProxyError::InvalidRequestBody(format!("unsupported role '{}'", m.role)));
                    }
                }
                if req.max_tokens.is_some() && req.max_completion_tokens.is_some() {
                    return Err(ProxyError::InvalidRequestBody(
                        "specify at most one of max_tokens or max_completion_tokens".into(),
                    ));
                }
                validate_sampling(req.temperature, 2.0, req.top_p)?;
                let pricing = pricing_schedule.model_pricing(&req.model)?;
                let cap =
                    req.max_completion_tokens.or(req.max_tokens).unwrap_or(pricing.default_max_output_tokens);
                if cap == 0 || cap > pricing.max_allowed_output_tokens {
                    return Err(ProxyError::InvalidRequestBody(format!(
                        "max_tokens/max_completion_tokens {cap} outside 1..={}",
                        pricing.max_allowed_output_tokens
                    )));
                }
                if req.max_tokens.is_none() && req.max_completion_tokens.is_none() {
                    req.max_completion_tokens = Some(cap);
                }
                Ok(Self::ChatCompletions(req))
            }
            "/v1/messages" => {
                let req: MessagesRequestV1 = serde_json::from_slice(raw_body).map_err(|e| {
                    ProxyError::InvalidRequestBody(format!("/v1/messages schema invalid: {e}"))
                })?;
                if req.model.trim().is_empty() {
                    return Err(ProxyError::InvalidRequestBody("model must be non-empty".into()));
                }
                if req.messages.is_empty() {
                    return Err(ProxyError::InvalidRequestBody("messages cannot be empty".into()));
                }
                for m in &req.messages {
                    if !matches!(m.role.as_str(), "user" | "assistant") {
                        return Err(ProxyError::InvalidRequestBody(format!(
                            "unsupported Anthropic role '{}'",
                            m.role
                        )));
                    }
                }
                validate_sampling(req.temperature, 1.0, req.top_p)?;
                let pricing = pricing_schedule.model_pricing(&req.model)?;
                if req.max_tokens == 0 || req.max_tokens > pricing.max_allowed_output_tokens {
                    return Err(ProxyError::InvalidRequestBody(format!(
                        "max_tokens {} outside 1..={}",
                        req.max_tokens, pricing.max_allowed_output_tokens
                    )));
                }
                Ok(Self::Messages(req))
            }
            other => Err(ProxyError::DisallowedRoute { method: "POST".into(), path: other.to_owned() }),
        }
    }

    pub fn model(&self) -> &str {
        match self {
            Self::Responses(r) => &r.model,
            Self::ChatCompletions(r) => &r.model,
            Self::Messages(r) => &r.model,
        }
    }

    pub fn max_output_tokens(&self) -> u64 {
        match self {
            Self::Responses(r) => r.max_output_tokens.unwrap_or(0),
            Self::ChatCompletions(r) => r.max_completion_tokens.or(r.max_tokens).unwrap_or(0),
            Self::Messages(r) => r.max_tokens,
        }
    }

    /// Conservative worst-case upper bound on input tokens derived solely from the validated
    /// typed request (at most 1 BPE token per UTF-8 byte + 8 framing tokens per message).
    pub fn input_token_upper_bound(&self) -> Result<u64> {
        let mut total: u64 = 0;
        let add = |acc: &mut u64, n: u64| -> Result<()> {
            *acc = acc
                .checked_add(n)
                .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("input token bound overflow".into()))?;
            Ok(())
        };
        match self {
            Self::Responses(r) => {
                if let Some(inst) = &r.instructions {
                    add(&mut total, inst.len() as u64)?;
                    add(&mut total, 8)?;
                }
                match &r.input {
                    ResponsesInputV1::Text(s) => {
                        add(&mut total, s.len() as u64)?;
                        add(&mut total, 8)?;
                    }
                    ResponsesInputV1::Messages(msgs) => {
                        for m in msgs {
                            add(&mut total, m.role.len() as u64)?;
                            add(&mut total, m.content.len() as u64)?;
                            add(&mut total, 8)?;
                        }
                    }
                }
            }
            Self::ChatCompletions(r) => {
                for m in &r.messages {
                    add(&mut total, m.role.len() as u64)?;
                    add(&mut total, m.content.len() as u64)?;
                    add(&mut total, 8)?;
                }
            }
            Self::Messages(r) => {
                if let Some(sys) = &r.system {
                    add(&mut total, sys.len() as u64)?;
                    add(&mut total, 8)?;
                }
                for m in &r.messages {
                    add(&mut total, m.role.len() as u64)?;
                    add(&mut total, m.content.len() as u64)?;
                    add(&mut total, 8)?;
                }
            }
        }
        Ok(total.max(1))
    }

    /// Re-serializes ONLY the validated typed request struct for outbound upstream transmission
    /// (never forwarding raw unvalidated client JSON bytes).
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>> {
        let bytes = match self {
            Self::Responses(r) => serde_json::to_vec(r),
            Self::ChatCompletions(r) => serde_json::to_vec(r),
            Self::Messages(r) => serde_json::to_vec(r),
        }
        .map_err(|e| ProxyError::InvalidRequestBody(format!("failed to serialize validated request: {e}")))?;
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------
// Budget Sub-Allowance & Per-Request Cost Accounting (ADR-002 §1.4)
// ---------------------------------------------------------------------------

/// Exclusive bounded budget sub-allowance allocated to a single attempt, bound to a frozen
/// `pricing_version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSubAllowance {
    pub total_units: u64,
    pub max_per_request_reserve: u64,
    pub pricing_version: String,
}

impl BudgetSubAllowance {
    pub fn new(
        total_units: u64,
        max_per_request_reserve: u64,
        pricing_version: impl Into<String>,
    ) -> Result<Self> {
        let pricing_version = pricing_version.into();
        if total_units == 0 || max_per_request_reserve == 0 || pricing_version.trim().is_empty() {
            return Err(ProxyError::InvalidConfig("invalid BudgetSubAllowance bounds".into()));
        }
        Ok(Self { total_units, max_per_request_reserve, pricing_version })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestBudgetState {
    Reserved {
        amount: u64,
    },
    Committed {
        actual_cost: u64,
    },
    Released,
    CostUnknown {
        reserved: u64,
        reason: String,
    },
    BudgetOverflowPendingReconciliation {
        reserved: u64,
        reported_actual: Option<u64>,
        usage_evidence: Option<String>,
        reason: String,
    },
    ReconciledOverflow {
        charged_from_sub_allowance: u64,
        verified_total_cost: u64,
        home_escalation_ref: String,
    },
}

/// Explicit Home settlement decision for a `CostUnknown` or `BudgetOverflowPendingReconciliation`
/// request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconciliationDecision {
    /// Settle with verified actual cost `<= reserved` (commits `verified_actual_cost`, returns
    /// unused remainder, and unfreezes the attempt once no overflow entries remain).
    CommitWithinReserve { verified_actual_cost: u64 },
    /// Home-authorized overflow settlement when true billing exceeded the pre-reserved bound:
    /// charges up to `reserved` from the local sub-allowance (strictly preserving local
    /// conservation), records `home_escalation_ref` for Home's parent budget ledger, and
    /// unfreezes the attempt once no overflow entries remain.
    SettleOverflowEscalated { verified_total_cost: u64, home_escalation_ref: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    pub total_units: u64,
    pub pricing_version: String,
    pub spent_units: u64,
    pub reserved_in_flight_units: u64,
    pub locked_unknown_units: u64,
    pub remaining_units: u64,
    pub frozen_reason: Option<String>,
    pub requests: BTreeMap<String, RequestBudgetState>,
}

#[derive(Debug)]
struct AttemptBudgetLedger {
    config: BudgetSubAllowance,
    spent_units: u64,
    reserved_in_flight_units: u64,
    locked_unknown_units: u64,
    frozen_reason: Option<String>,
    requests: BTreeMap<String, RequestBudgetState>,
}

impl AttemptBudgetLedger {
    fn new(config: BudgetSubAllowance) -> Self {
        Self {
            config,
            spent_units: 0,
            reserved_in_flight_units: 0,
            locked_unknown_units: 0,
            frozen_reason: None,
            requests: BTreeMap::new(),
        }
    }

    /// Strict checked conservation check: `spent + reserved + locked <= total_units`.
    fn accounted_total(&self) -> Result<u64> {
        let accounted = self
            .spent_units
            .checked_add(self.reserved_in_flight_units)
            .and_then(|v| v.checked_add(self.locked_unknown_units))
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("ledger sum overflow".into()))?;
        if accounted > self.config.total_units {
            return Err(ProxyError::BudgetArithmeticOverflow(format!(
                "budget conservation violated: accounted {accounted} > total {}",
                self.config.total_units
            )));
        }
        Ok(accounted)
    }

    fn remaining(&self) -> Result<u64> {
        let accounted = self.accounted_total()?;
        self.config
            .total_units
            .checked_sub(accounted)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("remaining underflow".into()))
    }

    fn reserve(&mut self, request_id: &str, amount: u64) -> Result<u64> {
        if let Some(reason) = &self.frozen_reason {
            return Err(ProxyError::AttemptBudgetFrozen { reason: reason.clone() });
        }
        if let Some(existing) = self.requests.get(request_id) {
            return match existing {
                RequestBudgetState::CostUnknown { .. } => {
                    Err(ProxyError::CostUnknownRetryRefused { request_id: request_id.to_owned() })
                }
                RequestBudgetState::BudgetOverflowPendingReconciliation {
                    reserved, reported_actual, ..
                } => Err(ProxyError::BudgetOverflowPendingReconciliation {
                    request_id: request_id.to_owned(),
                    reserved: *reserved,
                    reported_actual: *reported_actual,
                }),
                RequestBudgetState::Reserved { .. } => {
                    Err(ProxyError::DuplicateInFlightRequest { request_id: request_id.to_owned() })
                }
                RequestBudgetState::Committed { .. } | RequestBudgetState::ReconciledOverflow { .. } => {
                    Err(ProxyError::DuplicateCommittedRequest { request_id: request_id.to_owned() })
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
        let rem = self.remaining()?;
        if amount == 0 || amount > self.config.max_per_request_reserve {
            return Err(ProxyError::BudgetExceeded {
                requested: amount,
                remaining: rem.min(self.config.max_per_request_reserve),
            });
        }
        if amount > rem {
            return Err(ProxyError::BudgetExceeded { requested: amount, remaining: rem });
        }
        let next_reserved = self
            .reserved_in_flight_units
            .checked_add(amount)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("reserved_in_flight overflow".into()))?;
        let next_accounted = self
            .spent_units
            .checked_add(next_reserved)
            .and_then(|v| v.checked_add(self.locked_unknown_units))
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("accounted total overflow".into()))?;
        if next_accounted > self.config.total_units {
            return Err(ProxyError::BudgetExceeded { requested: amount, remaining: rem });
        }
        self.reserved_in_flight_units = next_reserved;
        self.requests.insert(request_id.to_owned(), RequestBudgetState::Reserved { amount });
        Ok(amount)
    }

    /// Records an overflow/arithmetic-overflow freeze for an in-flight `Reserved` request:
    /// moves `reserved` into `locked_unknown_units`, sets `frozen_reason = Some(...)`, preserves
    /// raw usage evidence, guarantees `spent + reserved + locked <= total_units`, and returns
    /// `Err(ProxyError::BudgetOverflowPendingReconciliation)`.
    fn record_overflow_freeze(
        &mut self,
        request_id: &str,
        reported_actual: Option<u64>,
        usage_evidence: Option<String>,
        reason: String,
    ) -> Result<()> {
        let Some(RequestBudgetState::Reserved { amount }) = self.requests.get(request_id).cloned() else {
            return Err(ProxyError::InvalidConfig(format!(
                "cannot freeze overflow for request '{request_id}' not in Reserved state"
            )));
        };
        let next_reserved = self
            .reserved_in_flight_units
            .checked_sub(amount)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("reserved_in_flight underflow".into()))?;
        let next_locked = self
            .locked_unknown_units
            .checked_add(amount)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("locked_unknown overflow".into()))?;
        self.reserved_in_flight_units = next_reserved;
        self.locked_unknown_units = next_locked;
        self.frozen_reason = Some(reason.clone());
        self.requests.insert(
            request_id.to_owned(),
            RequestBudgetState::BudgetOverflowPendingReconciliation {
                reserved: amount,
                reported_actual,
                usage_evidence,
                reason,
            },
        );
        self.accounted_total()?;
        Err(ProxyError::BudgetOverflowPendingReconciliation {
            request_id: request_id.to_owned(),
            reserved: amount,
            reported_actual,
        })
    }

    /// Commits verified `actual_cost` strictly using checked arithmetic.
    /// If `actual_cost > reserved` or any checked operation overflows/exceeds `total_units`,
    /// NEVER truncates or violates conservation: delegates to [`Self::record_overflow_freeze`].
    fn commit(&mut self, request_id: &str, actual_cost: u64, usage_evidence: Option<String>) -> Result<()> {
        let Some(RequestBudgetState::Reserved { amount }) = self.requests.get(request_id).cloned() else {
            return Err(ProxyError::InvalidConfig(format!(
                "cannot commit request '{request_id}' not in Reserved state"
            )));
        };
        let next_reserved = self
            .reserved_in_flight_units
            .checked_sub(amount)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("reserved_in_flight underflow".into()))?;

        let overflow_reason = if actual_cost > amount {
            Some(format!("reported actual cost {actual_cost} exceeds pre-reserved upper bound {amount}"))
        } else {
            match self
                .spent_units
                .checked_add(actual_cost)
                .and_then(|s| s.checked_add(next_reserved))
                .and_then(|a| a.checked_add(self.locked_unknown_units))
            {
                Some(total_after) if total_after <= self.config.total_units => None,
                Some(total_after) => Some(format!(
                    "commit would exceed total sub-allowance ({total_after} > {})",
                    self.config.total_units
                )),
                None => Some("checked arithmetic overflow committing actual cost".into()),
            }
        };

        if let Some(reason) = overflow_reason {
            return self.record_overflow_freeze(request_id, Some(actual_cost), usage_evidence, reason);
        }

        self.reserved_in_flight_units = next_reserved;
        self.spent_units = self
            .spent_units
            .checked_add(actual_cost)
            .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("spent_units overflow".into()))?;
        self.requests.insert(request_id.to_owned(), RequestBudgetState::Committed { actual_cost });
        self.accounted_total()?;
        Ok(())
    }

    fn release(&mut self, request_id: &str) -> Result<()> {
        if let Some(RequestBudgetState::Reserved { amount }) = self.requests.get(request_id).cloned() {
            self.reserved_in_flight_units = self
                .reserved_in_flight_units
                .checked_sub(amount)
                .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("release underflow".into()))?;
            self.requests.insert(request_id.to_owned(), RequestBudgetState::Released);
            self.accounted_total()?;
        }
        Ok(())
    }

    fn mark_cost_unknown(&mut self, request_id: &str, reason: impl Into<String>) -> Result<()> {
        if let Some(RequestBudgetState::Reserved { amount }) = self.requests.get(request_id).cloned() {
            let next_reserved = self
                .reserved_in_flight_units
                .checked_sub(amount)
                .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("cost_unknown underflow".into()))?;
            let next_locked = self
                .locked_unknown_units
                .checked_add(amount)
                .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("cost_unknown lock overflow".into()))?;
            self.reserved_in_flight_units = next_reserved;
            self.locked_unknown_units = next_locked;
            self.requests.insert(
                request_id.to_owned(),
                RequestBudgetState::CostUnknown { reserved: amount, reason: reason.into() },
            );
            self.accounted_total()?;
        }
        Ok(())
    }

    fn refresh_freeze_state(&mut self) {
        let still_overflowed = self.requests.values().find_map(|state| match state {
            RequestBudgetState::BudgetOverflowPendingReconciliation { reason, .. } => Some(reason.clone()),
            _ => None,
        });
        self.frozen_reason = still_overflowed;
    }

    /// Explicitly settles either a `CostUnknown` OR `BudgetOverflowPendingReconciliation` entry
    /// according to Home's [`ReconciliationDecision`].
    fn reconcile_pending_request(
        &mut self,
        request_id: &str,
        decision: ReconciliationDecision,
    ) -> Result<()> {
        let (reserved, existing_evidence) = match self.requests.get(request_id).cloned() {
            Some(RequestBudgetState::CostUnknown { reserved, .. }) => (reserved, None),
            Some(RequestBudgetState::BudgetOverflowPendingReconciliation {
                reserved,
                usage_evidence,
                ..
            }) => (reserved, usage_evidence),
            _ => {
                return Err(ProxyError::InvalidConfig(format!(
                    "request '{request_id}' is not in CostUnknown or BudgetOverflowPendingReconciliation state"
                )));
            }
        };

        match decision {
            ReconciliationDecision::CommitWithinReserve { verified_actual_cost } => {
                if verified_actual_cost > reserved {
                    let reason = format!(
                        "reconciled actual cost {verified_actual_cost} exceeds locked reservation {reserved}"
                    );
                    self.frozen_reason = Some(reason.clone());
                    self.requests.insert(
                        request_id.to_owned(),
                        RequestBudgetState::BudgetOverflowPendingReconciliation {
                            reserved,
                            reported_actual: Some(verified_actual_cost),
                            usage_evidence: existing_evidence,
                            reason,
                        },
                    );
                    self.accounted_total()?;
                    return Err(ProxyError::BudgetOverflowPendingReconciliation {
                        request_id: request_id.to_owned(),
                        reserved,
                        reported_actual: Some(verified_actual_cost),
                    });
                }
                let next_locked = self
                    .locked_unknown_units
                    .checked_sub(reserved)
                    .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("reconcile lock underflow".into()))?;
                let next_spent = self
                    .spent_units
                    .checked_add(verified_actual_cost)
                    .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("reconcile spent overflow".into()))?;
                self.locked_unknown_units = next_locked;
                self.spent_units = next_spent;
                self.requests.insert(
                    request_id.to_owned(),
                    RequestBudgetState::Committed { actual_cost: verified_actual_cost },
                );
                self.refresh_freeze_state();
                self.accounted_total()?;
                Ok(())
            }
            ReconciliationDecision::SettleOverflowEscalated { verified_total_cost, home_escalation_ref } => {
                if home_escalation_ref.trim().is_empty() {
                    return Err(ProxyError::InvalidConfig(
                        "home_escalation_ref cannot be empty for overflow settlement".into(),
                    ));
                }
                let charge_local = verified_total_cost.min(reserved);
                let next_locked = self
                    .locked_unknown_units
                    .checked_sub(reserved)
                    .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("reconcile lock underflow".into()))?;
                let next_spent = self
                    .spent_units
                    .checked_add(charge_local)
                    .ok_or_else(|| ProxyError::BudgetArithmeticOverflow("reconcile spent overflow".into()))?;
                self.locked_unknown_units = next_locked;
                self.spent_units = next_spent;
                self.requests.insert(
                    request_id.to_owned(),
                    RequestBudgetState::ReconciledOverflow {
                        charged_from_sub_allowance: charge_local,
                        verified_total_cost,
                        home_escalation_ref,
                    },
                );
                self.refresh_freeze_state();
                self.accounted_total()?;
                Ok(())
            }
        }
    }

    fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            total_units: self.config.total_units,
            pricing_version: self.config.pricing_version.clone(),
            spent_units: self.spent_units,
            reserved_in_flight_units: self.reserved_in_flight_units,
            locked_unknown_units: self.locked_unknown_units,
            remaining_units: self.remaining().unwrap_or(0),
            frozen_reason: self.frozen_reason.clone(),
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
        Self { method: "POST".into(), path: path.into() }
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
    HttpsPinned { host: String, port: u16, tls_config: Arc<ClientConfig> },
    /// Local loopback HTTP upstream strictly restricted to `127.0.0.1` / `::1` for offline tests.
    HttpLocalTestOnly { addr: SocketAddr, host_header: String },
}

impl fmt::Debug for UpstreamTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpsPinned { host, port, .. } => {
                f.debug_struct("UpstreamTarget::HttpsPinned").field("host", host).field("port", port).finish()
            }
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

/// Optional async hook invoked strictly AFTER budget reservation + cutoff capture and BEFORE
/// dialing upstream (useful for deterministic concurrency/barrier testing).
pub trait PreDialHook: Send + Sync {
    fn before_dial<'a>(
        &'a self,
        attempt_id: &'a str,
        request_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Configuration for [`StrictBrokerProxy`].
pub struct StrictBrokerConfig {
    pub vault: CredentialVault,
    pub upstream: UpstreamTarget,
    pub allowed_routes: Vec<AllowedRoute>,
    pub pricing_schedule: PricingSchedule,
    pub initial_policy_generation: u64,
    pub mcp_policy: McpToolPolicy,
    pub upstream_connect_timeout: Duration,
    pub upstream_io_timeout: Duration,
    pub pre_dial_hook: Option<Arc<dyn PreDialHook>>,
}

impl StrictBrokerConfig {
    pub fn new(vault: CredentialVault, upstream: UpstreamTarget) -> Self {
        Self {
            vault,
            upstream,
            allowed_routes: default_official_routes(),
            pricing_schedule: PricingSchedule::default_frozen(),
            initial_policy_generation: 1,
            mcp_policy: McpToolPolicy::new(),
            upstream_connect_timeout: Duration::from_secs(10),
            upstream_io_timeout: Duration::from_secs(60),
            pre_dial_hook: None,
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

/// Single lock-protected control state combining attempt liveness, freeze state, budget ledger,
/// and cutoff generation so reservation + cutoff capture and freeze/revoke + cutoff increment are
/// strictly atomic with zero race window.
struct AttemptControl {
    revoked: bool,
    stop_line_triggered: bool,
    cancel_tx: watch::Sender<u64>,
    ledger: AttemptBudgetLedger,
}

impl AttemptControl {
    fn new(sub_allowance: BudgetSubAllowance) -> Self {
        let (cancel_tx, _cancel_rx) = watch::channel(0u64);
        Self {
            revoked: false,
            stop_line_triggered: false,
            cancel_tx,
            ledger: AttemptBudgetLedger::new(sub_allowance),
        }
    }

    fn is_active(&self) -> bool {
        !self.revoked && !self.stop_line_triggered && self.ledger.frozen_reason.is_none()
    }

    fn bump_cutoff_gen(&self) {
        let next = self.cancel_tx.borrow().wrapping_add(1);
        let _ = self.cancel_tx.send(next);
    }

    /// Atomically verifies liveness + freeze state, reserves budget, and subscribes to the
    /// attempt's cutoff generation under the SAME lock!
    fn reserve_and_subscribe(
        &mut self,
        attempt_id: &str,
        request_id: &str,
        amount: u64,
        policy_gen_rx: watch::Receiver<u64>,
        attempt_policy_gen: u64,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(u64, StreamCutoff)> {
        if self.revoked || self.stop_line_triggered {
            return Err(ProxyError::AttemptInactive { attempt_id: attempt_id.to_owned() });
        }
        let reserved = self.ledger.reserve(request_id, amount)?;
        let cancel_rx = self.cancel_tx.subscribe();
        let cutoff = StreamCutoff::new(cancel_rx, policy_gen_rx, attempt_policy_gen, shutdown_rx);
        Ok((reserved, cutoff))
    }
}

struct AttemptRuntime {
    token: SecretString,
    attempt_id: String,
    workspace_id: String,
    provider_id: String,
    fence: u64,
    policy_generation: u64,
    allowed_models: BTreeSet<String>,
    control: Mutex<AttemptControl>,
}

impl AttemptRuntime {
    fn is_active(&self) -> bool {
        self.control.lock().is_ok_and(|c| c.is_active())
    }

    fn abort_all_streams(&self) {
        if let Ok(ctrl) = self.control.lock() {
            ctrl.bump_cutoff_gen();
        }
    }
}

struct BrokerInner {
    vault: RwLock<CredentialVault>,
    mcp_policy: RwLock<McpToolPolicy>,
    upstream: UpstreamTarget,
    allowed_routes: Vec<AllowedRoute>,
    pricing_schedule: PricingSchedule,
    upstream_connect_timeout: Duration,
    upstream_io_timeout: Duration,
    pre_dial_hook: Option<Arc<dyn PreDialHook>>,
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
        self.allowed_routes.iter().any(|r| r.method == method && r.path == path)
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
    /// Enforces that `sub_allowance.pricing_version` matches the broker's frozen `PricingSchedule`
    /// and every allowed model has frozen pricing rates.
    pub fn register_attempt(&self, reg: AttemptRegistration) -> Result<AttemptChannelToken> {
        if reg.attempt_id.trim().is_empty() {
            return Err(ProxyError::InvalidConfig("attempt_id cannot be empty".into()));
        }
        if reg.sub_allowance.pricing_version != self.inner.pricing_schedule.pricing_version {
            return Err(ProxyError::MissingModelPricing(format!(
                "attempt pricing_version '{}' does not match broker frozen pricing '{}'",
                reg.sub_allowance.pricing_version, self.inner.pricing_schedule.pricing_version
            )));
        }
        for model in &reg.allowed_models {
            self.inner.pricing_schedule.model_pricing(model)?;
        }
        {
            let vault = self
                .inner
                .vault
                .read()
                .map_err(|_| ProxyError::InvalidConfig("vault lock poisoned".into()))?;
            if !vault.contains(&reg.provider_id) {
                return Err(ProxyError::MissingCredential { provider_id: reg.provider_id });
            }
        }
        let token = generate_ephemeral_token()?;
        let runtime = Arc::new(AttemptRuntime {
            token: token.clone(),
            attempt_id: reg.attempt_id.clone(),
            workspace_id: reg.workspace_id.clone(),
            provider_id: reg.provider_id.clone(),
            fence: reg.fence,
            policy_generation: reg.policy_generation,
            allowed_models: reg.allowed_models.clone(),
            control: Mutex::new(AttemptControl::new(reg.sub_allowance.clone())),
        });
        {
            let mut attempts = self
                .inner
                .attempts
                .lock()
                .map_err(|_| ProxyError::InvalidConfig("attempts lock poisoned".into()))?;
            if attempts.contains_key(&reg.attempt_id) {
                return Err(ProxyError::AttemptAlreadyRegistered { attempt_id: reg.attempt_id });
            }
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

    /// Immediately revokes an attempt, atomically incrementing cutoff generation under the
    /// attempt control lock to abort ALL active streams and reject new requests.
    pub fn revoke_attempt(&self, attempt_id: &str) -> bool {
        if let Ok(attempts) = self.inner.attempts.lock()
            && let Some(rt) = attempts.get(attempt_id)
            && let Ok(mut ctrl) = rt.control.lock()
        {
            ctrl.revoked = true;
            ctrl.bump_cutoff_gen();
            return true;
        }
        false
    }

    /// Immediately triggers the attempt stop-line, atomically incrementing cutoff generation under
    /// the attempt control lock to abort ALL active streams and reject new requests.
    pub fn trigger_stop_line(&self, attempt_id: &str) -> bool {
        if let Ok(attempts) = self.inner.attempts.lock()
            && let Some(rt) = attempts.get(attempt_id)
            && let Ok(mut ctrl) = rt.control.lock()
        {
            ctrl.stop_line_triggered = true;
            ctrl.bump_cutoff_gen();
            return true;
        }
        false
    }

    /// Bumps the broker's global `policy_generation`, immediately aborting any active streams
    /// bound to an older generation and rejecting subsequent requests from stale attempts.
    pub fn bump_policy_generation(&self, new_generation: u64) {
        let _ = self.inner.policy_gen_tx.send(new_generation);
        if let Ok(attempts) = self.inner.attempts.lock() {
            for rt in attempts.values() {
                if rt.policy_generation != new_generation {
                    rt.abort_all_streams();
                }
            }
        }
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
        let ctrl = rt.control.lock().ok()?;
        Some(ctrl.ledger.snapshot())
    }

    /// Explicitly reconciles a `CostUnknown` OR `BudgetOverflowPendingReconciliation` request
    /// according to Home's [`ReconciliationDecision`].
    pub fn reconcile_pending_request(
        &self,
        attempt_id: &str,
        request_id: &str,
        decision: ReconciliationDecision,
    ) -> Result<()> {
        let attempts = self
            .inner
            .attempts
            .lock()
            .map_err(|_| ProxyError::InvalidConfig("attempts lock poisoned".into()))?;
        let rt = attempts
            .get(attempt_id)
            .ok_or_else(|| ProxyError::AttemptInactive { attempt_id: attempt_id.to_owned() })?;
        let mut ctrl =
            rt.control.lock().map_err(|_| ProxyError::InvalidConfig("control lock poisoned".into()))?;
        let res = ctrl.ledger.reconcile_pending_request(request_id, decision);
        if matches!(res, Err(ProxyError::BudgetOverflowPendingReconciliation { .. })) {
            ctrl.bump_cutoff_gen();
        }
        res
    }

    /// Convenience wrapper to settle a `CostUnknown` request within its locked reservation.
    pub fn reconcile_cost_unknown(
        &self,
        attempt_id: &str,
        request_id: &str,
        verified_actual_cost: u64,
    ) -> Result<()> {
        self.reconcile_pending_request(
            attempt_id,
            request_id,
            ReconciliationDecision::CommitWithinReserve { verified_actual_cost },
        )
    }

    /// Redacts all vault secrets from `text`.
    pub fn redact_text(&self, text: &str) -> String {
        self.inner.vault.read().map(|v| v.redact_text(text)).unwrap_or_else(|_| redact_secrets(text, &[]))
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
        config.pricing_schedule.validate()?;
        if config.allowed_routes.is_empty() {
            return Err(ProxyError::InvalidConfig("allowed_routes must not be empty".into()));
        }
        let (policy_gen_tx, _) = watch::channel(config.initial_policy_generation);
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Arc::new(BrokerInner {
            vault: RwLock::new(config.vault),
            mcp_policy: RwLock::new(config.mcp_policy),
            upstream: config.upstream,
            allowed_routes: config.allowed_routes,
            pricing_schedule: config.pricing_schedule,
            upstream_connect_timeout: config.upstream_connect_timeout,
            upstream_io_timeout: config.upstream_io_timeout,
            pre_dial_hook: config.pre_dial_hook,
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

        Ok(StrictBrokerHandle { endpoint: BrokerEndpoint::UnixSocket(socket_path), inner })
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

        Ok(StrictBrokerHandle { endpoint: BrokerEndpoint::Loopback(local_addr), inner })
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
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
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
        let n = stream.read(&mut tmp).await.map_err(|e| (400, format!("read error: {e}")))?;
        if n == 0 {
            return Err((400, "unexpected EOF reading request headers".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut headers_arr = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_arr);
    let parsed = req.parse(&buf[..header_end]).map_err(|e| (400, format!("malformed HTTP request: {e}")))?;
    if !parsed.is_complete() {
        return Err((400, "incomplete HTTP request headers".into()));
    }
    let method = req.method.ok_or_else(|| (400, "missing HTTP method".to_owned()))?.to_owned();
    let path = req.path.ok_or_else(|| (400, "missing HTTP path".to_owned()))?.to_owned();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for h in req.headers.iter() {
        let name = h.name.to_owned();
        let val = std::str::from_utf8(h.value)
            .map_err(|_| (400, "non-UTF-8 header value".to_owned()))?
            .trim()
            .to_owned();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "Transfer-Encoding on requests is forbidden to prevent smuggling".into()));
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed_len = val.parse::<usize>().map_err(|_| (400, "invalid Content-Length".to_owned()))?;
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

    Ok(ParsedRequest { method, path, headers, body })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn write_json_error<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, code: &str, message: &str) {
    let reason =
        http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("Error");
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
        && let Some(rest) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer "))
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

async fn handle_client_connection<S: AsyncRead + AsyncWrite + Unpin>(mut client: S, inner: Arc<BrokerInner>) {
    let req = match read_http_request(&mut client).await {
        Ok(r) => r,
        Err((status, msg)) => {
            write_json_error(&mut client, status, "bad_request", &msg).await;
            return;
        }
    };

    // 1. Validate ephemeral channel token (constant-time scan).
    let Some(raw_token) = extract_channel_token(&req) else {
        write_json_error(&mut client, 401, "unauthorized_attempt", "missing attempt channel token").await;
        return;
    };
    let Some(attempt) = inner.find_attempt_by_token(&raw_token) else {
        write_json_error(&mut client, 401, "unauthorized_attempt", "invalid attempt channel token").await;
        return;
    };

    // 2. Validate active attempt status (revocation / stop-line / budget overflow freeze).
    let early_status: std::result::Result<(), (u16, &'static str, String)> = match attempt.control.lock() {
        Ok(ctrl) => {
            if ctrl.revoked || ctrl.stop_line_triggered {
                Err((
                    403,
                    "attempt_inactive",
                    format!(
                        "attempt '{}' in workspace '{}' has been revoked or stop-line triggered",
                        attempt.attempt_id, attempt.workspace_id
                    ),
                ))
            } else if let Some(reason) = &ctrl.ledger.frozen_reason {
                Err((
                    409,
                    "budget_overflow_frozen",
                    format!("attempt budget is frozen pending reconciliation: {reason}"),
                ))
            } else {
                Ok(())
            }
        }
        Err(_) => Err((500, "internal_error", "control lock poisoned".into())),
    };
    if let Err((status, code, msg)) = early_status {
        write_json_error(&mut client, status, code, &msg).await;
        return;
    }

    // 3. Validate fence if supplied by client.
    if let Some(fence_hdr) = req.header("x-wovra-fence") {
        match fence_hdr.parse::<u64>() {
            Ok(f) if f == attempt.fence => {}
            _ => {
                write_json_error(&mut client, 403, "fence_mismatch", "attempt fence mismatch").await;
                return;
            }
        }
    }

    // 4. Validate live policy_generation.
    let current_gen = inner.current_policy_generation();
    if attempt.policy_generation != current_gen {
        write_json_error(&mut client, 403, "stale_policy_generation", "attempt policy generation is stale")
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

    // 6. Require caller-supplied stable X-Wovra-Request-Id (NEVER synthesize a random ID per retry!).
    let Some(request_id) = req
        .header("x-wovra-request-id")
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes().all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        })
        .map(str::to_owned)
    else {
        write_json_error(
            &mut client,
            400,
            "missing_request_id",
            "stable non-empty X-Wovra-Request-Id header is required",
        )
        .await;
        return;
    };

    // 7. Parse & strictly validate incoming JSON into the route's typed schema
    //    (rejecting unknown fields / missing required fields / out-of-range bounds),
    //    check allowed_models, and compute the verifiable budget upper bound from the
    //    validated struct + frozen PricingSchedule!
    let validated_req =
        match ValidatedRouteRequest::parse_and_validate(&req.path, &req.body, &inner.pricing_schedule) {
            Ok(v) => v,
            Err(ProxyError::MissingModelPricing(msg)) => {
                // Distinguish disallowed model vs missing pricing cleanly.
                if let Ok(raw_val) = serde_json::from_slice::<Value>(&req.body)
                    && let Some(model) = raw_val.get("model").and_then(Value::as_str)
                    && !attempt.allowed_models.contains(model)
                {
                    write_json_error(
                        &mut client,
                        403,
                        "disallowed_model",
                        &format!("model '{model}' is not permitted for this attempt"),
                    )
                    .await;
                    return;
                }
                write_json_error(&mut client, 403, "missing_model_pricing", &msg).await;
                return;
            }
            Err(ProxyError::InvalidRequestBody(msg)) => {
                write_json_error(&mut client, 400, "invalid_request_schema", &msg).await;
                return;
            }
            Err(e) => {
                write_json_error(&mut client, 400, "invalid_request_schema", &e.to_string()).await;
                return;
            }
        };

    let model = validated_req.model().to_owned();
    if !attempt.allowed_models.contains(&model) {
        write_json_error(
            &mut client,
            403,
            "disallowed_model",
            &format!("model '{model}' is not permitted for this attempt"),
        )
        .await;
        return;
    }

    // Re-serialize ONLY the validated typed request struct for upstream transmission.
    let canonical_body = match validated_req.to_canonical_json_bytes() {
        Ok(b) => b,
        Err(e) => {
            write_json_error(&mut client, 400, "invalid_request_schema", &e.to_string()).await;
            return;
        }
    };

    // Compute verifiable worst-case budget upper bound strictly from frozen pricing + validated request.
    let reserve_units = match inner.pricing_schedule.compute_upper_bound_cost(&validated_req) {
        Ok(u) => u,
        Err(e) => {
            write_json_error(&mut client, 402, "budget_calculation_failed", &e.to_string()).await;
            return;
        }
    };

    // Atomically verify liveness + freeze state, reserve budget, AND capture the cutoff
    // generation inside the SAME lock so no concurrent overflow freeze, revoke, or stop-line can
    // slip between reservation and cutoff subscription!
    let reserve_result: Result<(u64, StreamCutoff)> = match attempt.control.lock() {
        Ok(mut ctrl) => ctrl.reserve_and_subscribe(
            &attempt.attempt_id,
            &request_id,
            reserve_units,
            inner.policy_gen_tx.subscribe(),
            attempt.policy_generation,
            inner.shutdown_tx.subscribe(),
        ),
        Err(_) => Err(ProxyError::InvalidConfig("control lock poisoned".into())),
    };
    let (_reserved_amount, mut cutoff) = match reserve_result {
        Ok(pair) => pair,
        Err(ProxyError::AttemptInactive { .. }) => {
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
        Err(ProxyError::AttemptBudgetFrozen { reason }) => {
            write_json_error(
                &mut client,
                409,
                "budget_overflow_frozen",
                &format!("attempt budget is frozen pending reconciliation: {reason}"),
            )
            .await;
            return;
        }
        Err(ProxyError::BudgetOverflowPendingReconciliation { .. }) => {
            write_json_error(
                &mut client,
                409,
                "budget_overflow_pending_reconciliation",
                "request is in BudgetOverflowPendingReconciliation state",
            )
            .await;
            return;
        }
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
        Err(ProxyError::BudgetExceeded { requested, remaining }) => {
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
                None => Err(("missing_credential", "provider credential missing from host vault")),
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

    // Build sanitized outbound HTTP/1.1 request bytes using ONLY the re-serialized validated struct!
    let mut outbound_req = Zeroizing::new(Vec::with_capacity(512 + canonical_body.len()));
    let head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        req.method,
        req.path,
        inner.upstream.host_header(),
        canonical_body.len()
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
    outbound_req.extend_from_slice(&canonical_body);

    // Optional pre-dial hook (e.g. for deterministic barrier concurrency tests).
    if let Some(hook) = &inner.pre_dial_hook {
        hook.before_dial(&attempt.attempt_id, &request_id).await;
    }

    // 9. Verify the captured cutoff generation & active/unfrozen state BEFORE dialing upstream.
    //    If cut off before any upstream dial, cleanly release ONLY this unsent reservation!
    if cutoff.is_already_triggered() || !attempt.is_active() {
        release_reservation(&attempt, &request_id);
        write_json_error(
            &mut client,
            409,
            "attempt_frozen_or_cancelled",
            "attempt was frozen, revoked, stop-lined, or policy-bumped before upstream dial",
        )
        .await;
        return;
    }

    let _stream_guard = ActiveStreamGuard::new(&inner.active_streams);

    let connect_fut = connect_upstream(&inner.upstream, inner.upstream_connect_timeout);
    let upstream_res = tokio::select! {
        biased;
        _ = cutoff.wait() => {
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
        _ = cutoff.wait() => {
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
        mark_cost_unknown(&attempt, &request_id, format!("upstream transmit failed ambiguously: {e}"));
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
    let outcome =
        relay_upstream_response(&mut upstream, &mut client, &mut cutoff, inner.upstream_io_timeout).await;

    match outcome {
        RelayOutcome::Completed { status, reported_usage, verified_zero_bill, buffered_response } => {
            // Determine verifiable actual cost; NEVER fabricate `Committed(reserved)` or assume `0`!
            // Publish cutoff generation increment INSIDE the SAME control lock on any overflow
            // freeze BEFORE releasing the lock!
            let settle_result: Result<bool> = if verified_zero_bill && reported_usage.is_none() {
                match attempt.control.lock() {
                    Ok(mut ctrl) => {
                        let res = ctrl.ledger.commit(&request_id, 0, None);
                        if matches!(res, Err(ProxyError::BudgetOverflowPendingReconciliation { .. })) {
                            ctrl.bump_cutoff_gen();
                        }
                        res.map(|()| true)
                    }
                    Err(_) => Err(ProxyError::InvalidConfig("control lock poisoned".into())),
                }
            } else if let Some(usage) = reported_usage {
                let evidence = usage.evidence_string();
                match inner.pricing_schedule.compute_actual_cost(&model, &usage) {
                    Ok(actual_cost) => match attempt.control.lock() {
                        Ok(mut ctrl) => {
                            let res = ctrl.ledger.commit(&request_id, actual_cost, Some(evidence));
                            if matches!(res, Err(ProxyError::BudgetOverflowPendingReconciliation { .. })) {
                                ctrl.bump_cutoff_gen();
                            }
                            res.map(|()| true)
                        }
                        Err(_) => Err(ProxyError::InvalidConfig("control lock poisoned".into())),
                    },
                    Err(ProxyError::BudgetArithmeticOverflow(msg)) => {
                        // Arithmetic overflow computing actual cost MUST follow the EXACT SAME
                        // atomic freeze + cutoff-generation increment under the control lock!
                        match attempt.control.lock() {
                            Ok(mut ctrl) => {
                                let res = ctrl.ledger.record_overflow_freeze(
                                    &request_id,
                                    None,
                                    Some(evidence),
                                    format!("actual cost arithmetic overflow: {msg}"),
                                );
                                ctrl.bump_cutoff_gen();
                                res.map(|()| true)
                            }
                            Err(_) => Err(ProxyError::InvalidConfig("control lock poisoned".into())),
                        }
                    }
                    Err(ProxyError::AmbiguousUsageAccounting(msg)) => {
                        mark_cost_unknown(&attempt, &request_id, msg);
                        Ok(false)
                    }
                    Err(e) => {
                        mark_cost_unknown(
                            &attempt,
                            &request_id,
                            format!("actual cost computation failed: {e}"),
                        );
                        Ok(false)
                    }
                }
            } else {
                // Missing verifiable usage accounting (2xx OR 4xx without explicit zero-bill proof):
                // lock reservation in CostUnknown until explicit reconciliation!
                mark_cost_unknown(
                    &attempt,
                    &request_id,
                    format!(
                        "upstream HTTP {status} completed without verifiable usage accounting or zero-bill proof"
                    ),
                );
                Ok(false)
            };

            match settle_result {
                Ok(_) => {
                    if let Some(raw_resp) = buffered_response {
                        let _ = client.write_all(&raw_resp).await;
                    }
                    let _ = client.flush().await;
                    let _ = client.shutdown().await;
                }
                Err(ProxyError::BudgetOverflowPendingReconciliation {
                    request_id: req_id,
                    reserved,
                    reported_actual,
                }) => {
                    // Cutoff generation was ALREADY published atomically inside the control lock!
                    if buffered_response.is_some() {
                        write_json_error(
                            &mut client,
                            409,
                            "budget_overflow_pending_reconciliation",
                            &format!(
                                "request '{req_id}' reported actual cost {reported_actual:?} exceeding reserved bound {reserved}; attempt frozen pending reconciliation"
                            ),
                        )
                        .await;
                    } else {
                        let _ = client.shutdown().await;
                    }
                }
                Err(e) => {
                    mark_cost_unknown(&attempt, &request_id, format!("ledger settlement failed: {e}"));
                    if buffered_response.is_some() {
                        write_json_error(&mut client, 500, "budget_settlement_error", &e.to_string()).await;
                    } else {
                        let _ = client.shutdown().await;
                    }
                }
            }
        }
        RelayOutcome::RedirectBlocked { status } => {
            // Request bytes were already transmitted upstream without verifiable usage or explicit
            // zero-charge proof -> lock reservation in CostUnknown (NEVER Released!) so
            // same-request_id retry is strictly refused!
            mark_cost_unknown(
                &attempt,
                &request_id,
                format!(
                    "upstream returned blocked HTTP {status} redirect after request transmit without zero-bill proof"
                ),
            );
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
        RelayOutcome::AmbiguousUpstreamFailure { reason, headers_sent_to_client } => {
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
    if let Ok(mut ctrl) = attempt.control.lock() {
        let _ = ctrl.ledger.release(request_id);
    }
}

fn mark_cost_unknown(attempt: &AttemptRuntime, request_id: &str, reason: impl Into<String>) {
    if let Ok(mut ctrl) = attempt.control.lock() {
        let _ = ctrl.ledger.mark_cost_unknown(request_id, reason);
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

struct StreamCutoff {
    cancel_rx: watch::Receiver<u64>,
    start_cancel_gen: u64,
    policy_gen_rx: watch::Receiver<u64>,
    attempt_policy_gen: u64,
    shutdown_rx: watch::Receiver<bool>,
}

impl StreamCutoff {
    fn new(
        cancel_rx: watch::Receiver<u64>,
        policy_gen_rx: watch::Receiver<u64>,
        attempt_policy_gen: u64,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let start_cancel_gen = *cancel_rx.borrow();
        Self { cancel_rx, start_cancel_gen, policy_gen_rx, attempt_policy_gen, shutdown_rx }
    }

    fn is_already_triggered(&self) -> bool {
        *self.cancel_rx.borrow() != self.start_cancel_gen
            || *self.policy_gen_rx.borrow() != self.attempt_policy_gen
            || *self.shutdown_rx.borrow()
    }

    async fn wait(&mut self) {
        if self.is_already_triggered() {
            return;
        }
        loop {
            tokio::select! {
                biased;
                res = self.cancel_rx.changed() => {
                    if res.is_err() || *self.cancel_rx.borrow() != self.start_cancel_gen {
                        return;
                    }
                }
                res = self.policy_gen_rx.changed() => {
                    if res.is_err() || *self.policy_gen_rx.borrow() != self.attempt_policy_gen {
                        return;
                    }
                }
                res = self.shutdown_rx.changed() => {
                    if res.is_err() || *self.shutdown_rx.borrow() {
                        return;
                    }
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
        UpstreamTarget::HttpsPinned { host, port, tls_config } => {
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

enum ReportedUsage {
    DirectUnits(u64),
    Split { input_tokens: u64, output_tokens: u64 },
    TotalTokens(u64),
}

impl ReportedUsage {
    fn evidence_string(&self) -> String {
        match self {
            Self::DirectUnits(u) => format!("direct_units={u}"),
            Self::Split { input_tokens, output_tokens } => {
                format!("input_tokens={input_tokens},output_tokens={output_tokens}")
            }
            Self::TotalTokens(t) => format!("total_tokens={t}"),
        }
    }
}

enum RelayOutcome {
    Completed {
        status: u16,
        reported_usage: Option<ReportedUsage>,
        verified_zero_bill: bool,
        buffered_response: Option<Vec<u8>>,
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
    cutoff: &mut StreamCutoff,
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
            _ = cutoff.wait() => {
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
    let mut is_sse = false;
    let mut actual_cost_header: Option<u64> = None;
    let mut zero_bill_proof_header = false;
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
        } else if name.eq_ignore_ascii_case("content-type")
            && val.to_ascii_lowercase().contains("text/event-stream")
        {
            is_sse = true;
        } else if name.eq_ignore_ascii_case("x-wovra-actual-cost") {
            actual_cost_header = val.parse::<u64>().ok();
        } else if name.eq_ignore_ascii_case("x-wovra-zero-bill-proof") && val == "pre_billing_rejected" {
            zero_bill_proof_header = true;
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

    // Explicit zero-bill classification ONLY for verified pre-billing rejections (400/401/403)
    // carrying the explicit proof header.
    let verified_zero_bill = matches!(status, 400 | 401 | 403) && zero_bill_proof_header;

    // For bounded non-streaming Content-Length responses, buffer body before committing/sending so
    // an actual_cost > reserved overflow can return a clear 409 error immediately to the caller.
    let buffer_before_send = matches!(framing, ResponseFraming::ContentLength(len) if !is_sse && len <= MAX_BUFFERED_USAGE_BODY_BYTES);

    if !buffer_before_send && client.write_all(forwarded_headers.as_bytes()).await.is_err() {
        return RelayOutcome::AmbiguousUpstreamFailure {
            reason: "downstream write failed sending response headers".into(),
            headers_sent_to_client: true,
        };
    }

    let leftover = &buf[header_end..];
    let mut usage_capture = Vec::new();
    let capture_usage = actual_cost_header.is_none() || buffer_before_send;

    match framing {
        ResponseFraming::ContentLength(total) => {
            let mut forwarded = 0usize;
            if !leftover.is_empty() {
                let take = leftover.len().min(total);
                if !buffer_before_send && client.write_all(&leftover[..take]).await.is_err() {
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
                    _ = cutoff.wait() => {
                        return RelayOutcome::Cancelled;
                    }
                    res = tokio::time::timeout(io_timeout, upstream.read(&mut tmp[..to_read])) => res,
                };
                match step {
                    Ok(Ok(0)) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: format!("upstream truncated response body ({forwarded}/{total} bytes)"),
                            headers_sent_to_client: !buffer_before_send,
                        };
                    }
                    Ok(Ok(n)) => {
                        if !buffer_before_send {
                            if client.write_all(&tmp[..n]).await.is_err() {
                                return RelayOutcome::AmbiguousUpstreamFailure {
                                    reason: "downstream write failed during body".into(),
                                    headers_sent_to_client: true,
                                };
                            }
                            let _ = client.flush().await;
                        }
                        if capture_usage && usage_capture.len() + n <= MAX_BUFFERED_USAGE_BODY_BYTES {
                            usage_capture.extend_from_slice(&tmp[..n]);
                        }
                        forwarded += n;
                    }
                    Ok(Err(e)) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: format!("upstream read error mid-body: {e}"),
                            headers_sent_to_client: !buffer_before_send,
                        };
                    }
                    Err(_) => {
                        return RelayOutcome::AmbiguousUpstreamFailure {
                            reason: "upstream read timed out mid-body".into(),
                            headers_sent_to_client: !buffer_before_send,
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
                    if capture_usage && usage_capture.len() + payload.len() <= MAX_BUFFERED_USAGE_BODY_BYTES {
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
                    _ = cutoff.wait() => {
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
                if capture_usage && usage_capture.len() + leftover.len() <= MAX_BUFFERED_USAGE_BODY_BYTES {
                    usage_capture.extend_from_slice(leftover);
                }
            }
            loop {
                let step = tokio::select! {
                    biased;
                    _ = cutoff.wait() => {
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
                        if capture_usage && usage_capture.len() + n <= MAX_BUFFERED_USAGE_BODY_BYTES {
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

    // If upstream returned a 5xx server error after accepting the request, usage is ambiguous
    // unless upstream explicitly signaled verified actual cost.
    if status >= 500 && actual_cost_header.is_none() {
        return RelayOutcome::AmbiguousUpstreamFailure {
            reason: format!("upstream returned ambiguous HTTP {status}"),
            headers_sent_to_client: !buffer_before_send,
        };
    }

    let reported_usage =
        actual_cost_header.map(ReportedUsage::DirectUnits).or_else(|| extract_reported_usage(&usage_capture));
    let buffered_response = if buffer_before_send {
        let mut full = Vec::with_capacity(forwarded_headers.len() + usage_capture.len());
        full.extend_from_slice(forwarded_headers.as_bytes());
        full.extend_from_slice(&usage_capture);
        Some(full)
    } else {
        None
    };

    RelayOutcome::Completed { status, reported_usage, verified_zero_bill, buffered_response }
}

fn extract_reported_usage(body: &[u8]) -> Option<ReportedUsage> {
    let val: Value = serde_json::from_slice(body).ok()?;
    let usage = val.get("usage")?;
    let input = usage.get("input_tokens").or_else(|| usage.get("prompt_tokens")).and_then(Value::as_u64);
    let output =
        usage.get("output_tokens").or_else(|| usage.get("completion_tokens")).and_then(Value::as_u64);
    if let (Some(input_tokens), Some(output_tokens)) = (input, output) {
        return Some(ReportedUsage::Split { input_tokens, output_tokens });
    }
    if let Some(total) = usage.get("total_tokens").and_then(Value::as_u64) {
        return Some(ReportedUsage::TotalTokens(total));
    }
    None
}
