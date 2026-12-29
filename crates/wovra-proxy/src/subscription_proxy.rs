//! Host-side `HTTP CONNECT` proxy for `ScopedEgressSubscription` (ADR-002 §2.3, U3).
//!
//! Security invariants:
//! - Enforces the 3-layer [`SubscriptionAuthGate`] on EVERY `CONNECT` request AND continuously
//!   monitors all active tunnels.
//! - Canonicalizes hostnames (lowercase, strip single trailing dot) and rejects IP literals,
//!   punycode (`xn--`), whitespace, userinfo (`@`), and malformed labels.
//! - Permits port `443` ONLY and official subscription domain allowlist ONLY.
//! - DNS Rebinding Defense: resolves DNS on the host side, validates EVERY returned A/AAAA IP is
//!   strictly globally routable (rejecting loopback, RFC1918, link-local, CGNAT, ULA, multicast,
//!   unspecified, documentation, and IPv4-mapped private IPv6), and dials the validated
//!   `SocketAddr` directly without ever re-resolving the hostname.
//! - Instant Tunnel Teardown: operator disconnect, presence lease expiry, screen lock, revocation,
//!   or stop-line IMMEDIATELY aborts ALL active `CONNECT` tunnels and refuses new tunnels.
//! - [`StrippedAccessToken`] ensures refresh tokens and long-lived proxy credentials NEVER enter
//!   the sandbox environment.

use crate::{
    error::{ProxyError, Result},
    policy::{PresenceLease, SubscriptionAuthGate, TaskOperatorConfirmation},
    strict_broker::{BrokerEndpoint, SecretString},
};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fmt,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use zeroize::ZeroizeOnDrop;

const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;
pub const ALLOWED_CONNECT_PORT: u16 = 443;

/// Default official subscription domains allowed by `ScopedEgressSubscription`.
pub const DEFAULT_SUBSCRIPTION_ALLOWLIST: &[&str] = &[
    // OpenAI / Codex
    "api.openai.com",
    "chatgpt.com",
    "auth.openai.com",
    // Anthropic / Claude Code
    "api.anthropic.com",
    "claude.ai",
    "console.anthropic.com",
    // Google Antigravity / Gemini
    "antigravity.google",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
];

// ---------------------------------------------------------------------------
// StrippedAccessToken — Zero Refresh Tokens / Long-Lived Credentials in Sandbox
// ---------------------------------------------------------------------------

/// Short-lived access token with refresh tokens and long-lived credentials stripped out.
/// Wrapped in [`SecretString`] (`ZeroizeOnDrop` + redacted `Debug`).
#[derive(Clone)]
pub struct StrippedAccessToken {
    env_var_name: &'static str,
    access_token: SecretString,
    pub expires_at_ms: u64,
}

impl ZeroizeOnDrop for StrippedAccessToken {}

impl fmt::Debug for StrippedAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StrippedAccessToken")
            .field("env_var_name", &self.env_var_name)
            .field("access_token", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl StrippedAccessToken {
    /// Constructs a stripped short-lived access token after checking expiry.
    /// Rejects empty tokens, expired tokens, or suspiciously unstripped refresh tokens.
    pub fn new(
        env_var_name: &'static str,
        access_token: impl Into<String>,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<Self> {
        let token = access_token.into();
        if token.trim().is_empty() {
            return Err(ProxyError::InvalidAccessToken("access token is empty".into()));
        }
        if expires_at_ms <= now_ms {
            return Err(ProxyError::InvalidAccessToken("short-lived access token is already expired".into()));
        }
        if env_var_name.to_ascii_uppercase().contains("REFRESH")
            || env_var_name.to_ascii_uppercase().contains("API_KEY")
        {
            return Err(ProxyError::InvalidAccessToken(format!(
                "forbidden target env var '{env_var_name}' for stripped subscription access token"
            )));
        }
        Ok(Self { env_var_name, access_token: SecretString::new(token), expires_at_ms })
    }

    /// Parses a Codex `auth.json` payload, rejects long-lived `OPENAI_API_KEY` or expired access
    /// tokens, strips `refresh_token` and `id_token`, and returns BOTH the sanitized minimal JSON
    /// (for private attempt home if needed) and the [`StrippedAccessToken`].
    pub fn from_codex_auth_json(raw_json: &str, now_ms: u64) -> Result<(Self, Value)> {
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|e| ProxyError::InvalidAccessToken(format!("invalid auth.json: {e}")))?;
        let tokens = val
            .get("tokens")
            .and_then(Value::as_object)
            .ok_or_else(|| ProxyError::InvalidAccessToken("missing 'tokens' object".into()))?;
        let access = tokens
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ProxyError::InvalidAccessToken("missing 'access_token'".into()))?;
        let expires_at_ms = tokens
            .get("expires_at_ms")
            .and_then(Value::as_u64)
            .or_else(|| jwt_exp_ms(access))
            .ok_or_else(|| ProxyError::InvalidAccessToken("missing access token expiry".into()))?;
        let stripped = Self::new("OPENAI_ACCESS_TOKEN", access, expires_at_ms, now_ms)?;
        // Guarantee refresh_token, id_token, and OPENAI_API_KEY are completely absent!
        let sanitized_json = serde_json::json!({
            "tokens": {
                "access_token": stripped.access_token.expose_secret(),
            }
        });
        Ok((stripped, sanitized_json))
    }

    /// Parses a Claude `.credentials.json` payload, strips `refreshToken`, validates `expiresAt`,
    /// and returns a [`StrippedAccessToken`] carrying ONLY `CLAUDE_CODE_OAUTH_TOKEN`.
    pub fn from_claude_credentials_json(raw_json: &str, now_ms: u64) -> Result<Self> {
        let val: Value = serde_json::from_str(raw_json)
            .map_err(|e| ProxyError::InvalidAccessToken(format!("invalid .credentials.json: {e}")))?;
        let access = val
            .pointer("/claudeAiOauth/accessToken")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ProxyError::InvalidAccessToken("missing claudeAiOauth.accessToken".into()))?;
        let expires_at_ms = val
            .pointer("/claudeAiOauth/expiresAt")
            .and_then(Value::as_u64)
            .ok_or_else(|| ProxyError::InvalidAccessToken("missing claudeAiOauth.expiresAt".into()))?;
        Self::new("CLAUDE_CODE_OAUTH_TOKEN", access, expires_at_ms, now_ms)
    }

    /// Constructs a stripped short-lived Antigravity (`agy`) access token carrying ONLY the
    /// ephemeral bearer token (`AGY_ACCESS_TOKEN`), never a refresh token or client secret.
    pub fn from_antigravity_token(access_token: &str, expires_at_ms: u64, now_ms: u64) -> Result<Self> {
        Self::new("AGY_ACCESS_TOKEN", access_token, expires_at_ms, now_ms)
    }

    /// Returns the single `(ENV_VAR, stripped_access_token)` pair suitable for the sandboxed
    /// subscription CLI process (never a refresh token or long-lived API/proxy credential).
    pub fn env_pair(&self) -> (&'static str, &str) {
        (self.env_var_name, self.access_token.expose_secret())
    }
}

fn jwt_exp_ms(token: &str) -> Option<u64> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let payload_b64 = token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: Value = serde_json::from_slice(&decoded).ok()?;
    val.get("exp").and_then(Value::as_u64).map(|s| s.saturating_mul(1000))
}

// ---------------------------------------------------------------------------
// Hostname Canonicalization & Globally Routable Public IP Validation
// ---------------------------------------------------------------------------

/// A validated, lowercased, FQDN-normalized DNS hostname (guaranteed non-IP, non-punycode, ASCII).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalHost(String);

impl CanonicalHost {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strictly canonicalizes a DNS hostname for `HTTP CONNECT`:
/// - Rejects leading/trailing/embedded whitespace, control chars, userinfo (`@`), brackets,
///   ports, paths/queries/fragments, non-ASCII, IPv4/IPv6 literals, numeric/hex/octal IP forms,
///   and punycode (`xn--`) labels.
/// - Strips at most ONE trailing dot (`.`).
/// - Lowercases ASCII characters.
pub fn canonicalize_hostname(raw: &str) -> Result<CanonicalHost> {
    if raw.is_empty() {
        return Err(ProxyError::InvalidHostname { host: raw.to_owned(), reason: "empty hostname".into() });
    }
    if raw.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || !b.is_ascii()) {
        return Err(ProxyError::InvalidHostname {
            host: raw.to_owned(),
            reason: "contains whitespace, control, or non-ASCII characters".into(),
        });
    }
    if raw.contains('@')
        || raw.contains('/')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('[')
        || raw.contains(']')
        || raw.contains(':')
        || raw.contains('\\')
    {
        return Err(ProxyError::InvalidHostname {
            host: raw.to_owned(),
            reason: "contains forbidden URI/userinfo/IPv6/port delimiters".into(),
        });
    }

    // Reject IP literals explicitly before stripping trailing dot.
    if raw.parse::<IpAddr>().is_ok() {
        return Err(ProxyError::InvalidHostname {
            host: raw.to_owned(),
            reason: "IP literals are forbidden".into(),
        });
    }

    // Strip at most a single trailing dot.
    let trimmed = if let Some(stripped) = raw.strip_suffix('.') {
        if stripped.ends_with('.') || stripped.is_empty() {
            return Err(ProxyError::InvalidHostname {
                host: raw.to_owned(),
                reason: "multiple trailing dots or root-only dot".into(),
            });
        }
        stripped
    } else {
        raw
    };

    let lower = trimmed.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok() {
        return Err(ProxyError::InvalidHostname {
            host: raw.to_owned(),
            reason: "IP literals are forbidden".into(),
        });
    }

    if lower.len() > 253 {
        return Err(ProxyError::InvalidHostname {
            host: raw.to_owned(),
            reason: "hostname exceeds 253 bytes".into(),
        });
    }

    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(ProxyError::InvalidHostname {
            host: raw.to_owned(),
            reason: "single-label or local hostname is forbidden".into(),
        });
    }

    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(ProxyError::InvalidHostname {
                host: raw.to_owned(),
                reason: "empty or overlong DNS label".into(),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ProxyError::InvalidHostname {
                host: raw.to_owned(),
                reason: "DNS label cannot start or end with hyphen".into(),
            });
        }
        if label.starts_with("xn--") {
            return Err(ProxyError::InvalidHostname {
                host: raw.to_owned(),
                reason: "punycode (xn--) labels are rejected".into(),
            });
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(ProxyError::InvalidHostname {
                host: raw.to_owned(),
                reason: "invalid character in DNS label".into(),
            });
        }
    }

    // Reject all-numeric TLDs (also catches shorthand/integer IPv4 encodings such as `127.1` or
    // `0x7f.1`).
    if let Some(tld) = labels.last()
        && (tld.bytes().all(|b| b.is_ascii_digit()) || tld.starts_with("0x") || tld.len() < 2)
    {
        return Err(ProxyError::InvalidHostname {
            host: raw.to_owned(),
            reason: "numeric or invalid TLD".into(),
        });
    }

    Ok(CanonicalHost(lower))
}

/// Returns `true` ONLY if `ip` is strictly a globally routable public unicast IP address.
///
/// Explicitly rejects:
/// - IPv4: `0.0.0.0/8` (unspecified), `10.0.0.0/8` (RFC1918), `100.64.0.0/10` (CGNAT),
///   `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local / cloud metadata),
///   `172.16.0.0/12` (RFC1918), `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16` (RFC1918),
///   `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` (multicast),
///   `240.0.0.0/4` (reserved & broadcast).
/// - IPv6: `::` (unspecified), `::1` (loopback), `fc00::/7` (ULA), `fe80::/10` (link-local),
///   `fec0::/10` (site-local), `ff00::/8` (multicast), `::ffff:0:0/96` (IPv4-mapped — recurses
///   on embedded IPv4!), deprecated IPv4-compatible `::a.b.c.d`, `64:ff9b::/96` & `64:ff9b:1::/48`
///   (NAT64), documentation `2001:db8::/32`, benchmarking `2001:2::/48`, discard `100::/64`,
///   and anything outside IANA Global Unicast `2000::/3`.
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_v4(v4),
        IpAddr::V6(v6) => is_globally_routable_v6(v6),
    }
}

fn is_globally_routable_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    if a == 0 {
        return false; // 0.0.0.0/8 ("this network" / unspecified)
    }
    if a == 10 {
        return false; // 10.0.0.0/8 (RFC1918)
    }
    if a == 100 && (b & 0b1100_0000) == 64 {
        return false; // 100.64.0.0/10 (CGNAT, RFC6598)
    }
    if a == 127 {
        return false; // 127.0.0.0/8 (loopback)
    }
    if a == 169 && b == 254 {
        return false; // 169.254.0.0/16 (link-local / metadata)
    }
    if a == 172 && (b & 0b1111_0000) == 16 {
        return false; // 172.16.0.0/12 (RFC1918)
    }
    if a == 192 && b == 0 && c == 0 {
        return false; // 192.0.0.0/24 (IETF protocol assignments)
    }
    if a == 192 && b == 0 && c == 2 {
        return false; // 192.0.2.0/24 (TEST-NET-1)
    }
    if a == 192 && b == 168 {
        return false; // 192.168.0.0/16 (RFC1918)
    }
    if a == 198 && (b & 0b1111_1110) == 18 {
        return false; // 198.18.0.0/15 (benchmarking)
    }
    if a == 198 && b == 51 && c == 100 {
        return false; // 198.51.100.0/24 (TEST-NET-2)
    }
    if a == 203 && b == 0 && c == 113 {
        return false; // 203.0.113.0/24 (TEST-NET-3)
    }
    if a >= 224 {
        return false; // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved + broadcast)
    }
    true
}

fn is_globally_routable_v6(v6: Ipv6Addr) -> bool {
    // Handle IPv4-mapped IPv6 (`::ffff:a.b.c.d`) by validating the embedded IPv4!
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_globally_routable_v4(mapped_v4);
    }
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let seg = v6.segments();
    // Reject ULA (fc00::/7), link-local (fe80::/10), deprecated site-local (fec0::/10).
    if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Reject NAT64 (64:ff9b::/96 & 64:ff9b:1::/48) to prevent covert private IPv4 synthesis.
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        return false;
    }
    // Only allow IANA Global Unicast 2000::/3, excluding documentation / benchmarking / ORCHID.
    if (seg[0] & 0xe000) != 0x2000 {
        return false;
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false; // 2001:db8::/32 documentation
    }
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000 {
        return false; // 2001:2::/48 benchmarking
    }
    if seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0010 {
        return false; // 2001:10::/28 ORCHID
    }
    if seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020 {
        return false; // 2001:20::/28 ORCHIDv2
    }
    true
}

/// Validates EVERY IP address returned by DNS resolution for `host`.
/// If the list is empty OR ANY single IP is non-globally-routable, rejects the entire set!
pub fn validate_resolved_ips(host: &str, ips: &[IpAddr]) -> Result<Vec<IpAddr>> {
    if ips.is_empty() {
        return Err(ProxyError::DnsResolutionEmpty { host: host.to_owned() });
    }
    for &ip in ips {
        if !is_globally_routable_ip(ip) {
            return Err(ProxyError::PrivateOrNonPublicIp { host: host.to_owned(), ip });
        }
    }
    Ok(ips.to_vec())
}

// ---------------------------------------------------------------------------
// Pluggable DNS Resolver & Direct-SocketAddr Tunnel Dialer
// ---------------------------------------------------------------------------

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Host-side DNS resolver trait (defaults to [`SystemDnsResolver`]; injectable for deterministic
/// offline DNS-rebinding & private-IP security tests).
pub trait DnsResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>>>;
}

/// Production host-side DNS resolver using `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port)).await?;
            let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
            Ok(ips)
        })
    }
}

/// Trait for an active bidirectional tunnel stream.
pub trait TunnelStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TunnelStream for T {}

/// Direct-`SocketAddr` dialer invoked AFTER host-side DNS validation (NEVER re-resolving hostname!).
pub trait TunnelDialer: Send + Sync {
    fn dial<'a>(
        &'a self,
        validated_addr: SocketAddr,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn TunnelStream>>>;
}

/// Production TCP dialer that connects directly to the already-validated `SocketAddr`.
#[derive(Debug, Default, Clone)]
pub struct TcpTunnelDialer;

impl TunnelDialer for TcpTunnelDialer {
    fn dial<'a>(
        &'a self,
        validated_addr: SocketAddr,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn TunnelStream>>> {
        Box::pin(async move {
            let stream = TcpStream::connect(validated_addr).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as Box<dyn TunnelStream>)
        })
    }
}

// ---------------------------------------------------------------------------
// Monotonic Clock for Presence Lease Monitoring
// ---------------------------------------------------------------------------

pub trait MonotonicClock: Send + Sync {
    fn now_mono_ms(&self) -> u64;
}

#[derive(Debug)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl Default for SystemMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemMonotonicClock {
    pub fn new() -> Self {
        Self { origin: Instant::now() }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn now_mono_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
}

// ---------------------------------------------------------------------------
// SubscriptionConnectProxy Configuration & Runtime
// ---------------------------------------------------------------------------

pub struct SubscriptionProxyConfig {
    pub initial_gate: SubscriptionAuthGate,
    pub allowed_domains: BTreeSet<CanonicalHost>,
    pub resolver: Arc<dyn DnsResolver>,
    pub dialer: Arc<dyn TunnelDialer>,
    pub clock: Arc<dyn MonotonicClock>,
    pub dial_timeout: Duration,
}

impl SubscriptionProxyConfig {
    pub fn new(initial_gate: SubscriptionAuthGate) -> Result<Self> {
        let mut allowed_domains = BTreeSet::new();
        for domain in DEFAULT_SUBSCRIPTION_ALLOWLIST {
            allowed_domains.insert(canonicalize_hostname(domain)?);
        }
        Ok(Self {
            initial_gate,
            allowed_domains,
            resolver: Arc::new(SystemDnsResolver),
            dialer: Arc::new(TcpTunnelDialer),
            clock: Arc::new(SystemMonotonicClock::new()),
            dial_timeout: Duration::from_secs(10),
        })
    }

    /// Replaces the domain allowlist with a custom canonicalized list (e.g. for tests).
    pub fn with_allowed_domains<I, S>(mut self, domains: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = BTreeSet::new();
        for d in domains {
            set.insert(canonicalize_hostname(d.as_ref())?);
        }
        if set.is_empty() {
            return Err(ProxyError::InvalidConfig("subscription domain allowlist cannot be empty".into()));
        }
        self.allowed_domains = set;
        Ok(self)
    }
}

struct SubscriptionProxyInner {
    gate: RwLock<SubscriptionAuthGate>,
    allowed_domains: BTreeSet<CanonicalHost>,
    resolver: Arc<dyn DnsResolver>,
    dialer: Arc<dyn TunnelDialer>,
    clock: Arc<dyn MonotonicClock>,
    dial_timeout: Duration,
    /// Bumped whenever the gate state changes (lock/offline/revoke/stop-line/lease update).
    gate_version_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    active_tunnels: AtomicUsize,
    /// Accepted connections in any phase, also those still resolving or dialling.
    connections: AtomicUsize,
}

impl SubscriptionProxyInner {
    fn notify_gate_changed(&self) {
        let next = self.gate_version_tx.borrow().wrapping_add(1);
        let _ = self.gate_version_tx.send(next);
    }

    fn check_gate(&self) -> Result<Option<u64>> {
        let now = self.clock.now_mono_ms();
        let gate = self.gate.read().map_err(|_| ProxyError::InvalidConfig("gate lock poisoned".into()))?;
        gate.authorize(now)?;
        Ok(gate.remaining_lease_ms(now))
    }
}

/// Control handle to a live [`SubscriptionConnectProxy`].
#[derive(Clone)]
pub struct SubscriptionProxyHandle {
    endpoint: BrokerEndpoint,
    inner: Arc<SubscriptionProxyInner>,
}

impl fmt::Debug for SubscriptionProxyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionProxyHandle")
            .field("endpoint", &self.endpoint)
            .field("active_tunnels", &self.active_tunnel_count())
            .finish()
    }
}

impl SubscriptionProxyHandle {
    pub fn endpoint(&self) -> &BrokerEndpoint {
        &self.endpoint
    }

    pub fn active_tunnel_count(&self) -> usize {
        self.inner.active_tunnels.load(Ordering::SeqCst)
    }

    pub fn now_mono_ms(&self) -> u64 {
        self.inner.clock.now_mono_ms()
    }

    /// Replaces the entire [`SubscriptionAuthGate`] and immediately notifies all active tunnels.
    pub fn update_gate(&self, new_gate: SubscriptionAuthGate) {
        if let Ok(mut g) = self.inner.gate.write() {
            *g = new_gate;
        }
        self.inner.notify_gate_changed();
    }

    /// Sets per-task explicit operator confirmation.
    pub fn set_confirmation(&self, confirmation: Option<TaskOperatorConfirmation>) {
        if let Ok(mut g) = self.inner.gate.write() {
            g.confirmation = confirmation;
        }
        self.inner.notify_gate_changed();
    }

    /// Sets or renews the short-lived online presence lease.
    pub fn set_presence_lease(&self, lease: Option<PresenceLease>) {
        if let Ok(mut g) = self.inner.gate.write() {
            g.presence_lease = lease;
        }
        self.inner.notify_gate_changed();
    }

    /// Immediately updates screen lock state; setting `true` tears down ALL active tunnels immediately.
    pub fn set_screen_locked(&self, locked: bool) {
        if let Ok(mut g) = self.inner.gate.write()
            && let Some(ref mut lease) = g.presence_lease
        {
            lease.screen_locked = locked;
        }
        self.inner.notify_gate_changed();
    }

    /// Immediately updates operator online state; setting `false` tears down ALL active tunnels immediately.
    pub fn set_operator_online(&self, online: bool) {
        if let Ok(mut g) = self.inner.gate.write()
            && let Some(ref mut lease) = g.presence_lease
        {
            lease.online = online;
        }
        self.inner.notify_gate_changed();
    }

    /// Immediately revokes subscription egress, tearing down ALL active tunnels and refusing new ones.
    pub fn revoke(&self) {
        if let Ok(mut g) = self.inner.gate.write() {
            g.revoked = true;
        }
        self.inner.notify_gate_changed();
    }

    /// Immediately triggers the stop-line, tearing down ALL active tunnels and refusing new ones.
    pub fn trigger_stop_line(&self) {
        if let Ok(mut g) = self.inner.gate.write() {
            g.stop_line_triggered = true;
        }
        self.inner.notify_gate_changed();
    }

    /// Whether no tunnel can be opened any more: shut down, revoked or stopped.
    pub fn is_closed(&self) -> bool {
        *self.inner.shutdown_tx.borrow()
            || self.inner.gate.read().map_or(true, |g| g.revoked || g.stop_line_triggered)
    }

    /// Whether the proxy is closed and nothing that ever went through it is still open, not even
    /// a connection that was only being set up.
    pub fn is_drained(&self) -> bool {
        self.is_closed()
            && self.inner.connections.load(Ordering::SeqCst) == 0
            && self.active_tunnel_count() == 0
    }

    /// Shuts down the proxy listener and tears down all active tunnels.
    pub fn shutdown(&self) {
        // Also when nobody listens at this moment, so that `is_closed` and later tunnels see it.
        self.inner.shutdown_tx.send_replace(true);
        self.inner.notify_gate_changed();
    }
}

/// Host-side `HTTP CONNECT` proxy enforcing `ScopedEgressSubscription` policy & DNS rebinding defense.
pub struct SubscriptionConnectProxy;

impl SubscriptionConnectProxy {
    fn build_inner(config: SubscriptionProxyConfig) -> Result<Arc<SubscriptionProxyInner>> {
        if config.allowed_domains.is_empty() {
            return Err(ProxyError::InvalidConfig("allowed_domains cannot be empty".into()));
        }
        let (gate_version_tx, _) = watch::channel(0u64);
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Arc::new(SubscriptionProxyInner {
            gate: RwLock::new(config.initial_gate),
            allowed_domains: config.allowed_domains,
            resolver: config.resolver,
            dialer: config.dialer,
            clock: config.clock,
            dial_timeout: config.dial_timeout,
            gate_version_tx,
            shutdown_tx,
            active_tunnels: AtomicUsize::new(0),
            connections: AtomicUsize::new(0),
        }))
    }

    /// Starts the `HTTP CONNECT` proxy on a loopback TCP listener (`127.0.0.1:0`).
    pub async fn start_loopback(config: SubscriptionProxyConfig) -> Result<SubscriptionProxyHandle> {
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
                                // Counted before the next one is accepted, so that none is
                                // overlooked between its acceptance and its first step.
                                inner_conn.connections.fetch_add(1, Ordering::SeqCst);
                                tokio::spawn(async move {
                                    let _open = CountGuard(&inner_conn.connections);
                                    let mut closed = inner_conn.shutdown_tx.subscribe();
                                    tokio::select! {
                                        // The relay ends by itself and closes both sides in order.
                                        () = handle_connect_client(stream, Arc::clone(&inner_conn)) => {}
                                        () = closed_before_relay(&mut closed) => {}
                                    }
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(SubscriptionProxyHandle { endpoint: BrokerEndpoint::Loopback(local_addr), inner })
    }

    /// Starts the `HTTP CONNECT` proxy on a Unix domain socket (`0o600` permissions).
    #[cfg(unix)]
    pub fn start_uds(
        socket_path: impl AsRef<std::path::Path>,
        config: SubscriptionProxyConfig,
    ) -> Result<SubscriptionProxyHandle> {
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
                                // Counted before the next one is accepted, so that none is
                                // overlooked between its acceptance and its first step.
                                inner_conn.connections.fetch_add(1, Ordering::SeqCst);
                                tokio::spawn(async move {
                                    let _open = CountGuard(&inner_conn.connections);
                                    let mut closed = inner_conn.shutdown_tx.subscribe();
                                    tokio::select! {
                                        // The relay ends by itself and closes both sides in order.
                                        () = handle_connect_client(stream, Arc::clone(&inner_conn)) => {}
                                        () = closed_before_relay(&mut closed) => {}
                                    }
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(SubscriptionProxyHandle { endpoint: BrokerEndpoint::UnixSocket(socket_path), inner })
    }
}

// ---------------------------------------------------------------------------
// CONNECT Request Parsing, Enforcement & Monitored Tunnel Relay
// ---------------------------------------------------------------------------

async fn write_connect_error<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, code: &str, message: &str) {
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

fn parse_connect_authority(authority: &str) -> Result<(CanonicalHost, u16)> {
    // Reject IPv6 bracketed literals, userinfo, paths, or missing port immediately.
    if authority.contains('[')
        || authority.contains(']')
        || authority.contains('@')
        || authority.contains('/')
    {
        return Err(ProxyError::InvalidHostname {
            host: authority.to_owned(),
            reason: "CONNECT authority contains forbidden IPv6/userinfo/path characters".into(),
        });
    }
    let Some((raw_host, raw_port)) = authority.rsplit_once(':') else {
        return Err(ProxyError::InvalidHostname {
            host: authority.to_owned(),
            reason: "CONNECT authority must be '<host>:443'".into(),
        });
    };
    let port = raw_port.parse::<u16>().map_err(|_| ProxyError::InvalidHostname {
        host: authority.to_owned(),
        reason: "invalid CONNECT port".into(),
    })?;
    if port != ALLOWED_CONNECT_PORT {
        return Err(ProxyError::DisallowedPort { port });
    }
    let canonical = canonicalize_hostname(raw_host)?;
    Ok((canonical, port))
}

async fn handle_connect_client<S: AsyncRead + AsyncWrite + Unpin>(
    mut client: S,
    inner: Arc<SubscriptionProxyInner>,
) {
    // 1. Read HTTP CONNECT request headers.
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) {
            break pos;
        }
        if buf.len() >= MAX_CONNECT_HEADER_BYTES {
            write_connect_error(&mut client, 431, "headers_too_large", "headers too large").await;
            return;
        }
        match client.read(&mut tmp).await {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
    };

    let mut headers_arr = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers_arr);
    match req.parse(&buf[..header_end]) {
        Ok(p) if p.is_complete() => {}
        _ => {
            write_connect_error(&mut client, 400, "malformed_request", "malformed HTTP CONNECT").await;
            return;
        }
    }

    let method = req.method.unwrap_or("");
    if method != "CONNECT" {
        write_connect_error(&mut client, 405, "method_not_allowed", "only HTTP CONNECT is permitted").await;
        return;
    }

    let authority = req.path.unwrap_or("");
    let (canonical_host, port) = match parse_connect_authority(authority) {
        Ok(v) => v,
        Err(ProxyError::DisallowedPort { port }) => {
            write_connect_error(
                &mut client,
                403,
                "disallowed_port",
                &format!("port {port} is disallowed; only port 443 is permitted"),
            )
            .await;
            return;
        }
        Err(e) => {
            write_connect_error(&mut client, 403, "invalid_hostname", &e.to_string()).await;
            return;
        }
    };

    // 2. Enforce official subscription domain allowlist ONLY.
    if !inner.allowed_domains.contains(&canonical_host) {
        write_connect_error(
            &mut client,
            403,
            "disallowed_domain",
            &format!("domain '{}' is not in official subscription allowlist", canonical_host.as_str()),
        )
        .await;
        return;
    }

    // 3. Enforce 3-layer SubscriptionAuthGate (default-off, HighSensitivity ban, per-task
    //    confirmation, active online unlocked presence lease, revocation, stop-line).
    if let Err(err) = inner.check_gate() {
        let code = gate_error_code(&err);
        write_connect_error(&mut client, 403, code, &err.to_string()).await;
        return;
    }

    // 4. Host-side DNS resolution + DNS Rebinding Defense (EVERY IP must be globally routable!).
    let resolved_ips = match inner.resolver.resolve(canonical_host.as_str(), port).await {
        Ok(ips) => ips,
        Err(e) => {
            write_connect_error(&mut client, 502, "dns_resolution_failed", &e.to_string()).await;
            return;
        }
    };
    let validated_ips = match validate_resolved_ips(canonical_host.as_str(), &resolved_ips) {
        Ok(ips) => ips,
        Err(ProxyError::PrivateOrNonPublicIp { ip, .. }) => {
            write_connect_error(
                &mut client,
                403,
                "private_or_non_public_ip",
                &format!("DNS returned non-public IP {ip}"),
            )
            .await;
            return;
        }
        Err(e) => {
            write_connect_error(&mut client, 502, "dns_validation_failed", &e.to_string()).await;
            return;
        }
    };

    // 5. Dial the validated SocketAddr DIRECTLY (NEVER re-resolving hostname on dial!).
    let target_addr = SocketAddr::new(validated_ips[0], port);
    let mut upstream = match tokio::time::timeout(inner.dial_timeout, inner.dialer.dial(target_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            write_connect_error(&mut client, 502, "upstream_dial_failed", &e.to_string()).await;
            return;
        }
        Err(_) => {
            write_connect_error(&mut client, 504, "upstream_dial_timeout", "dial timed out").await;
            return;
        }
    };

    // Re-check gate right before acknowledging 200 Connection Established.
    if let Err(err) = inner.check_gate() {
        let _ = upstream.shutdown().await;
        write_connect_error(&mut client, 403, gate_error_code(&err), &err.to_string()).await;
        return;
    }

    if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.is_err() {
        let _ = upstream.shutdown().await;
        return;
    }
    let _ = client.flush().await;

    // Forward any pipelined bytes sent immediately after CONNECT headers.
    let leftover = &buf[header_end..];
    if !leftover.is_empty() && upstream.write_all(leftover).await.is_err() {
        let _ = upstream.shutdown().await;
        let _ = client.shutdown().await;
        return;
    }

    // 6. Bidirectional tunnel relay with continuous monitoring & instant teardown!
    let _tunnel_guard = ActiveTunnelGuard::new(&inner.active_tunnels);
    let mut gate_rx = inner.gate_version_tx.subscribe();
    let mut shutdown_rx = inner.shutdown_tx.subscribe();

    tokio::select! {
        biased;
        _ = monitor_gate_until_revoked(&inner, &mut gate_rx, &mut shutdown_rx) => {
            let _ = upstream.shutdown().await;
            let _ = client.shutdown().await;
        }
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
            let _ = upstream.shutdown().await;
            let _ = client.shutdown().await;
        }
    }
}

async fn monitor_gate_until_revoked(
    inner: &SubscriptionProxyInner,
    gate_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let remaining_ms = match inner.check_gate() {
            Ok(rem) => rem.unwrap_or(0),
            Err(_) => return,
        };
        if remaining_ms == 0 {
            return;
        }
        let sleep_dur = Duration::from_millis(remaining_ms.min(5_000));
        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            res = gate_rx.changed() => {
                if res.is_err() {
                    return;
                }
                // Loop around and immediately re-evaluate `inner.check_gate()`.
            }
            _ = tokio::time::sleep(sleep_dur) => {
                // Re-evaluate exact monotonic lease expiry.
            }
        }
    }
}

fn gate_error_code(err: &ProxyError) -> &'static str {
    match err {
        ProxyError::SubscriptionDefaultOff { .. } => "subscription_default_off",
        ProxyError::HighSensitivitySubscriptionBanned { .. } => "high_sensitivity_subscription_banned",
        ProxyError::MissingTaskConfirmation { .. } => "missing_task_confirmation",
        ProxyError::InvalidTaskConfirmation(_) => "invalid_task_confirmation",
        ProxyError::MissingPresenceLease => "missing_presence_lease",
        ProxyError::PresenceLeaseExpired { .. } => "presence_lease_expired",
        ProxyError::ScreenLocked => "screen_locked",
        ProxyError::OperatorOffline => "operator_offline",
        ProxyError::RevokedOrStopped(_) => "revoked_or_stopped",
        _ => "subscription_gate_denied",
    }
}

/// Ends a connection that is still being set up when the proxy shuts down. One that already
/// relays is left to its own monitor.
async fn closed_before_relay(closed: &mut watch::Receiver<bool>) {
    let _ = closed.wait_for(|c| *c).await;
    // Gives a relay the moment it needs to close both sides.
    tokio::time::sleep(Duration::from_millis(250)).await;
}

struct CountGuard<'a>(&'a AtomicUsize);

impl Drop for CountGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ActiveTunnelGuard<'a>(&'a AtomicUsize);

impl<'a> ActiveTunnelGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for ActiveTunnelGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
