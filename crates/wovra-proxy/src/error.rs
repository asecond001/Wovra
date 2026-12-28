//! Error types for `wovra-proxy`.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, ProxyError>;

#[derive(Debug, Error)]
pub enum ProxyError {
    // --- Policy & Authorization (ADR-002 §2.3, §1.7 #1) ---
    #[error("subscription egress is disabled by default for workspace '{workspace_id}'")]
    SubscriptionDefaultOff { workspace_id: String },

    #[error("subscription egress is hard-banned for high-sensitivity workspace '{workspace_id}'")]
    HighSensitivitySubscriptionBanned { workspace_id: String },

    #[error("explicit per-task operator confirmation is required for task '{task_id}'")]
    MissingTaskConfirmation { task_id: String },

    #[error("task operator confirmation invalid or mismatched: {0}")]
    InvalidTaskConfirmation(String),

    #[error("active online presence lease is required for subscription egress")]
    MissingPresenceLease,

    #[error("operator presence lease '{lease_id}' has expired")]
    PresenceLeaseExpired { lease_id: String },

    #[error("operator screen is locked; subscription egress is blocked")]
    ScreenLocked,

    #[error("operator is offline; subscription egress is blocked")]
    OperatorOffline,

    #[error("egress access has been revoked or stop-line triggered: {0}")]
    RevokedOrStopped(String),

    #[error(
        "U2xU3 isolation violation: BuddyPrivate memory requires BrokeredStrict and is denied under ScopedEgressSubscription"
    )]
    PrivateMemoryDeniedForSubscription,

    #[error("cross-mode or cross-identity session resume denied: {0}")]
    ResumeBoundaryViolation(String),

    // --- MCP Tool Policy ---
    #[error("write MCP tool '{server}/{tool}' is denied on the proxy egress path")]
    McpWriteDenied { server: String, tool: String },

    #[error(
        "read-only external MCP tool '{server}/{tool}' is not allowlisted for workspace '{workspace_id}'"
    )]
    McpToolNotAllowlisted { workspace_id: String, server: String, tool: String },

    // --- Strict Broker Authentication, Routing & Budget (ADR-002 §1.4, §2.3) ---
    #[error("missing or invalid attempt channel token")]
    UnauthorizedAttempt,

    #[error("attempt '{attempt_id}' is already registered")]
    AttemptAlreadyRegistered { attempt_id: String },

    #[error("attempt '{attempt_id}' is not active (revoked or stop-line triggered)")]
    AttemptInactive { attempt_id: String },

    #[error("attempt '{attempt_id}' fence mismatch (expected {expected}, got {actual})")]
    FenceMismatch { attempt_id: String, expected: u64, actual: u64 },

    #[error("policy generation stale (attempt={attempt_gen}, current={current_gen})")]
    StalePolicyGeneration { attempt_gen: u64, current_gen: u64 },

    #[error("disallowed HTTP method or path: {method} {path}")]
    DisallowedRoute { method: String, path: String },

    #[error("model '{model}' is not allowed for attempt '{attempt_id}'")]
    DisallowedModel { attempt_id: String, model: String },

    #[error("request body invalid: {0}")]
    InvalidRequestBody(String),

    #[error("missing or invalid stable X-Wovra-Request-Id header")]
    MissingRequestId,

    #[error("pricing schedule mismatch or missing model pricing: {0}")]
    MissingModelPricing(String),

    #[error("budget sub-allowance exceeded (requested {requested}, remaining {remaining})")]
    BudgetExceeded { requested: u64, remaining: u64 },

    #[error("budget arithmetic overflow or conservation violation: {0}")]
    BudgetArithmeticOverflow(String),

    #[error(
        "budget overflow pending reconciliation for request '{request_id}' (reserved={reserved}, reported_actual={reported_actual:?})"
    )]
    BudgetOverflowPendingReconciliation { request_id: String, reserved: u64, reported_actual: Option<u64> },

    #[error("ambiguous or unverifiable usage accounting: {0}")]
    AmbiguousUsageAccounting(String),

    #[error("attempt budget is frozen pending reconciliation: {reason}")]
    AttemptBudgetFrozen { reason: String },

    #[error("request '{request_id}' is in CostUnknown state; automatic retry is refused")]
    CostUnknownRetryRefused { request_id: String },

    #[error("request '{request_id}' is already in flight")]
    DuplicateInFlightRequest { request_id: String },

    #[error("request '{request_id}' was already committed")]
    DuplicateCommittedRequest { request_id: String },

    #[error("provider credential not found in host vault for '{provider_id}'")]
    MissingCredential { provider_id: String },

    #[error("upstream HTTP redirect ({status}) is blocked by strict broker policy")]
    UpstreamRedirectBlocked { status: u16 },

    #[error("upstream error: {0}")]
    UpstreamFailure(String),

    // --- Subscription CONNECT Proxy & DNS Rebinding Defense ---
    #[error("invalid hostname '{host}': {reason}")]
    InvalidHostname { host: String, reason: String },

    #[error("port {port} is disallowed; only port 443 is permitted")]
    DisallowedPort { port: u16 },

    #[error("domain '{host}' is not in the official subscription allowlist")]
    DisallowedDomain { host: String },

    #[error("DNS resolution returned no addresses for '{host}'")]
    DnsResolutionEmpty { host: String },

    #[error("DNS resolution for '{host}' returned non-public/private IP {ip}")]
    PrivateOrNonPublicIp { host: String, ip: std::net::IpAddr },

    #[error("HTTP method '{0}' is not allowed on CONNECT proxy")]
    MethodNotAllowed(String),

    // --- Credentials / Tokens / Probes / IO ---
    #[error("invalid or expired access token: {0}")]
    InvalidAccessToken(String),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("sandbox probe failed: {0}")]
    ProbeFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
