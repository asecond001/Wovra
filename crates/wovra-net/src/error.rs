use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("ERR_PAIRING_FAILED: {0}")]
    PairingFailed(String),
    #[error("ERR_RATE_LIMITED: {0}")]
    RateLimited(String),
    /// Confirmed device-level revocation by Home. Only this error warrants device-wide wipe.
    #[error("ERR_DEVICE_REVOKED: {0}")]
    DeviceRevoked(String),
    /// Recoverable fail-closed lockout requiring online re-verification (never wipes device).
    #[error("ERR_REVERIFY_REQUIRED: {0}")]
    ReverifyRequired(String),
    /// Ordinary authorization refusal (missing role or forbidden action). Never wipes device.
    #[error("ERR_PERMISSION_DENIED: {0}")]
    PermissionDenied(String),
    /// Access to a single session was revoked or locked. Other sessions remain valid.
    #[error("ERR_SESSION_LOCKED ({session}): {message}")]
    SessionLocked { session: String, message: String },
    /// TLS certificate trust, pinning, or CA verification error (NOT device revocation).
    #[error("ERR_TLS_UNTRUSTED: {0}")]
    TlsUntrusted(String),
    #[error("ERR_VERSION_CONFLICT (rev {current_rev}): {message}")]
    VersionConflict { current_rev: u64, message: String },
    #[error("ERR_ONLINE_ONLY: {0}")]
    OnlineOnly(String),
    #[error("ERR_NOT_FOUND: {0}")]
    NotFound(String),
    #[error("ERR_INTEGRITY: {0}")]
    Integrity(String),
    #[error("ERR_NETWORK: {0}")]
    Network(String),
    #[error("ERR_INVALID: {0}")]
    Invalid(String),
    #[error("ERR_STORAGE: {0}")]
    Storage(String),
    #[error("ERR_CLIENT: {0}")]
    Client(#[from] wovra_client::ClientError),
    #[error("ERR_STORE: {0}")]
    Store(#[from] wovra_store::StoreError),
    #[error("ERR_IO: {0}")]
    Io(#[from] std::io::Error),
    #[error("ERR_JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, NetError>;
