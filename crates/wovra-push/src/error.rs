//! Push errors. No variant carries a device token, provider token or key material.

pub type Result<T> = std::result::Result<T, PushError>;

#[derive(Debug, thiserror::Error)]
pub enum PushError {
    /// The authenticated caller does not own this registration, or the device has been revoked.
    #[error("device is not authorized for this push registration")]
    UnauthorizedDevice,
    /// The build has no `aps-environment` entitlement (for example a self-signed build).
    #[error("push is disabled for this build: no aps-environment entitlement")]
    PushUnavailable,
    #[error("invalid {0}")]
    InvalidField(&'static str),
    /// Not newer than the stored decision for this binding, or than the device's revocation.
    #[error("push registration is not newer than the stored one")]
    StaleRegistration,
    #[error("device has reached its push registration limit")]
    RegistrationLimit,
    #[error("invalid APNs signing key")]
    InvalidSigningKey,
    #[error("APNs provider token signing failed")]
    SigningFailed,
    #[error("push store: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("push store io: {0}")]
    Io(#[from] std::io::Error),
    #[error("push payload: {0}")]
    Json(#[from] serde_json::Error),
}
