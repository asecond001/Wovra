//! Error types for the zero-trust blind relay (`wovra-relay`).

use crate::frame::ResetCode;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, RelayError>;

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("relay protocol error: {0}")]
    Protocol(String),

    #[error("relay authentication failed: {0}")]
    AuthFailed(String),

    #[error("route ticket revoked (ticket_id={ticket_id})")]
    TicketRevoked { ticket_id: String },

    #[error("route ticket passed in URL query string is strictly forbidden")]
    TicketInQueryString,

    #[error("route ticket scope violation: {0}")]
    TicketScopeViolation(String),

    #[error("registration replay detected")]
    ReplayDetected,

    #[error("relay is recovering and awaiting home re-registration and revocation sync")]
    RelayRecovering,

    #[error("rate limited on scope '{scope}'")]
    RateLimited { scope: &'static str },

    #[error("stale or out-of-order stream_gen on stream {stream_id}: got {got}, expected > {expected_gt}")]
    StaleStreamGen { stream_id: u32, expected_gt: u64, got: u64 },

    #[error("maximum active stream limit exceeded")]
    StreamLimitExceeded,

    #[error("maximum relay buffered memory limit exceeded")]
    MemoryLimitExceeded,

    #[error("frame payload too large: {size} bytes exceeds max {max}")]
    FrameTooLarge { size: usize, max: usize },

    #[error("flow control violation: {0}")]
    FlowControlViolation(String),

    #[error("stream {stream_id} reset ({code:?}): {reason}")]
    StreamReset { stream_id: u32, code: ResetCode, reason: String },

    #[error("relay timeout: {0}")]
    Timeout(&'static str),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("durable storage error: {0}")]
    Storage(String),

    #[error("websocket error: {0}")]
    WebSocket(String),

    #[error("relay connection closed")]
    Closed,
}

impl From<tokio_tungstenite::tungstenite::Error> for RelayError {
    fn from(err: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(err.to_string())
    }
}
