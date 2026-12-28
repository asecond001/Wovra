//! Decoupled blind push gateway (`wovra-push`) — ADR-002 §3.4 and decision U5.
//!
//! The only thing this crate can send to a phone is "wake up and sync". It never sees message
//! text, diffs or prompts, and [`protocol::OpaqueWakePayload`] has no field that could carry them.
//!
//! - [`protocol`]: registration and opaque wake contracts.
//! - [`store`]: durable registrations with per-device ownership.
//! - [`apns`]: APNs ES256 provider tokens, the HTTP/2 request descriptor and the transport trait.
//! - [`service`]: coalescing, rate limits and best-effort background delivery.
//!
//! APNs server credentials live here (or on a Home that sends directly), never on `wovra-relay`.

#![forbid(unsafe_code)]

pub mod apns;
pub mod error;
pub mod protocol;
pub mod service;
pub mod store;

pub use apns::{
    ApnsCredentials, ApnsRequest, ApnsResponse, ApnsTopic, ApnsTransport, InMemoryApnsTransport,
    ProviderTokenSigner, TransportError,
};
pub use error::{PushError, Result};
pub use protocol::{
    AppEnvironment, AuthenticatedDevice, OpaqueWakePayload, PushRegistration, RedactedToken,
    RegistrationIntent, WakeKind, WorkspaceHashPrefix,
};
pub use service::{
    DeliveryFailure, PushConfig, PushHandle, PushNow, PushService, RateLimit, SubmitOutcome, WakeOutcome,
    spawn_worker,
};
pub use store::{PushStore, RegisterOutcome, StoredRegistration};
