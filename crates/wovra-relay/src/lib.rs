//! Independent Zero-Trust Blind Relay (`wovra-relay`) for Wovra (ADR-002 §3.2).
//!
//! Security & transport guarantees:
//! - **Zero-key blind relay**: never holds workspace CA keys, TLS keys, or plaintext secrets.
//! - **Separated credentials & durable rotation**: Ed25519 Home route registration with replay
//!   protection; per-device revocable `device_route_ticket` strictly separated from bounded-TTL
//!   `pairing_route_ticket` (stored as SHA-256 digests only, passed only via `X-Wovra-Route-Ticket`
//!   header or first control frame, never in URL query strings, redacted in logs); durable
//!   `RouteMetadataStore` persisting planned rotation & overlap metadata before returning ACK.
//! - **Bidirectional ciphertext-byte credit flow control**: `OPEN`/`ACK`/`DATA`/`WINDOW`/`FIN`/`RST`
//!   with atomic monotonic `stream_gen` allocation + enqueue, fair round-robin scheduling,
//!   dedicated control-frame priority lane, fair FIFO shared memory wakeups, wire-completion
//!   watermarks for `poll_flush`/`poll_shutdown`, RAII bridge stream/memory permits, and distinct
//!   handshake/idle/stall-disconnect (< 45s)/stop-line timeouts.
//! - **Unified `AsyncRead + AsyncWrite` stream adapter** (`RelayByteStream`).
//! - **DO Hibernation Safe Recovery Gate** (`RelayState::AwaitingHomeReregisterAndRevocationSync`
//!   + `do_contract::DoHibernationStateMachine`) with bounded multi-chunk atomic `RevocationSync`.

pub mod auth;
pub mod client;
pub mod do_contract;
pub mod error;
pub mod frame;
pub mod mux;
pub mod ratelimit;
pub mod server;

pub use auth::{
    AuthenticatedTicket, DEFAULT_REG_TIMESTAMP_SKEW_MS, DurableRouteMetadata, FileRouteMetadataStore,
    HEADER_ROUTE_TICKET, HEADER_TICKET_PURPOSE, HomeRegistrationKey, HomeRegistrationProof,
    HomeRegistrationVerifyContext, InMemoryRouteMetadataStore, IssuedTicketRecord, MAX_PAIRING_TICKET_TTL_MS,
    MAX_ROUTE_ROTATION_OVERLAP_MS, RedactedTicket, ReplayProtector, RotationReceipt, RouteMetadataStore,
    RouteRotationResult, SqliteRouteMetadataStore, TicketIssuer, TicketPurpose, TicketRegistry,
    ValidatedSyncRotationState, compute_revocation_snapshot_digest, now_wall_ms, redact_ticket_for_log,
    reject_ticket_in_query, validate_qr_v2_relay_separation, verify_home_registration,
};
pub use client::{IncomingRelayStream, RelayClient, RelayHomeClient, TicketTransport};
pub use do_contract::{
    DoHibernationStateMachine, OpenGateDecision, PreparedHomeRegistration, PreparedRevocationSync,
    PreparedRevocationSyncChunk, RelayState, RevocationSyncChunkInput, RevocationSyncChunkOutcome,
};
pub use error::{RelayError, Result};
pub use frame::{
    ControlMessage, Frame, MAX_CONTROL_FRAME_BYTES, MAX_REVOCATION_SYNC_CHUNKS, MAX_REVOCATION_SYNC_ENTRIES,
    OpenMeta, RELAY_WIRE_VERSION, REVOCATION_SYNC_CHUNK_TARGET_BYTES, ResetCode,
};
pub use mux::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_IDLE_TIMEOUT, DEFAULT_INITIAL_STREAM_WINDOW, DEFAULT_MAX_FRAME_SLICE,
    DEFAULT_MAX_STREAMS, DEFAULT_MAX_TOTAL_MEMORY_BYTES, DEFAULT_STALL_DISCONNECT_TIMEOUT,
    IncomingOpenRequest, MAX_STALL_DISCONNECT_TIMEOUT, MuxConfig, MuxSession, RelayByteStream,
    SharedMemoryTracker, StreamResetHandle,
};
pub use ratelimit::{BucketSpec, RelayRateLimitConfig, RelayRateLimiter};
pub use server::{RelayMetricsSnapshot, RelayServer, RelayServerConfig};
