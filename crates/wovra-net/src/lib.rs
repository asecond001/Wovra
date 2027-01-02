//! M2 network layer for Wovra:
//! - Pure-Rust TLS 1.3 with mandatory mTLS on the business port and 0-RTT disabled everywhere.
//! - Separated rate-limited Server-Auth TLS 1.3 pairing port (zero business routes).
//! - Two-minute single-use QR pairing with Ed25519 Proof-of-Possession and 6-digit SAS short code.
//! - WSS `/v1/sync` driving `wovra_core::home` + `wovra_store::HomeDb` with high-priority revocation,
//!   offline narrowing reconciliation, and automatic reconnect.
//! - Auth-first, session-scoped HTTPS `/v1/objects/<sha256>` with `HEAD` resume verification,
//!   1 MiB streaming `Range` resume, resumable chunked `PUT`, and mandatory per-chunk + full SHA-256.

pub mod admin_client;
pub mod client;
pub mod discovery;
pub mod effect_exec;
pub mod error;
pub mod http1;
mod origin;
pub mod pairing;
mod pairing_offer;
pub mod pki;
pub mod relay_transport;
pub mod runner_job;
pub mod runner_proto;
pub mod server;

pub use admin_client::{
    UploadResumeStatus, admin_activate_restored_home, admin_approve_pairing, admin_bind_runner_host,
    admin_confirm_isolation, admin_create_invite, admin_create_invite_v2, admin_get_task_payload,
    admin_home_status, admin_list_m3_tasks, admin_list_pending_pairings, admin_list_runners,
    admin_precheck_isolation, admin_reconcile_restored_state, admin_record_isolation_proof,
    admin_record_restore_resolution, admin_submit_m3_task, fetch_signed_home_declaration,
    fetch_verification_job_object, observe_signed_home_over_mtls, query_upload_status_mtls,
    runner_host_binding, upload_verification_job_log,
};
pub use client::{
    DEFAULT_GRANT_REFRESH_MARGIN_MS, DEFAULT_OFFLINE_GRANT_TTL_MS, DirectoryPagePauseHook, FetchedObject,
    SessionDirectory, SyncClient, SyncClientOptions, SyncEvent, SyncMetrics, SyncOutcome, SyncStatus,
    fetch_object_chunked, fetch_object_chunked_with_meta, head_object_mtls, identity_staging_key,
    object_staging_dir, session_staging_tag, upload_object_chunked_from,
    upload_object_chunked_from_cancellable, upload_object_mtls,
};
pub use discovery::{BONJOUR_SERVICE_TYPE, DiscoveryBeacon};
pub use effect_exec::{ExternalEffectExecutor, HttpEffectMethod, HttpEffectPayload};
pub use error::{NetError, Result};
pub use http1::OBJECT_CHUNK_BYTES;
pub use origin::{Origin, is_host_port};
pub use pairing::{
    CreatedInvite, PairedCredentialsV2, PairedIdentity, PairingEndpoints, PairingRelayEndpoint,
    PairingSession, PendingPairingSummary, QrPairingPayload, QrPayloadV2, RateLimitConfig,
    compute_short_code, pair_ack_v2, pair_begin, pair_begin_v2, pair_finish, pair_finish_v2,
    pair_finish_with_timeout, pair_pickup_v2,
};
pub use pairing_offer::{
    DeviceDirectory, DeviceEntry, DevicePlatform, DeviceRole, PairingOffer, ParsedOffer, security_code,
};
pub use pki::{
    HomePki, IsolationProof, SignedHomeDeclaration, SignedSealedReceipt, cert_fingerprint_der,
    detect_lan_ipv4, extract_device_identity,
};
pub use relay_transport::{RelayCredential, RelayRoute, RouteSelector, Transport, relay_ca_roots};
pub use runner_job::{
    ERR_EMPTY_WRITE_SUBSET, ERR_TASK_KIND_MISMATCH, ERR_UNSAFE_PATH, RUNNER_PROTO_SCHEMA_VERSION_V2,
    ResultKindSpec, RunnerControlFrameV2, RunnerControlMessage, RunnerFrameError, TaskKindSpec,
    VerificationJobCancel, VerificationJobClaim, VerificationJobClaimAck, VerificationJobIdentity,
    VerificationJobKind, VerificationJobLease, VerificationJobRelease, VerificationJobReleaseReason,
    VerificationJobRenew, VerificationJobReport, VerificationJobReportAck, VerificationReportProof,
    VerificationTrustLevel, WritePolicySpec, decode_runner_control, validate_runner_frame_capabilities,
};
pub use runner_proto::{
    IsolationLevel, M3TaskPayload, M3TaskSubmitResult, M3TaskSubmitSpec, M3TaskView, NetworkMode,
    ProjectM3PolicyFile, ProjectTaskDefaults, ProjectVerifyPolicyFile, ResolvedProjectPolicy,
    RunnerCapabilities, RunnerControlFrame, RunnerSummary, validate_edit_paths, validate_task_payload,
};
pub use server::{
    AuthorizedSessionsReply, DeviceSummary, FeedHead, HomeRuntime, HomeServer, HomeServerConfig, HomeStatus,
    LOCAL_OPERATOR_DEVICE, MAX_WORKBENCH_RPC_BODY_BYTES, NarrowedFromAllEvent, RelayLinkState,
    RelayLinkStatus, SessionAccessSpec, WorkbenchRpcContext, WorkbenchRpcHandler, parse_role, role_to_str,
};
pub use wovra_relay::TicketPurpose;
