//! Dual Egress Proxy & Isolation Bridge Crate (`wovra-proxy`) — ADR-002 §2.3, §1.4, §1.7 #1.
//!
//! Implements Wovra's dual egress architecture:
//! - [`policy`]: `EgressProfile` (`BrokeredStrict` | `ScopedEgressSubscription`),
//!   `WorkspaceSensitivity`, 3-layer `SubscriptionAuthGate`, U2xU3 `can_access_private_memory`
//!   hard isolation, `McpToolPolicy` allowlist, and cross-mode session resume boundaries.
//! - [`strict_broker`]: Host-side `BrokeredStrict` reverse proxy over attempt-exclusive UDS
//!   (Unix) / loopback bridge (Windows), zeroized `CredentialVault`, ephemeral
//!   `AttemptChannelToken`, `SanitizedToolEnv`, bounded per-request `BudgetSubAllowance` with
//!   `CostUnknown` freeze, redirect blocking, and instant stream cutoff.
//! - [`subscription_proxy`]: Host-side `HTTP CONNECT` proxy for `ScopedEgressSubscription` with
//!   strict hostname canonicalization, port 443 & official domain allowlist pinning, host-side
//!   DNS rebinding defense (globally routable public IP enforcement + direct `SocketAddr` dial),
//!   continuous presence/lock monitoring with instant tunnel teardown, and `StrippedAccessToken`.
//! - [`probe`]: Cross-platform live bridge & credential isolation probes, macOS Seatbelt
//!   `ReadOnlySnapshot` + single-UDS profile generator & live `sandbox-exec` probe, and Linux
//!   `bwrap` command builder.

#![forbid(unsafe_code)]

pub mod error;
pub mod policy;
pub mod probe;
pub mod strict_broker;
pub mod subscription_proxy;

pub use error::{ProxyError, Result};
pub use policy::{
    EgressProfile, McpToolAccess, McpToolId, McpToolPolicy, PresenceLease, ResumeBoundaryKey,
    SubscriptionAuthGate, SubscriptionMode, TaskOperatorConfirmation, WorkspaceSensitivity,
    can_access_private_memory,
};
pub use probe::{
    BridgeProbeReport, BwrapBridgeConfig, SeatbeltReadOnlyUdsConfig, build_linux_bwrap_args,
    build_linux_bwrap_command, build_macos_readonly_uds_seatbelt_profile, run_strict_broker_bridge_probe,
};
#[cfg(target_os = "macos")]
pub use probe::{MacosSeatbeltProbeReport, run_macos_seatbelt_uds_probe};
pub use strict_broker::{
    AllowedRoute, AnthropicMessageV1, AttemptChannelToken, AttemptRegistration, BrokerEndpoint,
    BudgetSnapshot, BudgetSubAllowance, ChatCompletionsRequestV1, ChatMessageV1, CredentialVault,
    MessagesRequestV1, ModelPricing, PreDialHook, PricingSchedule, ProviderAuth, ReconciliationDecision,
    RequestBudgetState, ResponsesInputV1, ResponsesMessageV1, ResponsesRequestV1, SanitizedToolEnv,
    SecretString, StrictBrokerConfig, StrictBrokerHandle, StrictBrokerProxy, UpstreamTarget,
    ValidatedRouteRequest, default_official_routes, redact_secrets,
};
pub use subscription_proxy::{
    ALLOWED_CONNECT_PORT, CanonicalHost, DEFAULT_SUBSCRIPTION_ALLOWLIST, DnsResolver, MonotonicClock,
    StrippedAccessToken, SubscriptionConnectProxy, SubscriptionProxyConfig, SubscriptionProxyHandle,
    SystemDnsResolver, SystemMonotonicClock, TcpTunnelDialer, TunnelDialer, TunnelStream,
    canonicalize_hostname, is_globally_routable_ip, validate_resolved_ips,
};
