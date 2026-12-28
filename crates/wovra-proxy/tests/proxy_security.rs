//! Comprehensive security & integration test suite for `wovra-proxy` (ADR-002 §2.3, §1.4, §1.7 #1).

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};
use wovra_proxy::{
    AttemptRegistration, BrokerEndpoint, BudgetSubAllowance, BwrapBridgeConfig, CredentialVault,
    DnsResolver, EgressProfile, McpToolAccess, McpToolPolicy, MonotonicClock, PresenceLease,
    ProviderAuth, ProxyError, RequestBudgetState, ResumeBoundaryKey, SanitizedToolEnv,
    SeatbeltReadOnlyUdsConfig, SecretString, StrictBrokerConfig, StrictBrokerProxy,
    StrippedAccessToken, SubscriptionAuthGate, SubscriptionConnectProxy, SubscriptionProxyConfig,
    TaskOperatorConfirmation, TunnelDialer, TunnelStream, UpstreamTarget, WorkspaceSensitivity,
    build_linux_bwrap_args, build_macos_readonly_uds_seatbelt_profile, can_access_private_memory,
    canonicalize_hostname, is_globally_routable_ip, redact_secrets, run_strict_broker_bridge_probe,
    subscription_proxy::BoxFuture, validate_resolved_ips,
};

// ---------------------------------------------------------------------------
// Test Helpers
// ---------------------------------------------------------------------------

async fn send_raw_http_over_endpoint(endpoint: &BrokerEndpoint, raw_request: &str) -> String {
    let mut resp = Vec::new();
    match endpoint {
        #[cfg(unix)]
        BrokerEndpoint::UnixSocket(path) => {
            let mut s = tokio::net::UnixStream::connect(path).await.unwrap();
            s.write_all(raw_request.as_bytes()).await.unwrap();
            s.read_to_end(&mut resp).await.unwrap();
        }
        BrokerEndpoint::Loopback(addr) => {
            let mut s = TcpStream::connect(*addr).await.unwrap();
            s.write_all(raw_request.as_bytes()).await.unwrap();
            s.read_to_end(&mut resp).await.unwrap();
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

fn build_post_request(
    path: &str,
    token: &str,
    fence: u64,
    req_id: &str,
    reserve_units: Option<u64>,
    body: &str,
) -> String {
    let mut extra = String::new();
    if let Some(r) = reserve_units {
        extra.push_str(&format!("X-Wovra-Reserve-Units: {r}\r\n"));
    }
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         X-Wovra-Attempt-Token: {token}\r\n\
         X-Wovra-Fence: {fence}\r\n\
         X-Wovra-Request-Id: {req_id}\r\n\
         {extra}\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
}

#[derive(Clone)]
struct MockDnsResolver {
    ips: Arc<Mutex<Vec<IpAddr>>>,
    calls: Arc<AtomicUsize>,
}

impl MockDnsResolver {
    fn new(ips: Vec<IpAddr>) -> Self {
        Self {
            ips: Arc::new(Mutex::new(ips)),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set_ips(&self, ips: Vec<IpAddr>) {
        *self.ips.lock().unwrap() = ips;
    }
}

impl DnsResolver for MockDnsResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, wovra_proxy::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.ips.lock().unwrap().clone())
        })
    }
}

/// Records the exact validated `SocketAddr` passed by the proxy (proving no hostname re-resolution)
/// and bridges to a local loopback test echo server so tunnels can be exercised 100% offline.
#[derive(Clone)]
struct RecordingLoopbackDialer {
    local_target: SocketAddr,
    dialed_addrs: Arc<Mutex<Vec<SocketAddr>>>,
}

impl RecordingLoopbackDialer {
    fn new(local_target: SocketAddr) -> Self {
        Self {
            local_target,
            dialed_addrs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn dialed(&self) -> Vec<SocketAddr> {
        self.dialed_addrs.lock().unwrap().clone()
    }
}

impl TunnelDialer for RecordingLoopbackDialer {
    fn dial<'a>(
        &'a self,
        validated_addr: SocketAddr,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn TunnelStream>>> {
        Box::pin(async move {
            self.dialed_addrs.lock().unwrap().push(validated_addr);
            let stream = TcpStream::connect(self.local_target).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as Box<dyn TunnelStream>)
        })
    }
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl MonotonicClock for ManualClock {
    fn now_mono_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------
// 1. BrokeredStrict Reverse-Proxy Security Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn strict_broker_injects_real_key_only_upstream_and_enforces_routes_models_redirects_budget() {
    let real_api_key = "sk-live-super-secret-host-only-987654321";

    // Redirect target server that MUST NEVER be contacted.
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let redirect_hits_bg = Arc::clone(&redirect_target_hits);
    let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = redirect_listener.accept().await {
            redirect_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nNO")
                .await;
        }
    });

    // Local mock upstream HTTP server.
    let observed_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_bg = Arc::clone(&observed_requests);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let obs = Arc::clone(&obs_bg);
            let redirect_url = format!("http://{redirect_addr}/steal");
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                obs.lock().unwrap().push(req_text.clone());

                if req_text.contains("\"trigger\":\"redirect\"") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {redirect_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if req_text.contains("\"trigger\":\"ambiguous_drop\"") {
                    // Send partial Content-Length body then abruptly drop socket -> CostUnknown!
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\npartial")
                        .await;
                    drop(sock);
                } else {
                    let body = r#"{"id":"resp_1","usage":{"total_tokens":12}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new(real_api_key)));

    let mut mcp_policy = McpToolPolicy::new();
    mcp_policy.allow_readonly("ws-alpha", "docs-mcp", "search_docs");

    let mut config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly {
            addr: upstream_addr,
            host_header: "api.openai.com".into(),
        },
    );
    config.mcp_policy = mcp_policy;

    let _tmp_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let handle = StrictBrokerProxy::start_uds(_tmp_dir.path().join("broker.sock"), config).unwrap();
    #[cfg(not(unix))]
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed_models = BTreeSet::new();
    allowed_models.insert("gpt-5.4".to_owned());

    // Sub-allowance: 50 units total, default reserve 20, max per-request reserve 30.
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-1".into(),
            workspace_id: "ws-alpha".into(),
            provider_id: "openai".into(),
            fence: 7,
            policy_generation: 1,
            allowed_models,
            sub_allowance: BudgetSubAllowance::new(50, 20, 30).unwrap(),
        })
        .unwrap();
    let ephemeral = token.expose_channel_token().to_owned();

    // 1. Valid request succeeds, injects real API key ONLY upstream (strips ephemeral token!).
    let ok_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        "req-ok-1",
        Some(20),
        r#"{"model":"gpt-5.4","input":"hello"}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &ok_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains("resp_1"));

    {
        let reqs = observed_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].contains(&format!("Authorization: Bearer {real_api_key}")));
        assert!(!reqs[0].contains(&ephemeral), "ephemeral token leaked upstream!");
    }

    // Verify budget committed actual 12 units and released 8 back -> remaining = 50 - 12 = 38!
    let snap = handle.budget_snapshot("att-1").unwrap();
    assert_eq!(snap.spent_units, 12);
    assert_eq!(snap.reserved_in_flight_units, 0);
    assert_eq!(snap.locked_unknown_units, 0);
    assert_eq!(snap.remaining_units, 38);

    // 2. Duplicate committed request_id is refused (no double charge!).
    let dup_resp = send_raw_http_over_endpoint(handle.endpoint(), &ok_req).await;
    assert!(dup_resp.starts_with("HTTP/1.1 409"), "dup={dup_resp}");
    assert!(dup_resp.contains("duplicate_committed_request"));

    // 3. Disallowed model is rejected before touching upstream!
    let bad_model = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        "req-bad-model",
        Some(10),
        r#"{"model":"gpt-4o-unauthorized","input":"hi"}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &bad_model).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(resp.contains("disallowed_model"));

    // 4. Disallowed paths / methods / traversal are rejected before touching upstream!
    for bad_path in ["/v1/files", "/v1/responses?foo=bar", "/v1/../v1/responses"] {
        let bad_req = build_post_request(
            bad_path,
            &ephemeral,
            7,
            "req-bad-path",
            Some(10),
            r#"{"model":"gpt-5.4"}"#,
        );
        let resp = send_raw_http_over_endpoint(handle.endpoint(), &bad_req).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "path={bad_path} resp={resp}");
        assert!(resp.contains("disallowed_route"));
    }
    let bad_method = format!(
        "GET /v1/responses HTTP/1.1\r\nHost: localhost\r\nX-Wovra-Attempt-Token: {ephemeral}\r\nConnection: close\r\n\r\n"
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &bad_method).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(resp.contains("disallowed_route"));

    // 5. Wrong fence rejected.
    let bad_fence = build_post_request(
        "/v1/responses",
        &ephemeral,
        99,
        "req-bad-fence",
        Some(10),
        r#"{"model":"gpt-5.4"}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &bad_fence).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(resp.contains("fence_mismatch"));

    // 6. 3xx redirect is BLOCKED and NEVER followed!
    let redirect_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        "req-redirect",
        Some(15),
        r#"{"model":"gpt-5.4","trigger":"redirect"}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &redirect_req).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "resp={resp}");
    assert!(resp.contains("upstream_redirect_blocked"));
    assert_eq!(
        redirect_target_hits.load(Ordering::SeqCst),
        0,
        "broker followed a 3xx redirect!"
    );
    // Redirect rejected before inference -> reservation cleanly released (still 38 remaining).
    assert_eq!(handle.budget_snapshot("att-1").unwrap().remaining_units, 38);

    // 7. Ambiguous upstream drop -> marks request CostUnknown, locks 25 units, refuses retry!
    let drop_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        "req-ambiguous-1",
        Some(25),
        r#"{"model":"gpt-5.4","trigger":"ambiguous_drop"}"#,
    );
    let _ = send_raw_http_over_endpoint(handle.endpoint(), &drop_req).await;
    let snap = handle.budget_snapshot("att-1").unwrap();
    assert_eq!(snap.locked_unknown_units, 25);
    assert_eq!(snap.remaining_units, 13); // 50 - 12 spent - 25 locked_unknown = 13
    assert!(matches!(
        snap.requests.get("req-ambiguous-1"),
        Some(RequestBudgetState::CostUnknown { reserved: 25, .. })
    ));

    // Retry of the CostUnknown request_id MUST be refused!
    let retry_resp = send_raw_http_over_endpoint(handle.endpoint(), &drop_req).await;
    assert!(retry_resp.starts_with("HTTP/1.1 409"), "retry={retry_resp}");
    assert!(retry_resp.contains("cost_unknown_retry_refused"));

    // 8. Budget overflow rejection: only 13 units left, requesting 20 MUST fail with 402!
    let over_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        "req-over-budget",
        Some(20),
        r#"{"model":"gpt-5.4"}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &over_req).await;
    assert!(resp.starts_with("HTTP/1.1 402"), "resp={resp}");
    assert!(resp.contains("budget_exceeded"));

    // 9. MCP tool policy enforcement on proxy path.
    assert!(
        handle
            .authorize_external_mcp_tool("ws-alpha", "docs-mcp", "search_docs", McpToolAccess::ReadOnly)
            .is_ok()
    );
    assert!(matches!(
        handle.authorize_external_mcp_tool("ws-beta", "docs-mcp", "search_docs", McpToolAccess::ReadOnly),
        Err(ProxyError::McpToolNotAllowlisted { .. })
    ));
    assert!(matches!(
        handle.authorize_external_mcp_tool("ws-alpha", "docs-mcp", "search_docs", McpToolAccess::Write),
        Err(ProxyError::McpWriteDenied { .. })
    ));

    handle.shutdown();
}

#[tokio::test]
async fn strict_broker_revoke_attempt_and_policy_bump_immediately_kill_active_stream() {
    let stream_started = Arc::new(Notify::new());
    let started_bg = Arc::clone(&stream_started);

    // Mock streaming upstream that sends chunk 1 and then stalls forever waiting to be killed.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let notify = Arc::clone(&started_bg);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.flush().await;
                notify.notify_one();
                // Hold stream open indefinitely unless killed.
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-stream-key-123456")));

    let config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly {
            addr: upstream_addr,
            host_header: "api.openai.com".into(),
        },
    );
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();
    let proxy_addr = handle.endpoint().loopback_addr().expect("expected loopback endpoint");

    let mut allowed = BTreeSet::new();
    allowed.insert("gpt-5.4".to_owned());

    // Case A: `revoke_attempt` immediately kills an active streaming response.
    let tok_a = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-stream-revoke".into(),
            workspace_id: "ws-1".into(),
            provider_id: "openai".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed.clone(),
            sub_allowance: BudgetSubAllowance::new(100, 10, 50).unwrap(),
        })
        .unwrap();
    let eph_a = tok_a.expose_channel_token().to_owned();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = build_post_request(
        "/v1/responses",
        &eph_a,
        1,
        "req-stream-a",
        Some(10),
        r#"{"model":"gpt-5.4","stream":true}"#,
    );
    client.write_all(req.as_bytes()).await.unwrap();

    // Wait for first streamed chunk to arrive at client.
    stream_started.notified().await;
    let mut initial = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut initial))
        .await
        .expect("timed out waiting for first chunk")
        .unwrap();
    assert!(String::from_utf8_lossy(&initial[..n]).contains("hello"));

    // Revoke attempt -> active stream MUST terminate promptly (well under 500ms)!
    assert!(handle.revoke_attempt("att-stream-revoke"));
    let mut rest = Vec::new();
    let cut_res = tokio::time::timeout(Duration::from_millis(500), client.read_to_end(&mut rest)).await;
    assert!(cut_res.is_ok(), "active stream was NOT cut off immediately on revoke_attempt!");

    // New request on revoked attempt MUST be rejected with 403!
    let after_req = build_post_request(
        "/v1/responses",
        &eph_a,
        1,
        "req-after-revoke",
        Some(10),
        r#"{"model":"gpt-5.4"}"#,
    );
    let after_resp = send_raw_http_over_endpoint(handle.endpoint(), &after_req).await;
    assert!(after_resp.starts_with("HTTP/1.1 403"), "after={after_resp}");
    assert!(after_resp.contains("attempt_inactive"));

    // Case B: `bump_policy_generation` immediately kills active stream & rejects stale attempts.
    let tok_b = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-stream-gen".into(),
            workspace_id: "ws-1".into(),
            provider_id: "openai".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed,
            sub_allowance: BudgetSubAllowance::new(100, 10, 50).unwrap(),
        })
        .unwrap();
    let eph_b = tok_b.expose_channel_token().to_owned();

    let mut client_b = TcpStream::connect(proxy_addr).await.unwrap();
    let req_b = build_post_request(
        "/v1/responses",
        &eph_b,
        1,
        "req-stream-b",
        Some(10),
        r#"{"model":"gpt-5.4","stream":true}"#,
    );
    client_b.write_all(req_b.as_bytes()).await.unwrap();
    stream_started.notified().await;
    let mut buf_b = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_secs(2), client_b.read(&mut buf_b))
        .await
        .unwrap()
        .unwrap();

    handle.bump_policy_generation(2);
    let mut rest_b = Vec::new();
    let cut_b = tokio::time::timeout(Duration::from_millis(500), client_b.read_to_end(&mut rest_b)).await;
    assert!(cut_b.is_ok(), "active stream was NOT cut off immediately on bump_policy_generation!");

    let stale_resp = send_raw_http_over_endpoint(handle.endpoint(), &req_b).await;
    assert!(stale_resp.starts_with("HTTP/1.1 403"), "stale={stale_resp}");
    assert!(stale_resp.contains("stale_policy_generation"));

    handle.shutdown();
}

// ---------------------------------------------------------------------------
// 2. ScopedEgressSubscription Policy, Gate, U2xU3, DNS Rebinding & Tunnel Tests
// ---------------------------------------------------------------------------

#[test]
fn subscription_auth_gate_enforces_three_layer_defense_and_u2_u3_isolation() {
    // Layer 1: Default OFF.
    let mut gate = SubscriptionAuthGate::new("ws-std", "task-1", WorkspaceSensitivity::Standard);
    assert!(!gate.workspace_subscription_enabled);
    assert!(matches!(
        gate.authorize(1_000),
        Err(ProxyError::SubscriptionDefaultOff { .. })
    ));

    // Layer 2: HighSensitivity HARD-BANNED even if opted in with confirmation & active lease!
    let mut high_gate =
        SubscriptionAuthGate::new("ws-secret", "task-2", WorkspaceSensitivity::HighSensitivity);
    high_gate.workspace_subscription_enabled = true;
    high_gate.confirmation = Some(TaskOperatorConfirmation::create(
        "ws-secret",
        "task-2",
        "alice",
        1_700_000_000_000,
    ));
    high_gate.presence_lease = Some(PresenceLease {
        lease_id: "lease-1".into(),
        expires_at_mono_ms: 60_000,
        screen_locked: false,
        online: true,
    });
    assert!(matches!(
        high_gate.authorize(1_000),
        Err(ProxyError::HighSensitivitySubscriptionBanned { .. })
    ));

    // Layer 3a: Unlocked screen + online presence lease NEVER substitutes for explicit per-task confirmation!
    gate.workspace_subscription_enabled = true;
    gate.presence_lease = Some(PresenceLease {
        lease_id: "lease-2".into(),
        expires_at_mono_ms: 60_000,
        screen_locked: false,
        online: true,
    });
    assert!(matches!(
        gate.authorize(1_000),
        Err(ProxyError::MissingTaskConfirmation { .. })
    ));

    // Tampered confirmation digest rejected!
    let mut bad_conf = TaskOperatorConfirmation::create("ws-std", "task-1", "alice", 1_700_000_000_000);
    bad_conf.confirmation_digest = "0".repeat(64);
    gate.confirmation = Some(bad_conf);
    assert!(matches!(
        gate.authorize(1_000),
        Err(ProxyError::InvalidTaskConfirmation(_))
    ));

    // Valid confirmation + active unlocked online lease -> AUTHORIZED!
    gate.confirmation = Some(TaskOperatorConfirmation::create(
        "ws-std",
        "task-1",
        "alice",
        1_700_000_000_000,
    ));
    assert!(gate.authorize(1_000).is_ok());

    // Layer 3b: Expired presence lease rejected!
    assert!(matches!(
        gate.authorize(60_000),
        Err(ProxyError::PresenceLeaseExpired { .. })
    ));

    // Screen lock rejected!
    gate.presence_lease.as_mut().unwrap().screen_locked = true;
    assert!(matches!(gate.authorize(1_000), Err(ProxyError::ScreenLocked)));
    gate.presence_lease.as_mut().unwrap().screen_locked = false;

    // Operator offline rejected!
    gate.presence_lease.as_mut().unwrap().online = false;
    assert!(matches!(
        gate.authorize(1_000),
        Err(ProxyError::OperatorOffline)
    ));

    // U2xU3 Hard Isolation: ScopedEgressSubscription ALWAYS denied for model-restricted BuddyPrivate!
    assert!(matches!(
        can_access_private_memory(EgressProfile::ScopedEgressSubscription, true),
        Err(ProxyError::PrivateMemoryDeniedForSubscription)
    ));
    assert!(can_access_private_memory(EgressProfile::BrokeredStrict, true).is_ok());
    assert!(can_access_private_memory(EgressProfile::ScopedEgressSubscription, false).is_ok());

    // Cross-mode session resume boundary check (ADR-002 §2.1 #2).
    let strict_key = ResumeBoundaryKey {
        workspace_id: "ws-std".into(),
        session_id: "sess-1".into(),
        engine_identity: "codex".into(),
        provider_account_id: "acct-1".into(),
        egress_profile: EgressProfile::BrokeredStrict,
        model: "gpt-5.4".into(),
        policy_generation: 1,
        memory_auth_version: 1,
    };
    let mut sub_key = strict_key.clone();
    sub_key.egress_profile = EgressProfile::ScopedEgressSubscription;
    assert!(matches!(
        strict_key.ensure_compatible(&sub_key),
        Err(ProxyError::ResumeBoundaryViolation(_))
    ));
}

#[test]
fn hostname_canonicalization_and_public_ip_validation_block_ssrf_and_dns_rebinding() {
    // Valid canonicalizations.
    assert_eq!(
        canonicalize_hostname("API.OpenAI.COM.").unwrap().as_str(),
        "api.openai.com"
    );
    assert_eq!(
        canonicalize_hostname("claude.ai").unwrap().as_str(),
        "claude.ai"
    );

    // Rejected hostnames: IP literals, punycode, whitespace, userinfo, single-label, traversal.
    for bad in [
        "",
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "[::1]",
        "xn--api-openai.com",
        "api.xn--openai.com",
        "api.openai.com ",
        " api.openai.com",
        "user@api.openai.com",
        "api.openai.com.. ",
        "api.openai.com..",
        "-bad.openai.com",
        "127.1",
        "2130706433",
        "api.openai.com/evil",
    ] {
        assert!(
            canonicalize_hostname(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    // Globally routable public IPs MUST pass.
    for public_ip in [
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47)),
        IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
    ] {
        assert!(
            is_globally_routable_ip(public_ip),
            "expected public IP {public_ip} to be allowed"
        );
    }

    // Private, loopback, link-local, CGNAT, ULA, multicast, unspecified, IPv4-mapped private IPv6 MUST fail!
    for private_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 31, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("fc00::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("fd12:3456::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("ff02::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("64:ff9b::127.0.0.1".parse::<Ipv6Addr>().unwrap()),
    ] {
        assert!(
            !is_globally_routable_ip(private_ip),
            "expected non-public IP {private_ip} to be rejected"
        );
    }

    // Mixed DNS answer (one public + one private) MUST be rejected as a whole!
    let mixed = vec![
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
    ];
    assert!(matches!(
        validate_resolved_ips("api.openai.com", &mixed),
        Err(ProxyError::PrivateOrNonPublicIp { .. })
    ));
}

#[tokio::test]
async fn subscription_connect_proxy_enforces_rules_dns_rebinding_and_instant_screen_lock_teardown() {
    // Local echo server representing the dialed upstream peer inside our mock dialer.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let resolver = Arc::new(MockDnsResolver::new(vec![public_ip]));
    let dialer = Arc::new(RecordingLoopbackDialer::new(echo_addr));
    let clock = Arc::new(ManualClock::new(1_000));

    // Start with default-OFF gate.
    let gate = SubscriptionAuthGate::new("ws-sub", "task-sub-1", WorkspaceSensitivity::Standard);
    let mut config = SubscriptionProxyConfig::new(gate).unwrap();
    config.resolver = resolver.clone();
    config.dialer = dialer.clone();
    config.clock = clock.clone();

    let handle = SubscriptionConnectProxy::start_loopback(config).await.unwrap();
    let proxy_addr = handle.endpoint().loopback_addr().expect("expected loopback");

    // 1. Default-off gate rejects CONNECT!
    let resp = send_raw_http_over_endpoint(
        handle.endpoint(),
        "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(resp.contains("subscription_default_off"));
    assert!(dialer.dialed().is_empty());

    // 2. Enable gate fully (Standard workspace + opted in + confirmation + active unlocked online lease).
    let mut active_gate =
        SubscriptionAuthGate::new("ws-sub", "task-sub-1", WorkspaceSensitivity::Standard);
    active_gate.workspace_subscription_enabled = true;
    active_gate.confirmation = Some(TaskOperatorConfirmation::create(
        "ws-sub",
        "task-sub-1",
        "operator-1",
        1_700_000_000_000,
    ));
    active_gate.presence_lease = Some(PresenceLease {
        lease_id: "lease-live-1".into(),
        expires_at_mono_ms: 60_000,
        screen_locked: false,
        online: true,
    });
    handle.update_gate(active_gate.clone());

    // 3. Non-443 port rejected!
    let resp = send_raw_http_over_endpoint(
        handle.endpoint(),
        "CONNECT api.openai.com:8443 HTTP/1.1\r\nHost: api.openai.com:8443\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(resp.contains("disallowed_port"));

    // 4. Non-allowlisted domain rejected!
    let resp = send_raw_http_over_endpoint(
        handle.endpoint(),
        "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(resp.contains("disallowed_domain"));

    // 5. DNS rebinding / private IP attacks rejected BEFORE dialer is called!
    for evil_ips in [
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        vec![IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())],
        vec![public_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
    ] {
        resolver.set_ips(evil_ips);
        let resp = send_raw_http_over_endpoint(
            handle.endpoint(),
            "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
        assert!(resp.contains("private_or_non_public_ip"));
    }
    assert!(
        dialer.dialed().is_empty(),
        "dialer MUST NOT be called when DNS returns private IPs!"
    );

    // 6. Valid CONNECT with uppercase + trailing dot canonicalizes, dials exact validated SocketAddr,
    //    relays bidirectional traffic, and IMMEDIATELY tears down on screen lock!
    resolver.set_ips(vec![public_ip]);
    let mut tunnel = TcpStream::connect(proxy_addr).await.unwrap();
    tunnel
        .write_all(b"CONNECT API.OpenAI.COM.:443 HTTP/1.1\r\nHost: API.OpenAI.COM.:443\r\n\r\n")
        .await
        .unwrap();

    let mut head = [0u8; 128];
    let n = tunnel.read(&mut head).await.unwrap();
    assert!(
        String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200 Connection Established"),
        "head={}",
        String::from_utf8_lossy(&head[..n])
    );

    // Verify exact validated SocketAddr(93.184.216.34:443) was dialed directly.
    assert_eq!(dialer.dialed(), vec![SocketAddr::new(public_ip, 443)]);

    // Verify live tunnel echoes data.
    tunnel.write_all(b"HELLO_TUNNEL").await.unwrap();
    let mut echo = [0u8; 32];
    let en = tunnel.read(&mut echo).await.unwrap();
    assert_eq!(&echo[..en], b"HELLO_TUNNEL");
    assert_eq!(handle.active_tunnel_count(), 1);

    // Trigger screen lock -> active tunnel MUST tear down immediately!
    handle.set_screen_locked(true);
    let mut after = Vec::new();
    let torn_down =
        tokio::time::timeout(Duration::from_millis(500), tunnel.read_to_end(&mut after)).await;
    assert!(
        torn_down.is_ok(),
        "active CONNECT tunnel was NOT torn down immediately on screen lock!"
    );

    // New CONNECT while screen locked MUST be refused!
    let resp = send_raw_http_over_endpoint(
        handle.endpoint(),
        "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403"));
    assert!(resp.contains("screen_locked"));

    // 7. Re-unlock, open new tunnel, and verify lease expiry tears it down immediately!
    handle.set_screen_locked(false);
    let mut tunnel2 = TcpStream::connect(proxy_addr).await.unwrap();
    tunnel2
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        .await
        .unwrap();
    let n2 = tunnel2.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n2]).starts_with("HTTP/1.1 200"));

    // Advance manual clock past lease expiry and notify gate update -> instant teardown!
    clock.advance(60_000);
    handle.update_gate(active_gate);
    let mut after2 = Vec::new();
    let torn2 =
        tokio::time::timeout(Duration::from_millis(500), tunnel2.read_to_end(&mut after2)).await;
    assert!(
        torn2.is_ok(),
        "active CONNECT tunnel was NOT torn down on presence lease expiry!"
    );

    handle.shutdown();
}

// ---------------------------------------------------------------------------
// 3. StrippedAccessToken, SanitizedToolEnv, Secret Redaction & Sandbox Builders
// ---------------------------------------------------------------------------

#[test]
fn stripped_access_token_and_sanitized_tool_env_never_leak_secrets() {
    // StrippedAccessToken strips refresh_token from Codex & Claude login JSONs.
    let codex_json = r#"{
        "OPENAI_API_KEY": "sk-long-lived-must-not-enter",
        "tokens": {
            "access_token": "eyJhbGciOiJub25lIn0.eyJleHAiOjk5OTk5OTk5OTl9.sig",
            "refresh_token": "rt-super-secret-refresh-token",
            "id_token": "id-secret-token"
        }
    }"#;
    let (codex_tok, sanitized_codex_json) =
        StrippedAccessToken::from_codex_auth_json(codex_json, 1_700_000_000_000).unwrap();
    let codex_str = sanitized_codex_json.to_string();
    assert!(!codex_str.contains("rt-super-secret-refresh-token"));
    assert!(!codex_str.contains("sk-long-lived-must-not-enter"));
    assert!(!codex_str.contains("id-secret-token"));
    assert!(!format!("{codex_tok:?}").contains("eyJhbGci"));

    let claude_json = r#"{
        "claudeAiOauth": {
            "accessToken": "claude-short-lived-access-xyz",
            "refreshToken": "claude-refresh-must-never-enter",
            "expiresAt": 9999999999999
        }
    }"#;
    let claude_tok =
        StrippedAccessToken::from_claude_credentials_json(claude_json, 1_700_000_000_000).unwrap();
    assert_eq!(
        claude_tok.env_pair(),
        ("CLAUDE_CODE_OAUTH_TOKEN", "claude-short-lived-access-xyz")
    );
    assert!(!format!("{claude_tok:?}").contains("claude-short-lived-access-xyz"));

    // Expired access token rejected!
    let expired_claude = r#"{
        "claudeAiOauth": {
            "accessToken": "claude-expired",
            "refreshToken": "r",
            "expiresAt": 100
        }
    }"#;
    assert!(matches!(
        StrippedAccessToken::from_claude_credentials_json(expired_claude, 1_000),
        Err(ProxyError::InvalidAccessToken(_))
    ));

    // SanitizedToolEnv refuses forbidden keys and strips all proxy/API secrets.
    let mut tool_env = SanitizedToolEnv::new("/tmp/attempt/home", "/tmp/attempt/tmp");
    for forbidden in [
        "WOVRA_PROXY_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "MY_CUSTOM_REFRESH_TOKEN",
    ] {
        assert!(
            tool_env.insert_safe(forbidden, "secret").is_err(),
            "expected {forbidden} to be refused"
        );
    }
    assert!(tool_env.insert_safe("RUST_LOG", "info").is_ok());

    // Debug outputs & redaction never leak secrets.
    let mut vault = CredentialVault::new();
    let secret = "sk-ant-api03-supersecretvalue123456";
    vault.insert("anthropic", ProviderAuth::AnthropicApiKey(SecretString::new(secret)));
    assert!(!format!("{vault:?}").contains(secret));
    let redacted = redact_secrets(&format!("leaked {secret} and wovra_att_1234567890abcdef"), &[secret]);
    assert!(!redacted.contains(secret));
    assert!(!redacted.contains("wovra_att_1234567890abcdef"));
}

#[test]
fn sandbox_profile_and_bwrap_builders_enforce_readonly_and_single_uds() {
    let sbpl = build_macos_readonly_uds_seatbelt_profile(&SeatbeltReadOnlyUdsConfig {
        workspace_dir: PathBuf::from("/tmp/wovra/ws"),
        scratch_tmp_dir: PathBuf::from("/tmp/wovra/scratch"),
        home_dir: PathBuf::from("/tmp/wovra/home"),
        uds_socket_path: PathBuf::from("/tmp/wovra/bridge/proxy.sock"),
        extra_read_paths: vec![],
    });
    assert!(sbpl.contains("(deny default)"));
    assert!(sbpl.contains("(deny network*)"));
    assert!(sbpl.contains("(allow network-outbound (remote unix-socket (path-literal \"/tmp/wovra/bridge/proxy.sock\")))"));
    // Workspace is read-only: present in file-read* but NOT in file-write*.
    let write_section = sbpl.split("(allow file-write*").nth(1).unwrap();
    assert!(!write_section.contains("/tmp/wovra/ws"));
    assert!(write_section.contains("/tmp/wovra/scratch"));

    let bwrap_args: Vec<String> = build_linux_bwrap_args(
        &BwrapBridgeConfig {
            workspace_dir: PathBuf::from("/work/repo"),
            read_only_workspace: true,
            scratch_tmp_dir: PathBuf::from("/run/wovra/tmp"),
            home_dir: PathBuf::from("/run/wovra/home"),
            uds_socket_path: PathBuf::from("/run/wovra/bridge.sock"),
            include_lib64: true,
        },
        "/usr/bin/codex",
        &["exec"],
    )
    .into_iter()
    .map(|s| s.to_string_lossy().into_owned())
    .collect();

    assert!(bwrap_args.contains(&"--unshare-net".to_owned()));
    assert!(bwrap_args.contains(&"--unshare-pid".to_owned()));
    assert!(bwrap_args.contains(&"--die-with-parent".to_owned()));
    assert!(bwrap_args.windows(3).any(|w| w == ["--ro-bind", "/work/repo", "/work/repo"]));
    assert!(bwrap_args.windows(3).any(|w| w == ["--bind", "/run/wovra/bridge.sock", "/run/wovra/bridge.sock"]));
}

// ---------------------------------------------------------------------------
// 4. Live Bridge Probe & macOS Live `sandbox-exec` Probe
// ---------------------------------------------------------------------------

#[tokio::test]
async fn live_strict_broker_bridge_probe_passes() {
    let report = run_strict_broker_bridge_probe().await.unwrap();
    assert!(report.bridge_connected, "{report:?}");
    assert!(report.upstream_received_real_key, "{report:?}");
    assert!(report.sanitized_env_stripped_secrets, "{report:?}");
    assert!(report.debug_and_logs_redacted, "{report:?}");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn live_macos_sandbox_exec_uds_probe_allows_single_uds_and_blocks_tcp_and_workspace_write() {
    let report = wovra_proxy::run_macos_seatbelt_uds_probe().await.unwrap();
    assert!(report.uds_bridge_succeeded, "UDS bridge failed: {report:?}");
    assert!(
        report.unallowlisted_uds_blocked,
        "unallowlisted sibling UDS was NOT blocked: {report:?}"
    );
    assert!(report.workspace_read_succeeded, "workspace read failed: {report:?}");
    assert!(report.workspace_write_blocked, "workspace write was NOT blocked: {report:?}");
    assert!(report.scratch_write_succeeded, "scratch write failed: {report:?}");
    assert!(report.direct_tcp_blocked, "direct TCP was NOT blocked: {report:?}");
    assert!(report.env_sanitized, "env was NOT sanitized: {report:?}");
}
