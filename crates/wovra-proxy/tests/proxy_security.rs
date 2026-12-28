//! Comprehensive security & integration test suite for `wovra-proxy` (ADR-002 §2.3, §1.4, §1.7 #1).

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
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
    AttemptRegistration, BrokerEndpoint, BudgetSubAllowance, BwrapBridgeConfig, CredentialVault, DnsResolver,
    EgressProfile, McpToolAccess, McpToolPolicy, ModelPricing, MonotonicClock, PreDialHook, PresenceLease,
    PricingSchedule, ProviderAuth, ProxyError, ReconciliationDecision, RequestBudgetState, ResumeBoundaryKey,
    SanitizedToolEnv, SeatbeltReadOnlyUdsConfig, SecretString, StrictBrokerConfig, StrictBrokerProxy,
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

fn build_post_request(path: &str, token: &str, fence: u64, req_id: Option<&str>, body: &str) -> String {
    let req_id_hdr = req_id.map(|id| format!("X-Wovra-Request-Id: {id}\r\n")).unwrap_or_default();
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         X-Wovra-Attempt-Token: {token}\r\n\
         X-Wovra-Fence: {fence}\r\n\
         {req_id_hdr}\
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
        Self { ips: Arc::new(Mutex::new(ips)), calls: Arc::new(AtomicUsize::new(0)) }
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
        Self { local_target, dialed_addrs: Arc::new(Mutex::new(Vec::new())) }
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
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nNO").await;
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

                if req_text.contains("trigger:redirect") {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {redirect_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else if req_text.contains("trigger:ambiguous_drop") {
                    // Send partial Content-Length body then abruptly drop socket -> CostUnknown!
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\npartial").await;
                    drop(sock);
                } else {
                    // input_tokens=4 (cost 4) + output_tokens=5 (cost 20) + fixed 10 = 34 units
                    let body = r#"{"id":"resp_1","usage":{"input_tokens":4,"output_tokens":5}}"#;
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
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    config.mcp_policy = mcp_policy;

    let _tmp_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let handle = StrictBrokerProxy::start_uds(_tmp_dir.path().join("broker.sock"), config).unwrap();
    #[cfg(not(unix))]
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed_models = BTreeSet::new();
    allowed_models.insert("gpt-5.4".to_owned());

    // Sub-allowance bound to frozen `pricing-v1`: 300 units total, max 150 per request.
    // Under default pricing-v1: fixed=10, input_rate=1/tok, output_rate=4/tok.
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-1".into(),
            workspace_id: "ws-alpha".into(),
            provider_id: "openai".into(),
            fence: 7,
            policy_generation: 1,
            allowed_models,
            sub_allowance: BudgetSubAllowance::new(300, 150, "pricing-v1").unwrap(),
        })
        .unwrap();
    let ephemeral = token.expose_channel_token().to_owned();

    // 1. Valid request succeeds, injects real API key ONLY upstream (strips ephemeral token!).
    //    input="hello" (5 bytes + 8 framing = 13 input bound) + max_output_tokens=20 (*4 = 80) + fixed 10 = 103 reserved.
    let ok_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        Some("req-ok-1"),
        r#"{"model":"gpt-5.4","input":"hello","max_output_tokens":20}"#,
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

    // Verify budget committed actual 34 units (10 + 4*1 + 5*4) and released 69 back -> remaining = 300 - 34 = 266!
    let snap = handle.budget_snapshot("att-1").unwrap();
    assert_eq!(snap.spent_units, 34);
    assert_eq!(snap.reserved_in_flight_units, 0);
    assert_eq!(snap.locked_unknown_units, 0);
    assert_eq!(snap.remaining_units, 266);

    // 2. Duplicate committed request_id is refused (no double charge!).
    let dup_resp = send_raw_http_over_endpoint(handle.endpoint(), &ok_req).await;
    assert!(dup_resp.starts_with("HTTP/1.1 409"), "dup={dup_resp}");
    assert!(dup_resp.contains("duplicate_committed_request"));

    // 3. Disallowed model is rejected before touching upstream!
    let bad_model = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        Some("req-bad-model"),
        r#"{"model":"gpt-4o-unauthorized","input":"hi","max_output_tokens":10}"#,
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
            Some("req-bad-path"),
            r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":10}"#,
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
        Some("req-bad-fence"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &bad_fence).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(resp.contains("fence_mismatch"));

    // 6. 3xx redirect is BLOCKED, NEVER followed, AND locks reservation in CostUnknown (NOT Released!)
    //    because request bytes were already transmitted upstream without a zero-bill proof!
    //    input="trigger:redirect" (16 + 8 = 24) + max_output_tokens=15 (*4 = 60) + fixed 10 = 94 units locked.
    let redirect_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        Some("req-redirect"),
        r#"{"model":"gpt-5.4","input":"trigger:redirect","max_output_tokens":15}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &redirect_req).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "resp={resp}");
    assert!(resp.contains("upstream_redirect_blocked"));
    assert_eq!(redirect_target_hits.load(Ordering::SeqCst), 0, "broker followed a 3xx redirect!");
    let snap_after_redir = handle.budget_snapshot("att-1").unwrap();
    assert_eq!(snap_after_redir.locked_unknown_units, 94);
    assert_eq!(snap_after_redir.remaining_units, 172); // 300 - 34 - 94 = 172
    assert!(matches!(
        snap_after_redir.requests.get("req-redirect"),
        Some(RequestBudgetState::CostUnknown { reserved: 94, .. })
    ));
    // Retrying the same request_id after blocked 3xx redirect MUST be refused!
    let retry_redir = send_raw_http_over_endpoint(handle.endpoint(), &redirect_req).await;
    assert!(retry_redir.starts_with("HTTP/1.1 409"), "retry_redir={retry_redir}");
    assert!(retry_redir.contains("cost_unknown_retry_refused"));

    // 7. Ambiguous upstream drop -> marks request CostUnknown, locks computed reservation, refuses retry!
    //    input="trigger:ambiguous_drop" (22 + 8 = 30) + max_output_tokens=20 (*4 = 80) + fixed 10 = 120 units locked!
    let drop_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        Some("req-ambiguous-1"),
        r#"{"model":"gpt-5.4","input":"trigger:ambiguous_drop","max_output_tokens":20}"#,
    );
    let _ = send_raw_http_over_endpoint(handle.endpoint(), &drop_req).await;
    let snap = handle.budget_snapshot("att-1").unwrap();
    assert_eq!(snap.locked_unknown_units, 214); // 94 + 120
    assert_eq!(snap.remaining_units, 52); // 300 - 34 spent - 214 locked_unknown = 52
    assert!(matches!(
        snap.requests.get("req-ambiguous-1"),
        Some(RequestBudgetState::CostUnknown { reserved: 120, .. })
    ));

    // Retry of the CostUnknown request_id MUST be refused!
    let retry_resp = send_raw_http_over_endpoint(handle.endpoint(), &drop_req).await;
    assert!(retry_resp.starts_with("HTTP/1.1 409"), "retry={retry_resp}");
    assert!(retry_resp.contains("cost_unknown_retry_refused"));

    // 8. Pricing-derived budget overflow rejection: only 52 units left; requesting max_output_tokens=20
    //    requires 10 + (2+8)*1 + 20*4 = 100 units -> MUST fail with 402 BEFORE dialing upstream!
    let hits_before = observed_requests.lock().unwrap().len();
    let over_req = build_post_request(
        "/v1/responses",
        &ephemeral,
        7,
        Some("req-over-budget"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":20}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &over_req).await;
    assert!(resp.starts_with("HTTP/1.1 402"), "resp={resp}");
    assert!(resp.contains("budget_exceeded"));
    assert_eq!(observed_requests.lock().unwrap().len(), hits_before, "unaffordable request dialed upstream!");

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
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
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
            sub_allowance: BudgetSubAllowance::new(100_000, 50_000, "pricing-v1").unwrap(),
        })
        .unwrap();
    let eph_a = tok_a.expose_channel_token().to_owned();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let req = build_post_request(
        "/v1/responses",
        &eph_a,
        1,
        Some("req-stream-a"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":16,"stream":true}"#,
    );
    client.write_all(req.as_bytes()).await.unwrap();

    // Wait for first streamed chunk to arrive at client (headers and first chunk may arrive in
    // separate TCP segments).
    stream_started.notified().await;
    let mut seen = String::new();
    let mut initial = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(2), async {
        while !seen.contains("hello") {
            let n = client.read(&mut initial).await.unwrap();
            assert!(n > 0, "stream closed before first chunk arrived: {seen}");
            seen.push_str(&String::from_utf8_lossy(&initial[..n]));
        }
    })
    .await
    .expect("timed out waiting for first chunk");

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
        Some("req-after-revoke"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":16}"#,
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
            sub_allowance: BudgetSubAllowance::new(100_000, 50_000, "pricing-v1").unwrap(),
        })
        .unwrap();
    let eph_b = tok_b.expose_channel_token().to_owned();

    let mut client_b = TcpStream::connect(proxy_addr).await.unwrap();
    let req_b = build_post_request(
        "/v1/responses",
        &eph_b,
        1,
        Some("req-stream-b"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":16,"stream":true}"#,
    );
    client_b.write_all(req_b.as_bytes()).await.unwrap();
    stream_started.notified().await;
    let mut buf_b = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_secs(2), client_b.read(&mut buf_b)).await.unwrap().unwrap();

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
    assert!(matches!(gate.authorize(1_000), Err(ProxyError::SubscriptionDefaultOff { .. })));

    // Layer 2: HighSensitivity HARD-BANNED even if opted in with confirmation & active lease!
    let mut high_gate =
        SubscriptionAuthGate::new("ws-secret", "task-2", WorkspaceSensitivity::HighSensitivity);
    high_gate.workspace_subscription_enabled = true;
    high_gate.confirmation =
        Some(TaskOperatorConfirmation::create("ws-secret", "task-2", "alice", 1_700_000_000_000));
    high_gate.presence_lease = Some(PresenceLease {
        lease_id: "lease-1".into(),
        expires_at_mono_ms: 60_000,
        screen_locked: false,
        online: true,
    });
    assert!(matches!(high_gate.authorize(1_000), Err(ProxyError::HighSensitivitySubscriptionBanned { .. })));

    // Layer 3a: Unlocked screen + online presence lease NEVER substitutes for explicit per-task confirmation!
    gate.workspace_subscription_enabled = true;
    gate.presence_lease = Some(PresenceLease {
        lease_id: "lease-2".into(),
        expires_at_mono_ms: 60_000,
        screen_locked: false,
        online: true,
    });
    assert!(matches!(gate.authorize(1_000), Err(ProxyError::MissingTaskConfirmation { .. })));

    // Tampered confirmation digest rejected!
    let mut bad_conf = TaskOperatorConfirmation::create("ws-std", "task-1", "alice", 1_700_000_000_000);
    bad_conf.confirmation_digest = "0".repeat(64);
    gate.confirmation = Some(bad_conf);
    assert!(matches!(gate.authorize(1_000), Err(ProxyError::InvalidTaskConfirmation(_))));

    // Valid confirmation + active unlocked online lease -> AUTHORIZED!
    gate.confirmation =
        Some(TaskOperatorConfirmation::create("ws-std", "task-1", "alice", 1_700_000_000_000));
    assert!(gate.authorize(1_000).is_ok());

    // Layer 3b: Expired presence lease rejected!
    assert!(matches!(gate.authorize(60_000), Err(ProxyError::PresenceLeaseExpired { .. })));

    // Screen lock rejected!
    gate.presence_lease.as_mut().unwrap().screen_locked = true;
    assert!(matches!(gate.authorize(1_000), Err(ProxyError::ScreenLocked)));
    gate.presence_lease.as_mut().unwrap().screen_locked = false;

    // Operator offline rejected!
    gate.presence_lease.as_mut().unwrap().online = false;
    assert!(matches!(gate.authorize(1_000), Err(ProxyError::OperatorOffline)));

    // U2xU3 Hard Isolation: ScopedEgressSubscription is ALWAYS denied for ALL BuddyPrivate memory
    // accesses (both model-restricted and unrestricted), whereas BrokeredStrict is permitted.
    assert!(matches!(
        can_access_private_memory(EgressProfile::ScopedEgressSubscription, true),
        Err(ProxyError::PrivateMemoryDeniedForSubscription)
    ));
    assert!(matches!(
        can_access_private_memory(EgressProfile::ScopedEgressSubscription, false),
        Err(ProxyError::PrivateMemoryDeniedForSubscription)
    ));
    assert!(can_access_private_memory(EgressProfile::BrokeredStrict, true).is_ok());
    assert!(can_access_private_memory(EgressProfile::BrokeredStrict, false).is_ok());

    // Complete 12-field session resume boundary check (ADR-002 §2.1 #2).
    let strict_key = ResumeBoundaryKey {
        account_id: "acct-1".into(),
        workspace_id: "ws-std".into(),
        buddy_id: "buddy-1".into(),
        session_id: "sess-1".into(),
        device_id: "dev-1".into(),
        engine_identity: "codex".into(),
        provider_account_id: "prov-acct-1".into(),
        egress_profile: EgressProfile::BrokeredStrict,
        model: "gpt-5.4".into(),
        policy_generation: 1,
        memory_auth_version: 1,
        baseline_digest: "sha256:0123456789abcdef".into(),
    };
    let mut sub_key = strict_key.clone();
    sub_key.egress_profile = EgressProfile::ScopedEgressSubscription;
    assert!(!strict_key.can_resume(&sub_key));
    assert!(matches!(strict_key.ensure_compatible(&sub_key), Err(ProxyError::ResumeBoundaryViolation(_))));
}

#[test]
fn hostname_canonicalization_and_public_ip_validation_block_ssrf_and_dns_rebinding() {
    // Valid canonicalizations.
    assert_eq!(canonicalize_hostname("API.OpenAI.COM.").unwrap().as_str(), "api.openai.com");
    assert_eq!(canonicalize_hostname("claude.ai").unwrap().as_str(), "claude.ai");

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
        assert!(canonicalize_hostname(bad).is_err(), "expected '{bad}' to be rejected");
    }

    // Globally routable public IPs MUST pass.
    for public_ip in [
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47)),
        IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
    ] {
        assert!(is_globally_routable_ip(public_ip), "expected public IP {public_ip} to be allowed");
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
        assert!(!is_globally_routable_ip(private_ip), "expected non-public IP {private_ip} to be rejected");
    }

    // Mixed DNS answer (one public + one private) MUST be rejected as a whole!
    let mixed = vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))];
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
    let mut active_gate = SubscriptionAuthGate::new("ws-sub", "task-sub-1", WorkspaceSensitivity::Standard);
    active_gate.workspace_subscription_enabled = true;
    active_gate.confirmation =
        Some(TaskOperatorConfirmation::create("ws-sub", "task-sub-1", "operator-1", 1_700_000_000_000));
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
    assert!(dialer.dialed().is_empty(), "dialer MUST NOT be called when DNS returns private IPs!");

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
    let torn_down = tokio::time::timeout(Duration::from_millis(500), tunnel.read_to_end(&mut after)).await;
    assert!(torn_down.is_ok(), "active CONNECT tunnel was NOT torn down immediately on screen lock!");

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
    let torn2 = tokio::time::timeout(Duration::from_millis(500), tunnel2.read_to_end(&mut after2)).await;
    assert!(torn2.is_ok(), "active CONNECT tunnel was NOT torn down on presence lease expiry!");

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
    assert_eq!(claude_tok.env_pair(), ("CLAUDE_CODE_OAUTH_TOKEN", "claude-short-lived-access-xyz"));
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
        assert!(tool_env.insert_safe(forbidden, "secret").is_err(), "expected {forbidden} to be refused");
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
    assert!(sbpl.contains(
        "(allow network-outbound (remote unix-socket (path-literal \"/tmp/wovra/bridge/proxy.sock\")))"
    ));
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
    assert!(
        bwrap_args.windows(3).any(|w| w == ["--bind", "/run/wovra/bridge.sock", "/run/wovra/bridge.sock"])
    );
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
    assert!(report.unallowlisted_uds_blocked, "unallowlisted sibling UDS was NOT blocked: {report:?}");
    assert!(report.workspace_read_succeeded, "workspace read failed: {report:?}");
    assert!(report.workspace_write_blocked, "workspace write was NOT blocked: {report:?}");
    assert!(report.scratch_write_succeeded, "scratch write failed: {report:?}");
    assert!(report.direct_tcp_blocked, "direct TCP was NOT blocked: {report:?}");
    assert!(report.env_sanitized, "env was NOT sanitized: {report:?}");
}

// ---------------------------------------------------------------------------
// 5. Astra Compliance Regression Tests (P0 Budget Conservation, P1 Missing Usage
//    & Request-ID Stability, P1 Typed Per-Route Schemas)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn strict_broker_pricing_budget_overflow_reconciliation_and_freeze() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&upstream_hits);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let hits = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                // Deliberately report usage far exceeding the pre-reserved upper bound!
                let body = r#"{"id":"resp_overflow","usage":{"input_tokens":500,"output_tokens":500}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-pricing-test-secret")));

    let config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert("gpt-5.4".to_owned());

    // Total sub-allowance = 150 units, max per-request = 150 units (pricing-v1: fixed=10, in=1, out=4).
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-overflow".into(),
            workspace_id: "ws-1".into(),
            provider_id: "openai".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed,
            sub_allowance: BudgetSubAllowance::new(150, 150, "pricing-v1").unwrap(),
        })
        .unwrap();
    let eph = token.expose_channel_token().to_owned();

    // (a) Untrusted client hint header MUST NOT lower pricing-derived reservation:
    //     max_output_tokens=100 => 10 + (2+8)*1 + 100*4 = 420 units > 150 total => rejected BEFORE dialing!
    let spoof_body = r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":100}"#;
    let unaffordable_with_spoof_hdr = format!(
        "POST /v1/responses HTTP/1.1\r\n\
         Host: localhost\r\n\
         X-Wovra-Attempt-Token: {eph}\r\n\
         X-Wovra-Request-Id: req-spoof-1\r\n\
         X-Wovra-Reserve-Units: 1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {spoof_body}",
        spoof_body.len()
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &unaffordable_with_spoof_hdr).await;
    assert!(resp.starts_with("HTTP/1.1 402"), "resp={resp}");
    assert!(resp.contains("budget_exceeded"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0, "unaffordable request dialed upstream!");

    // (b) Affordable request (max_output_tokens=10 => 10 + (2+8)*1 + 10*4 = 60 units reserved)
    //     receives upstream reported usage = 10 + 500*1 + 500*4 = 2510 > 60!
    //     MUST record BudgetOverflowPendingReconciliation, return 409, freeze attempt, and keep
    //     strict conservation: spent(0) + reserved(0) + locked(60) <= total(150)!
    let req_ok = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-trigger-overflow"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &req_ok).await;
    assert!(resp.starts_with("HTTP/1.1 409"), "expected 409 overflow, got: {resp}");
    assert!(resp.contains("budget_overflow_pending_reconciliation"));

    let snap = handle.budget_snapshot("att-overflow").unwrap();
    assert_eq!(snap.spent_units, 0, "spent must NOT be inflated on overflow");
    assert_eq!(snap.reserved_in_flight_units, 0);
    assert_eq!(snap.locked_unknown_units, 60);
    assert_eq!(snap.remaining_units, 90);
    assert!(
        snap.spent_units + snap.reserved_in_flight_units + snap.locked_unknown_units <= snap.total_units,
        "conservation invariant violated!"
    );
    assert!(snap.frozen_reason.is_some(), "attempt MUST be frozen after budget overflow");
    assert!(matches!(
        snap.requests.get("req-trigger-overflow"),
        Some(RequestBudgetState::BudgetOverflowPendingReconciliation {
            reserved: 60,
            reported_actual: Some(2510),
            ..
        })
    ));

    // Any subsequent request on the frozen attempt MUST be rejected BEFORE dialing upstream!
    let hits_before = upstream_hits.load(Ordering::SeqCst);
    let next_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-after-freeze"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":5}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &next_req).await;
    assert!(resp.starts_with("HTTP/1.1 409"), "resp={resp}");
    assert!(resp.contains("budget_overflow_frozen"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before);

    handle.shutdown();
}

#[tokio::test]
async fn strict_broker_requires_stable_request_id_and_locks_missing_usage_in_cost_unknown() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let resp = if req_text.contains("mode:2xx-no-usage") {
                    let body = r#"{"id":"resp_no_usage","output":"ok"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if req_text.contains("mode:4xx-no-proof") {
                    let body = r#"{"error":"upstream_400_unverified"}"#;
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = r#"{"error":"pre_billing_auth_rejected"}"#;
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nX-Wovra-Zero-Bill-Proof: pre_billing_rejected\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-reqid-test-secret")));
    let config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert("gpt-5.4".to_owned());
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-usage".into(),
            workspace_id: "ws-1".into(),
            provider_id: "openai".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed,
            sub_allowance: BudgetSubAllowance::new(1_000, 500, "pricing-v1").unwrap(),
        })
        .unwrap();
    let eph = token.expose_channel_token().to_owned();

    // 1. Missing X-Wovra-Request-Id MUST be rejected with 400 (no silent random ID generation!).
    let no_id_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        None,
        r#"{"model":"gpt-5.4","input":"hello","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &no_id_req).await;
    assert!(resp.starts_with("HTTP/1.1 400"), "resp={resp}");
    assert!(resp.contains("missing_request_id"));

    // 2. 2xx response WITHOUT verifiable usage MUST enter CostUnknown (NEVER fabricate Committed(reserved))!
    let req_2xx = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-2xx-missing-usage"),
        r#"{"model":"gpt-5.4","input":"mode:2xx-no-usage","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &req_2xx).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    let snap = handle.budget_snapshot("att-usage").unwrap();
    assert_eq!(snap.spent_units, 0);
    assert!(snap.locked_unknown_units > 0);
    assert!(matches!(
        snap.requests.get("req-2xx-missing-usage"),
        Some(RequestBudgetState::CostUnknown { .. })
    ));

    // Retrying that same request_id MUST be refused!
    let retry = send_raw_http_over_endpoint(handle.endpoint(), &req_2xx).await;
    assert!(retry.starts_with("HTTP/1.1 409"), "retry={retry}");
    assert!(retry.contains("cost_unknown_retry_refused"));

    // 3. 4xx response WITHOUT explicit zero-bill proof MUST ALSO enter CostUnknown (NEVER assume 0)!
    let locked_before = snap.locked_unknown_units;
    let req_4xx_unverified = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-4xx-unverified"),
        r#"{"model":"gpt-5.4","input":"mode:4xx-no-proof","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &req_4xx_unverified).await;
    assert!(resp.starts_with("HTTP/1.1 400"), "resp={resp}");
    let snap2 = handle.budget_snapshot("att-usage").unwrap();
    assert!(snap2.locked_unknown_units > locked_before);
    assert!(matches!(snap2.requests.get("req-4xx-unverified"), Some(RequestBudgetState::CostUnknown { .. })));

    // 4. Verified pre-billing 401 WITH explicit X-Wovra-Zero-Bill-Proof commits 0 cleanly!
    let req_4xx_proof = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-401-zero-bill"),
        r#"{"model":"gpt-5.4","input":"mode:401-proof","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &req_4xx_proof).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "resp={resp}");
    let snap3 = handle.budget_snapshot("att-usage").unwrap();
    assert_eq!(snap3.locked_unknown_units, snap2.locked_unknown_units);
    assert!(matches!(
        snap3.requests.get("req-401-zero-bill"),
        Some(RequestBudgetState::Committed { actual_cost: 0 })
    ));

    // 5. Explicit reconciliation settles CostUnknown cleanly and returns unused remainder!
    handle.reconcile_cost_unknown("att-usage", "req-2xx-missing-usage", 25).unwrap();
    let snap4 = handle.budget_snapshot("att-usage").unwrap();
    assert_eq!(snap4.spent_units, 25);
    assert!(matches!(
        snap4.requests.get("req-2xx-missing-usage"),
        Some(RequestBudgetState::Committed { actual_cost: 25 })
    ));

    handle.shutdown();
}

#[tokio::test]
async fn strict_broker_typed_route_schemas_accept_valid_and_reject_invalid_on_all_three_routes() {
    let observed_bodies: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_bg = Arc::clone(&observed_bodies);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let obs = Arc::clone(&obs_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path =
                    raw.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("").to_owned();
                let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
                obs.lock().unwrap().push((path, body));

                let reply = r#"{"id":"ok","usage":{"input_tokens":5,"output_tokens":5}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut vault = CredentialVault::new();
    vault.insert("multi", ProviderAuth::Bearer(SecretString::new("sk-schema-test-key")));
    let config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert("gpt-5.4".to_owned());
    allowed.insert("claude-sonnet-4-5".to_owned());
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-schema".into(),
            workspace_id: "ws-1".into(),
            provider_id: "multi".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed,
            sub_allowance: BudgetSubAllowance::new(100_000, 50_000, "pricing-v1").unwrap(),
        })
        .unwrap();
    let eph = token.expose_channel_token().to_owned();

    // 1. Valid requests across ALL 3 routes MUST succeed and forward re-serialized canonical JSON
    //    (including materialized max_output_tokens / max_completion_tokens when omitted!).
    let valid_cases = [
        (
            "/v1/responses",
            "req-valid-responses",
            r#"{"model":"gpt-5.4","input":"hello responses"}"#,
            "max_output_tokens",
        ),
        (
            "/v1/chat/completions",
            "req-valid-chat",
            r#"{"model":"gpt-5.4","messages":[{"role":"user","content":"hello chat"}]}"#,
            "max_completion_tokens",
        ),
        (
            "/v1/messages",
            "req-valid-messages",
            r#"{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"hello claude"}]}"#,
            "max_tokens",
        ),
    ];

    for (path, req_id, body, expected_cap_field) in valid_cases {
        let raw_req = build_post_request(path, &eph, 1, Some(req_id), body);
        let resp = send_raw_http_over_endpoint(handle.endpoint(), &raw_req).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "path={path} resp={resp}");
        let obs = observed_bodies.lock().unwrap();
        let (seen_path, seen_body) = obs.last().unwrap();
        assert_eq!(seen_path, path);
        assert!(
            seen_body.contains(expected_cap_field),
            "re-serialized upstream body for {path} missing {expected_cap_field}: {seen_body}"
        );
    }

    // 2. Invalid/unknown fields, missing required fields, bad roles, or out-of-range caps MUST be
    //    rejected with 400 BEFORE dialing upstream on ALL 3 routes!
    let hits_before = observed_bodies.lock().unwrap().len();
    let invalid_cases = [
        // /v1/responses: unknown field
        ("/v1/responses", r#"{"model":"gpt-5.4","input":"hi","smuggled_tool":"shell"}"#),
        // /v1/responses: missing required `input`
        ("/v1/responses", r#"{"model":"gpt-5.4","max_output_tokens":16}"#),
        // /v1/responses: out-of-range max_output_tokens
        ("/v1/responses", r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":999999}"#),
        // /v1/chat/completions: unknown field
        (
            "/v1/chat/completions",
            r#"{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function"}]}"#,
        ),
        // /v1/chat/completions: empty messages
        ("/v1/chat/completions", r#"{"model":"gpt-5.4","messages":[]}"#),
        // /v1/chat/completions: both max_tokens and max_completion_tokens
        (
            "/v1/chat/completions",
            r#"{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}],"max_tokens":10,"max_completion_tokens":20}"#,
        ),
        // /v1/messages: missing required `max_tokens`
        ("/v1/messages", r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"hi"}]}"#),
        // /v1/messages: unknown field
        (
            "/v1/messages",
            r#"{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"extra":true}"#,
        ),
        // /v1/messages: invalid Anthropic role
        (
            "/v1/messages",
            r#"{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"system","content":"hi"}]}"#,
        ),
    ];

    for (idx, (path, body)) in invalid_cases.into_iter().enumerate() {
        let req_id = format!("req-invalid-{idx}");
        let raw_req = build_post_request(path, &eph, 1, Some(&req_id), body);
        let resp = send_raw_http_over_endpoint(handle.endpoint(), &raw_req).await;
        assert!(resp.starts_with("HTTP/1.1 400"), "case {idx} ({path}) expected 400, got: {resp}");
        assert!(resp.contains("invalid_request_schema"), "case {idx} ({path}) resp={resp}");
    }
    assert_eq!(
        observed_bodies.lock().unwrap().len(),
        hits_before,
        "invalid schema requests must NEVER dial upstream!"
    );

    handle.shutdown();
}

#[tokio::test]
async fn strict_broker_refuses_duplicate_attempt_registration_and_preserves_ledger() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body = if req_text.contains("trigger:overflow") {
                    r#"{"id":"over","usage":{"input_tokens":500,"output_tokens":500}}"#
                } else {
                    r#"{"id":"ok","usage":{"input_tokens":4,"output_tokens":5}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-dup-reg-test")));
    let config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert("gpt-5.4".to_owned());

    let reg = AttemptRegistration {
        attempt_id: "att-no-reset".into(),
        workspace_id: "ws-1".into(),
        provider_id: "openai".into(),
        fence: 1,
        policy_generation: 1,
        allowed_models: allowed,
        sub_allowance: BudgetSubAllowance::new(300, 200, "pricing-v1").unwrap(),
    };
    let tok = handle.register_attempt(reg.clone()).unwrap();
    let eph = tok.expose_channel_token().to_owned();

    // 1. Incur spent units (34) + trigger overflow freeze (locked_unknown > 0, frozen_reason = Some).
    let ok_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-spent-1"),
        r#"{"model":"gpt-5.4","input":"hello","max_output_tokens":20}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &ok_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

    let over_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-freeze-1"),
        r#"{"model":"gpt-5.4","input":"trigger:overflow","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &over_req).await;
    assert!(resp.starts_with("HTTP/1.1 409"), "resp={resp}");

    let snap_before = handle.budget_snapshot("att-no-reset").unwrap();
    assert_eq!(snap_before.spent_units, 34);
    assert!(snap_before.locked_unknown_units > 0);
    assert!(snap_before.frozen_reason.is_some());

    // 2. Duplicate register_attempt for the same attempt_id MUST fail atomically and preserve ledger!
    let dup = handle.register_attempt(reg);
    assert!(
        matches!(dup, Err(ProxyError::AttemptAlreadyRegistered { ref attempt_id }) if attempt_id == "att-no-reset")
    );

    let snap_after = handle.budget_snapshot("att-no-reset").unwrap();
    assert_eq!(snap_after, snap_before, "duplicate register_attempt mutated existing ledger!");

    handle.shutdown();
}

#[tokio::test]
async fn strict_broker_actual_cost_arithmetic_overflow_freezes_and_supports_home_reconciliation() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&upstream_hits);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let hits = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let body = if req_text.contains("trigger:u64-overflow") {
                    // 1u64 << 62 multiplied by output rate 4 overflows u64!
                    format!(
                        r#"{{"id":"arith_over","usage":{{"input_tokens":1,"output_tokens":{}}}}}"#,
                        1u64 << 62
                    )
                } else {
                    r#"{"id":"post_reconcile_ok","usage":{"input_tokens":2,"output_tokens":3}}"#.to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-arith-over-test")));
    let config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert("gpt-5.4".to_owned());
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-arith".into(),
            workspace_id: "ws-1".into(),
            provider_id: "openai".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed,
            sub_allowance: BudgetSubAllowance::new(300, 150, "pricing-v1").unwrap(),
        })
        .unwrap();
    let eph = token.expose_channel_token().to_owned();

    // 1. Trigger u64 arithmetic overflow (output_tokens = 1u64 << 62 at rate 4).
    //    input="trigger:u64-overflow" (20 + 8 = 28) + max_output_tokens=10 (*4 = 40) + fixed 10 = 78 reserved.
    let overflow_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-u64-overflow"),
        r#"{"model":"gpt-5.4","input":"trigger:u64-overflow","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &overflow_req).await;
    assert!(resp.starts_with("HTTP/1.1 409"), "expected 409 on arithmetic overflow, got: {resp}");
    assert!(resp.contains("budget_overflow_pending_reconciliation"));

    let snap = handle.budget_snapshot("att-arith").unwrap();
    assert!(snap.frozen_reason.is_some(), "arithmetic overflow MUST freeze the attempt!");
    assert_eq!(snap.spent_units, 0);
    assert_eq!(snap.reserved_in_flight_units, 0);
    assert_eq!(snap.locked_unknown_units, 78);
    assert_eq!(snap.remaining_units, 222);
    assert!(matches!(
        snap.requests.get("req-u64-overflow"),
        Some(RequestBudgetState::BudgetOverflowPendingReconciliation {
            reserved: 78,
            reported_actual: None,
            usage_evidence: Some(ev),
            ..
        }) if ev.contains("4611686018427387904")
    ));

    // 2. Subsequent request while frozen MUST be rejected BEFORE dialing upstream!
    let hits_before = upstream_hits.load(Ordering::SeqCst);
    let blocked_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-while-frozen"),
        r#"{"model":"gpt-5.4","input":"hi","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &blocked_req).await;
    assert!(resp.starts_with("HTTP/1.1 409"), "resp={resp}");
    assert!(resp.contains("budget_overflow_frozen"));
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before);

    // 3. Home explicitly reconciles the BudgetOverflowPendingReconciliation entry with escalation!
    handle
        .reconcile_pending_request(
            "att-arith",
            "req-u64-overflow",
            ReconciliationDecision::SettleOverflowEscalated {
                verified_total_cost: 120,
                home_escalation_ref: "home-parent-ledger-esc-42".into(),
            },
        )
        .unwrap();

    let snap2 = handle.budget_snapshot("att-arith").unwrap();
    assert!(snap2.frozen_reason.is_none(), "attempt should unfreeze after overflow reconciliation");
    assert_eq!(snap2.spent_units, 78, "local sub-allowance capped at reserved 78 to preserve conservation");
    assert_eq!(snap2.locked_unknown_units, 0);
    assert_eq!(snap2.remaining_units, 222);
    assert!(matches!(
        snap2.requests.get("req-u64-overflow"),
        Some(RequestBudgetState::ReconciledOverflow {
            charged_from_sub_allowance: 78,
            verified_total_cost: 120,
            home_escalation_ref,
        }) if home_escalation_ref == "home-parent-ledger-esc-42"
    ));

    // 4. Fresh request after Home reconciliation succeeds cleanly!
    let fresh_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-post-reconcile"),
        r#"{"model":"gpt-5.4","input":"ok","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &fresh_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    assert!(resp.contains("post_reconcile_ok"));

    handle.shutdown();
}

#[tokio::test]
async fn strict_broker_total_tokens_only_requires_equal_rates_otherwise_cost_unknown() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                // Upstream returns ONLY total_tokens without input/output split.
                let body = r#"{"id":"total_only","usage":{"total_tokens":5}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut models = BTreeMap::new();
    models.insert(
        "model-unequal".into(),
        ModelPricing {
            input_unit_per_token: 1,
            output_unit_per_token: 4,
            fixed_request_units: 10,
            max_allowed_output_tokens: 1024,
            default_max_output_tokens: 64,
        },
    );
    models.insert(
        "model-equal".into(),
        ModelPricing {
            input_unit_per_token: 2,
            output_unit_per_token: 2,
            fixed_request_units: 10,
            max_allowed_output_tokens: 1024,
            default_max_output_tokens: 64,
        },
    );
    let schedule = PricingSchedule::new("pricing-split-test", models).unwrap();

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-split-rate-test")));
    let mut config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    config.pricing_schedule = schedule;
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert("model-unequal".to_owned());
    allowed.insert("model-equal".to_owned());
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-total-only".into(),
            workspace_id: "ws-1".into(),
            provider_id: "openai".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed,
            sub_allowance: BudgetSubAllowance::new(1_000, 500, "pricing-split-test").unwrap(),
        })
        .unwrap();
    let eph = token.expose_channel_token().to_owned();

    // 1. Under unequal rates (1/4), total_tokens-only usage MUST stay CostUnknown and refuse retry!
    let unequal_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-unequal-total"),
        r#"{"model":"model-unequal","input":"hi","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &unequal_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    let snap1 = handle.budget_snapshot("att-total-only").unwrap();
    assert_eq!(snap1.spent_units, 0);
    assert_eq!(snap1.locked_unknown_units, 60); // 10 + (2+8)*1 + 10*4
    assert!(matches!(
        snap1.requests.get("req-unequal-total"),
        Some(RequestBudgetState::CostUnknown { reserved: 60, .. })
    ));
    let retry = send_raw_http_over_endpoint(handle.endpoint(), &unequal_req).await;
    assert!(retry.starts_with("HTTP/1.1 409"), "retry={retry}");
    assert!(retry.contains("cost_unknown_retry_refused"));

    // 2. Under equal rates (2/2), total_tokens=5 commits accurately: fixed 10 + 5 * 2 = 20 units!
    let equal_req = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-equal-total"),
        r#"{"model":"model-equal","input":"hi","max_output_tokens":10}"#,
    );
    let resp = send_raw_http_over_endpoint(handle.endpoint(), &equal_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    let snap2 = handle.budget_snapshot("att-total-only").unwrap();
    assert_eq!(snap2.spent_units, 20);
    assert_eq!(snap2.locked_unknown_units, 60);
    assert!(matches!(
        snap2.requests.get("req-equal-total"),
        Some(RequestBudgetState::Committed { actual_cost: 20 })
    ));

    handle.shutdown();
}

struct PauseSingleRequestHook {
    target_request_id: String,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl PreDialHook for PauseSingleRequestHook {
    fn before_dial<'a>(
        &'a self,
        _attempt_id: &'a str,
        request_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let should_pause = request_id == self.target_request_id;
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            if should_pause {
                entered.notify_one();
                release.notified().await;
            }
        })
    }
}

#[tokio::test]
async fn strict_broker_overflow_freeze_aborts_concurrent_reserved_request_before_dial() {
    let observed_upstream_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_bg = Arc::clone(&observed_upstream_requests);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = upstream_listener.accept().await {
            let obs = Arc::clone(&obs_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                obs.lock().unwrap().push(req_text);
                // Return huge usage triggering u64 arithmetic overflow freeze!
                let body = format!(
                    r#"{{"id":"b_overflow","usage":{{"input_tokens":1,"output_tokens":{}}}}}"#,
                    1u64 << 62
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let a_entered = Arc::new(Notify::new());
    let a_release = Arc::new(Notify::new());
    let hook = Arc::new(PauseSingleRequestHook {
        target_request_id: "req-a-paused".into(),
        entered: Arc::clone(&a_entered),
        release: Arc::clone(&a_release),
    });

    let mut vault = CredentialVault::new();
    vault.insert("openai", ProviderAuth::Bearer(SecretString::new("sk-barrier-race-test")));
    let mut config = StrictBrokerConfig::new(
        vault,
        UpstreamTarget::HttpLocalTestOnly { addr: upstream_addr, host_header: "api.openai.com".into() },
    );
    config.pre_dial_hook = Some(hook);
    let handle = StrictBrokerProxy::start_loopback(config).await.unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert("gpt-5.4".to_owned());
    let token = handle
        .register_attempt(AttemptRegistration {
            attempt_id: "att-barrier".into(),
            workspace_id: "ws-1".into(),
            provider_id: "openai".into(),
            fence: 1,
            policy_generation: 1,
            allowed_models: allowed,
            sub_allowance: BudgetSubAllowance::new(500, 200, "pricing-v1").unwrap(),
        })
        .unwrap();
    let eph = token.expose_channel_token().to_owned();

    // 1. Launch Request A; wait deterministically until A holds its reservation right before dial.
    //    input="req-a" (5+8=13) + max_output_tokens=10 (*4=40) + fixed 10 = 63 reserved.
    let endpoint_a = handle.endpoint().clone();
    let eph_a = eph.clone();
    let req_a_task = tokio::spawn(async move {
        let req_a = build_post_request(
            "/v1/responses",
            &eph_a,
            1,
            Some("req-a-paused"),
            r#"{"model":"gpt-5.4","input":"req-a","max_output_tokens":10}"#,
        );
        send_raw_http_over_endpoint(&endpoint_a, &req_a).await
    });

    tokio::time::timeout(Duration::from_secs(2), a_entered.notified())
        .await
        .expect("Request A did not reach pre-dial barrier");

    // Verify A has reserved 63 units and ZERO requests have dialed upstream yet.
    let snap_mid = handle.budget_snapshot("att-barrier").unwrap();
    assert_eq!(snap_mid.reserved_in_flight_units, 63);
    assert!(matches!(
        snap_mid.requests.get("req-a-paused"),
        Some(RequestBudgetState::Reserved { amount: 63 })
    ));
    assert_eq!(observed_upstream_requests.lock().unwrap().len(), 0);

    // 2. While A is paused after reservation, run Request B on the SAME attempt to trigger
    //    overflow freeze + atomic cutoff generation increment!
    //    input="req-b" (5+8=13) + max_output_tokens=10 (*4=40) + fixed 10 = 63 reserved.
    let req_b = build_post_request(
        "/v1/responses",
        &eph,
        1,
        Some("req-b-overflow"),
        r#"{"model":"gpt-5.4","input":"req-b","max_output_tokens":10}"#,
    );
    let resp_b = send_raw_http_over_endpoint(handle.endpoint(), &req_b).await;
    assert!(resp_b.starts_with("HTTP/1.1 409"), "resp_b={resp_b}");
    assert!(resp_b.contains("budget_overflow_pending_reconciliation"));
    assert_eq!(observed_upstream_requests.lock().unwrap().len(), 1);

    // 3. Resume Request A -> MUST abort cleanly BEFORE dialing upstream, release ONLY A's unsent
    //    reservation, and leave B's overflow charge locked for reconciliation!
    a_release.notify_one();
    let resp_a = tokio::time::timeout(Duration::from_secs(2), req_a_task)
        .await
        .expect("Request A did not finish after barrier release")
        .unwrap();
    assert!(resp_a.starts_with("HTTP/1.1 409"), "resp_a={resp_a}");
    assert!(resp_a.contains("attempt_frozen_or_cancelled"));

    // Assert ZERO upstream sends occurred for Request A (still exactly 1 — only Request B!).
    let seen = observed_upstream_requests.lock().unwrap();
    assert_eq!(seen.len(), 1, "Request A MUST NOT have dialed upstream after freeze!");
    assert!(seen[0].contains("req-b") && !seen[0].contains("req-a"));

    // Assert A's unsent reservation was cleanly Released, while B's overflow remains locked!
    let snap_final = handle.budget_snapshot("att-barrier").unwrap();
    assert_eq!(snap_final.spent_units, 0);
    assert_eq!(snap_final.reserved_in_flight_units, 0);
    assert_eq!(snap_final.locked_unknown_units, 63);
    assert_eq!(snap_final.remaining_units, 437); // 500 - 63
    assert!(snap_final.frozen_reason.is_some());
    assert!(matches!(snap_final.requests.get("req-a-paused"), Some(RequestBudgetState::Released)));
    assert!(matches!(
        snap_final.requests.get("req-b-overflow"),
        Some(RequestBudgetState::BudgetOverflowPendingReconciliation {
            reserved: 63,
            reported_actual: None,
            ..
        })
    ));

    handle.shutdown();
}
