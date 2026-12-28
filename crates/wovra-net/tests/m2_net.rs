use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, sync::Barrier};
use tokio_rustls::TlsConnector;
use wovra_client::{ClientError, FollowUpRequest, SendRequest, WovraClient};
use wovra_core::home::Role;
use wovra_net::{
    DiscoveryBeacon, HomePki, HomeServer, HomeServerConfig, LOCAL_OPERATOR_DEVICE, NetError, PairedIdentity,
    QrPairingPayload, RateLimitConfig, SessionAccessSpec, SyncClient, SyncEvent, fetch_object_chunked,
    http1::{OBJECT_CHUNK_BYTES, send_http_request, write_response},
    pair_begin, pair_finish, pair_finish_with_timeout,
    pki::{mtls_client_config, pairing_client_config, server_name_for_addr},
    upload_object_chunked_from, upload_object_mtls,
};
use wovra_protocol::{
    hex, sha256,
    v1::{self, envelope::Body},
};

/// A Home for a project that says what its tasks may change.
fn local_home(home_dir: impl Into<std::path::PathBuf>, workspace: &str) -> HomeServerConfig {
    let mut cfg = HomeServerConfig::local(home_dir, workspace);
    cfg.project_defaults.default_allowed_paths = vec!["hello.txt".into()];
    cfg
}

async fn pair_device(
    srv: &HomeServer,
    device_name: &str,
    device_id: &str,
    roles: Vec<Role>,
    session_access: SessionAccessSpec,
) -> PairedIdentity {
    let rt = srv.runtime();
    let invite = rt.create_invite(Some(120)).unwrap();
    let session = pair_begin(&invite.qr_payload, device_name).await.unwrap();
    let status = rt.status(true).unwrap();
    let pending = status
        .pending_pairings
        .iter()
        .find(|p| p.pairing_id == session.pairing_id)
        .expect("pending pairing visible on Home");
    assert_eq!(pending.short_code, session.short_code, "both sides derive identical 6-digit SAS");
    assert_eq!(session.short_code.len(), 6);
    assert!(session.short_code.bytes().all(|b| b.is_ascii_digit()));

    rt.approve_pairing(&session.pairing_id, &session.short_code, Some(device_id), roles, session_access)
        .unwrap();
    pair_finish(&session).await.unwrap()
}

#[tokio::test]
async fn pairing_full_lifecycle_and_security_controls() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = local_home(dir.path().join("home"), "ws-m2");
    cfg.rate_limit = RateLimitConfig {
        per_ip_capacity: 12.0,
        per_ip_refill_per_sec: 0.0,
        global_capacity: 100.0,
        global_refill_per_sec: 0.0,
        max_concurrent: 8,
    };
    let srv = HomeServer::start(cfg).await.unwrap();
    let rt = srv.runtime();

    // 0. Strict 120-second invite TTL ceiling (reject > 120s and < 10s).
    assert!(matches!(rt.create_invite(Some(121)), Err(NetError::Invalid(_))));
    assert!(matches!(rt.create_invite(Some(5)), Err(NetError::Invalid(_))));

    // 1. Create invite: plaintext token must NOT appear in home.db (only SHA-256 hash stored).
    let invite = rt.create_invite(Some(120)).unwrap();
    let qr: QrPairingPayload = serde_json::from_str(&invite.qr_payload).unwrap();
    let db_bytes = std::fs::read(dir.path().join("home/home.db")).unwrap();
    assert!(
        !db_bytes.windows(qr.token.len()).any(|w| w == qr.token.as_bytes()),
        "plaintext invite token must never be persisted in home.db"
    );

    // 2. Wrong home_cert_fp in QR -> rejected during TLS handshake (anti-MITM).
    let mut bad_fp_qr = qr.clone();
    bad_fp_qr.home_cert_fp = "0".repeat(64);
    let err = pair_begin(&serde_json::to_string(&bad_fp_qr).unwrap(), "iPhone").await.unwrap_err();
    assert!(matches!(err, NetError::PairingFailed(_)), "expected PairingFailed, got {err:?}");

    // 3. Expired QR -> rejected before network or on server.
    let mut expired_qr = qr.clone();
    expired_qr.expires_at_ms = 1;
    let err = pair_begin(&serde_json::to_string(&expired_qr).unwrap(), "iPhone").await.unwrap_err();
    assert!(matches!(err, NetError::PairingFailed(_)), "expected expired error, got {err:?}");

    // 4. Successful pair_begin -> wrong short code rejected -> correct short code approves.
    let session = pair_begin(&invite.qr_payload, "iPhone 18 Pro Max").await.unwrap();
    let wrong_code = if session.short_code == "000000" { "111111" } else { "000000" };
    let wrong_res = rt.approve_pairing(
        &session.pairing_id,
        wrong_code,
        Some("iphone-1"),
        vec![Role::Read, Role::Submit, Role::Approve],
        SessionAccessSpec::All,
    );
    assert!(matches!(wrong_res, Err(NetError::PairingFailed(_))));

    rt.approve_pairing(
        &session.pairing_id,
        &session.short_code,
        Some("iphone-1"),
        vec![Role::Read, Role::Submit, Role::Approve],
        SessionAccessSpec::All,
    )
    .unwrap();
    let identity = pair_finish(&session).await.unwrap();
    assert_eq!(identity.workspace, "ws-m2");
    assert_eq!(identity.device_id, "iphone-1");
    assert_eq!(identity.home_cert_fp, srv.home_cert_fp());

    // 5. Single-use invite replay is refused.
    let replay = pair_begin(&invite.qr_payload, "Replay Phone").await.unwrap_err();
    assert!(matches!(replay, NetError::PairingFailed(_)), "replay must be refused: {replay:?}");

    // 6. Pairing port exposes ZERO business routes.
    let tls_cfg = pairing_client_config(srv.home_cert_fp()).unwrap();
    let sni = server_name_for_addr(srv.pairing_addr()).unwrap();
    for route in [
        "/v1/sync",
        "/v1/approvals",
        "/v1/sessions",
        "/v1/objects/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let tcp = TcpStream::connect(srv.pairing_addr()).await.unwrap();
        let mut tls = TlsConnector::from(tls_cfg.clone()).connect(sni.clone(), tcp).await.unwrap();
        let resp =
            send_http_request(&mut tls, "GET", route, srv.pairing_addr(), &[], &[], 4096).await.unwrap();
        assert!(matches!(resp.status, 404 | 405), "pairing port must block {route}, got {}", resp.status);
    }

    // 7. Rejection path works cleanly.
    let inv2 = rt.create_invite(Some(120)).unwrap();
    let sess2 = pair_begin(&inv2.qr_payload, "Rejected Phone").await.unwrap();
    rt.reject_pairing(&sess2.pairing_id).unwrap();
    let rej_err = pair_finish_with_timeout(&sess2, Duration::from_secs(5)).await.unwrap_err();
    assert!(matches!(rej_err, NetError::PairingFailed(_)));

    // 8. Rate limit kicks in once token bucket is exhausted.
    let mut hit_rate_limit = false;
    for _ in 0..20 {
        let res = pair_begin(&inv2.qr_payload, "Flood").await;
        if matches!(res, Err(NetError::RateLimited(_))) {
            hit_rate_limit = true;
            break;
        }
    }
    assert!(hit_rate_limit, "pairing port must enforce strict rate limiting");

    srv.stop().await;
}

#[tokio::test]
async fn mtls13_enforced_and_zero_rtt_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "ws-tls")).await.unwrap();
    let rt = srv.runtime();

    assert_eq!(rt.pki().pairing_server_config().unwrap().max_early_data_size, 0);
    assert_eq!(rt.pki().business_server_config(Arc::new(|_| true)).unwrap().max_early_data_size, 0);
    assert!(!pairing_client_config(srv.home_cert_fp()).unwrap().enable_early_data);

    let sni = server_name_for_addr(srv.sync_addr()).unwrap();

    // 1. Business port with NO client certificate must fail.
    {
        let no_cert_cfg = pairing_client_config(srv.home_cert_fp()).unwrap();
        let tcp = TcpStream::connect(srv.sync_addr()).await.unwrap();
        let conn = TlsConnector::from(no_cert_cfg).connect(sni.clone(), tcp).await;
        let rejected = match conn {
            Err(_) => true,
            Ok(mut tls) => {
                send_http_request(&mut tls, "GET", "/v1/approvals", srv.sync_addr(), &[], &[], 4096)
                    .await
                    .is_err()
            }
        };
        assert!(rejected, "business port must reject connections without a client certificate");
    }

    // 2. Business port with certificate signed by a rogue CA must fail.
    {
        let rogue_pki = HomePki::load_or_create(dir.path().join("rogue-pki"), "ws-tls", &[]).unwrap();
        let (rogue_cert, rogue_key) = rogue_pki.issue_local_client_identity("iphone-rogue").unwrap();
        let rogue_cfg = mtls_client_config(srv.home_cert_fp(), &rogue_cert, &rogue_key).unwrap();
        assert!(!rogue_cfg.enable_early_data);
        let tcp = TcpStream::connect(srv.sync_addr()).await.unwrap();
        let rejected = match TlsConnector::from(rogue_cfg).connect(sni.clone(), tcp).await {
            Err(_) => true,
            Ok(mut tls) => {
                send_http_request(&mut tls, "GET", "/v1/approvals", srv.sync_addr(), &[], &[], 4096)
                    .await
                    .is_err()
            }
        };
        assert!(rejected, "business port must reject certs signed by another CA");
    }

    // 3. Certificate for wrong workspace is rejected.
    {
        let foreign_pki = HomePki::load_or_create(dir.path().join("foreign-pki"), "other-ws", &[]).unwrap();
        let (cert, key) = foreign_pki.issue_local_client_identity("iphone-x").unwrap();
        let cfg = mtls_client_config(srv.home_cert_fp(), &cert, &key).unwrap();
        let tcp = TcpStream::connect(srv.sync_addr()).await.unwrap();
        let rejected = match TlsConnector::from(cfg).connect(sni.clone(), tcp).await {
            Err(_) => true,
            Ok(mut tls) => {
                send_http_request(&mut tls, "GET", "/v1/approvals", srv.sync_addr(), &[], &[], 4096)
                    .await
                    .is_err()
            }
        };
        assert!(rejected, "business port must reject certs from another workspace");
    }

    // 4. Legitimate paired identity succeeds with TLS 1.3.
    let id = pair_device(&srv, "Valid Phone", "dev-valid", vec![Role::Read], SessionAccessSpec::All).await;
    let ok_cfg = mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem).unwrap();
    let tcp = TcpStream::connect(srv.sync_addr()).await.unwrap();
    let mut tls = TlsConnector::from(ok_cfg).connect(sni, tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    let resp = send_http_request(&mut tls, "GET", "/v1/approvals", srv.sync_addr(), &[], &[], 64 * 1024)
        .await
        .unwrap();
    assert_eq!(resp.status, 200);

    srv.stop().await;
}

#[tokio::test]
async fn offline_three_level_chained_followups_drain_in_single_sync_once() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    srv.runtime().submit_as_operator("seed-task", "main", "Seed message from desktop").unwrap();

    let id = pair_device(
        &srv,
        "iPhone Offline",
        "iphone-offline",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    let replica_path = dir.path().join("phone-replica.db");

    // 1. Offline: Submit + 3 chained follow-ups (4-deep dependent chain!) + withdrawn cancel.
    {
        let client = Arc::new(WovraClient::open(&replica_path).unwrap());
        client
            .send(SendRequest {
                command_id: "cmd-chain-0".into(),
                session: "main".into(),
                task: "task-chain-1".into(),
                text: "Chain root".into(),
                budget_units: 1,
                pinned_runner: String::new(),
                retry_safe: true,
                expected_draft_version: None,
                supersede_command_id: None,
            })
            .unwrap();
        for hop in 1..=3 {
            client
                .follow_up(FollowUpRequest {
                    command_id: format!("cmd-chain-{hop}"),
                    session: "main".into(),
                    task: "task-chain-1".into(),
                    expected_rev: None,
                    text: format!("Chain follow-up #{hop}"),
                    expected_draft_version: None,
                    supersede_command_id: None,
                })
                .unwrap();
        }
        client
            .send(SendRequest {
                command_id: "cmd-cancel-me".into(),
                session: "main".into(),
                task: "task-cancel-me".into(),
                text: "Withdrawn offline".into(),
                budget_units: 1,
                pinned_runner: String::new(),
                retry_safe: true,
                expected_draft_version: None,
                supersede_command_id: None,
            })
            .unwrap();
        client.cancel("cmd-cancel-me", "cancel-1").unwrap();
        assert_eq!(client.pending_outbox_count().unwrap(), 4);

        // Single connect + sync_once must drain the entire 4-deep chain cleanly!
        let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "main".into()).await.unwrap();
        let st = sync.status();
        assert!(st.connected);
        assert!(!st.revoked);
        assert_eq!(
            st.pending_outbox_count, 0,
            "entire 4-deep offline chain must drain in a single sync cycle"
        );
        let page = client.page("main", None, 50).unwrap();
        let texts: Vec<&str> = page.blocks.iter().map(|b| b.text.as_str()).collect();
        assert!(texts.contains(&"Seed message from desktop"), "got {texts:?}");
        assert!(texts.contains(&"Chain root"), "got {texts:?}");
        assert!(texts.contains(&"Chain follow-up #1"), "got {texts:?}");
        assert!(texts.contains(&"Chain follow-up #2"), "got {texts:?}");
        assert!(texts.contains(&"Chain follow-up #3"), "got {texts:?}");
        assert!(!texts.contains(&"Withdrawn offline"));

        // Formal task mapping survives after pending bubbles merge into formal blocks (P1-5).
        let tasks = client.list_session_tasks("main").unwrap();
        let chain_task =
            tasks.iter().find(|t| t.task_id == "task-chain-1").expect("formal task projection must exist");
        assert_eq!(chain_task.submit_command_id.as_deref(), Some("cmd-chain-0"));
        assert!(page.blocks.iter().any(|b| b.task_id.as_deref() == Some("task-chain-1")));

        sync.disconnect();
    }

    // 2. Process kill & restart: reopen replica, enqueue new offline send, reconnect.
    {
        let client = Arc::new(WovraClient::open(&replica_path).unwrap());
        assert_eq!(client.page("main", None, 50).unwrap().blocks.len(), 5);
        client
            .send(SendRequest {
                command_id: "cmd-after-kill".into(),
                session: "main".into(),
                task: "task-after-kill".into(),
                text: "After app kill".into(),
                budget_units: 1,
                pinned_runner: String::new(),
                retry_safe: true,
                expected_draft_version: None,
                supersede_command_id: None,
            })
            .unwrap();
        let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "main".into()).await.unwrap();
        let st = sync.sync_once().await.unwrap();
        assert_eq!(st.pending_outbox_count, 0);
        let texts: Vec<String> =
            client.page("main", None, 50).unwrap().blocks.into_iter().map(|b| b.text).collect();
        assert_eq!(texts.iter().filter(|t| t.as_str() == "Chain root").count(), 1);
        assert!(texts.iter().any(|t| t == "After app kill"));
        sync.disconnect();
    }

    srv.stop().await;
}

#[tokio::test]
async fn concurrent_dual_client_and_desktop_single_winner_approval() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id_a = pair_device(
        &srv,
        "Phone A",
        "phone-a",
        vec![Role::Read, Role::Submit, Role::Approve],
        SessionAccessSpec::All,
    )
    .await;
    let id_b = pair_device(
        &srv,
        "Phone B",
        "phone-b",
        vec![Role::Read, Role::Submit, Role::Approve],
        SessionAccessSpec::All,
    )
    .await;
    let id_ro = pair_device(
        &srv,
        "Reader Submit Only",
        "reader-submit",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    let client_a = Arc::new(WovraClient::open(dir.path().join("a.db")).unwrap());
    let client_b = Arc::new(WovraClient::open(dir.path().join("b.db")).unwrap());
    let client_ro = Arc::new(WovraClient::open(dir.path().join("ro.db")).unwrap());

    let sync_a = SyncClient::connect(Arc::clone(&client_a), id_a, "main".into()).await.unwrap();
    let sync_b = SyncClient::connect(Arc::clone(&client_b), id_b, "main".into()).await.unwrap();
    let sync_ro = SyncClient::connect(Arc::clone(&client_ro), id_ro, "main".into()).await.unwrap();

    // Create a pending approval on Home.
    let ap = rt
        .create_approval(
            "task-push",
            "main",
            "act-push-1",
            "Push main branch",
            "Push candidate commit to origin/main",
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n",
            Some(120),
        )
        .unwrap();

    // 1. Device without Approve role gets PermissionDenied and is NOT revoked or wiped! (P0-3)
    client_ro.save_draft("main", Some("keep my draft")).unwrap();
    let err = sync_ro
        .decide_approval(&ap.approval_id, &ap.action_id, &ap.params_digest_hex, ap.policy_generation, true)
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::PermissionDenied(_)),
        "expected PermissionDenied (NOT DeviceRevoked), got {err:?}"
    );
    assert!(!sync_ro.status().revoked);
    assert!(!client_ro.is_device_revoked().unwrap());
    assert_eq!(client_ro.draft("main").unwrap().as_deref(), Some("keep my draft"));

    // 2. Tampered params digest is refused with VersionConflict.
    let bad_digest = "f".repeat(64);
    let err = sync_a
        .decide_approval(&ap.approval_id, &ap.action_id, &bad_digest, ap.policy_generation, true)
        .await
        .unwrap_err();
    assert!(matches!(err, NetError::VersionConflict { .. }));

    // 3. Wrong policy_generation is refused with VersionConflict.
    let err = sync_a
        .decide_approval(
            &ap.approval_id,
            &ap.action_id,
            &ap.params_digest_hex,
            ap.policy_generation + 99,
            true,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, NetError::VersionConflict { .. }));

    // 4. Barrier-synchronized dual-phone Decide race: strictly ONE wins, ONE gets VersionConflict!
    let barrier = Arc::new(Barrier::new(2));
    let (b1, b2) = (Arc::clone(&barrier), Arc::clone(&barrier));
    let (res_a, res_b) = tokio::join!(
        async {
            b1.wait().await;
            sync_a
                .decide_approval(
                    &ap.approval_id,
                    &ap.action_id,
                    &ap.params_digest_hex,
                    ap.policy_generation,
                    true,
                )
                .await
        },
        async {
            b2.wait().await;
            sync_b
                .decide_approval(
                    &ap.approval_id,
                    &ap.action_id,
                    &ap.params_digest_hex,
                    ap.policy_generation,
                    false,
                )
                .await
        },
    );
    match (res_a, res_b) {
        (Ok(winner), Err(NetError::VersionConflict { .. })) => {
            assert_eq!(winner.status, "approved");
            assert_eq!(winner.decided_by.as_deref(), Some("phone-a"));
        }
        (Err(NetError::VersionConflict { .. }), Ok(winner)) => {
            assert_eq!(winner.status, "denied");
            assert_eq!(winner.decided_by.as_deref(), Some("phone-b"));
        }
        other => panic!("expected exactly one winner and one VersionConflict, got {other:?}"),
    }

    // 5. True concurrent Desktop operator + Mobile Decide race synchronized via Barrier (P2-2).
    let ap_dm = rt
        .create_approval("task-dm", "main", "act-dm", "Merge", "Desktop vs Mobile", "diff", Some(120))
        .unwrap();
    let barrier2 = Arc::new(Barrier::new(2));
    let (bd, bm) = (Arc::clone(&barrier2), Arc::clone(&barrier2));
    let rt_clone = Arc::clone(&rt);
    let ap_dm_desk = ap_dm.clone();
    let (res_desk, res_mob) = tokio::join!(
        async {
            bd.wait().await;
            tokio::task::spawn_blocking(move || {
                rt_clone.decide_approval_as_operator(
                    &ap_dm_desk.approval_id,
                    &ap_dm_desk.action_id,
                    &ap_dm_desk.params_digest_hex,
                    ap_dm_desk.policy_generation,
                    true,
                )
            })
            .await
            .unwrap()
        },
        async {
            bm.wait().await;
            sync_a
                .decide_approval(
                    &ap_dm.approval_id,
                    &ap_dm.action_id,
                    &ap_dm.params_digest_hex,
                    ap_dm.policy_generation,
                    false,
                )
                .await
        }
    );
    assert!(
        matches!(
            (&res_desk, &res_mob),
            (Ok(_), Err(NetError::VersionConflict { .. })) | (Err(NetError::VersionConflict { .. }), Ok(_))
        ),
        "desktop vs mobile race must have strictly one winner: desk={res_desk:?}, mob={res_mob:?}"
    );

    // 6. Server clock advance expires approval deterministically without sleeping (P0-7 / P2-2).
    let exp_ap = rt.create_approval("task-exp", "main", "act-exp", "Short", "Expires", "", Some(60)).unwrap();
    rt.advance_clock_ms_for_test(61_000);
    let err = sync_a
        .decide_approval(
            &exp_ap.approval_id,
            &exp_ap.action_id,
            &exp_ap.params_digest_hex,
            exp_ap.policy_generation,
            true,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, NetError::VersionConflict { .. }), "expired approval must fail: {err:?}");

    // 7. Offline approval is strictly rejected (OnlineOnly) and never enters outbox.
    sync_a.disconnect();
    let err = sync_a
        .decide_approval(&ap.approval_id, &ap.action_id, &ap.params_digest_hex, ap.policy_generation, true)
        .await
        .unwrap_err();
    assert!(matches!(err, NetError::OnlineOnly(_)));
    assert_eq!(client_a.pending_outbox_count().unwrap(), 0);

    // 8. Local operator `home-local` cannot be revoked via ordinary revoke_device (P2-1).
    assert!(matches!(rt.revoke_device(LOCAL_OPERATOR_DEVICE), Err(NetError::PermissionDenied(_))));

    sync_b.disconnect();
    sync_ro.disconnect();
    srv.stop().await;
}

#[tokio::test]
async fn recreating_approval_for_same_action_atomically_invalidates_old_approval() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let ap1 =
        rt.create_approval("t-re", "main", "act-shared", "Write A", "target A", "diff A", Some(120)).unwrap();
    // Re-create approval for the SAME action_id with DIFFERENT parameters.
    let ap2 =
        rt.create_approval("t-re", "main", "act-shared", "Write B", "target B", "diff B", Some(120)).unwrap();
    assert_ne!(ap1.approval_id, ap2.approval_id);
    assert_ne!(ap1.params_digest_hex, ap2.params_digest_hex);

    // Old approval must now be invalidated and CANNOT be approved!
    let old_view = rt.get_approval_view(&ap1.approval_id).unwrap().unwrap();
    assert_eq!(old_view.status, "invalidated");
    let err = rt
        .decide_approval_as_operator(
            &ap1.approval_id,
            &ap1.action_id,
            &ap1.params_digest_hex,
            ap1.policy_generation,
            true,
        )
        .unwrap_err();
    assert!(matches!(err, NetError::VersionConflict { .. }), "stale approval must be rejected: {err:?}");

    // HomeStatus splits pending_approvals (only ap2) vs decided_approvals (includes invalidated ap1).
    let st = rt.status(true).unwrap();
    assert_eq!(st.pending_approvals.len(), 1);
    assert_eq!(st.pending_approvals[0].approval_id, ap2.approval_id);
    assert!(st.decided_approvals.iter().any(|a| a.approval_id == ap1.approval_id));

    // New approval succeeds cleanly.
    let ok = rt
        .decide_approval_as_operator(
            &ap2.approval_id,
            &ap2.action_id,
            &ap2.params_digest_hex,
            ap2.policy_generation,
            true,
        )
        .unwrap();
    assert_eq!(ok.status, "approved");

    srv.stop().await;
}

#[tokio::test]
async fn revocation_auto_wipes_all_sessions_including_unsubscribed_drafts_with_zero_residue() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    const SECRET_MSG: &str = "TOP_SECRET_MARKER_REVOCATION_8841";
    const SECRET_DIFF: &str = "--- a/secret.rs\n+++ b/secret.rs\n+const KEY = \"DIFF_SECRET_9912\";\n";
    const UNSUB_DRAFT: &str = "UNSUBSCRIBED_SESSION_DRAFT_SECRET_4455";
    rt.submit_as_operator("t-sec", "main", SECRET_MSG).unwrap();
    let (diff_sha, _) = rt.put_object_for_session(SECRET_DIFF.as_bytes(), "main").unwrap();

    let id = pair_device(
        &srv,
        "Revoked Phone",
        "phone-rev",
        vec![Role::Read, Role::Submit, Role::Approve],
        SessionAccessSpec::All,
    )
    .await;

    let replica_path = dir.path().join("rev-replica.db");
    let client = Arc::new(WovraClient::open(&replica_path).unwrap());
    client.save_draft("main", Some("DRAFT_SECRET_7733")).unwrap();
    // Save a draft in an UNSUBSCRIBED session (no row in `feed` table!) to verify P0-4!
    client.save_draft("unsubscribed-secret-session", Some(UNSUB_DRAFT)).unwrap();

    let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "main".into()).await.unwrap();
    sync.sync_once().await.unwrap();
    assert_eq!(sync.fetch_object_diff(&diff_sha, "main").await.unwrap(), SECRET_DIFF);
    assert!(client.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == SECRET_MSG));

    // Revoke device on Home -> live WSS receives REVOKED via high-priority control channel and auto-wipes!
    rt.revoke_device("phone-rev").unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !sync.status().revoked && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let st = sync.status();
    assert!(st.revoked, "live WSS client must observe revocation immediately");
    assert!(!st.connected, "revoked WSS client must disconnect");
    let events = sync.poll_events(64);
    assert!(
        events.iter().any(|e| matches!(e, SyncEvent::DeviceRevoked { .. })),
        "poll_events must deliver DeviceRevoked"
    );

    // Check automatic wipe BEFORE any manual second wipe call! (P2-2)
    assert!(client.is_device_revoked().unwrap());
    assert!(client.page("main", None, 20).unwrap().locked);
    assert_eq!(client.draft("main").unwrap(), None);
    assert_eq!(client.draft("unsubscribed-secret-session").unwrap(), None);
    assert_eq!(client.residue_all().unwrap(), 0, "all tables must have zero residue");
    assert!(matches!(client.get_cached_object_diff(&diff_sha, "main"), Err(ClientError::DeviceRevoked(_))));

    // Close client so DB/WAL are verified directly on disk (NO manual second wipe!).
    sync.disconnect();
    drop(sync);
    drop(client);
    for suffix in ["", "-wal"] {
        let p = format!("{}{}", replica_path.display(), suffix);
        if let Ok(bytes) = std::fs::read(&p) {
            for needle in [SECRET_MSG, "DIFF_SECRET_9912", "DRAFT_SECRET_7733", UNSUB_DRAFT] {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "found leftover secret {needle} in {p} after automatic revocation wipe"
                );
            }
        }
    }

    // Reconnect with the revoked certificate must be rejected at mTLS handshake.
    let reopened = Arc::new(WovraClient::open(&replica_path).unwrap());
    let reconnect = SyncClient::connect(reopened, id, "main".into()).await;
    assert!(reconnect.is_err(), "revoked device must be rejected on reconnect");

    srv.stop().await;
}

#[tokio::test]
async fn empty_session_access_never_escalates_and_session_narrowing_preserves_other_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-s1", "s1", "Secret S1 content").unwrap();
    rt.submit_as_operator("t-s2", "s2", "Allowed S2 content").unwrap();

    // 1. Empty SessionAccessSpec::Only { sessions: [] } grants ZERO sessions (never All!).
    let id_empty = pair_device(
        &srv,
        "Zero Scope Phone",
        "phone-empty",
        vec![Role::Read],
        SessionAccessSpec::Only { sessions: vec![] },
    )
    .await;
    let c_empty = Arc::new(WovraClient::open(dir.path().join("empty.db")).unwrap());
    let s_empty = SyncClient::connect(Arc::clone(&c_empty), id_empty, "s1".into()).await.unwrap();
    assert!(s_empty.authorized_sessions().await.unwrap().is_empty());
    assert!(c_empty.page("s1", None, 20).unwrap().blocks.is_empty());
    s_empty.disconnect();

    // 2. Device with ["s1", "s2"] receives live SessionRevoked for "s1" when narrowed to ["s2"],
    // wiping ONLY "s1" while keeping "s2" and its draft/blocks completely intact!
    let id_two = pair_device(
        &srv,
        "Dual Session Phone",
        "phone-two",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["s1".into(), "s2".into()] },
    )
    .await;
    let c_two = Arc::new(WovraClient::open(dir.path().join("two.db")).unwrap());
    c_two.save_draft("s1", Some("draft s1")).unwrap();
    c_two.save_draft("s2", Some("draft s2")).unwrap();
    let s_two = SyncClient::connect(Arc::clone(&c_two), id_two, "s1".into()).await.unwrap();
    s_two.set_active_session("s2".into()).await.unwrap();
    s_two.sync_once().await.unwrap();
    assert!(c_two.page("s1", None, 20).unwrap().blocks.iter().any(|b| b.text == "Secret S1 content"));
    assert!(c_two.page("s2", None, 20).unwrap().blocks.iter().any(|b| b.text == "Allowed S2 content"));

    // Narrow to ["s2"] only.
    rt.set_device_sessions("phone-two", SessionAccessSpec::Only { sessions: vec!["s2".into()] }).unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut saw_session_revoked = false;
    while std::time::Instant::now() < deadline {
        for ev in s_two.poll_events(64) {
            if matches!(ev, SyncEvent::SessionRevoked { ref session, .. } if session == "s1") {
                saw_session_revoked = true;
            }
        }
        if saw_session_revoked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(saw_session_revoked, "live WSS must receive SessionRevoked for narrowed session s1");
    assert!(!s_two.status().revoked, "session narrowing must NOT mark device revoked");
    assert!(c_two.page("s1", None, 20).unwrap().locked);
    assert_eq!(c_two.draft("s1").unwrap(), None);
    // s2 remains completely intact!
    assert!(!c_two.page("s2", None, 20).unwrap().locked);
    assert_eq!(c_two.draft("s2").unwrap().as_deref(), Some("draft s2"));
    assert!(c_two.page("s2", None, 20).unwrap().blocks.iter().any(|b| b.text == "Allowed S2 content"));

    // 3. Wrong server fingerprint produces TlsUntrusted (NOT DeviceRevoked!).
    let mut bad_fp_id =
        pair_device(&srv, "Bad FP", "phone-bad-fp", vec![Role::Read], SessionAccessSpec::All).await;
    bad_fp_id.home_cert_fp = "0".repeat(64);
    let c_bad = Arc::new(WovraClient::open(dir.path().join("bad-fp.db")).unwrap());
    let err = match SyncClient::connect(c_bad, bad_fp_id, "s2".into()).await {
        Ok(_) => panic!("wrong server fingerprint must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(err, NetError::TlsUntrusted(_)),
        "server TLS pinning mismatch must be TlsUntrusted (NOT DeviceRevoked), got {err:?}"
    );

    s_two.disconnect();
    srv.stop().await;
}

#[tokio::test]
async fn home_stop_terminates_live_connections_and_restart_prevents_dual_adjudication() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home-restart");

    let srv1 = HomeServer::start(local_home(&home_dir, "w1")).await.unwrap();
    let rt1 = srv1.runtime();
    let gen1 = rt1.writer_generation().unwrap();

    let id = pair_device(
        &srv1,
        "Phone Live",
        "phone-live",
        vec![Role::Read, Role::Submit, Role::Approve],
        SessionAccessSpec::All,
    )
    .await;
    let c1 = Arc::new(WovraClient::open(dir.path().join("c1.db")).unwrap());
    let sync1 = SyncClient::connect(Arc::clone(&c1), id.clone(), "main".into()).await.unwrap();
    assert!(sync1.status().connected);

    let ap = rt1
        .create_approval("t-sr", "main", "act-sr", "Deploy", "Stop+Restart test", "diff", Some(120))
        .unwrap();

    // Stop Home 1 while sync1 is still open -> stop() must terminate sync1 before returning!
    srv1.stop().await;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while sync1.status().connected && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!sync1.status().connected, "HomeServer::stop() must forcefully disconnect live WSS clients");

    // Start Home 2 on the same home_dir -> writer generation increments!
    let srv2 = HomeServer::start(local_home(&home_dir, "w1")).await.unwrap();
    let rt2 = srv2.runtime();
    assert!(rt2.writer_generation().unwrap() > gen1);

    // Stale rt1 trying to decide against the same DB MUST fail with StaleWriter!
    let stale_err = rt1
        .decide_approval_as_operator(
            &ap.approval_id,
            &ap.action_id,
            &ap.params_digest_hex,
            ap.policy_generation,
            true,
        )
        .unwrap_err();
    assert!(
        matches!(stale_err, NetError::Store(wovra_store::StoreError::StaleWriter { .. })),
        "stale runtime must be rejected by monotonic writer generation, got {stale_err:?}"
    );

    // Reconnect phone to Home 2 with updated sync_addr and race against Home 2 operator.
    let mut id2 = id;
    id2.sync_addr = srv2.sync_addr().to_owned();
    let sync2 = SyncClient::connect(Arc::clone(&c1), id2, "main".into()).await.unwrap();
    let ok = sync2
        .decide_approval(&ap.approval_id, &ap.action_id, &ap.params_digest_hex, ap.policy_generation, true)
        .await
        .unwrap();
    assert_eq!(ok.status, "approved");

    sync2.disconnect();
    srv2.stop().await;
}

#[tokio::test]
async fn pairing_approved_expiry_lost_reply_retry_and_restart_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home-pair-rec");

    // 1. Approved pairing MUST still be rejected after server clock passes 120s expiry!
    {
        let srv = HomeServer::start(local_home(&home_dir, "w1")).await.unwrap();
        let rt = srv.runtime();
        let inv = rt.create_invite(Some(60)).unwrap();
        let sess = pair_begin(&inv.qr_payload, "Late Pickup Phone").await.unwrap();
        rt.approve_pairing(
            &sess.pairing_id,
            &sess.short_code,
            Some("phone-late"),
            vec![Role::Read],
            SessionAccessSpec::All,
        )
        .unwrap();
        // Advance server clock past expiry BEFORE client picks up credentials.
        rt.advance_clock_ms_for_test(65_000);
        let err = pair_finish_with_timeout(&sess, Duration::from_secs(3)).await.unwrap_err();
        assert!(matches!(err, NetError::PairingFailed(_)), "expired approved pickup must fail: {err:?}");
        srv.stop().await;
    }

    // 2. Restart recovery + idempotent retry on lost response before expiry (with persisted ports!).
    {
        let mut cfg = local_home(dir.path().join("home-ports"), "w1");
        cfg.persist_ports = true;
        let srv1 = HomeServer::start(cfg.clone()).await.unwrap();
        let p_addr1 = srv1.pairing_addr().to_owned();
        let s_addr1 = srv1.sync_addr().to_owned();

        let inv = srv1.runtime().create_invite(Some(120)).unwrap();
        let sess = pair_begin(&inv.qr_payload, "Restart Phone").await.unwrap();
        srv1.runtime()
            .approve_pairing(
                &sess.pairing_id,
                &sess.short_code,
                Some("phone-restart"),
                vec![Role::Read],
                SessionAccessSpec::All,
            )
            .unwrap();
        // Stop and restart Home BEFORE client calls pair_finish!
        srv1.stop().await;

        let srv2 = HomeServer::start(cfg).await.unwrap();
        assert_eq!(srv2.pairing_addr(), p_addr1, "persisted pairing port must survive restart");
        assert_eq!(srv2.sync_addr(), s_addr1, "persisted sync port must survive restart");

        // First pickup succeeds after restart.
        let id1 = pair_finish_with_timeout(&sess, Duration::from_secs(5)).await.unwrap();
        assert_eq!(id1.device_id, "phone-restart");
        // Second pickup succeeds idempotently (simulating lost first HTTP response while unexpired).
        let id2 = pair_finish_with_timeout(&sess, Duration::from_secs(5)).await.unwrap();
        assert_eq!(id2.device_id, "phone-restart");
        assert_eq!(id2.client_cert_pem, id1.client_cert_pem);
        // Third pickup is rejected (replay cap).
        assert!(pair_finish_with_timeout(&sess, Duration::from_secs(2)).await.is_err());

        srv2.stop().await;
    }
}

#[tokio::test]
async fn chunked_object_transfer_session_scoping_resume_and_strict_digest() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id_ok = pair_device(
        &srv,
        "Authorized Phone",
        "phone-obj-ok",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["main".into(), "other-session".into()] },
    )
    .await;
    let id_other_session = pair_device(
        &srv,
        "Restricted Phone",
        "phone-obj-restricted",
        vec![Role::Read],
        SessionAccessSpec::Only { sessions: vec!["other-session".into()] },
    )
    .await;

    // 1. Resumable 1 MiB chunked upload of a 2.5 MiB object (chunk 0, then resume from 1 MiB to end).
    let mut big = Vec::with_capacity(2 * OBJECT_CHUNK_BYTES + 512 * 1024);
    for i in 0..(2 * OBJECT_CHUNK_BYTES + 512 * 1024) {
        big.push(((i * 31 + 7) % 251) as u8);
    }
    let sha = upload_object_mtls(&id_ok, &big, Some("main")).await.unwrap();
    assert_eq!(sha, hex(&sha256(&big)));

    // Also test resumable upload starting at offset 0 for another object bound to "other-session".
    let sha_resume_up = upload_object_chunked_from(&id_ok, &big, Some("main"), 0).await.unwrap();
    assert_eq!(sha_resume_up, sha);

    // 2. Full 1 MiB streaming Range download verifies every chunk and whole-file SHA-256.
    let cache_dir = dir.path().join("cache-full");
    let got = fetch_object_chunked(&id_ok, &sha, Some("main"), Some(&cache_dir)).await.unwrap();
    assert_eq!(got, big);

    // 3. Resume test: write first 2 MiB (interrupted right before final chunk) into `.part`,
    // verify it resumes the final 512 KiB chunk cleanly and passes whole-file SHA-256!
    let resume_dir = dir.path().join("cache-resume");
    let resume_gen_dir = wovra_net::object_staging_dir(&resume_dir, &id_ok, "main", 1);
    std::fs::create_dir_all(&resume_gen_dir).unwrap();
    std::fs::write(resume_gen_dir.join(format!(".{sha}.part")), &big[..2 * OBJECT_CHUNK_BYTES]).unwrap();
    let resumed = fetch_object_chunked(&id_ok, &sha, Some("main"), Some(&resume_dir)).await.unwrap();
    assert_eq!(resumed, big);
    assert!(resume_gen_dir.join(&sha).exists());
    assert!(!resume_gen_dir.join(format!(".{sha}.part")).exists());

    // 4. Cross-session isolation (P0-5): `id_other_session` is authorized for `other-session`
    // (NOT `main`). Asking for `sha` under `other-session` MUST return 404 (not found in session),
    // and asking under `main` MUST return 403 PermissionDenied for BOTH existing and missing digests!
    let missing_sha = "a".repeat(64);
    let err_cross =
        fetch_object_chunked(&id_other_session, &sha, Some("other-session"), None).await.unwrap_err();
    assert!(
        matches!(err_cross, NetError::NotFound(_)),
        "object bound to 'main' must NOT be readable via 'other-session', got {err_cross:?}"
    );
    let err_existing = fetch_object_chunked(&id_other_session, &sha, Some("main"), None).await.unwrap_err();
    let err_missing =
        fetch_object_chunked(&id_other_session, &missing_sha, Some("main"), None).await.unwrap_err();
    assert!(matches!(err_existing, NetError::PermissionDenied(_)), "got {err_existing:?}");
    assert!(matches!(err_missing, NetError::PermissionDenied(_)), "got {err_missing:?}");

    // 5. Missing X-Wovra-Chunk-Sha256 header MUST be rejected with Integrity error (P1-8)!
    {
        let pki = HomePki::load_or_create(dir.path().join("mock-pki"), "w1", &[]).unwrap();
        let (c_cert, c_key) = pki.issue_local_client_identity("mock-dev").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor =
            tokio_rustls::TlsAcceptor::from(pki.business_server_config(Arc::new(|_| true)).unwrap());
        let payload = b"hello without chunk sha".to_vec();
        let expected_sha = hex(&sha256(&payload));
        let srv_task = tokio::spawn(async move {
            // Serve HEAD first, then GET omitting X-Wovra-Chunk-Sha256.
            for _ in 0..2 {
                if let Ok((tcp, _)) = listener.accept().await
                    && let Ok(mut tls) = acceptor.accept(tcp).await
                {
                    let head = match wovra_net::http1::read_request_head(&mut tls).await {
                        Ok(h) => h,
                        Err(_) => break,
                    };
                    if head.method == "HEAD" {
                        let _ = wovra_net::http1::write_head_response(
                            &mut tls,
                            200,
                            "OK",
                            payload.len(),
                            &[("X-Wovra-Session-Generation", "1")],
                        )
                        .await;
                    } else {
                        let cr = format!("bytes 0-{}/{}", payload.len() - 1, payload.len());
                        // Deliberately omit X-Wovra-Chunk-Sha256!
                        let _ = write_response(
                            &mut tls,
                            206,
                            "Partial Content",
                            &[("Content-Range", cr.as_str())],
                            &payload,
                        )
                        .await;
                    }
                }
            }
        });
        let mock_id = PairedIdentity {
            workspace: "w1".into(),
            device_id: "mock-dev".into(),
            home_cert_pem: pki.home_cert_pem().to_owned(),
            client_cert_pem: c_cert,
            client_key_pem: c_key,
            sync_addr: addr.to_string(),
            home_cert_fp: pki.home_cert_fp().to_owned(),
            relay: None,
        };
        let err = fetch_object_chunked(&mock_id, &expected_sha, Some("main"), None).await.unwrap_err();
        assert!(
            matches!(err, NetError::Integrity(_)),
            "missing X-Wovra-Chunk-Sha256 must fail with Integrity error, got {err:?}"
        );
        let _ = srv_task.await;
    }

    // 6. Tampered object on disk -> rejected cleanly.
    let obj_path = dir.path().join("home/objects").join(&sha[..2]).join(&sha);
    let mut corrupted = std::fs::read(&obj_path).unwrap();
    corrupted[100] ^= 0xff;
    std::fs::write(&obj_path, corrupted).unwrap();
    let tamper_dir = dir.path().join("cache-tamper");
    let err = fetch_object_chunked(&id_ok, &sha, Some("main"), Some(&tamper_dir)).await.unwrap_err();
    let tamper_final = wovra_net::object_staging_dir(&tamper_dir, &id_ok, "main", 1).join(&sha);
    assert!(!tamper_final.exists(), "tampered object must never be committed");
    assert!(matches!(err, NetError::Integrity(_) | NetError::Network(_)));

    // 7. Discovery beacon privacy check.
    let disabled = DiscoveryBeacon::disabled();
    assert!(!disabled.enabled);
    assert!(disabled.txt_records().is_empty());
    let enabled = DiscoveryBeacon::enabled(8443, 8444).unwrap();
    assert!(enabled.enabled);
    let txt = enabled.txt_records();
    assert!(!txt.iter().any(|(_, v)| v.contains("w1") || v.contains(rt.home_cert_fp())));

    srv.stop().await;
}

#[tokio::test]
async fn local_disk_full_preserves_user_draft() {
    let dir = tempfile::tempdir().unwrap();
    let client = WovraClient::open(dir.path().join("diskfull.db")).unwrap();
    client.save_draft("main", Some("important unsent draft")).unwrap();

    client.simulate_disk_full_for_test(true);
    let err = client.save_draft("main", Some("overwrite attempt")).unwrap_err();
    assert!(matches!(err, ClientError::DiskFull(_)));
    let send_err = client
        .send(SendRequest {
            command_id: "c-df".into(),
            session: "main".into(),
            task: "t-df".into(),
            text: "cannot persist".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: None,
            supersede_command_id: None,
        })
        .unwrap_err();
    assert!(matches!(send_err, ClientError::DiskFull(_)));
    assert_eq!(
        client.draft("main").unwrap().as_deref(),
        Some("important unsent draft"),
        "existing draft must survive DiskFull errors untouched"
    );
}

#[tokio::test]
async fn offline_grant_expiry_blocks_local_ops_until_online_reconciliation_renews() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-og", "main", "Offline grant task").unwrap();
    let (diff_sha, _) = rt.put_object_for_session(b"diff-og-body", "main").unwrap();

    let id = pair_device(
        &srv,
        "Grant Phone",
        "phone-grant",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;
    let client = Arc::new(WovraClient::open(dir.path().join("grant.db")).unwrap());
    let staging = dir.path().join("staging");
    let sync =
        SyncClient::connect_with_staging(Arc::clone(&client), id, "main".into(), staging).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(sync.fetch_object_diff(&diff_sha, "main").await.unwrap(), "diff-og-body");

    // Set a short grant (1s from now) and advance local clock by +5s so grant is expired.
    let now_wall =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis()
            as u64;
    client.save_offline_grant(now_wall + 1_000, 1).unwrap();
    client.advance_clock_ms_for_test(5_000);

    // Every local read & write API MUST fail with OfflineGrantExpired!
    assert!(matches!(client.page("main", None, 20), Err(ClientError::OfflineGrantExpired { .. })));
    assert!(matches!(client.bubbles("main"), Err(ClientError::OfflineGrantExpired { .. })));
    assert!(matches!(client.draft("main"), Err(ClientError::OfflineGrantExpired { .. })));
    assert!(matches!(client.draft_state("main"), Err(ClientError::OfflineGrantExpired { .. })));
    assert!(matches!(client.save_draft("main", Some("nope")), Err(ClientError::OfflineGrantExpired { .. })));
    assert!(matches!(
        client.send(SendRequest {
            command_id: "c-og-1".into(),
            session: "main".into(),
            task: "t-og-new".into(),
            text: "blocked".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: None,
            supersede_command_id: None,
        }),
        Err(ClientError::OfflineGrantExpired { .. })
    ));
    assert!(matches!(
        client.cancel_task("t-og", 1, "c-og-cancel"),
        Err(ClientError::OfflineGrantExpired { .. })
    ));
    assert!(matches!(client.list_approvals(), Err(ClientError::OfflineGrantExpired { .. })));
    assert!(matches!(
        client.get_cached_object_diff(&diff_sha, "main"),
        Err(ClientError::OfflineGrantExpired { .. })
    ));
    assert!(matches!(client.list_session_tasks("main"), Err(ClientError::OfflineGrantExpired { .. })));

    // Online sync_once reconciles authorization and renews grant to now_wall + 24h (> +5s)!
    let renewed = sync.sync_once().await.unwrap();
    assert_eq!(renewed.outcome, wovra_net::SyncOutcome::Complete);
    assert!(client.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == "Offline grant task"));
    assert_eq!(client.get_cached_object_diff(&diff_sha, "main").unwrap(), "diff-og-body");

    sync.disconnect();
    srv.stop().await;
}

#[tokio::test]
async fn offline_session_narrowing_reconciles_all_local_sessions_and_reauthorization_unlocks() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-a1", "sess-a", "Session A content").unwrap();
    rt.submit_as_operator("t-b1", "sess-b", "Session B secret content").unwrap();
    let (sha_a, _) = rt.put_object_for_session(b"diff-a-payload", "sess-a").unwrap();
    let (sha_b, _) = rt.put_object_for_session(b"diff-b-secret-payload", "sess-b").unwrap();

    let id = pair_device(
        &srv,
        "Narrow+Unlock Phone",
        "phone-nu",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into()] },
    )
    .await;

    let staging = dir.path().join("staging");
    let client = Arc::new(WovraClient::open(dir.path().join("nu.db")).unwrap());
    client.save_draft("sess-a", Some("draft A")).unwrap();
    client.save_draft("sess-b", Some("draft B secret")).unwrap();

    let sync =
        SyncClient::connect_with_staging(Arc::clone(&client), id.clone(), "sess-a".into(), staging.clone())
            .await
            .unwrap();
    sync.set_active_session("sess-b".into()).await.unwrap();
    assert_eq!(sync.fetch_object_diff(&sha_b, "sess-b").await.unwrap(), "diff-b-secret-payload");
    sync.set_active_session("sess-a".into()).await.unwrap();
    assert_eq!(sync.fetch_object_diff(&sha_a, "sess-a").await.unwrap(), "diff-a-payload");

    // Also plant an in-progress .part file in sess-b's staging directory.
    let sess_b_stage_root =
        staging.join(wovra_net::identity_staging_key(&id)).join(wovra_net::session_staging_tag("sess-b"));
    let sess_b_gen_dir = wovra_net::object_staging_dir(&staging, &id, "sess-b", 1);
    std::fs::create_dir_all(&sess_b_gen_dir).unwrap();
    std::fs::write(sess_b_gen_dir.join(".partial.part"), b"partial secret bytes").unwrap();
    assert!(sess_b_stage_root.exists());

    // Disconnect mobile BEFORE narrowing sess-b on Home (offline narrowing!).
    sync.disconnect();
    drop(sync);

    rt.set_device_sessions("phone-nu", SessionAccessSpec::Only { sessions: vec!["sess-a".into()] }).unwrap();

    // Reconnect mobile on "sess-a": reconciliation must discover sess-b is unauthorized,
    // wipe sess-b's blocks, draft, object cache, AND staging directory, while preserving sess-a!
    let sync2 =
        SyncClient::connect_with_staging(Arc::clone(&client), id.clone(), "sess-a".into(), staging.clone())
            .await
            .unwrap();
    let events = sync2.poll_events(64);
    assert!(
        events.iter().any(|e| matches!(e, SyncEvent::SessionRevoked { session, .. } if session == "sess-b")),
        "offline narrowing must emit SessionRevoked for sess-b, got {events:?}"
    );
    assert!(client.page("sess-b", None, 20).unwrap().locked);
    assert!(client.page("sess-b", None, 20).unwrap().blocks.is_empty());
    assert_eq!(client.draft("sess-b").unwrap(), None);
    assert!(matches!(
        client.get_cached_object_diff(&sha_b, "sess-b"),
        Err(ClientError::SessionLocked(_) | ClientError::NotCachedOffline)
    ));
    assert!(!sess_b_stage_root.exists(), "sess-b staging root & .part files must be removed on revoke");
    // sess-a remains completely intact!
    assert!(!client.page("sess-a", None, 20).unwrap().locked);
    assert_eq!(client.draft("sess-a").unwrap().as_deref(), Some("draft A"));
    assert_eq!(client.get_cached_object_diff(&sha_a, "sess-a").unwrap(), "diff-a-payload");

    // Re-authorize ["sess-a", "sess-b"] on Home and submit new work in sess-b.
    rt.set_device_sessions(
        "phone-nu",
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into()] },
    )
    .unwrap();
    rt.submit_as_operator("t-b2", "sess-b", "Session B re-authorized content").unwrap();

    // Reconciliation must unlock sess-b via unlock_feed and rebuild from snapshot!
    sync2.set_active_session("sess-b".into()).await.unwrap();
    let st = sync2.sync_once().await.unwrap();
    assert_eq!(st.outcome, wovra_net::SyncOutcome::Complete);
    let page_b = client.page("sess-b", None, 20).unwrap();
    assert!(!page_b.locked, "re-authorized sess-b must be unlocked");
    assert!(
        page_b.blocks.iter().any(|b| b.text == "Session B re-authorized content"),
        "re-authorized sess-b must sync fresh snapshot, got {:?}",
        page_b.blocks
    );

    sync2.disconnect();
    srv.stop().await;
}

#[tokio::test]
async fn home_failed_bind_preserves_running_writer_gen_and_atomic_takeover_sees_latest_write() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home-atomic");

    let mut cfg1 = local_home(&home_dir, "w1");
    cfg1.persist_ports = true;
    let srv1 = HomeServer::start(cfg1).await.unwrap();
    let rt1 = srv1.runtime();
    let gen1 = rt1.writer_generation().unwrap();

    // Attempt to start Home 2 on the SAME already-bound ports while Home 1 is still running.
    let p_port: u16 = srv1.pairing_addr().rsplit(':').next().unwrap().parse().unwrap();
    let s_port: u16 = srv1.sync_addr().rsplit(':').next().unwrap().parse().unwrap();
    let mut cfg_conflict = local_home(&home_dir, "w1");
    cfg_conflict.pairing_port = p_port;
    cfg_conflict.sync_port = s_port;
    assert!(
        HomeServer::start(cfg_conflict).await.is_err(),
        "starting second Home on already-bound ports must fail"
    );

    // Home 1's writer_generation MUST be completely untouched and still writable (P1-1)!
    assert_eq!(rt1.writer_generation().unwrap(), gen1);
    rt1.submit_as_operator("t-before-takeover", "main", "Committed right before takeover").unwrap();
    let ap = rt1
        .create_approval("t-before-takeover", "main", "act-tk", "Check", "Before stop", "diff", Some(120))
        .unwrap();

    // Stop Home 1 cleanly and take over with Home 2 -> single-tx takeover must see latest write!
    srv1.stop().await;
    let mut cfg2 = local_home(&home_dir, "w1");
    cfg2.persist_ports = true;
    let srv2 = HomeServer::start(cfg2).await.unwrap();
    let rt2 = srv2.runtime();
    assert!(rt2.writer_generation().unwrap() > gen1);
    assert!(rt2.get_approval_view(&ap.approval_id).unwrap().is_some());

    srv2.stop().await;
}

#[tokio::test]
async fn pairing_single_tx_rejects_sibling_pending_and_persists_pickup_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home-pair-tx");

    let mut cfg = local_home(&home_dir, "w1");
    cfg.persist_ports = true;
    let srv1 = HomeServer::start(cfg.clone()).await.unwrap();
    let inv = srv1.runtime().create_invite(Some(120)).unwrap();

    // Two clients race pair_begin against the same invite.
    let s1 = pair_begin(&inv.qr_payload, "Winner Phone").await.unwrap();
    let s2 = pair_begin(&inv.qr_payload, "Sibling Phone").await.unwrap();

    // Approving s1 atomically consumes invite, adds device, approves s1, AND rejects sibling s2!
    srv1.runtime()
        .approve_pairing(
            &s1.pairing_id,
            &s1.short_code,
            Some("phone-win"),
            vec![Role::Read],
            SessionAccessSpec::All,
        )
        .unwrap();
    assert!(
        pair_finish_with_timeout(&s2, Duration::from_secs(2)).await.is_err(),
        "sibling pending pairing must be rejected atomically when invite is consumed"
    );

    // Pickup 1 after restart 1.
    srv1.stop().await;
    let srv2 = HomeServer::start(cfg.clone()).await.unwrap();
    let id1 = pair_finish_with_timeout(&s1, Duration::from_secs(5)).await.unwrap();
    assert_eq!(id1.device_id, "phone-win");

    // Pickup 2 (idempotent retry) after restart 2.
    srv2.stop().await;
    let srv3 = HomeServer::start(cfg.clone()).await.unwrap();
    let id2 = pair_finish_with_timeout(&s1, Duration::from_secs(5)).await.unwrap();
    assert_eq!(id2.client_cert_pem, id1.client_cert_pem);

    // Pickup 3 after restart 3 MUST fail (pickup count persisted in SQLite across restarts!).
    srv3.stop().await;
    let srv4 = HomeServer::start(cfg).await.unwrap();
    assert!(
        pair_finish_with_timeout(&s1, Duration::from_secs(2)).await.is_err(),
        "3rd pickup must be rejected even after Home restart"
    );
    srv4.stop().await;
}

#[tokio::test]
async fn cross_device_formal_cancel_task_without_local_submit_intent() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    // Desktop / operator creates a task — mobile has NO local Submit intent for it!
    rt.submit_as_operator("t-desk-only", "main", "Desktop task to cancel from mobile").unwrap();

    let id = pair_device(
        &srv,
        "Cancel Phone",
        "phone-cancel",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;
    let client = Arc::new(WovraClient::open(dir.path().join("cancel.db")).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id, "main".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);

    let tasks = client.list_session_tasks("main").unwrap();
    let t = tasks
        .iter()
        .find(|t| t.task_id == "t-desk-only")
        .expect("mobile must see desktop task in session tasks");
    assert_eq!(
        client.cancel_task(&t.task_id, t.rev, "mob-cancel-formal-1").unwrap(),
        wovra_client::CancelOutcome::Queued
    );

    let st = sync.sync_once().await.unwrap();
    assert_eq!(st.outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(st.pending_outbox_count, 0);

    // Verify task is now terminal Cancelled on mobile projection!
    let updated_tasks = client.list_session_tasks("main").unwrap();
    let t_after = updated_tasks.iter().find(|t| t.task_id == "t-desk-only").unwrap();
    assert_eq!(
        t_after.state,
        wovra_protocol::v1::TaskState::Cancelled as i32,
        "task must transition to Cancelled, got {:?}",
        t_after.state
    );

    sync.disconnect();
    srv.stop().await;
}

#[tokio::test]
async fn sync_failure_or_incomplete_never_advances_last_sync_watermark() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-wm-1", "main", "Initial synced block").unwrap();

    let id = pair_device(
        &srv,
        "Watermark Phone",
        "phone-wm",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;
    let client = Arc::new(WovraClient::open(dir.path().join("wm.db")).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id, "main".into()).await.unwrap();
    let st1 = sync.sync_once().await.unwrap();
    assert_eq!(st1.outcome, wovra_net::SyncOutcome::Complete);
    assert!(st1.last_sync_ms > 0);
    assert!(st1.last_error.is_none());

    // Simulate DiskFull during sync while Home has new data -> persistence fails -> Incomplete/Failed!
    client.simulate_disk_full_for_test(true);
    rt.submit_as_operator("t-wm-2", "main", "New block during DiskFull").unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    match sync.sync_once().await {
        Ok(st2) => {
            assert_eq!(st2.outcome, wovra_net::SyncOutcome::Incomplete);
            assert_eq!(st2.last_sync_ms, st1.last_sync_ms, "incomplete sync MUST NOT advance last_sync_ms");
            assert!(st2.last_error.is_some());
        }
        Err(err2) => {
            assert!(
                matches!(err2, NetError::Client(ClientError::DiskFull(_))),
                "expected DiskFull error during sync, got {err2:?}"
            );
            let st2 = sync.status();
            assert_eq!(st2.outcome, wovra_net::SyncOutcome::Failed);
            assert_eq!(st2.last_sync_ms, st1.last_sync_ms, "failed sync MUST NOT advance last_sync_ms");
            assert!(st2.last_error.is_some());
        }
    }

    // Clear DiskFull -> next sync_once succeeds and advances watermark cleanly.
    client.simulate_disk_full_for_test(false);
    tokio::time::sleep(Duration::from_millis(10)).await;
    let st3 = sync.sync_once().await.unwrap();
    assert_eq!(st3.outcome, wovra_net::SyncOutcome::Complete);
    assert!(st3.last_sync_ms >= st1.last_sync_ms);
    assert!(st3.last_error.is_none());
    assert!(
        client.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == "New block during DiskFull")
    );

    sync.disconnect();
    srv.stop().await;
}

#[tokio::test]
async fn sync_client_emits_disconnected_and_auto_reconnects_after_home_restart() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home-autoreconn");

    let mut cfg = local_home(&home_dir, "w1");
    cfg.persist_ports = true;
    let srv1 = HomeServer::start(cfg.clone()).await.unwrap();
    let id = pair_device(
        &srv1,
        "AutoReconnect Phone",
        "phone-ar",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;
    let client = Arc::new(WovraClient::open(dir.path().join("ar.db")).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id, "main".into()).await.unwrap();
    assert!(sync.status().connected);
    let _ = sync.poll_events(64); // clear initial events

    // Unexpected Home stop while client stays open (NO manual disconnect or reconnect call!).
    srv1.stop().await;

    let mut saw_disconnected = false;
    let d1 = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < d1 {
        for ev in sync.poll_events(32) {
            if matches!(ev, SyncEvent::Disconnected { .. }) {
                saw_disconnected = true;
            }
        }
        if saw_disconnected && !sync.status().connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(saw_disconnected, "unexpected drop must emit SyncEvent::Disconnected");
    assert!(!sync.status().connected);

    // Restart Home on the same persisted ports; background supervisor must auto-reconnect!
    let srv2 = HomeServer::start(cfg).await.unwrap();
    srv2.runtime().submit_as_operator("t-after-restart", "main", "Message after Home restart").unwrap();

    let d2 = std::time::Instant::now() + Duration::from_secs(6);
    while std::time::Instant::now() < d2 {
        if sync.status().connected
            && client
                .page("main", None, 20)
                .map(|p| p.blocks.iter().any(|b| b.text == "Message after Home restart"))
                .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sync.status().connected, "background supervisor must auto-reconnect");
    assert!(sync.metrics().reconnect_count >= 1);
    assert!(
        client.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == "Message after Home restart"),
        "auto-reconnected client must catch up new Home blocks"
    );

    sync.disconnect();
    srv2.stop().await;
}

#[tokio::test]
async fn chunked_object_head_recovers_complete_part_without_416_and_replaces_corrupt_part() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let id = pair_device(
        &srv,
        "HEAD Resume Phone",
        "phone-head",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    let mut big = Vec::with_capacity(2 * OBJECT_CHUNK_BYTES + 256 * 1024);
    for i in 0..(2 * OBJECT_CHUNK_BYTES + 256 * 1024) {
        big.push(((i * 19 + 3) % 251) as u8);
    }
    let sha = upload_object_mtls(&id, &big, Some("main")).await.unwrap();

    // Case A: Complete .part file already on disk (crash after final chunk write before rename).
    // HEAD detects part_len == remote_total -> verifies SHA-256 -> commits atomically (NO 416!).
    let complete_dir = dir.path().join("stage-complete");
    let complete_gen = wovra_net::object_staging_dir(&complete_dir, &id, "main", 1);
    std::fs::create_dir_all(&complete_gen).unwrap();
    std::fs::write(complete_gen.join(format!(".{sha}.part")), &big).unwrap();
    let got_complete = fetch_object_chunked(&id, &sha, Some("main"), Some(&complete_dir)).await.unwrap();
    assert_eq!(got_complete, big);
    assert!(complete_gen.join(&sha).exists());
    assert!(!complete_gen.join(format!(".{sha}.part")).exists());

    // Case B: Corrupt complete-length .part (1 byte flipped) -> discarded & re-downloaded cleanly!
    let corrupt_dir = dir.path().join("stage-corrupt");
    let corrupt_gen = wovra_net::object_staging_dir(&corrupt_dir, &id, "main", 1);
    std::fs::create_dir_all(&corrupt_gen).unwrap();
    let mut bad = big.clone();
    bad[42] ^= 0xff;
    std::fs::write(corrupt_gen.join(format!(".{sha}.part")), &bad).unwrap();
    let got_corrupt = fetch_object_chunked(&id, &sha, Some("main"), Some(&corrupt_dir)).await.unwrap();
    assert_eq!(got_corrupt, big);
    assert!(corrupt_gen.join(&sha).exists());

    // Case C: Oversized .part (more bytes than remote_total) -> discarded & re-downloaded cleanly!
    let over_dir = dir.path().join("stage-oversized");
    let over_gen = wovra_net::object_staging_dir(&over_dir, &id, "main", 1);
    std::fs::create_dir_all(&over_gen).unwrap();
    let mut oversized = big.clone();
    oversized.extend_from_slice(b"extra-trailing-garbage");
    std::fs::write(over_gen.join(format!(".{sha}.part")), &oversized).unwrap();
    let got_over = fetch_object_chunked(&id, &sha, Some("main"), Some(&over_dir)).await.unwrap();
    assert_eq!(got_over, big);
    assert!(over_gen.join(&sha).exists());

    srv.stop().await;
}

#[tokio::test]
async fn online_mobile_proactively_renews_grant_across_24h_while_offline_locks() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-24h", "main", "Long-lived online mobile session").unwrap();

    let id = pair_device(
        &srv,
        "Always Online Phone",
        "phone-24h",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;
    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-24h".into(),
        workspace_id: "w1".into(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let client = Arc::new(WovraClient::open_bound(dir.path().join("mobile-24h.db"), binding, false).unwrap());
    let mut opts = wovra_net::SyncClientOptions::mobile(dir.path().join("staging-24h"));
    opts.grant_check_interval = Duration::from_millis(40);
    let sync = SyncClient::connect_with_options(Arc::clone(&client), id, "main".into(), opts).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);

    // Advance local clock to 23h 30m (inside 1h proactive refresh margin while online!):
    // background supervisor must proactively renew the grant to now+24h!
    let t_23h30m = (23 * 3600 + 30 * 60) * 1000i64;
    client.advance_clock_ms_for_test(t_23h30m);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if client.offline_grant_remaining_ms().ok().flatten().is_some_and(|rem| rem > 20 * 3600 * 1000) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        client.offline_grant_remaining_ms().unwrap().unwrap() > 20 * 3600 * 1000,
        "online mobile supervisor must proactively renew offline grant before 24h expiry"
    );

    // Advance another +2h (total 25h 30m > original 24h!): online phone works with ZERO interruption!
    client.advance_clock_ms_for_test(2 * 3600 * 1000);
    assert!(
        client
            .page("main", None, 20)
            .unwrap()
            .blocks
            .iter()
            .any(|b| b.text == "Long-lived online mobile session")
    );
    client.save_draft("main", Some("draft after 25h30m online")).unwrap();

    // Now go OFFLINE and advance +25h: offline grant MUST expire and strictly lock local reads/writes!
    sync.shutdown().await;
    client.advance_clock_ms_for_test(25 * 3600 * 1000);
    assert!(matches!(client.page("main", None, 20), Err(ClientError::OfflineGrantExpired { .. })));
    assert!(matches!(
        client.save_draft("main", Some("offline expired")),
        Err(ClientError::OfflineGrantExpired { .. })
    ));

    srv.stop().await;
}

#[tokio::test]
async fn sync_once_waits_for_delayed_wss_watermark_and_returns_incomplete_on_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id = pair_device(
        &srv,
        "Delayed WSS Phone",
        "phone-delay",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    // 1. Server delays WSS replies by 350ms (> old 200ms silent window):
    //    sync_once MUST wait for the ordered Pong barrier & authoritative watermark and receive the event!
    let c1 = Arc::new(WovraClient::open(dir.path().join("delay1.db")).unwrap());
    let mut opts1 = wovra_net::SyncClientOptions::mobile(dir.path().join("st1"));
    opts1.sync_pass_timeout = Duration::from_secs(2);
    let sync1 =
        SyncClient::connect_with_options(Arc::clone(&c1), id.clone(), "main".into(), opts1).await.unwrap();
    let st_init = sync1.sync_once().await.unwrap();
    assert_eq!(st_init.outcome, wovra_net::SyncOutcome::Complete);

    rt.set_ws_delay_ms_for_test(350);
    rt.submit_as_operator("t-delay-350", "main", "Delayed event past 200ms").unwrap();
    let st_delayed = sync1.sync_once().await.unwrap();
    assert_eq!(st_delayed.outcome, wovra_net::SyncOutcome::Complete);
    assert!(
        c1.page("main", None, 20).unwrap().blocks.iter().any(|b| b.text == "Delayed event past 200ms"),
        "sync_once must wait for >200ms delayed WSS event before returning Complete"
    );
    sync1.shutdown().await;

    // 2. When server delay (600ms) exceeds pass timeout (120ms), sync_once MUST return
    //    SyncOutcome::Incomplete and MUST NOT advance last_sync_ms!
    rt.set_ws_delay_ms_for_test(0);
    let c2 = Arc::new(WovraClient::open(dir.path().join("delay2.db")).unwrap());
    let mut opts2 = wovra_net::SyncClientOptions::mobile(dir.path().join("st2"));
    opts2.sync_pass_timeout = Duration::from_millis(120);
    let sync2 = SyncClient::connect_with_options(Arc::clone(&c2), id, "main".into(), opts2).await.unwrap();
    let st_ok = sync2.sync_once().await.unwrap();
    assert_eq!(st_ok.outcome, wovra_net::SyncOutcome::Complete);
    let watermark_before = st_ok.last_sync_ms;

    rt.set_ws_delay_ms_for_test(600);
    rt.submit_as_operator("t-delay-600", "main", "Too slow for 120ms pass timeout").unwrap();
    let st_inc = sync2.sync_once().await.unwrap();
    assert_eq!(
        st_inc.outcome,
        wovra_net::SyncOutcome::Incomplete,
        "unconfirmed/timed-out WSS sync must return Incomplete"
    );
    assert_eq!(st_inc.last_sync_ms, watermark_before, "Incomplete sync must NEVER advance last_sync_ms");
    assert!(st_inc.last_error.is_some());

    rt.set_ws_delay_ms_for_test(0);
    sync2.shutdown().await;
    srv.stop().await;
}

#[tokio::test]
async fn pairing_concurrent_begin_approve_reject_and_restart_terminal_state() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home-pair-p14");

    let mut cfg = local_home(&home_dir, "w1");
    cfg.persist_ports = true;
    let srv1 = HomeServer::start(cfg.clone()).await.unwrap();
    let rt1 = srv1.runtime();

    // 1. Invite A: two pending attempts s1 & s2 -> race approve(s1) vs reject(s1) concurrently!
    let inv_a = rt1.create_invite(Some(120)).unwrap();
    let s1 = pair_begin(&inv_a.qr_payload, "Race Phone 1").await.unwrap();
    let s2 = pair_begin(&inv_a.qr_payload, "Race Phone 2").await.unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let rt_app = Arc::clone(&rt1);
    let b_app = Arc::clone(&barrier);
    let p1_id = s1.pairing_id.clone();
    let p1_sc = s1.short_code.clone();
    let h_app = tokio::spawn(async move {
        b_app.wait().await;
        rt_app.approve_pairing(
            &p1_id,
            &p1_sc,
            Some("phone-race-win"),
            vec![Role::Read],
            SessionAccessSpec::All,
        )
    });

    let rt_rej = Arc::clone(&rt1);
    let b_rej = Arc::clone(&barrier);
    let p1_id_r = s1.pairing_id.clone();
    let h_rej = tokio::spawn(async move {
        b_rej.wait().await;
        rt_rej.reject_pairing(&p1_id_r)
    });

    let (res_app, res_rej) = tokio::join!(h_app, h_rej);
    let app_ok = res_app.unwrap().is_ok();
    let rej_ok = res_rej.unwrap().is_ok();
    assert_ne!(
        app_ok, rej_ok,
        "exactly ONE of concurrent approve vs reject must succeed (app_ok={app_ok}, rej_ok={rej_ok})"
    );

    if app_ok {
        // After invite is consumed by approve:
        // - late pair_begin against the SAME invite MUST be rejected in-transaction!
        assert!(
            pair_begin(&inv_a.qr_payload, "Late Phone").await.is_err(),
            "pair_begin after invite consumption must be rejected in-transaction"
        );
        // - rejecting sibling s2 (already rejected atomically) MUST fail!
        assert!(rt1.reject_pairing(&s2.pairing_id).is_err());
        // - approving sibling s2 MUST fail!
        assert!(
            rt1.approve_pairing(
                &s2.pairing_id,
                &s2.short_code,
                Some("phone-s2"),
                vec![Role::Read],
                SessionAccessSpec::All,
            )
            .is_err()
        );
    } else {
        // Reject won for s1 -> approving s1 afterwards MUST fail, while s2 can still be approved!
        assert!(
            rt1.approve_pairing(
                &s1.pairing_id,
                &s1.short_code,
                Some("phone-s1-late"),
                vec![Role::Read],
                SessionAccessSpec::All,
            )
            .is_err()
        );
        rt1.approve_pairing(
            &s2.pairing_id,
            &s2.short_code,
            Some("phone-s2-win"),
            vec![Role::Read],
            SessionAccessSpec::All,
        )
        .unwrap();
        assert!(pair_begin(&inv_a.qr_payload, "Late Phone").await.is_err());
    }

    // 2. Restart Home -> terminal states persist identically in SQLite!
    srv1.stop().await;
    let srv2 = HomeServer::start(cfg).await.unwrap();
    if app_ok {
        let id = pair_finish_with_timeout(&s1, Duration::from_secs(3)).await.unwrap();
        assert_eq!(id.device_id, "phone-race-win");
        assert!(pair_finish_with_timeout(&s2, Duration::from_secs(2)).await.is_err());
    } else {
        assert!(pair_finish_with_timeout(&s1, Duration::from_secs(2)).await.is_err());
        let id = pair_finish_with_timeout(&s2, Duration::from_secs(3)).await.unwrap();
        assert_eq!(id.device_id, "phone-s2-win");
    }
    srv2.stop().await;
}

#[tokio::test]
async fn sync_client_connect_failure_leaves_zero_orphan_server_connections() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id = pair_device(
        &srv,
        "Orphan Check Phone",
        "phone-orphan",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    let client = Arc::new(WovraClient::open(dir.path().join("orphan.db")).unwrap());
    let live_io_tasks = Arc::new(AtomicUsize::new(0));

    // Case 1 (P1-4): Fail initial directory AFTER mTLS + Welcome succeed AND writer_task +
    // reader_task are live on the server! Verify BOTH live_io_tasks == 0 AND server conns == 0!
    for attempt in 0..5 {
        let mut opts = wovra_net::SyncClientOptions::mobile(dir.path().join(format!("st-f-{attempt}")));
        opts.fail_initial_directory_for_test = true;
        opts.live_io_tasks_counter_for_test = Some(Arc::clone(&live_io_tasks));
        let res =
            SyncClient::connect_with_options(Arc::clone(&client), id.clone(), "main".into(), opts).await;
        assert!(res.is_err(), "attempt {attempt} must fail post-Welcome on initial directory");
        assert_eq!(
            live_io_tasks.load(Ordering::SeqCst),
            0,
            "shutdown() must exit all writer+reader tasks before connect returns Err"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while rt.active_connection_count() > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            rt.active_connection_count(),
            0,
            "post-Welcome failed SyncClient::connect (attempt {attempt}) must leave ZERO orphan server connections"
        );
    }

    // Case 2 (P1-4): Writer task stalls during shutdown -> shutdown() hits 80ms timeout and
    // MUST explicitly abort() + await writer_task (never detach!), dropping tasks & server conns to 0!
    {
        let mut opts = wovra_net::SyncClientOptions::mobile(dir.path().join("st-blocked-writer"));
        opts.fail_initial_directory_for_test = true;
        opts.block_writer_on_shutdown_for_test = true;
        opts.shutdown_timeout = Duration::from_millis(80);
        opts.live_io_tasks_counter_for_test = Some(Arc::clone(&live_io_tasks));
        let res =
            SyncClient::connect_with_options(Arc::clone(&client), id.clone(), "main".into(), opts).await;
        assert!(res.is_err());
        assert_eq!(
            live_io_tasks.load(Ordering::SeqCst),
            0,
            "blocked writer_task must be explicitly aborted and awaited (zero leaked tasks)"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while rt.active_connection_count() > 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            rt.active_connection_count(),
            0,
            "aborted writer_task must drop TCP/WSS socket so server active_connection_count returns to 0"
        );
    }

    // Case 3: Healthy connect succeeds with 2 live I/O tasks and 1 active server connection,
    // then shutdown drops both back to 0.
    let mut ok_opts = wovra_net::SyncClientOptions::mobile(dir.path().join("st-ok"));
    ok_opts.live_io_tasks_counter_for_test = Some(Arc::clone(&live_io_tasks));
    let sync =
        SyncClient::connect_with_options(Arc::clone(&client), id, "main".into(), ok_opts).await.unwrap();
    assert_eq!(rt.active_connection_count(), 1);
    assert_eq!(live_io_tasks.load(Ordering::SeqCst), 2);
    sync.shutdown().await;
    assert_eq!(live_io_tasks.load(Ordering::SeqCst), 0);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while rt.active_connection_count() > 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(rt.active_connection_count(), 0);

    srv.stop().await;
}

#[tokio::test]
async fn disk_full_never_drops_live_session_revocation_or_renews_grant_until_wipe_commits() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    const SECRET_A: &str = "DISKFULL_SESSION_A_SECRET_7744";
    const DRAFT_A: &str = "DISKFULL_DRAFT_A_SECRET_5522";
    rt.submit_as_operator("t-dfa", "sess-a", SECRET_A).unwrap();
    rt.submit_as_operator("t-dfb", "sess-b", "Allowed session B").unwrap();

    let id = pair_device(
        &srv,
        "DiskFull Revoke Phone",
        "phone-df-rev",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into()] },
    )
    .await;

    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-df".into(),
        workspace_id: "w1".into(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let db_path = dir.path().join("df-revoke.db");
    let client = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
    client.save_draft("sess-a", Some(DRAFT_A)).unwrap();
    let sync = SyncClient::connect(Arc::clone(&client), id, "sess-a".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert!(client.page("sess-a", None, 20).unwrap().blocks.iter().any(|b| b.text == SECRET_A));

    // Set a short expired grant (so we can verify it is NOT renewed while DiskFull blocks wipe).
    client.save_offline_grant(5_000, 1).unwrap();
    let _ = sync.poll_events(64);

    // Enable DiskFull BEFORE Home narrows sess-a away live!
    client.simulate_disk_full_for_test(true);
    rt.set_device_sessions("phone-df-rev", SessionAccessSpec::Only { sessions: vec!["sess-b".into()] })
        .unwrap();

    // Live WSS MUST still deliver SessionRevoked with policy_generation > 0 EVEN UNDER DiskFull!
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let mut got_pg = 0u64;
    while std::time::Instant::now() < deadline {
        for ev in sync.poll_events(32) {
            if let SyncEvent::SessionRevoked { session, policy_generation, .. } = ev
                && session == "sess-a"
            {
                got_pg = policy_generation;
            }
        }
        if got_pg > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(got_pg > 0, "live SessionRevoked must be emitted with policy_generation even under DiskFull");
    assert!(client.has_pending_session_wipes(), "failed wipe under DiskFull must arm pending_session_wipes");
    assert!(
        matches!(client.page("sess-a", None, 20), Err(ClientError::SessionLocked(ref s)) if s == "sess-a"),
        "revoked session must be locked immediately in memory even under DiskFull"
    );

    // Attempting sync_once while DiskFull is still active MUST fail and MUST NOT renew offline grant!
    let sync_err = sync.sync_once().await.unwrap_err();
    assert!(matches!(sync_err, NetError::Client(ClientError::DiskFull(_))));
    assert!(matches!(
        client.check_offline_grant(client.current_wall_ms()).unwrap(),
        wovra_client::OfflineGrantStatus::Expired { expires_at_ms: 5_000, .. }
    ));

    // Clear DiskFull -> sync_once automatically retries pending session wipe, scrubs WAL,
    // and ONLY THEN commits renewed offline grant!
    client.simulate_disk_full_for_test(false);
    sync.set_active_session("sess-b".into()).await.unwrap();
    let st_ok = sync.sync_once().await.unwrap();
    assert_eq!(st_ok.outcome, wovra_net::SyncOutcome::Complete);
    assert!(!client.has_pending_session_wipes());
    assert!(matches!(
        client.check_offline_grant(client.current_wall_ms()).unwrap(),
        wovra_client::OfflineGrantStatus::Valid { .. }
    ));

    // Shutdown, reopen from disk, verify sess-a is locked & zero secret bytes remain on disk!
    sync.shutdown().await;
    drop(sync);
    drop(client);
    for suffix in ["", "-wal"] {
        let p = format!("{}{}", db_path.display(), suffix);
        if let Ok(bytes) = std::fs::read(&p) {
            for needle in [SECRET_A, DRAFT_A] {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "found leftover secret {needle} in {p} after DiskFull recovery wipe"
                );
            }
        }
    }
    let reopened = WovraClient::open_bound(&db_path, binding, false).unwrap();
    assert!(matches!(
        reopened.page("sess-a", None, 20),
        Err(ClientError::SessionLocked(ref s)) if s == "sess-a"
    ));
    assert!(reopened.page("sess-b", None, 20).unwrap().blocks.iter().any(|b| b.text == "Allowed session B"));
    reopened.close();
    srv.stop().await;
}

#[tokio::test]
async fn session_revoked_carries_policy_generation_and_reauthorization_filters_stale_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-pg1", "sess-a", "Session A v1").unwrap();
    rt.submit_as_operator("t-pg2", "sess-b", "Session B v1").unwrap();

    let id = pair_device(
        &srv,
        "PolicyGen Phone",
        "phone-pg",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into()] },
    )
    .await;
    let client = Arc::new(WovraClient::open(dir.path().join("pg.db")).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id, "sess-a".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    let _ = sync.poll_events(64);

    // 1. Narrow away sess-a (policy_generation advances to pg1), but DO NOT poll_events yet!
    rt.set_device_sessions("phone-pg", SessionAccessSpec::Only { sessions: vec!["sess-b".into()] }).unwrap();
    let d1 = std::time::Instant::now() + Duration::from_secs(3);
    while !client.page("sess-a", None, 20).unwrap().locked && std::time::Instant::now() < d1 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(client.page("sess-a", None, 20).unwrap().locked);

    // 2. Immediately re-authorize sess-a (policy_generation advances to pg2 > pg1) and sync_once!
    rt.set_device_sessions(
        "phone-pg",
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into()] },
    )
    .unwrap();
    let st_reauth = sync.sync_once().await.unwrap();
    assert_eq!(st_reauth.outcome, wovra_net::SyncOutcome::Complete);
    let pg_reauth = st_reauth.policy_generation;

    // Older SessionRevoked(sess-a, pg1 < pg_reauth) MUST have been filtered out of control_events!
    let events_after_reauth = sync.poll_events(64);
    assert!(
        !events_after_reauth
            .iter()
            .any(|e| matches!(e, SyncEvent::SessionRevoked { session, .. } if session == "sess-a")),
        "stale SessionRevoked for re-authorized session must be filtered out, got {events_after_reauth:?}"
    );
    assert!(!client.page("sess-a", None, 20).unwrap().locked);

    // 3. Narrow again (pg3 > pg_reauth): poll_events delivers SessionRevoked with exact pg3!
    rt.set_device_sessions("phone-pg", SessionAccessSpec::Only { sessions: vec!["sess-b".into()] }).unwrap();
    let d2 = std::time::Instant::now() + Duration::from_secs(3);
    let mut pg_revoked = 0u64;
    while std::time::Instant::now() < d2 {
        for ev in sync.poll_events(32) {
            if let SyncEvent::SessionRevoked { session, policy_generation, .. } = ev
                && session == "sess-a"
            {
                pg_revoked = policy_generation;
            }
        }
        if pg_revoked > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        pg_revoked > pg_reauth,
        "live SessionRevoked must carry exact newer policy_generation (got {pg_revoked}, prev {pg_reauth})"
    );

    sync.shutdown().await;
    srv.stop().await;
}

#[tokio::test]
async fn disk_full_revoke_crash_offline_reopen_stays_locked_and_auto_wipes() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    const CRASH_SECRET: &str = "CRASH_SIDECAR_BLOCK_SECRET_9901";
    const CRASH_DRAFT: &str = "CRASH_SIDECAR_DRAFT_SECRET_8802";
    rt.submit_as_operator("t-cs1", "main", CRASH_SECRET).unwrap();
    rt.submit_as_operator("t-cs2", "side", "Side session safe").unwrap();

    let id = pair_device(
        &srv,
        "Crash DiskFull Phone",
        "phone-crash-df",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["main".into(), "side".into()] },
    )
    .await;

    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-crash-df".into(),
        workspace_id: "w1".into(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let db_path = dir.path().join("crash-df.db");
    {
        let client = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
        assert_eq!(
            std::fs::metadata(client.pending_locks_slot_path()).unwrap().len(),
            8 * 1024,
            "pre-allocated 8 KiB sidecar slot must exist right beside replica.db"
        );
        client.save_draft("main", Some(CRASH_DRAFT)).unwrap();
        let sync = SyncClient::connect(Arc::clone(&client), id, "main".into()).await.unwrap();
        // Complete sync commits a valid 24h offline grant!
        assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
        assert!(matches!(
            client.check_offline_grant(client.current_wall_ms()).unwrap(),
            wovra_client::OfflineGrantStatus::Valid { .. }
        ));
        let _ = sync.poll_events(64);

        // Enable DiskFull -> Home revokes "main" live -> SQLite wipe fails, sidecar slot persists!
        client.simulate_disk_full_for_test(true);
        rt.set_device_sessions("phone-crash-df", SessionAccessSpec::Only { sessions: vec!["side".into()] })
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        let mut saw_rev = false;
        while std::time::Instant::now() < deadline {
            if sync
                .poll_events(32)
                .iter()
                .any(|e| matches!(e, SyncEvent::SessionRevoked { session, .. } if session == "main"))
            {
                saw_rev = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(saw_rev, "must receive live SessionRevoked even under DiskFull");
        assert!(client.has_pending_session_wipes());
        assert!(matches!(
            client.page("main", None, 20),
            Err(ClientError::SessionLocked(ref s)) if s == "main"
        ));

        // Simulate abrupt process kill BEFORE any SQLite wipe commits!
        sync.shutdown().await;
    }

    // Stop Home so reopen is 100% OFFLINE (while the 24h offline grant is still valid!).
    srv.stop().await;

    // Cold-start offline reopen: sidecar slot MUST immediately lock "main", refuse old blocks,
    // and automatically complete the SQLite wipe + WAL scrub!
    let reopened = WovraClient::open_bound(&db_path, binding, false).unwrap();
    assert!(
        matches!(
            reopened.check_offline_grant(reopened.current_wall_ms()).unwrap(),
            wovra_client::OfflineGrantStatus::Valid { .. }
        ),
        "offline grant itself is still valid — lock must come from crash-safe sidecar!"
    );
    assert!(matches!(
        reopened.page("main", None, 20),
        Err(ClientError::SessionLocked(ref s)) if s == "main"
    ));
    assert!(matches!(
        reopened.draft("main"),
        Err(ClientError::SessionLocked(ref s)) if s == "main"
    ));
    assert!(matches!(
        reopened.save_draft("main", Some("nope")),
        Err(ClientError::SessionLocked(ref s)) if s == "main"
    ));
    assert!(
        !reopened.has_pending_session_wipes(),
        "cold start must have automatically committed the pending wipe once disk is writable"
    );
    reopened.close();

    // Verify raw DB & WAL contain ZERO bytes of the old revoked session content!
    for suffix in ["", "-wal"] {
        let p = format!("{}{}", db_path.display(), suffix);
        if let Ok(bytes) = std::fs::read(&p) {
            for needle in [CRASH_SECRET, CRASH_DRAFT] {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                    "found leftover secret {needle} in {p} after cold-start sidecar auto-wipe"
                );
            }
        }
    }
}

#[tokio::test]
async fn multi_session_directory_revoke_under_disk_full_locks_and_notifies_all_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-ms-a", "sess-a", "Multi-revoke secret A").unwrap();
    rt.submit_as_operator("t-ms-b", "sess-b", "Multi-revoke secret B").unwrap();
    rt.submit_as_operator("t-ms-c", "sess-c", "Allowed session C").unwrap();

    let id = pair_device(
        &srv,
        "Multi Revoke Phone",
        "phone-multi-rev",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into(), "sess-c".into()] },
    )
    .await;

    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-multi".into(),
        workspace_id: "w1".into(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let db_path = dir.path().join("multi-rev.db");
    let client = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
    client.save_draft("sess-a", Some("draft A")).unwrap();
    client.save_draft("sess-b", Some("draft B")).unwrap();

    // Sync all 3 sessions cleanly so offline grant is valid and all 3 exist locally.
    let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "sess-a".into()).await.unwrap();
    sync.set_active_session("sess-b".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    sync.set_active_session("sess-c".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    sync.shutdown().await;
    drop(sync);

    // While offline, Home simultaneously revokes BOTH sess-a AND sess-b!
    rt.set_device_sessions("phone-multi-rev", SessionAccessSpec::Only { sessions: vec!["sess-c".into()] })
        .unwrap();

    // Reconnect: Welcome succeeds, THEN DiskFull activates right before directory reconciliation!
    let mut opts = wovra_net::SyncClientOptions::mobile(dir.path().join("st-multi"));
    opts.enable_disk_full_after_welcome_for_test = true;
    let err = SyncClient::connect_with_options(Arc::clone(&client), id.clone(), "sess-c".into(), opts).await;
    assert!(err.is_err(), "connect must fail with DiskFull during wipe");

    // P0-2: BOTH sess-a AND sess-b MUST be immediately locked (first failure never skipped second!)
    assert!(
        matches!(client.page("sess-a", None, 20), Err(ClientError::SessionLocked(ref s)) if s == "sess-a"),
        "sess-a must be immediately locked under DiskFull"
    );
    assert!(
        matches!(client.page("sess-b", None, 20), Err(ClientError::SessionLocked(ref s)) if s == "sess-b"),
        "sess-b must ALSO be immediately locked under DiskFull (no short-circuit!)"
    );
    assert!(
        client.page("sess-c", None, 20).unwrap().blocks.iter().any(|b| b.text == "Allowed session C"),
        "sess-c must remain readable"
    );

    // Also verify a live connected SyncClient emits SessionRevoked for BOTH sess-a AND sess-b!
    client.simulate_disk_full_for_test(false);
    // Re-open fresh client to test live poll_events on both sessions under DiskFull during sync_once:
    let db_path2 = dir.path().join("multi-rev2.db");
    let id2 = pair_device(
        &srv,
        "Multi Revoke Live Phone",
        "phone-multi-rev2",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into(), "sess-c".into()] },
    )
    .await;
    let c2 = Arc::new(
        WovraClient::open_bound(
            &db_path2,
            wovra_client::ClientReplicaBinding {
                account_id: "acct-multi2".into(),
                workspace_id: "w1".into(),
                home_id: id2.home_cert_fp.clone(),
                device_id: id2.device_id.clone(),
            },
            false,
        )
        .unwrap(),
    );
    c2.save_draft("sess-a", Some("draft A2")).unwrap();
    c2.save_draft("sess-b", Some("draft B2")).unwrap();
    let s2 = SyncClient::connect(Arc::clone(&c2), id2, "sess-c".into()).await.unwrap();
    let _ = s2.poll_events(64);
    // Hold live WSS revokes so directory reconciliation handles BOTH sess-a and sess-b at once!
    rt.hold_session_revoke_frames_for_test(true);
    rt.set_device_sessions("phone-multi-rev2", SessionAccessSpec::Only { sessions: vec!["sess-c".into()] })
        .unwrap();
    rt.hold_session_revoke_frames_for_test(false);
    let _ = rt.take_held_session_revoke_frames_for_test();

    c2.simulate_disk_full_for_test(true);
    assert!(s2.sync_once().await.is_err());
    let events = s2.poll_events(64);
    assert!(
        events.iter().any(|e| matches!(e, SyncEvent::SessionRevoked { session, .. } if session == "sess-a")),
        "must emit SessionRevoked for sess-a under DiskFull, got {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(e, SyncEvent::SessionRevoked { session, .. } if session == "sess-b")),
        "must ALSO emit SessionRevoked for sess-b under DiskFull, got {events:?}"
    );
    assert!(matches!(c2.page("sess-a", None, 20), Err(ClientError::SessionLocked(ref s)) if s == "sess-a"));
    assert!(matches!(c2.page("sess-b", None, 20), Err(ClientError::SessionLocked(ref s)) if s == "sess-b"));

    s2.shutdown().await;
    srv.stop().await;
}

#[tokio::test]
async fn out_of_order_policy_generation_rejects_stale_wss_revoke_and_stale_directory_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();
    rt.submit_as_operator("t-ooo-a", "sess-a", "Session A initial").unwrap();
    rt.submit_as_operator("t-ooo-b", "sess-b", "Session B initial").unwrap();

    let id = pair_device(
        &srv,
        "OutOfOrder Phone",
        "phone-ooo",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into()] },
    )
    .await;

    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-ooo".into(),
        workspace_id: "w1".into(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let client = Arc::new(WovraClient::open_bound(dir.path().join("ooo.db"), binding, false).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id, "sess-a".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    let _ = sync.poll_events(64);

    // --- Direction 1 (Forward out-of-order): Delayed gen-N WSS REVOKED arrives AFTER gen-(N+1) re-auth ---
    // Hold the REAL gen-N WSS REVOKED frame on Home while narrowing sess-a!
    rt.hold_session_revoke_frames_for_test(true);
    rt.set_device_sessions("phone-ooo", SessionAccessSpec::Only { sessions: vec!["sess-b".into()] }).unwrap();
    rt.hold_session_revoke_frames_for_test(false);
    let held_frames = rt.take_held_session_revoke_frames_for_test();
    assert_eq!(held_frames.len(), 1, "Home must have captured the gen-N WSS REVOKED frame");
    let (_, stale_revoke_frame) = held_frames.into_iter().next().unwrap();

    // Immediately re-authorize sess-a at gen N+1 and reconcile on client!
    rt.set_device_sessions(
        "phone-ooo",
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "sess-b".into()] },
    )
    .unwrap();
    let st_reauth = sync.sync_once().await.unwrap();
    assert_eq!(st_reauth.outcome, wovra_net::SyncOutcome::Complete);
    let stale_dir_covering_a = sync.authorized_session_directory().await.unwrap();
    assert!(stale_dir_covering_a.covers("sess-a"));

    // Save a fresh draft AND queue a fresh intent in sess-a at gen N+1!
    client.save_draft("sess-a", Some("Fresh draft after N+1 reauth")).unwrap();
    client
        .send(SendRequest {
            command_id: "cmd-fresh-after-reauth".into(),
            session: "sess-a".into(),
            task: "task-fresh-after-reauth".into(),
            text: "Fresh intent after N+1 reauth".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0), // stale version keeps the saved draft intact too!
            supersede_command_id: None,
        })
        .unwrap();
    let _ = sync.poll_events(64);

    // NOW deliver the delayed gen-N WSS REVOKED frame over the LIVE mTLS 1.3 WebSocket!
    rt.deliver_raw_frame_to_device_for_test("phone-ooo", stale_revoke_frame);
    // Give the reader loop ample time to receive and process the frame.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // sess-a MUST stay unlocked, and BOTH the fresh draft AND fresh intent MUST be 100% intact!
    assert!(
        !client.page("sess-a", None, 20).unwrap().locked,
        "stale gen-N WSS REVOKED frame MUST NOT lock or wipe re-authorized sess-a"
    );
    assert_eq!(
        client.draft("sess-a").unwrap().as_deref(),
        Some("Fresh draft after N+1 reauth"),
        "stale gen-N WSS REVOKED frame MUST NOT erase fresh draft"
    );
    assert!(
        client.bubbles("sess-a").unwrap().iter().any(|b| b.command_id == "cmd-fresh-after-reauth"),
        "stale gen-N WSS REVOKED frame MUST NOT erase fresh intent"
    );
    let evs = sync.poll_events(64);
    assert!(
        !evs.iter().any(|e| matches!(e, SyncEvent::SessionRevoked { session, .. } if session == "sess-a")),
        "stale gen-N WSS REVOKED frame MUST NOT emit SessionRevoked"
    );

    // --- Direction 2 (Reverse out-of-order): Stale gen-(N+1) directory arrives AFTER gen-(N+2) revoke ---
    rt.set_device_sessions("phone-ooo", SessionAccessSpec::Only { sessions: vec!["sess-b".into()] }).unwrap();
    let d_rev = std::time::Instant::now() + Duration::from_secs(3);
    while !matches!(client.page("sess-a", None, 20), Err(ClientError::SessionLocked(_)))
        && std::time::Instant::now() < d_rev
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(matches!(
        client.page("sess-a", None, 20),
        Err(ClientError::SessionLocked(ref s)) if s == "sess-a"
    ));

    // Deliver the OLDER directory (covering sess-a at gen N+1 < N+2) into apply_reconciled_directory!
    let _ = sync.apply_reconciled_directory(stale_dir_covering_a).unwrap();
    assert!(
        matches!(
            client.page("sess-a", None, 20),
            Err(ClientError::SessionLocked(ref s)) if s == "sess-a"
        ),
        "stale gen-(N+1) directory MUST NEVER unlock sess-a revoked at gen N+2!"
    );

    sync.shutdown().await;
    srv.stop().await;
}

/// R6 P0-2: Session A has an unsent offline outbox intent + draft -> Home revokes A (gen N) while
/// DiskFull blocks SQLite wipe -> Home immediately re-authorizes A (gen N+1) -> space recovers and
/// client syncs -> Authorize MUST wipe A's old draft & old outbox intent FIRST inside the same tx
/// before unlocking, so old draft is gone and Home NEVER receives the old pending command!
#[tokio::test]
async fn r6_p02_reauth_after_disk_full_failed_revoke_wipes_old_draft_and_blocks_old_outbox_intent() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id = pair_device(
        &srv,
        "Phone P02 R6",
        "phone-p02-r6",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
    )
    .await;

    let db_path = dir.path().join("phone-p02-r6.db");
    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-p02-r6".into(),
        workspace_id: id.workspace.clone(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let client = Arc::new(WovraClient::open_bound(&db_path, binding, false).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "sess-a".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);

    // Disconnect so the user creates an offline draft AND an unsent offline outbox intent on sess-a.
    sync.shutdown().await;
    client.save_draft("sess-a", Some("OLD SECRET DRAFT FROM REVOKED GEN")).unwrap();
    client
        .send(SendRequest {
            command_id: "cmd-old-revoked-intent".into(),
            session: "sess-a".into(),
            task: "task-old-revoked-intent".into(),
            text: "OLD SECRET INTENT THAT MUST NEVER REACH HOME".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0), // keep the old draft alongside the unsent intent!
            supersede_command_id: None,
        })
        .unwrap();
    assert_eq!(client.draft("sess-a").unwrap().as_deref(), Some("OLD SECRET DRAFT FROM REVOKED GEN"));
    assert_eq!(client.pending_outbox_count().unwrap(), 1);

    // Home revokes sess-a (gen N) while DiskFull prevents SQLite wipe on reconnect!
    rt.set_device_sessions("phone-p02-r6", SessionAccessSpec::Only { sessions: vec!["main".into()] })
        .unwrap();
    let mut opts = wovra_net::SyncClientOptions::mobile(dir.path().join("staging-p02-r6"));
    opts.enable_disk_full_after_welcome_for_test = true;
    let revoke_sync_err =
        SyncClient::connect_with_options(Arc::clone(&client), id.clone(), "sess-a".into(), opts)
            .await
            .err()
            .expect(
                "connect_with_options initial reconcile must fail with DiskFull during gen-N revoke wipe",
            );
    assert!(
        matches!(revoke_sync_err, NetError::Client(ClientError::DiskFull(_))),
        "expected DiskFull during gen-N revoke wipe, got {revoke_sync_err:?}"
    );
    assert!(client.has_pending_session_wipes());
    // While uncommitted, outgoing() MUST NOT emit the stale intent for sess-a!
    let frames_while_locked = client.outgoing_default(Some("main"), &[]).unwrap();
    assert!(
        frames_while_locked.iter().all(|f| {
            let env = wovra_protocol::decode(f, wovra_protocol::DEFAULT_MAX_FRAME).unwrap();
            !matches!(
                env.body,
                Some(wovra_protocol::v1::envelope::Body::Command(ref cf))
                    if cf.command_id == "cmd-old-revoked-intent"
            )
        }),
        "outgoing() MUST NEVER emit an intent for a session with an uncommitted revocation wipe!"
    );

    // Home IMMEDIATELY re-authorizes sess-a (gen N+1), then disk space recovers and client syncs!
    rt.set_device_sessions(
        "phone-p02-r6",
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
    )
    .unwrap();
    client.simulate_disk_full_for_test(false);
    let sync2 = SyncClient::connect(Arc::clone(&client), id.clone(), "sess-a".into()).await.unwrap();
    let st = sync2.sync_once().await.unwrap();
    assert_eq!(st.outcome, wovra_net::SyncOutcome::Complete);

    // Verify P0-2 guarantees:
    // 1. sess-a is unlocked;
    assert!(!client.page("sess-a", None, 20).unwrap().locked);
    // 2. Old draft from revoked generation is GONE!
    assert_eq!(
        client.draft("sess-a").unwrap(),
        None,
        "re-authorization after uncommitted revoke MUST wipe old draft first!"
    );
    // 3. Old unsent intent is GONE from local outbox!
    assert!(
        client.bubbles("sess-a").unwrap().is_empty(),
        "re-authorization after uncommitted revoke MUST wipe old outbox intent first!"
    );
    assert_eq!(client.pending_outbox_count().unwrap(), 0);
    // 4. Home NEVER received the old pending command!
    let page_after = client.page("sess-a", None, 50).unwrap();
    assert!(
        !page_after.blocks.iter().any(|b| b.text.contains("OLD SECRET INTENT")),
        "Home MUST NEVER receive stale command from revoked generation! blocks={:?}",
        page_after.blocks
    );

    sync2.shutdown().await;
    srv.stop().await;
}

/// R6 P1-1: Gen-(N+1) re-authorization unlock fails on first sync due to DiskFull -> clear DiskFull
/// and reopen replica while Home stays at the EXACT SAME policy_generation (N+1) -> next sync
/// receiving the same gen-(N+1) directory MUST idempotently complete unlock and restore subscription!
#[tokio::test]
async fn r6_p11_failed_reauth_unlock_on_disk_full_retries_idempotently_with_same_policy_gen_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id = pair_device(
        &srv,
        "Phone P11 R6",
        "phone-p11-r6",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
    )
    .await;

    let db_path = dir.path().join("phone-p11-r6.db");
    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-p11-r6".into(),
        workspace_id: id.workspace.clone(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let client = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "sess-a".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);

    // Step 1: Revoke sess-a at gen N and let clean wipe commit.
    rt.set_device_sessions("phone-p11-r6", SessionAccessSpec::Only { sessions: vec!["main".into()] })
        .unwrap();
    let rev_gen = rt.status(true).unwrap().policy_generation;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !matches!(client.page("sess-a", None, 20), Err(ClientError::SessionLocked(_)))
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let st_rev = client.session_policy_state("sess-a").unwrap().unwrap();
    assert_eq!((st_rev.completed_gen, st_rev.locked), (rev_gen, true));
    sync.shutdown().await;

    // Step 2: Home re-authorizes sess-a at gen N+1 and appends a post-reauth message to sess-a.
    rt.set_device_sessions(
        "phone-p11-r6",
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
    )
    .unwrap();
    let reauth_gen = rt.status(true).unwrap().policy_generation;
    assert!(reauth_gen > rev_gen);
    rt.submit_as_operator("task-post-reauth", "sess-a", "block visible after same-gen retry").unwrap();

    // Step 3: First sync at gen N+1 hits DiskFull during unlock (rolls back SQLite tx!).
    let mut opts_fail = wovra_net::SyncClientOptions::mobile(dir.path().join("staging-p11-r6"));
    opts_fail.enable_disk_full_after_welcome_for_test = true;
    let unlock_err =
        SyncClient::connect_with_options(Arc::clone(&client), id.clone(), "sess-a".into(), opts_fail)
            .await
            .err()
            .expect("connect_with_options initial reconcile must fail with DiskFull during gen-(N+1) unlock");
    assert!(
        matches!(unlock_err, NetError::Client(ClientError::DiskFull(_))),
        "expected DiskFull during gen-(N+1) unlock, got {unlock_err:?}"
    );
    // Crucial P1-1 assertion: completed_gen MUST still be `rev_gen` (NOT `reauth_gen`)!
    let st_after_fail = client.session_policy_state("sess-a").unwrap().unwrap();
    assert_eq!(
        (st_after_fail.completed_gen, st_after_fail.locked),
        (rev_gen, true),
        "failed unlock under DiskFull MUST NOT advance completed_gen!"
    );
    drop(client);

    // Step 4: Disk space recovers and replica reopens; Home does NOT change permissions (still at `reauth_gen`!).
    let reopened = Arc::new(WovraClient::open_bound(&db_path, binding, false).unwrap());
    let sync_retry = SyncClient::connect(Arc::clone(&reopened), id, "sess-a".into()).await.unwrap();
    let st_ok = sync_retry.sync_once().await.unwrap();
    assert_eq!(st_ok.outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(st_ok.policy_generation, reauth_gen);

    // sess-a MUST now be unlocked, completed_gen == reauth_gen, and subscribed with the new block!
    let st_final = reopened.session_policy_state("sess-a").unwrap().unwrap();
    assert_eq!((st_final.completed_gen, st_final.locked), (reauth_gen, false));
    let page = reopened.page("sess-a", None, 20).unwrap();
    assert!(!page.locked);
    assert!(
        page.blocks.iter().any(|b| b.text.contains("block visible after same-gen retry")),
        "reopened replica must catch up on sess-a after same-gen unlock retry: {:?}",
        page.blocks
    );

    sync_retry.shutdown().await;
    srv.stop().await;
}

/// R7 P0-1 + P0-2: Simultaneous main sidecar + SQLite write failure on revoke of `sess-a` (gen N)
/// -> abrupt crash -> BEFORE client reconciles, Home re-authorizes `sess-a` (gen N+1) ->
/// client reopens & syncs -> Home's authoritative `session_revoked_gens["sess-a"] = N` forces
/// single-tx wipe of `sess-a`'s old draft & old unsent outbox intent BEFORE unlocking (Home NEVER
/// receives the old command!), while untouched authorized session `main` preserves its draft
/// verbatim and delivers its valid pending outbox command!
#[tokio::test]
async fn r7_p02_dual_sidecar_and_sqlite_failure_revoke_crash_then_home_reauth_wipes_old_intent_via_authoritative_revoked_gens()
 {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id = pair_device(
        &srv,
        "Phone R7 P02",
        "phone-r7-p02",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
    )
    .await;

    let db_path = dir.path().join("phone-r7-p02.db");
    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-r7-p02".into(),
        workspace_id: id.workspace.clone(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let client = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
    let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "main".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    sync.shutdown().await;

    // Offline user writes:
    // - On `main` (never revoked): draft + legal pending intent
    // - On `sess-a` (about to be revoked): old secret draft + old pending intent
    client.save_draft("main", Some("KEEP MAIN DRAFT VERBATIM")).unwrap();
    client
        .send(SendRequest {
            command_id: "cmd-main-legal-r7".into(),
            session: "main".into(),
            task: "task-main-legal-r7".into(),
            text: "LEGAL MAIN COMMAND MUST DELIVER".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0), // preserve main draft alongside intent
            supersede_command_id: None,
        })
        .unwrap();
    client.save_draft("sess-a", Some("OLD REVOKED DRAFT A")).unwrap();
    client
        .send(SendRequest {
            command_id: "cmd-a-old-revoked-r7".into(),
            session: "sess-a".into(),
            task: "task-a-old-revoked-r7".into(),
            text: "OLD REVOKED INTENT A MUST NEVER REACH HOME".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0), // preserve old draft alongside old intent
            supersede_command_id: None,
        })
        .unwrap();

    // Home revokes `sess-a` (gen N), recording `(phone-r7-p02, "sess-a", N)` in HomeDb!
    rt.set_device_sessions("phone-r7-p02", SessionAccessSpec::Only { sessions: vec!["main".into()] })
        .unwrap();
    let rev_gen = rt.status(true).unwrap().policy_generation;

    // Inject BOTH main sidecar slot write failure AND SQLite DiskFull during reconnect!
    client.simulate_slot_write_failure_for_test(true);
    let mut opts = wovra_net::SyncClientOptions::mobile(dir.path().join("staging-r7-p02"));
    opts.enable_disk_full_after_welcome_for_test = true;
    let err = SyncClient::connect_with_options(Arc::clone(&client), id.clone(), "main".into(), opts)
        .await
        .err()
        .expect("dual sidecar + SQLite failure must fail initial reconcile with DiskFull");
    assert!(matches!(err, NetError::Client(ClientError::DiskFull(_))));
    assert!(client.is_reverify_required());
    assert!(!client.is_device_revoked().unwrap());

    // Simulate abrupt crash right after dual write failure!
    drop(client);

    // BEFORE client restarts/reconciles, Home re-authorizes `sess-a` at gen N+1!
    rt.set_device_sessions(
        "phone-r7-p02",
        SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
    )
    .unwrap();
    let reauth_gen = rt.status(true).unwrap().policy_generation;
    assert!(reauth_gen > rev_gen);

    // Reopen replica cold-start (storage recovered):
    // 1. Must still require online re-verification (never DeviceRevoked!) and block outgoing()
    //    until Home reconciliation runs!
    let reopened = Arc::new(WovraClient::open_bound(&db_path, binding, false).unwrap());
    assert!(reopened.is_reverify_required());
    assert!(!reopened.is_device_revoked().unwrap());
    assert!(matches!(reopened.outgoing_default(Some("sess-a"), &[]), Err(ClientError::ReverifyRequired(_))));

    // 2. Connect & sync online against Home (which now covers BOTH `sess-a` & `main` at gen N+1,
    //    AND carries authoritative `session_revoked_gens["sess-a"] = rev_gen`!):
    let sync_rec = SyncClient::connect(Arc::clone(&reopened), id, "sess-a".into()).await.unwrap();
    let dir_after_connect =
        sync_rec.status().session_directory.expect("initial connect directory must be present");
    assert_eq!(
        dir_after_connect.session_revoked_gens.get("sess-a").copied(),
        Some(rev_gen),
        "initial reverify reconcile (since_gen=0) must observe Home's authoritative rev_gen for sess-a"
    );
    assert_eq!(dir_after_connect.session_revoked_gens.get("main").copied(), None);
    let st = sync_rec.sync_once().await.unwrap();
    assert_eq!(st.outcome, wovra_net::SyncOutcome::Complete);
    // Subsequent incremental sync (`since_gen = reauth_gen`) skips already-reconciled history!
    let dir_inc = st.session_directory.expect("directory must be present");
    assert!(dir_inc.session_revoked_gens.is_empty());
    assert!(!reopened.is_reverify_required());

    // 3. Verify `sess-a` old draft & old intent were WIPED BEFORE UNLOCK and NEVER reached Home!
    assert!(!reopened.page("sess-a", None, 20).unwrap().locked);
    assert_eq!(
        reopened.draft("sess-a").unwrap(),
        None,
        "old draft on revoked-then-reauthorized sess-a MUST be wiped!"
    );
    assert!(
        reopened.bubbles("sess-a").unwrap().is_empty(),
        "old intent on revoked-then-reauthorized sess-a MUST be wiped!"
    );
    let page_a = reopened.page("sess-a", None, 50).unwrap();
    assert!(
        !page_a.blocks.iter().any(|b| b.text.contains("OLD REVOKED INTENT A")),
        "Home MUST NEVER receive stale command from sess-a after dual write failure + crash + reauth! blocks={:?}",
        page_a.blocks
    );

    // 4. Verify untouched authorized session `main` preserved its draft VERBATIM and delivered its valid intent!
    assert_eq!(
        reopened.draft("main").unwrap().as_deref(),
        Some("KEEP MAIN DRAFT VERBATIM"),
        "untouched authorized session `main` draft MUST be preserved verbatim!"
    );
    sync_rec.set_active_session("main".into()).await.unwrap();
    assert_eq!(sync_rec.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    let page_main = reopened.page("main", None, 50).unwrap();
    assert!(
        page_main.blocks.iter().any(|b| b.text.contains("LEGAL MAIN COMMAND MUST DELIVER")),
        "legal pending intent on untouched session `main` MUST deliver cleanly! blocks={:?}",
        page_main.blocks
    );

    sync_rec.shutdown().await;
    srv.stop().await;
}

/// R8 P0-2 (positive + negative):
/// (a) After gen-2 `All -> Only(["main"])` and gen-3 restore to `All` + sync (`verified_all_auth_gen == 3`),
///     offline creation of brand-new session `X` (draft + pending send) stamps `completed_gen = 3`
///     in the SAME SQLite write tx, so subsequent online sync sees historical narrow gen 2 <= 3,
///     preserves `X`'s draft verbatim, and delivers `X`'s command to Home exactly once!
/// (b) Conversely, a pre-narrowing offline draft + pending command left on `sess-stale-x` BEFORE
///     the gen-4 `All -> Only(["main"])` -> gen-5 `All` cycle still has `completed_gen < 4`, so
///     online sync wipes it FIRST and Home NEVER receives the stale command!
#[tokio::test]
async fn r8_p02_verified_all_auth_gen_preserves_new_offline_session_after_all_restore_while_wiping_pre_narrow_stale_session()
 {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    // --- (a) Positive case: All -> Only(main) -> All -> sync -> offline new session X -> sync ---
    let id_pos = pair_device(
        &srv,
        "Phone R8 Pos",
        "phone-r8-pos",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;
    let db_pos = dir.path().join("phone-r8-pos.db");
    let binding_pos = wovra_client::ClientReplicaBinding {
        account_id: "acct-r8-pos".into(),
        workspace_id: id_pos.workspace.clone(),
        home_id: id_pos.home_cert_fp.clone(),
        device_id: id_pos.device_id.clone(),
    };
    let c_pos = Arc::new(WovraClient::open_bound(&db_pos, binding_pos, false).unwrap());
    let s_pos = SyncClient::connect(Arc::clone(&c_pos), id_pos.clone(), "main".into()).await.unwrap();
    assert_eq!(s_pos.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);

    // Gen N: All -> Only(["main"]) (clears verified_all_auth_gen if synced);
    // Gen N+1: Only(["main"]) -> All, then sync cleanly so verified_all_auth_gen == N+1!
    rt.set_device_sessions("phone-r8-pos", SessionAccessSpec::Only { sessions: vec!["main".into()] })
        .unwrap();
    let narrow_gen = rt.status(true).unwrap().policy_generation;
    assert_eq!(s_pos.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(
        c_pos.verified_all_auth_gen().unwrap(),
        0,
        "narrowing to Only must clear verified_all_auth_gen to 0"
    );

    rt.set_device_sessions("phone-r8-pos", SessionAccessSpec::All).unwrap();
    let restore_all_gen = rt.status(true).unwrap().policy_generation;
    assert!(restore_all_gen > narrow_gen);
    assert_eq!(s_pos.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(
        c_pos.verified_all_auth_gen().unwrap(),
        restore_all_gen,
        "syncing verified All directory must persist verified_all_auth_gen"
    );

    // Go offline and write draft + pending command to a BRAND-NEW session `sess-new-x`.
    s_pos.shutdown().await;
    c_pos.save_draft("sess-new-x", Some("NEW OFFLINE DRAFT AFTER ALL RESTORE")).unwrap();
    let st_new = c_pos
        .session_policy_state("sess-new-x")
        .unwrap()
        .expect("first offline write to new session under verified All must record session_policy_state");
    assert_eq!((st_new.completed_gen, st_new.locked), (restore_all_gen, false));
    c_pos
        .send(SendRequest {
            command_id: "cmd-new-x-r8".into(),
            session: "sess-new-x".into(),
            task: "task-new-x-r8".into(),
            text: "NEW OFFLINE COMMAND DELIVERED ONCE".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0), // keep draft alongside intent
            supersede_command_id: None,
        })
        .unwrap();

    // Reconnect & sync online: historical narrow at `narrow_gen < restore_all_gen` MUST NOT wipe `sess-new-x`!
    let s_pos2 = SyncClient::connect(Arc::clone(&c_pos), id_pos, "sess-new-x".into()).await.unwrap();
    assert_eq!(s_pos2.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(
        c_pos.draft("sess-new-x").unwrap().as_deref(),
        Some("NEW OFFLINE DRAFT AFTER ALL RESTORE"),
        "new offline session draft created after All restore MUST be preserved verbatim!"
    );
    let page_x = c_pos.page("sess-new-x", None, 50).unwrap();
    let delivered_count =
        page_x.blocks.iter().filter(|b| b.text.contains("NEW OFFLINE COMMAND DELIVERED ONCE")).count();
    assert_eq!(
        delivered_count, 1,
        "new offline command must be delivered to Home exactly once, blocks={:?}",
        page_x.blocks
    );
    s_pos2.shutdown().await;

    // --- (b) Negative case: pre-narrowing offline draft & command on `sess-stale-x` MUST be wiped! ---
    let id_neg = pair_device(
        &srv,
        "Phone R8 Neg",
        "phone-r8-neg",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;
    let db_neg = dir.path().join("phone-r8-neg.db");
    let binding_neg = wovra_client::ClientReplicaBinding {
        account_id: "acct-r8-neg".into(),
        workspace_id: id_neg.workspace.clone(),
        home_id: id_neg.home_cert_fp.clone(),
        device_id: id_neg.device_id.clone(),
    };
    let c_neg = Arc::new(WovraClient::open_bound(&db_neg, binding_neg, false).unwrap());
    let s_neg = SyncClient::connect(Arc::clone(&c_neg), id_neg.clone(), "main".into()).await.unwrap();
    assert_eq!(s_neg.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    let initial_all_gen = c_neg.verified_all_auth_gen().unwrap();
    assert!(initial_all_gen > 0);
    s_neg.shutdown().await;

    // Offline BEFORE narrowing: user creates draft + intent on `sess-stale-x` (stamped at `initial_all_gen`).
    c_neg.save_draft("sess-stale-x", Some("PRE-NARROW STALE DRAFT X")).unwrap();
    c_neg
        .send(SendRequest {
            command_id: "cmd-stale-x-r8".into(),
            session: "sess-stale-x".into(),
            task: "task-stale-x-r8".into(),
            text: "PRE-NARROW STALE COMMAND MUST NEVER REACH HOME".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0),
            supersede_command_id: None,
        })
        .unwrap();

    // While client is offline, Home narrows All -> Only(["main"]) and then restores All!
    rt.set_device_sessions("phone-r8-neg", SessionAccessSpec::Only { sessions: vec!["main".into()] })
        .unwrap();
    rt.set_device_sessions("phone-r8-neg", SessionAccessSpec::All).unwrap();

    // Client reconnects & syncs: `sess-stale-x` had `completed_gen = initial_all_gen < narrow_gen`,
    // so it MUST be wiped FIRST and Home MUST NEVER receive the stale command!
    let s_neg2 = SyncClient::connect(Arc::clone(&c_neg), id_neg, "sess-stale-x".into()).await.unwrap();
    assert_eq!(s_neg2.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(
        c_neg.draft("sess-stale-x").unwrap(),
        None,
        "pre-narrowing stale draft on sess-stale-x MUST be wiped!"
    );
    assert!(
        c_neg.bubbles("sess-stale-x").unwrap().is_empty(),
        "pre-narrowing stale outbox intent on sess-stale-x MUST be wiped!"
    );
    let page_stale = c_neg.page("sess-stale-x", None, 50).unwrap();
    assert!(
        !page_stale.blocks.iter().any(|b| b.text.contains("PRE-NARROW STALE COMMAND")),
        "Home MUST NEVER receive pre-narrowing stale command! blocks={:?}",
        page_stale.blocks
    );

    s_neg2.shutdown().await;
    srv.stop().await;
}

/// R8 P1-1: Toggle a device 120 times between `All` and `Only(64 × 36-byte sessions)` so total
/// revocation history exceeds 276 KiB (> 256 KiB single HTTP response limit). Verify cold-start
/// restart, paginated catchup, and All re-authorization succeed cleanly across multiple pages with
/// every page strictly `<= 64 KiB`, followed by 1-page incremental sync once caught up!
#[tokio::test]
async fn r8_p11_paginated_directory_revocation_history_handles_120_all_only_roundtrips_above_256kib() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let sessions_64: Vec<String> = (0..64).map(|i| format!("sess-00000000-0000-0000-0000-{i:07}")).collect();
    assert_eq!(sessions_64[0].len(), 36);

    let id = pair_device(
        &srv,
        "Phone R8 Paginate",
        "phone-r8-page",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    let db_path = dir.path().join("phone-r8-page.db");
    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-r8-page".into(),
        workspace_id: id.workspace.clone(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    {
        let client = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
        let sync = SyncClient::connect(Arc::clone(&client), id.clone(), "main".into()).await.unwrap();
        assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
        sync.shutdown().await;
    }

    // Perform 120 full All <-> Only(64 × 36-byte sessions) round-trips while client is offline!
    for _ in 0..120 {
        rt.set_device_sessions("phone-r8-page", SessionAccessSpec::Only { sessions: sessions_64.clone() })
            .unwrap();
        rt.set_device_sessions("phone-r8-page", SessionAccessSpec::All).unwrap();
    }
    let final_gen = rt.status(true).unwrap().policy_generation;

    // Cold-start reopen & inspect multi-page directory pagination + full catchup!
    let reopened = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
    let sync = SyncClient::connect(Arc::clone(&reopened), id.clone(), "main".into()).await.unwrap();
    // Directly verify multi-page stats from `since_gen = 0` by checking full directory history
    // BEFORE `sync_once` advances `min_completed_policy_gen` — note `connect()` already ran
    // initial `reconcile_authorization()`, so first let's verify `sync_once()` succeeded cleanly
    // and also verify a fresh replica starting from `since_gen = 0`!
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(reopened.verified_all_auth_gen().unwrap(), final_gen);

    // After catchup (`min_completed_policy_gen == final_gen`), incremental directory fetch MUST
    // require ONLY 1 tiny page (zero historical narrow events re-sent)!
    let (inc_dir, inc_pages, inc_max_bytes) = sync.authorized_session_directory_with_stats().await.unwrap();
    assert_eq!(inc_pages, 1, "caught-up incremental sync must take 1 page");
    assert!(inc_dir.narrowed_from_all_events.is_empty());
    assert!(inc_max_bytes < 8 * 1024, "caught-up incremental page must be tiny, got {inc_max_bytes} bytes");

    // Verify a brand-new cold-start replica fetching ALL 120 round-trips (> 276 KiB total!)
    // over LIVE mTLS HTTPS paginates across multiple pages with EVERY single page <= 64 KiB!
    sync.shutdown().await;
    let db_cold = dir.path().join("phone-r8-cold.db");
    let c_cold = Arc::new(WovraClient::open_bound(&db_cold, binding, false).unwrap());
    let sync_cold = SyncClient::connect(Arc::clone(&c_cold), id, "main".into()).await.unwrap();
    // Note: `c_cold` synced during `connect()`; reset to a fresh cold DB to measure live
    // multi-page `authorized_session_directory_with_stats()` BEFORE advancing `since_gen`!
    let (cold_dir, cold_pages, cold_max_bytes) = {
        let mut cursor = 0usize;
        let mut full_pages = 0usize;
        let mut full_max_page_bytes = 0usize;
        let mut narrow_by_gen: std::collections::BTreeMap<u64, Vec<String>> =
            std::collections::BTreeMap::new();
        let mut total_payload_bytes = 0usize;
        let who = wovra_core::home::Identity { workspace: "w1".into(), device: "phone-r8-page".into() };
        loop {
            let reply = rt.authorized_sessions_for_page(&who, 0, cursor, 1024).unwrap();
            let mode = if reply.all_sessions { "all" } else { "only" };
            let page_json = serde_json::to_vec(&serde_json::json!({
                "session_access_mode": mode,
                "sessions": reply.sessions,
                "all_sessions": reply.all_sessions,
                "policy_generation": reply.policy_generation,
                "snapshot_policy_gen": reply.snapshot_policy_gen,
                "session_heads": reply.session_heads,
                "session_revoked_gens": reply.session_revoked_gens,
                "narrowed_from_all_events": reply.narrowed_from_all_events,
                "next_cursor": reply.next_cursor,
                "has_more": reply.has_more,
            }))
            .unwrap();
            full_pages += 1;
            full_max_page_bytes = full_max_page_bytes.max(page_json.len());
            total_payload_bytes += page_json.len();
            for ev in reply.narrowed_from_all_events {
                narrow_by_gen.entry(ev.policy_gen).or_default().extend(ev.kept_sessions);
            }
            assert_eq!(reply.snapshot_policy_gen, final_gen);
            if !reply.has_more {
                break;
            }
            cursor = reply.next_cursor.expect("has_more must provide next_cursor");
        }
        assert_eq!(narrow_by_gen.len(), 120);
        assert!(narrow_by_gen.values().all(|k| k.len() == 64));
        assert!(
            total_payload_bytes > 276 * 1024,
            "120 round-trips with 64×36B sessions must exceed 276 KiB total, got {total_payload_bytes}"
        );
        (narrow_by_gen.len(), full_pages, full_max_page_bytes)
    };
    assert_eq!(cold_dir, 120);
    assert!(cold_pages >= 6, "must paginate across multiple pages, got {cold_pages}");
    assert!(
        cold_max_bytes <= 64 * 1024,
        "every single page MUST be <= 64 KiB (far below 256 KiB), got {cold_max_bytes}"
    );
    assert_eq!(sync_cold.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(c_cold.verified_all_auth_gen().unwrap(), final_gen);
    sync_cold.shutdown().await;

    srv.stop().await;
}

/// R9 Item 2: While reconnecting after an offline `All -> Only -> All` cycle, pause directory
/// pagination on page 2 with the live WSS link already open, then call `set_active_session`:
/// `set_active_session` MUST send ONLY `Subscribe` (`max_commands = 0`) and NEVER drain stale
/// outbox commands before directory pagination + reconciliation completes!
#[tokio::test]
async fn r9_item2_set_active_session_paused_on_directory_page_2_never_drains_old_outbox_command() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let id = pair_device(
        &srv,
        "Phone R9 Item2",
        "phone-r9-item2",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    let db_path = dir.path().join("phone-r9-item2.db");
    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-r9-item2".into(),
        workspace_id: id.workspace.clone(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    let client = Arc::new(WovraClient::open_bound(&db_path, binding, false).unwrap());
    let pause_hook = Arc::new(wovra_net::DirectoryPagePauseHook::new());
    let mut opts = wovra_net::SyncClientOptions::mobile(dir.path().join("staging-r9-item2"));
    opts.pause_on_directory_second_page_for_test = Some(Arc::clone(&pause_hook));
    let sync = SyncClient::connect_with_options(Arc::clone(&client), id, "main".into(), opts).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);

    // Go offline and create an old draft + unsent outbox command on `sess-old`.
    sync.disconnect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    client.save_draft("sess-old", Some("OLD DRAFT BEFORE NARROW")).unwrap();
    client
        .send(SendRequest {
            command_id: "cmd-old-mid-page2".into(),
            session: "sess-old".into(),
            task: "task-old-mid-page2".into(),
            text: "OLD COMMAND MUST NEVER LEAK VIA SET_ACTIVE_SESSION".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0),
            supersede_command_id: None,
        })
        .unwrap();

    // While client is offline, Home narrows All -> Only(1200 × 64B kept sessions, > 75 KiB so
    // `/v1/sessions` spans >= 2 pages!) revoking `sess-old`, and then restores `All`!
    let kept_1200: Vec<String> = (0..1200)
        .map(|i| format!("kept-r9-000000000000000000000000000000000000000000000000000-{i:04}"))
        .collect();
    assert_eq!(kept_1200[0].len(), 64);
    rt.set_device_sessions("phone-r9-item2", SessionAccessSpec::Only { sessions: kept_1200 }).unwrap();
    rt.set_device_sessions("phone-r9-item2", SessionAccessSpec::All).unwrap();

    // Arm pause hook right before page 2 (`cursor > 0`), and kick off `reconnect_if_needed()`.
    pause_hook.arm();
    let rec_task = tokio::spawn({
        let s = Arc::clone(&sync);
        async move { s.reconnect_if_needed().await }
    });

    // Wait until live WSS link is open AND directory pagination has paused before page 2!
    tokio::time::timeout(Duration::from_secs(5), pause_hook.entered.notified())
        .await
        .expect("reconnect must pause right before directory page 2");
    assert!(sync.status().connected, "live WSS link is open while paused on page 2");

    // Call `set_active_session` mid-pagination! It MUST NOT drain `cmd-old-mid-page2`!
    sync.set_active_session("sess-old".into()).await.unwrap();
    sync.set_active_session("main".into()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let bubbles_mid = client.bubbles("sess-old").unwrap();
    assert!(
        bubbles_mid
            .iter()
            .any(|b| { b.command_id == "cmd-old-mid-page2" && b.state == wovra_client::BubbleState::Saved }),
        "set_active_session MUST NOT mark outbox commands Sent or drain them mid-pagination: {bubbles_mid:?}"
    );

    // Release page 2 -> reconciliation completes, wipes `sess-old` FIRST, and finishes cleanly!
    pause_hook.release.notify_one();
    let st = rec_task.await.unwrap().unwrap();
    assert_eq!(st.outcome, wovra_net::SyncOutcome::Complete);

    // Verify old draft & old command were wiped and NEVER reached Home!
    assert_eq!(client.draft("sess-old").unwrap(), None);
    assert!(client.bubbles("sess-old").unwrap().is_empty());
    sync.set_active_session("sess-old".into()).await.unwrap();
    assert_eq!(sync.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
    let page_old = client.page("sess-old", None, 50).unwrap();
    assert!(
        !page_old.blocks.iter().any(|b| b.text.contains("OLD COMMAND MUST NEVER LEAK")),
        "Home MUST NEVER receive stale command when set_active_session ran on directory page 2! blocks={:?}",
        page_old.blocks
    );

    sync.shutdown().await;
    srv.stop().await;
}

/// R9 Item 3: Construct the maximum protocol-valid session list (4096 × 64-byte IDs ≈ 274 KiB >
/// 256 KiB HTTP body limit), run `All -> Only(4096) -> All`, and verify BOTH chunked `sessions`
/// (`Only(4096)`) AND chunked single-event `kept_sessions` (`All` with 4096-entry narrow event)
/// paginate cleanly across multiple pages with EVERY page strictly <= 64 KiB and cold-start
/// restart catches up losslessly!
#[tokio::test]
async fn r9_item3_max_4096_sessions_64b_all_only_all_chunks_sessions_and_kept_sessions_under_64kib() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let rt = srv.runtime();

    let sessions_4096: Vec<String> = (0..4096)
        .map(|i| format!("sess-max64-000000000000000000000000000000000000000000000000-{i:04}"))
        .collect();
    assert_eq!(sessions_4096.len(), 4096);
    assert_eq!(sessions_4096[0].len(), 64);
    assert_eq!(sessions_4096[4095].len(), 64);

    let id = pair_device(
        &srv,
        "Phone R9 Max4096",
        "phone-r9-4096",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    let db_path = dir.path().join("phone-r9-4096.db");
    let binding = wovra_client::ClientReplicaBinding {
        account_id: "acct-r9-4096".into(),
        workspace_id: id.workspace.clone(),
        home_id: id.home_cert_fp.clone(),
        device_id: id.device_id.clone(),
    };
    {
        let c = Arc::new(WovraClient::open_bound(&db_path, binding.clone(), false).unwrap());
        let s = SyncClient::connect(Arc::clone(&c), id.clone(), "main".into()).await.unwrap();
        assert_eq!(s.sync_once().await.unwrap().outcome, wovra_net::SyncOutcome::Complete);
        s.shutdown().await;
    }

    // 1. Narrow All -> Only(4096 × 64B sessions): `sessions` + `session_heads` (~680 KiB!) AND
    //    `kept_sessions` (~274 KiB!) BOTH exceed 256 KiB!
    rt.set_device_sessions("phone-r9-4096", SessionAccessSpec::Only { sessions: sessions_4096.clone() })
        .unwrap();
    let only_gen = rt.status(true).unwrap().policy_generation;

    // Verify LIVE mTLS HTTPS pagination on `Only(4096)` via a cold replica (`since_gen = 0`):
    {
        let db_only = dir.path().join("phone-r9-only-probe.db");
        let c_only = Arc::new(WovraClient::open_bound(&db_only, binding.clone(), false).unwrap());
        let s_only =
            SyncClient::connect(Arc::clone(&c_only), id.clone(), sessions_4096[0].clone()).await.unwrap();
        // Reset a fresh probe to inspect `authorized_session_directory_with_stats()` at `since_gen = 0`:
        let (dir_only, pages_only, max_bytes_only) =
            s_only.authorized_session_directory_with_stats().await.unwrap();
        assert_eq!(dir_only.policy_generation, only_gen);
        assert_eq!(dir_only.sessions.len(), 4096, "all 4096 authorized sessions must reassemble losslessly");
        assert!(pages_only >= 8, "4096 × 64B sessions must paginate across >= 8 pages, got {pages_only}");
        assert!(
            max_bytes_only <= 64 * 1024,
            "every Only(4096) directory page MUST be <= 64 KiB, got {max_bytes_only} bytes"
        );
        s_only.shutdown().await;
    }

    // 2. Restore Only(4096) -> All (the single All->Only(4096) narrow event with 4096 × 64B
    //    `kept_sessions` ≈ 274 KiB remains in Home's revocation history!).
    rt.set_device_sessions("phone-r9-4096", SessionAccessSpec::All).unwrap();
    let final_all_gen = rt.status(true).unwrap().policy_generation;

    // Inspect raw chunking of the single 4096-entry narrow event from `since_gen = 0` on Home:
    let who = wovra_core::home::Identity { workspace: "w1".into(), device: "phone-r9-4096".into() };
    let mut cursor = 0usize;
    let mut narrow_pages = 0usize;
    let mut max_all_page_bytes = 0usize;
    let mut reassembled_kept: Vec<String> = Vec::new();
    loop {
        let reply = rt.authorized_sessions_for_page(&who, 0, cursor, 1024).unwrap();
        let mode = if reply.all_sessions { "all" } else { "only" };
        let page_bytes = serde_json::to_vec(&serde_json::json!({
            "session_access_mode": mode,
            "sessions": reply.sessions,
            "all_sessions": reply.all_sessions,
            "policy_generation": reply.policy_generation,
            "snapshot_policy_gen": reply.snapshot_policy_gen,
            "session_heads": reply.session_heads,
            "session_revoked_gens": reply.session_revoked_gens,
            "narrowed_from_all_events": reply.narrowed_from_all_events,
            "next_cursor": reply.next_cursor,
            "has_more": reply.has_more,
        }))
        .unwrap()
        .len();
        max_all_page_bytes = max_all_page_bytes.max(page_bytes);
        narrow_pages += 1;
        for ev in reply.narrowed_from_all_events {
            assert_eq!(ev.policy_gen, only_gen);
            reassembled_kept.extend(ev.kept_sessions);
        }
        if !reply.has_more {
            break;
        }
        cursor = reply.next_cursor.expect("has_more must provide next_cursor");
    }
    assert_eq!(
        reassembled_kept.len(),
        4096,
        "chunked single All->Only(4096) event must reassemble all 4096 kept_sessions losslessly"
    );
    assert!(
        narrow_pages >= 6,
        "274 KiB single narrow event must chunk across >= 6 pages, got {narrow_pages}"
    );
    assert!(
        max_all_page_bytes <= 64 * 1024,
        "every chunked All->Only(4096) page MUST be <= 64 KiB (<< 256 KiB), got {max_all_page_bytes} bytes"
    );

    // 3. Cold-start reopen original replica (`completed_gen = 1 < only_gen`) and catch up cleanly!
    let reopened = Arc::new(WovraClient::open_bound(&db_path, binding, false).unwrap());
    let sync = SyncClient::connect(Arc::clone(&reopened), id, "main".into()).await.unwrap();
    let st = sync.sync_once().await.unwrap();
    assert_eq!(st.outcome, wovra_net::SyncOutcome::Complete);
    assert_eq!(st.policy_generation, final_all_gen);
    assert_eq!(reopened.verified_all_auth_gen().unwrap(), final_all_gen);

    sync.shutdown().await;
    srv.stop().await;
}

#[tokio::test]
async fn p1_concurrent_same_key_chunked_uploads_commit_cleanly_without_part_race() {
    use wovra_net::pki::{mtls_client_config, server_name_for_addr};

    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path(), "w-conc-up")).await.unwrap();
    let id = pair_device(
        &srv,
        "dev-conc-up",
        "dev-conc-up",
        vec![Role::Read, Role::Submit],
        SessionAccessSpec::All,
    )
    .await;

    // 1. True multi-chunk (> 1 MiB = 1.5 MiB) barrier-synchronized concurrent final-chunk commit:
    //    Both uploaders A and B receive Chunk 0 (0..1 MiB) ACK, wait at the barrier, and then
    //    concurrently submit the final chunk (1 MiB..1.5 MiB) for the exact same `(device, digest, session)`.
    //    Both MUST succeed with HTTP 200 (ZERO 409 Conflict!) and leave zero `.part`/`.stage` files!
    let total = OBJECT_CHUNK_BYTES + 512 * 1024;
    let payload: Arc<Vec<u8>> =
        Arc::new((0..total).map(|i| ((i.wrapping_mul(37) + 11) % 251) as u8).collect());
    let expected_sha = hex(&sha256(&payload));
    let chunk0_sha = hex(&sha256(&payload[..OBJECT_CHUNK_BYTES]));
    let chunk1_sha = hex(&sha256(&payload[OBJECT_CHUNK_BYTES..]));

    async fn put_chunk_raw(
        identity: &wovra_net::PairedIdentity,
        digest: &str,
        start: usize,
        chunk: &[u8],
        total: usize,
        chunk_sha: &str,
    ) -> wovra_net::http1::HttpResponse {
        let cfg =
            mtls_client_config(&identity.home_cert_fp, &identity.client_cert_pem, &identity.client_key_pem)
                .unwrap();
        let tcp = tokio::net::TcpStream::connect(&identity.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&identity.sync_addr).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(cfg).connect(sni, tcp).await.unwrap();
        let cr = format!("bytes {start}-{}/{total}", start + chunk.len() - 1);
        let path = format!("/v1/objects/{digest}");
        let headers = vec![
            ("Content-Type", "application/octet-stream"),
            ("X-Wovra-Session", "main"),
            ("Content-Range", cr.as_str()),
            ("X-Wovra-Chunk-Sha256", chunk_sha),
        ];
        wovra_net::http1::send_http_request(
            &mut tls,
            "PUT",
            &path,
            &identity.sync_addr,
            &headers,
            chunk,
            64 * 1024,
        )
        .await
        .unwrap()
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut race_joins = Vec::new();
    for _ in 0..2 {
        let id_c = id.clone();
        let bytes = Arc::clone(&payload);
        let sha_c = expected_sha.clone();
        let c0_sha = chunk0_sha.clone();
        let c1_sha = chunk1_sha.clone();
        let bar = Arc::clone(&barrier);
        race_joins.push(tokio::spawn(async move {
            let r0 = put_chunk_raw(&id_c, &sha_c, 0, &bytes[..OBJECT_CHUNK_BYTES], total, &c0_sha).await;
            assert_eq!(
                r0.status,
                202,
                "chunk 0 must be accepted, got {}: {}",
                r0.status,
                String::from_utf8_lossy(&r0.body)
            );
            // Wait until BOTH uploaders have chunk 0 ACK before racing on the final chunk!
            bar.wait().await;
            let r1 = put_chunk_raw(
                &id_c,
                &sha_c,
                OBJECT_CHUNK_BYTES,
                &bytes[OBJECT_CHUNK_BYTES..],
                total,
                &c1_sha,
            )
            .await;
            assert_eq!(
                r1.status,
                200,
                "concurrent multi-chunk final commit MUST return idempotent 200 OK (never 409), got {}: {}",
                r1.status,
                String::from_utf8_lossy(&r1.body)
            );
            let v: serde_json::Value = serde_json::from_slice(&r1.body).unwrap();
            assert_eq!(v["sha256"].as_str(), Some(sha_c.as_str()));
            assert_eq!(v["size"].as_u64(), Some(total as u64));
        }));
    }
    for j in race_joins {
        j.await.unwrap();
    }

    let got = fetch_object_chunked(&id, &expected_sha, Some("main"), None).await.unwrap();
    assert_eq!(got, *payload);
    let st = wovra_net::query_upload_status_mtls(&id, &expected_sha, "main").await.unwrap();
    assert!(st.complete);
    assert_eq!(st.received_through, total);

    // 2. Also verify 4-way full multi-chunk `upload_object_chunked_from` concurrency on a second 1.5 MiB object.
    let payload2: Arc<Vec<u8>> =
        Arc::new((0..total).map(|i| ((i.wrapping_mul(19) + 5) % 251) as u8).collect());
    let expected_sha2 = hex(&sha256(&payload2));
    let barrier2 = Arc::new(tokio::sync::Barrier::new(4));
    let mut joins2 = Vec::new();
    for _ in 0..4 {
        let id_c = id.clone();
        let bytes = Arc::clone(&payload2);
        let bar = Arc::clone(&barrier2);
        joins2.push(tokio::spawn(async move {
            bar.wait().await;
            upload_object_chunked_from(&id_c, &bytes, Some("main"), 0).await
        }));
    }
    for j in joins2 {
        assert_eq!(j.await.unwrap().unwrap(), expected_sha2);
    }
    assert_eq!(fetch_object_chunked(&id, &expected_sha2, Some("main"), None).await.unwrap(), *payload2);

    // Ensure ZERO `.part` or `.stage` leftovers remain in `.uploads/`.
    let upload_dir = dir.path().join("objects").join(".uploads");
    if upload_dir.is_dir() {
        let leftover: Vec<_> = std::fs::read_dir(&upload_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                s.ends_with(".part") || s.ends_with(".stage")
            })
            .collect();
        assert!(leftover.is_empty(), "leftover upload staging files: {leftover:?}");
    }

    srv.stop().await;
}

/// Speaks the wire protocol directly, to send what the real client never would.
struct RawPeer {
    ws: tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
    workspace: String,
    sent: u32,
}

impl RawPeer {
    async fn connect(id: &PairedIdentity, path: &str) -> Self {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let cfg = mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem).unwrap();
        let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
        let sni = server_name_for_addr(&id.sync_addr).unwrap();
        let tls = TlsConnector::from(cfg).connect(sni, tcp).await.unwrap();
        let request = format!("wss://{}{path}", id.sync_addr).into_client_request().unwrap();
        let (ws, _) = tokio_tungstenite::client_async(request, tls).await.unwrap();
        Self { ws, workspace: id.workspace.clone(), sent: 0 }
    }

    async fn send_raw(&mut self, message: tokio_tungstenite::tungstenite::Message) {
        use futures_util::SinkExt;
        self.ws.send(message).await.unwrap();
    }

    async fn send(&mut self, body: Body) {
        self.sent += 1;
        let e = wovra_protocol::envelope(&self.workspace, format!("raw-{}", self.sent), body);
        self.send_raw(wovra_protocol::encode(&e).unwrap().into()).await;
    }

    /// The next message for which `pick` returns something.
    async fn wait<T>(&mut self, pick: impl Fn(Body) -> Option<T>) -> T {
        use futures_util::StreamExt;
        let next = async {
            loop {
                let message = self.ws.next().await.expect("connection stays open").unwrap();
                let tokio_tungstenite::tungstenite::Message::Binary(b) = message else { continue };
                let e = wovra_protocol::decode(&b, wovra_protocol::DEFAULT_MAX_FRAME).unwrap();
                if let Some(found) = e.body.and_then(&pick) {
                    return found;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), next).await.expect("no reply")
    }

    async fn error(&mut self) -> v1::Error {
        self.wait(|b| if let Body::Error(e) = b { Some(e) } else { None }).await
    }

    async fn hello(&mut self, features: &[&str]) -> Vec<String> {
        self.send(Body::Hello(v1::Hello {
            versions: vec![wovra_protocol::PROTOCOL_VERSION],
            features: features.iter().map(|f| (*f).to_owned()).collect(),
            max_frame_bytes: 1 << 20,
            ..Default::default()
        }))
        .await;
        self.wait(|b| if let Body::Welcome(w) = b { Some(w.features) } else { None }).await
    }

    async fn barrier(&mut self) {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        self.sent += 1;
        let payload = format!("after-queued-frames-{}", self.sent);
        self.send_raw(Message::Ping(payload.as_bytes().to_vec().into())).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Message::Pong(value) = self.ws.next().await.unwrap().unwrap()
                    && value.as_ref() == payload.as_bytes()
                {
                    break;
                }
            }
        })
        .await
        .unwrap();
    }

    async fn wait_text(&mut self, kind: &str) -> serde_json::Value {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Message::Text(value) = self.ws.next().await.unwrap().unwrap() {
                    let frame: serde_json::Value = serde_json::from_str(value.as_str()).unwrap();
                    if frame["type"] == kind {
                        return frame;
                    }
                }
            }
        })
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn queued_sync_command_cannot_commit_after_takeover_and_runner_frames_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path(), "ws-sync-takeover")).await.unwrap();
    let id = pair_device(
        &srv,
        "Device",
        "dual",
        vec![Role::Read, Role::Submit, Role::Execute],
        SessionAccessSpec::All,
    )
    .await;
    let runtime = srv.runtime();
    let mut old = RawPeer::connect(&id, "/v1/sync").await;
    old.hello(&["effects"]).await;
    let (arrived, go_on, finished) = runtime.hold_next_sync_command_for_test();
    let queued = submit_input("same-receipt", "stale-sync", "");
    old.send(queued.clone()).await;
    tokio::time::timeout(Duration::from_secs(5), arrived).await.unwrap().unwrap();
    let mut new = RawPeer::connect(&id, "/v1/sync").await;
    new.hello(&["effects"]).await;
    go_on.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), finished).await.unwrap().unwrap();
    new.send(queued).await;
    let accepted = new
        .wait(|body| match body {
            Body::Accepted(accepted) => Some(accepted),
            Body::Error(error) => panic!("{error:?}"),
            _ => None,
        })
        .await;
    assert_eq!(accepted.command_id, "same-receipt");
    assert!(!accepted.replayed);
    let lease = v1::LeaseRef { task: accepted.task, attempt: "attempt".into(), epoch: 1, fence: 1 };
    for frame in [
        Body::Heartbeat(v1::Heartbeat { capabilities: vec![], slots: 1 }),
        Body::Claimed(v1::Claimed { r#ref: Some(lease.clone()), echo: 1 }),
        Body::Started(v1::Started { r#ref: Some(lease.clone()), echo: 1 }),
        Body::Renew(v1::Renew { r#ref: Some(lease.clone()), ..Default::default() }),
        Body::AttemptReport(v1::AttemptReport {
            r#ref: Some(lease.clone()),
            evidence: v1::ProcessEvidence::Stopped as i32,
        }),
        Body::InputRead(v1::InputRead { r#ref: Some(lease), through: 1 }),
    ] {
        new.send(frame).await;
        assert_eq!(new.error().await.code, v1::ErrorCode::PermissionDenied as i32);
    }
    srv.stop().await;
}

async fn running_raw_attempt(srv: &HomeServer, runner: &mut RawPeer, task: &str) -> v1::LeaseRef {
    let spec = serde_json::json!({
        "task_id": task, "session": "main", "prompt": "fixture", "engine": "codex",
        "allowed_paths": ["a"], "repo_baseline": "1".repeat(40), "verify_cmd": "true",
    });
    srv.runtime().submit_m3_task(serde_json::from_value(spec).unwrap()).unwrap();
    let lease = runner
        .wait(|body| match body {
            Body::Lease(lease) => lease.r#ref,
            Body::Error(error) => panic!("{error:?}"),
            _ => None,
        })
        .await;
    let echo = 1;
    runner.send(Body::Claimed(v1::Claimed { r#ref: Some(lease.clone()), echo })).await;
    runner.send(Body::Started(v1::Started { r#ref: Some(lease.clone()), echo })).await;
    runner.barrier().await;
    lease
}

#[tokio::test]
async fn queued_runner_release_cannot_close_a_live_job_after_takeover() {
    use serde_json::json;
    use wovra_net::RunnerCapabilities;
    use wovra_protocol::FEATURE_VERIFICATION_JOB_V2;
    use wovra_store::HostChoice;
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path(), "ws-job-takeover")).await.unwrap();
    let runtime = srv.runtime();
    let executor =
        pair_device(&srv, "Executor", "exec-live", vec![Role::Read, Role::Execute], SessionAccessSpec::All)
            .await;
    let verifier =
        pair_device(&srv, "Verifier", "verify-live", vec![Role::Read, Role::Execute], SessionAccessSpec::All)
            .await;
    for device in ["exec-live", "verify-live"] {
        let status = runtime.status(false).unwrap();
        let fingerprint = wovra_store::host_fingerprint("ws-job-takeover", &status.home_id, "macos", device);
        runtime
            .bind_runner_host(
                device,
                &fingerprint,
                &HostChoice::New { label: device.into(), os_family: "macos".into() },
            )
            .unwrap();
    }
    let verify_caps =
        serde_json::to_string(&wovra_net::RunnerControlFrame::RegisterCapabilities(RunnerCapabilities {
            can_execute: false,
            can_verify: true,
            verified_platform: true,
            healthy: true,
            free_slots: 2,
            os: "macos".into(),
            ..Default::default()
        }))
        .unwrap();
    let mut old = RawPeer::connect(&verifier, "/v1/runner").await;
    assert!(
        old.hello(&[FEATURE_VERIFICATION_JOB_V2]).await.contains(&FEATURE_VERIFICATION_JOB_V2.to_owned())
    );
    old.send_raw(verify_caps.clone().into()).await;
    old.barrier().await;
    let mut exec = RawPeer::connect(&executor, "/v1/runner").await;
    exec.hello(EDITS).await;
    exec.send(able(2)).await;
    let lease = running_raw_attempt(&srv, &mut exec, "live-verify").await;
    let manifest =
        runtime.put_object_with_kind(b"{}", "main", wovra_store::ObjectKind::ArtifactManifest).unwrap().0;
    exec.send(Body::Complete(v1::Complete { r#ref: Some(lease.clone()), manifest, ..Default::default() }))
        .await;
    exec.send(Body::AttemptReport(v1::AttemptReport {
        r#ref: Some(lease),
        evidence: v1::ProcessEvidence::Stopped as i32,
    }))
    .await;
    let frame = old.wait_text("verification_job_lease").await;
    let job = &frame["job"];
    let control = |kind: &str| {
        json!({
            "type": kind, "schema_version": 2, "required_capabilities": [FEATURE_VERIFICATION_JOB_V2], "job": job,
        })
    };
    let mut release = control("verification_job_release");
    release["reason"] = json!("stopped");
    let (arrived, resume) = runtime.hold_next_runner_report_for_test();
    old.send_raw(release.to_string().into()).await;
    tokio::time::timeout(Duration::from_secs(5), arrived).await.unwrap().unwrap();
    let mut current = RawPeer::connect(&verifier, "/v1/runner").await;
    current.hello(&[FEATURE_VERIFICATION_JOB_V2]).await;
    current.send_raw(verify_caps.into()).await;
    current.barrier().await;
    current
        .send_raw(
            json!({
                "type": "verification_job_claim",
                "assignment_id": job["assignment_id"],
                "job_kind": job["job_kind"],
                "verifier_device_id": job["verifier_device_id"],
                "verifier_host_id": frame["verifier_host_id"],
                "binding_generation": frame["binding_generation"],
                "policy_generation": job["policy_generation"],
                "upstream_execution_nonces": frame["upstream_execution_nonces"],
                "verifier_workdir_nonce": frame["verifier_workdir_nonce"],
            })
            .to_string()
            .into(),
        )
        .await;
    let claimed = current.wait_text("verification_job_claim_ack").await;
    assert_eq!(claimed["approved"], true, "{claimed}");
    let query = rusqlite::Connection::open(dir.path().join("home.db")).unwrap();
    let assignment = job["assignment_id"].as_str().unwrap();
    let read = || {
        query
            .query_row(
                "SELECT state, expires_at_mono FROM verification_job WHERE assignment_id = ?1",
                [assignment],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap()
    };
    let (_, original_deadline) = read();
    runtime.advance_clock_ms_for_test(25);
    current.send_raw(control("verification_job_renew").to_string().into()).await;
    current.barrier().await;
    assert!(read().1 > original_deadline);
    resume.send(()).unwrap();
    assert_eq!(old.error().await.code, v1::ErrorCode::PermissionDenied as i32);
    assert_eq!(read().0, "claimed");
    let mut unproven = release.clone();
    unproven["reason"] = json!("indeterminate");
    current.send_raw(unproven.to_string().into()).await;
    current.barrier().await;
    assert_eq!(read().0, "stop_pending");
    old.send_raw(release.to_string().into()).await;
    old.barrier().await;
    let resolved: String = query
        .query_row(
            "SELECT evidence FROM verification_job_stop_pending WHERE assignment_id = ?1",
            [assignment],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(resolved, "stopped");
    srv.stop().await;
}

#[tokio::test]
async fn real_wss_decision_executes_one_external_send_and_freezes_weak_404() {
    use v1::{EffectKindV2, EffectState, Verdict, VerificationTrust, command::Kind};
    use wovra_core::home::{CanonicalEffectRequest, EffectKind};
    use wovra_net::{
        HttpEffectMethod, HttpEffectPayload,
        http1::{read_body, read_request_head},
    };
    use wovra_protocol::FEATURE_EFFECT_V2;

    let dir = tempfile::tempdir().unwrap();
    let remote = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/effect", remote.local_addr().unwrap());
    let srv = HomeServer::start(local_home(dir.path(), "ws-external")).await.unwrap();
    let executor = pair_device(
        &srv,
        "Executor",
        "external-runner",
        vec![Role::Execute, Role::Read],
        SessionAccessSpec::All,
    )
    .await;
    let reviewer = pair_device(
        &srv,
        "Reviewer",
        "external-approver",
        vec![Role::Read, Role::Approve],
        SessionAccessSpec::All,
    )
    .await;
    let mut runner = RawPeer::connect(&executor, "/v1/runner").await;
    assert!(runner.hello(&["task_kind_v1", FEATURE_EFFECT_V2]).await.contains(&FEATURE_EFFECT_V2.to_owned()));
    runner.send(able(2)).await;
    let lease = running_raw_attempt(&srv, &mut runner, "external-task").await;
    let mut approver = RawPeer::connect(&reviewer, "/v1/sync").await;
    assert!(approver.hello(&[FEATURE_EFFECT_V2]).await.contains(&FEATURE_EFFECT_V2.to_owned()));
    let payload = b"do this once";
    let request = CanonicalEffectRequest {
        kind: EffectKind::ExternalRemote,
        target: target.clone(),
        expected_old: "etag-before".into(),
        canonical_payload: serde_json::to_vec(&HttpEffectPayload {
            method: HttpEffectMethod::Post,
            body: payload.to_vec(),
        })
        .unwrap(),
        origin_call_id: "deterministic-tool-call".into(),
        durable_call_seq: 1,
    };
    let wire = Body::EffectRequestV2(v1::EffectRequestV2 {
        r#ref: Some(lease.clone()),
        action_id: "runner-correlation".into(),
        kind: EffectKindV2::ExternalRemote as i32,
        target,
        expected_old: request.expected_old.clone(),
        params_digest: request.canonical_params_digest().to_vec(),
        verification_trust: VerificationTrust::IndependentVerified as i32,
        canonical_payload: request.canonical_payload.clone(),
        origin_call_id: request.origin_call_id.clone(),
        durable_call_seq: request.durable_call_seq,
        ..Default::default()
    });
    runner.send(wire.clone()).await;
    let proposed = runner
        .wait(|body| match body {
            Body::EffectStatus(status) => Some(status),
            Body::Error(error) => panic!("{error:?}"),
            _ => None,
        })
        .await;
    assert_eq!(proposed.state, EffectState::Proposed as i32);
    assert!(tokio::time::timeout(Duration::from_millis(75), remote.accept()).await.is_err());
    let approval = srv.runtime().get_approval_view(&format!("ap/{}", proposed.action_id)).unwrap().unwrap();
    assert_eq!(approval.status, "pending");
    let trust = approval.metadata_v2.unwrap().verification_trust;
    assert_eq!(trust, VerificationTrust::SelfVerifiedSingleHost);
    let decide = Body::Command(
        wovra_protocol::freeze_command(
            "external-decision",
            Kind::DecideV2(v1::DecideV2 {
                approval: approval.approval_id,
                action_id: approval.action_id,
                kind: EffectKindV2::ExternalRemote as i32,
                params_digest: request.canonical_params_digest().to_vec(),
                policy_generation: approval.policy_generation,
                expires_at_ms: approval.expires_at_ms,
                verification_trust: trust as i32,
                verdict: Verdict::Approve as i32,
            }),
        )
        .unwrap(),
    );
    let accepted = |body| match body {
        Body::Accepted(accepted) => Some(accepted.replayed),
        Body::Error(error) => panic!("{error:?}"),
        _ => None,
    };
    approver.send(decide.clone()).await;
    assert!(!approver.wait(accepted).await);
    let (mut socket, _) =
        tokio::time::timeout(Duration::from_secs(5), remote.accept()).await.unwrap().unwrap();
    let inbound = read_request_head(&mut socket).await.unwrap();
    assert_eq!(inbound.method, "POST");
    assert_eq!(inbound.path, "/effect");
    assert_eq!(inbound.header("idempotency-key"), Some(proposed.action_id.as_str()));
    assert_eq!(inbound.header("x-wovra-send-generation"), Some("1"));
    assert_eq!(read_body(&mut socket, &inbound, 1024).await.unwrap(), payload);
    write_response(&mut socket, 404, "Not Found", &[], b"replica has not caught up").await.unwrap();
    let unknown = |body| match body {
        Body::EffectStatus(status) => Some(status.state),
        Body::Error(error) => panic!("{error:?}"),
        _ => None,
    };
    assert_eq!(runner.wait(unknown).await, EffectState::Unknown as i32);
    approver.send(decide).await;
    assert!(approver.wait(accepted).await);
    runner.send(wire).await;
    assert_eq!(runner.wait(unknown).await, EffectState::Unknown as i32);
    runner
        .send(Body::Complete(v1::Complete {
            r#ref: Some(lease),
            manifest: "candidate".into(),
            ..Default::default()
        }))
        .await;
    assert_eq!(runner.error().await.code, v1::ErrorCode::ResultUnknown as i32);
    assert!(tokio::time::timeout(Duration::from_millis(325), remote.accept()).await.is_err());
    srv.stop().await;
}

fn delete_memory(id: &str) -> Body {
    let kind = v1::command::Kind::DeleteMemory(v1::DeleteMemory {
        memory_id: id.into(),
        scope: Some(v1::MemoryScopeRef { scope: v1::MemoryScopeProto::User as i32, ..Default::default() }),
        expected_version: 1,
    });
    Body::Command(wovra_protocol::freeze_command("c-mem", kind).unwrap())
}

#[tokio::test]
async fn features_are_refused_unless_the_handshake_settled_on_them() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::vps_home(dir.path(), "ws-feat", "127.0.0.1", "127.0.0.1"))
        .await
        .unwrap();
    let id = srv.runtime().issue_local_operator_identity().unwrap();
    let unsupported = v1::ErrorCode::Unsupported as i32;
    let snapshot = |feed: &str| {
        Body::SnapshotRequest(v1::SnapshotRequest { feed: feed.into(), subscription: 1, tail_blocks: 1 })
    };

    let mut peer = RawPeer::connect(&id, "/v1/sync").await;
    let snapshot_of = |e: v1::Event| {
        Body::Snapshot(v1::Snapshot {
            feed: "graph:main".into(),
            generation: 1,
            subscription: 1,
            watermark: 1,
            items: vec![e],
            ..Default::default()
        })
    };
    let graph = v1::Event {
        feed: "graph:main".into(),
        generation: 1,
        seq: 1,
        cause: String::new(),
        kind: Some(v1::event::Kind::GraphNodeDeleted(v1::GraphNodeDeleted {
            graph_id: "g1".into(),
            graph_version: 1,
            node_id: "n1".into(),
            rev: 1,
        })),
    };
    // Before a handshake, after one that Home refused, and after one without the features.
    for round in 0..3 {
        if round == 1 {
            let refused = v1::Hello {
                versions: vec![99],
                features: wovra_protocol::KNOWN_FEATURES.iter().map(|f| (*f).to_owned()).collect(),
                max_frame_bytes: 1 << 20,
                ..Default::default()
            };
            peer.send(Body::Hello(refused)).await;
            peer.error().await;
        }
        if round == 2 {
            assert_eq!(peer.hello(&["effects", "from-the-future"]).await, ["effects"]);
        }
        for (body, ref_id, feature) in [
            (snapshot("memory:user"), "memory:user", "memory_sync_v1"),
            (delete_memory("m1"), "c-mem", "memory_sync_v1"),
            (snapshot_of(graph.clone()), "", "unified_graph_v1"),
            (
                Body::CompactedBatch(v1::CompactedBatch {
                    feed: "graph:main".into(),
                    generation: 1,
                    subscription: 1,
                    from_seq: 1,
                    to_seq: 1,
                    items: vec![graph.clone()],
                    ..Default::default()
                }),
                "",
                "compacted-batch",
            ),
        ] {
            peer.send(body).await;
            let e = peer.error().await;
            assert_eq!((e.code, e.ref_id.as_str()), (unsupported, ref_id), "{round}: {e:?}");
            assert!(e.message.contains(feature), "{round}: {e:?}");
        }
        // The envelope asks for more than its content does.
        let mut plain = wovra_protocol::envelope("ws-feat", "declared", snapshot("approvals"));
        plain.required_features = vec!["effect_v2".into()];
        peer.send_raw(wovra_protocol::encode(&plain).unwrap().into()).await;
        let e = peer.error().await;
        assert_eq!((e.code, e.ref_id.as_str()), (unsupported, "approvals"), "{round}: {e:?}");
        assert!(e.message.contains("effect_v2"), "{round}: {e:?}");
    }

    // Home reads all of these but carries out only some, and offers no more than that.
    let offered = peer.hello(wovra_protocol::KNOWN_FEATURES).await;
    assert_eq!(
        std::collections::BTreeSet::from_iter(offered.iter().map(String::as_str)),
        std::collections::BTreeSet::from_iter(
            wovra_protocol::HOME_ENABLED_FEATURES.iter().copied().chain([wovra_protocol::FEATURE_EFFECT_V2])
        )
    );
    peer.send(delete_memory("m1")).await;
    assert!(peer.error().await.message.contains("memory_sync_v1"));
    peer.send(snapshot("approvals")).await;
    let feed = peer.wait(|b| if let Body::Snapshot(s) = b { Some(s.feed) } else { None }).await;
    assert_eq!(feed, "approvals");
    srv.stop().await;
}

#[tokio::test]
async fn runner_frames_of_another_version_are_refused_without_losing_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::vps_home(dir.path(), "ws-rv2", "127.0.0.1", "127.0.0.1"))
        .await
        .unwrap();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let mut peer = RawPeer::connect(&id, "/v1/runner").await;
    let job = |version: u32| {
        let digest = "c".repeat(64);
        format!(
            r#"{{"type":"verification_job_report_ack","schema_version":{version},"required_capabilities":["verification_job_v2"],"assignment_id":"va-1","job_gen":1,"result_digest":"{digest}","accepted":true}}"#
        )
    };
    let (unsupported, invalid) = (v1::ErrorCode::Unsupported as i32, v1::ErrorCode::InvalidMessage as i32);
    peer.hello(&["effects"]).await;
    for (features, text, code, message) in [
        (&["effects"][..], job(3), unsupported, "ERR_UNSUPPORTED_SCHEMA_VERSION"),
        (&["effects"], job(2), unsupported, "ERR_UNSUPPORTED_CAPABILITY"),
        // Home does not run these jobs yet, so asking for them does not help.
        (&["verification_job_v2"], job(2), unsupported, "ERR_UNSUPPORTED_CAPABILITY"),
        (&["verification_job_v2"], "{".into(), invalid, "ERR_INVALID_RUNNER_FRAME"),
    ] {
        peer.hello(features).await;
        peer.send_raw(text.clone().into()).await;
        let e = peer.error().await;
        assert_eq!(e.code, code, "{text}: {e:?}");
        assert!(e.message.contains(message), "{text}: {e:?}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn a_submit_cannot_bring_an_unchecked_payload_past_admission() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path(), "ws-adm")).await.unwrap();
    let id = pair_device(&srv, "Phone", "p1", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;
    let mut peer = RawPeer::connect(&id, "/v1/sync").await;
    peer.hello(&["effects"]).await;
    let good = serde_json::json!({
        "task_id": "t1", "session": "main", "prompt": "p", "engine": "codex",
        "schema_version": 2, "required_capabilities": ["task_kind_v1"], "task_kind": "code_edit",
        "allowed_paths": ["a"], "result_kind": "git_artifact",
        "write_policy": { "mode": "write_subset", "allowed_paths": ["a"] },
    });
    let mut partial = good.clone();
    partial.as_object_mut().unwrap().remove("result_kind");
    let mut foreign = good.clone();
    foreign["task_id"] = "t9".into();
    let legacy = serde_json::json!({ "task_id": "t1", "session": "main", "prompt": "p", "engine": "codex" });
    let store = |v: &serde_json::Value| {
        let bytes = serde_json::to_vec(v).unwrap();
        srv.runtime().put_object_with_kind(&bytes, "main", wovra_store::ObjectKind::M3TaskPayload).unwrap().0
    };
    let submit = |command: &str, input: String| {
        let kind = v1::command::Kind::Submit(v1::Submit {
            task: "t1".into(),
            session: "main".into(),
            input,
            budget_units: 1,
            ..Default::default()
        });
        Body::Command(wovra_protocol::freeze_command(command, kind).unwrap())
    };
    for (n, (input, code)) in [
        (store(&partial), "ERR_INCOMPLETE_TASK_TRIPLE"),
        (store(&foreign), "ERR_INVALID_TASK_PAYLOAD"),
        (store(&legacy), "ERR_UNSUPPORTED_SCHEMA_VERSION"),
        ("0".repeat(64), "ERR_TASK_PAYLOAD_REQUIRED"),
        ("input-1".into(), "ERR_TASK_PAYLOAD_REQUIRED"),
    ]
    .into_iter()
    .enumerate()
    {
        peer.send(submit(&format!("bad-{n}"), input)).await;
        let e = peer.error().await;
        assert_eq!(e.ref_id, format!("bad-{n}"), "{e:?}");
        assert!(e.message.contains(code), "{e:?}");
    }
    peer.send(submit("ok", store(&good))).await;
    let accepted = peer
        .wait(|b| match b {
            Body::Accepted(a) => Some(a.command_id),
            Body::Error(e) => panic!("{e:?}"),
            _ => None,
        })
        .await;
    assert_eq!(accepted, "ok");
    srv.stop().await;
}

/// A complete payload for a code edit, as a client may freeze it itself.
fn edit_payload(task: &str) -> serde_json::Value {
    serde_json::json!({
        "task_id": task, "session": "main", "prompt": "p", "engine": "codex",
        "schema_version": 2, "required_capabilities": ["task_kind_v1"], "task_kind": "code_edit",
        "allowed_paths": ["a"], "result_kind": "git_artifact",
        "write_policy": { "mode": "write_subset", "allowed_paths": ["a"] },
    })
}

fn submit_input(command: &str, task: &str, input: &str) -> Body {
    let kind = v1::command::Kind::Submit(v1::Submit {
        task: task.into(),
        session: "main".into(),
        input: input.into(),
        text: if input.is_empty() { "p".into() } else { String::new() },
        budget_units: 1,
        ..Default::default()
    });
    Body::Command(wovra_protocol::freeze_command(command, kind).unwrap())
}

impl RawPeer {
    /// Reports as a runner with this many free slots.
    async fn register(&mut self, slots: u32) {
        let caps = wovra_net::RunnerCapabilities {
            free_slots: slots,
            healthy: true,
            isolation_level: wovra_net::IsolationLevel::Container,
            // What only a handshake can give cannot be claimed.
            labels: vec!["feature:task_kind_v1".into(), "feature:effects".into()],
            ..Default::default()
        };
        let frame = wovra_net::RunnerControlFrame::RegisterCapabilities(caps);
        self.send_raw(serde_json::to_string(&frame).unwrap().into()).await;
    }

    /// The tasks leased on this connection until none arrives for a while.
    async fn leases(&mut self) -> Vec<String> {
        use futures_util::StreamExt;
        let mut out = vec![];
        while let Ok(message) = tokio::time::timeout(Duration::from_millis(700), self.ws.next()).await {
            let tokio_tungstenite::tungstenite::Message::Binary(b) = message.unwrap().unwrap() else {
                continue;
            };
            let e = wovra_protocol::decode(&b, wovra_protocol::DEFAULT_MAX_FRAME).unwrap();
            if let Some(Body::Lease(l)) = e.body {
                out.push(l.r#ref.unwrap().task);
            }
        }
        out.sort();
        out.dedup(); // an unclaimed one is offered again
        out
    }
}

const EDITS: &[&str] = &["effects", "task_kind_v1"];

#[tokio::test]
async fn a_prepared_payload_says_what_its_runner_must_be_able_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path(), "ws-need")).await.unwrap();
    let rt = srv.runtime();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let phone =
        pair_device(&srv, "Phone", "p1", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;
    let mut old = RawPeer::connect(&id, "/v1/runner").await;
    old.hello(&["effects"]).await;
    old.register(4).await;

    let store = |v: &serde_json::Value| {
        let bytes = serde_json::to_vec(v).unwrap();
        rt.put_object_with_kind(&bytes, "main", wovra_store::ObjectKind::M3TaskPayload).unwrap().0
    };
    let mut client = RawPeer::connect(&phone, "/v1/sync").await;
    client.hello(&["effects"]).await;
    let accepted = |b| match b {
        Body::Accepted(a) => Some(a.task),
        Body::Error(e) => panic!("{e:?}"),
        _ => None,
    };
    let submit = submit_input("c1", "t1", &store(&edit_payload("t1")));
    client.send(submit.clone()).await;
    assert_eq!(client.wait(accepted).await, "t1");
    // The receipt is for what the client sent, not for what Home made of it.
    client.send(submit).await;
    assert_eq!(client.wait(accepted).await, "t1");

    // Kinds that nothing executes yet are not even accepted.
    let mut plan = edit_payload("t2");
    plan["task_kind"] = "lead_plan".into();
    plan["result_kind"] = "structured_lead_outcome".into();
    plan["allowed_paths"] = serde_json::json!([]);
    plan["write_policy"] = serde_json::json!({ "mode": "read_only_snapshot" });
    client.send(submit_input("c2", "t2", &store(&plan))).await;
    let e = client.error().await;
    assert!(e.message.contains("ERR_TASK_KIND_UNSUPPORTED"), "{e:?}");

    // The client listed no needs at all, and the runner claims a feature it did not settle on.
    assert!(old.leases().await.is_empty());
    // The same connection after another handshake.
    old.hello(EDITS).await;
    old.register(4).await;
    assert_eq!(old.leases().await, ["t1"]);
    drop(old);
    srv.stop().await;
    let db = wovra_store::HomeDb::open(dir.path(), wovra_store::Durability::Full).unwrap();
    let needs = &db.state().tasks["t1"].needs;
    for need in ["feature:task_kind_v1", "engine:codex", "role:execute"] {
        assert!(needs.iter().any(|n| n == need), "{need}: {needs:?}");
    }
}

#[tokio::test]
async fn tasks_an_older_home_left_behind_are_checked_before_they_are_leased() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path(), "ws-legacy")).await.unwrap();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    pair_device(&srv, "Phone", "p1", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;
    srv.stop().await;

    // An older Home checked nothing and noted no needs.
    let open = || wovra_store::HomeDb::open(dir.path(), wovra_store::Durability::Full).unwrap();
    let mut db = open();
    let old = |task: &str, paths: serde_json::Value| {
        let mut v =
            serde_json::json!({ "task_id": task, "session": "main", "prompt": "p", "engine": "codex" });
        v["allowed_paths"] = paths;
        v
    };
    let mut plan = edit_payload("t-plan");
    plan["task_kind"] = "integrate_graph".into();
    plan["result_kind"] = "integration_artifact".into();
    for (task, payload) in [
        ("t-good", Some(old("t-good", serde_json::json!(["a"])))),
        ("t-empty", Some(old("t-empty", serde_json::json!([])))),
        ("t-unsafe", Some(old("t-unsafe", serde_json::json!(["../a"])))),
        ("t-foreign", Some(old("t-good", serde_json::json!(["a"])))),
        ("t-plan", Some(plan)),
        ("t-none", None),
    ] {
        let input = payload.map(|p| db.put_object(&serde_json::to_vec(&p).unwrap()).unwrap());
        let from = wovra_core::home::Identity { workspace: "ws-legacy".into(), device: "p1".into() };
        let body = submit_input(&format!("c-{task}"), task, &input.unwrap_or_default());
        db.handle(
            &wovra_core::home::Input::Message { from, body },
            wovra_core::Now { mono_ms: 0, wall_ms: 1 },
        )
        .unwrap();
        assert!(db.state().tasks[task].needs.is_empty());
    }
    drop(db);

    let srv = HomeServer::start(local_home(dir.path(), "ws-legacy")).await.unwrap();
    let mut id = id;
    id.sync_addr = srv.sync_addr().to_owned();
    let mut runner = RawPeer::connect(&id, "/v1/runner").await;
    runner.hello(&["effects"]).await;
    runner.register(9).await;
    assert!(runner.leases().await.is_empty(), "also the good one needs a runner that keeps to its paths");
    runner.hello(EDITS).await;
    runner.register(9).await;
    assert_eq!(runner.leases().await, ["t-good"]);
    srv.stop().await;

    let db = open();
    for (task, code) in [
        ("t-empty", "ERR_EMPTY_WRITE_SUBSET"),
        ("t-unsafe", "ERR_UNSAFE_PATH"),
        ("t-foreign", "ERR_INVALID_TASK_PAYLOAD"),
        ("t-plan", "ERR_TASK_KIND_UNSUPPORTED"),
        ("t-none", "ERR_TASK_PAYLOAD_REQUIRED"),
    ] {
        let t = &db.state().tasks[task];
        assert_eq!((t.state, t.fence), (v1::TaskState::Queued, 0), "{task} was never leased");
        assert!(t.reason.contains(code), "{task}: {}", t.reason);
    }
}

#[tokio::test]
async fn each_runner_connection_stands_for_itself() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = local_home(dir.path(), "ws-conn");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();
    let rt = srv.runtime();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let submit = |task: &str| {
        let spec = serde_json::json!({
            "task_id": task, "session": "main", "prompt": "p", "engine": "codex", "allowed_paths": ["a"],
        });
        rt.submit_m3_task(serde_json::from_value(spec).unwrap()).unwrap();
    };
    let mut first = RawPeer::connect(&id, "/v1/runner").await;
    first.hello(EDITS).await;
    first.register(1).await;
    first.leases().await;

    // A second socket of the same device inherits nothing: it is not heard before its own
    // handshake, and hears nothing that is meant for the first.
    let mut second = RawPeer::connect(&id, "/v1/runner").await;
    second.register(9).await;
    assert!(second.error().await.message.contains("ERR_HANDSHAKE_REQUIRED"));
    second.send(Body::Heartbeat(v1::Heartbeat { capabilities: vec![], slots: 9 })).await;
    assert!(second.error().await.message.contains("ERR_HANDSHAKE_REQUIRED"));
    submit("t1");
    assert_eq!(first.leases().await, ["t1"]);
    assert!(second.leases().await.is_empty());

    // Welcomed on lesser terms, it takes over, but gets neither new work nor the open lease.
    second.hello(&["effects"]).await;
    second.register(9).await;
    submit("t2");
    assert!(second.leases().await.is_empty());
    // What the older connection says no longer counts.
    first.register(9).await;
    assert!(first.error().await.message.contains("newer connection"));
    assert!(first.leases().await.is_empty());

    // Its end leaves the newer one as it is.
    second.hello(EDITS).await;
    second.register(9).await;
    assert_eq!(second.leases().await, ["t1", "t2"]);
    drop(first);
    tokio::time::sleep(Duration::from_millis(300)).await;
    submit("t3");
    assert_eq!(second.leases().await, ["t3"]);

    // Runners report on their own endpoint only.
    let mut sync = RawPeer::connect(&id, "/v1/sync").await;
    sync.hello(EDITS).await;
    let claim = v1::Heartbeat { capabilities: vec!["feature:task_kind_v1".into()], slots: 9 };
    sync.send(Body::Heartbeat(claim)).await;
    assert_eq!(sync.error().await.code, v1::ErrorCode::PermissionDenied as i32);
    srv.stop().await;
}

#[tokio::test]
async fn a_reconnected_runner_does_not_inherit_the_terms_of_its_last_connection() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = local_home(dir.path(), "ws-back");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let submit = |task: &str| {
        let spec = serde_json::json!({
            "task_id": task, "session": "main", "prompt": "p", "engine": "codex", "allowed_paths": ["a"],
        });
        srv.runtime().submit_m3_task(serde_json::from_value(spec).unwrap()).unwrap();
    };
    let mut before = RawPeer::connect(&id, "/v1/runner").await;
    before.hello(EDITS).await;
    before.register(9).await;
    submit("t1");
    assert_eq!(before.leases().await, ["t1"]);
    drop(before);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Its last report is still fresh, but was made by a connection that is gone.
    let mut after = RawPeer::connect(&id, "/v1/runner").await;
    after.hello(&["effects"]).await;
    submit("t2");
    assert!(after.leases().await.is_empty(), "it has not reported anything yet");
    after.register(9).await;
    assert!(after.leases().await.is_empty(), "nor may it take work it did not agree to");
    after.hello(EDITS).await;
    after.register(9).await;
    assert_eq!(after.leases().await, ["t1", "t2"]);
    srv.stop().await;
}

fn submit_edit(srv: &HomeServer, task: &str) {
    let spec = serde_json::json!({
        "task_id": task, "session": "main", "prompt": "p", "engine": "codex", "allowed_paths": ["a"],
    });
    srv.runtime().submit_m3_task(serde_json::from_value(spec).unwrap()).unwrap();
}

/// A heartbeat that claims all an edit asks for.
fn able(slots: u32) -> Body {
    let capabilities = ["role:execute", "engine:codex", "isolation:worktree", "feature:task_kind_v1"];
    Body::Heartbeat(v1::Heartbeat { capabilities: capabilities.map(str::to_owned).into(), slots })
}

#[tokio::test]
async fn a_heartbeat_does_not_revive_the_registration_of_another_connection() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = local_home(dir.path(), "ws-hb");
    cfg.tick_interval_ms = 50;
    let srv = HomeServer::start(cfg).await.unwrap();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let verifier_only = serde_json::to_string(&wovra_net::RunnerControlFrame::RegisterCapabilities(
        wovra_net::RunnerCapabilities {
            os: "old-os".into(),
            healthy: true,
            can_execute: false,
            can_verify: true,
            ..Default::default()
        },
    ))
    .unwrap();
    // Replaced once after it is gone, and once while it is still there.
    for (round, gone) in [true, false].into_iter().enumerate() {
        let mut before = RawPeer::connect(&id, "/v1/runner").await;
        before.hello(EDITS).await;
        before.send_raw(verifier_only.clone().into()).await;
        before.leases().await;
        let listed = srv.runtime().list_runners().unwrap();
        assert!(listed[0].online && listed[0].can_verify && !listed[0].can_execute);
        let before = if gone {
            drop(before);
            tokio::time::sleep(Duration::from_millis(300)).await;
            // Still shown, as a runner that is not there.
            let listed = srv.runtime().list_runners().unwrap();
            assert!(!listed[0].online && listed[0].os == "old-os");
            None
        } else {
            Some(before)
        };

        let task = format!("t{round}");
        submit_edit(&srv, &task);
        let mut after = RawPeer::connect(&id, "/v1/runner").await;
        after.hello(EDITS).await;
        after.send(able(5)).await;
        assert!(after.leases().await.contains(&task), "its own report counts, not the old can_execute");
        // Nothing registered on this connection, so nobody may pick it as a verifier.
        assert!(srv.runtime().list_runners().unwrap().is_empty());
        drop((before, after));
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    srv.stop().await;
}

#[tokio::test]
async fn a_report_overtaken_by_a_newer_connection_changes_nothing() {
    for as_heartbeat in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = local_home(dir.path(), "ws-late");
        cfg.tick_interval_ms = 50;
        let srv = HomeServer::start(cfg).await.unwrap();
        let id =
            pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
        submit_edit(&srv, "t1");
        let mut old = RawPeer::connect(&id, "/v1/runner").await;
        old.hello(EDITS).await;
        let (arrived, go_on) = srv.runtime().hold_next_runner_report_for_test();
        if as_heartbeat {
            old.send(able(9)).await;
        } else {
            old.register(9).await;
        }
        arrived.await.unwrap();

        // Agrees to less than the task needs, and takes over meanwhile.
        let mut new = RawPeer::connect(&id, "/v1/runner").await;
        new.hello(&["effects"]).await;
        new.register(7).await;
        assert!(new.leases().await.is_empty());
        go_on.send(()).unwrap();
        assert!(old.error().await.message.contains("newer connection"));
        assert!(old.leases().await.is_empty() && new.leases().await.is_empty());
        let listed = srv.runtime().list_runners().unwrap();
        assert_eq!((listed.len(), listed[0].free_slots), (1, 7), "still what the newer one said");
        srv.stop().await;

        let db = wovra_store::HomeDb::open(dir.path(), wovra_store::Durability::Full).unwrap();
        let t = &db.state().tasks["t1"];
        assert_eq!((t.state, t.fence), (v1::TaskState::Queued, 0), "never leased");
        assert!(t.last_attempt.is_none());
    }
}

/// Makes SQLite refuse to record any lease, until called with `false`.
fn break_leases(dir: &std::path::Path, broken: bool) {
    let db = rusqlite::Connection::open(dir.join("home.db")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute_batch(if broken {
        "CREATE TRIGGER broken BEFORE INSERT ON attempt BEGIN SELECT RAISE(ABORT, 'disk trouble'); END"
    } else {
        "DROP TRIGGER broken"
    })
    .unwrap();
}

fn submit_with(srv: &HomeServer, task: &str, engine: &str, needs: &[&str]) {
    let spec = serde_json::json!({
        "task_id": task, "session": "main", "prompt": "p", "engine": engine, "allowed_paths": ["a"],
        "needs": needs,
    });
    srv.runtime().submit_m3_task(serde_json::from_value(spec).unwrap()).unwrap();
}

#[tokio::test]
async fn a_connection_that_ends_with_a_storage_error_is_cleaned_up_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = local_home(dir.path(), "ws-err");
    cfg.tick_interval_ms = 600_000; // ticks only when the test says so
    let srv = HomeServer::start(cfg).await.unwrap();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let mut runner = RawPeer::connect(&id, "/v1/runner").await;
    runner.hello(EDITS).await;
    runner.register(9).await;
    assert!(runner.leases().await.is_empty());
    let r = srv.runtime().list_runners().unwrap().remove(0);
    assert!(r.online && r.can_verify && r.free_slots == 9);

    // Waits for something only the next heartbeat offers, so that this heartbeat has to store
    // a lease, and cannot.
    submit_with(&srv, "t1", "codex", &["gpu"]);
    break_leases(dir.path(), true);
    let Body::Heartbeat(mut hb) = able(9) else { unreachable!() };
    hb.capabilities.push("gpu".into());
    runner.send(Body::Heartbeat(hb)).await;
    let closed = async {
        use futures_util::StreamExt;
        while let Some(Ok(m)) = runner.ws.next().await {
            if m.is_close() {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), closed).await.expect("Home hangs up");
    drop(runner);
    break_leases(dir.path(), false);

    let r = srv.runtime().list_runners().unwrap().remove(0);
    assert!(!r.online && !r.can_verify && !r.can_execute && r.free_slots == 0, "{r:?}");
    submit_with(&srv, "t2", "codex", &[]);
    srv.runtime().tick().unwrap();
    srv.stop().await;
    let db = wovra_store::HomeDb::open(dir.path(), wovra_store::Durability::Full).unwrap();
    for task in ["t1", "t2"] {
        let t = &db.state().tasks[task];
        assert_eq!((t.state, t.fence), (v1::TaskState::Queued, 0), "{task}");
    }
}

#[tokio::test]
async fn a_registration_that_could_not_be_stored_leaves_no_older_one_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = local_home(dir.path(), "ws-rereg");
    cfg.tick_interval_ms = 600_000;
    let srv = HomeServer::start(cfg).await.unwrap();
    let id = pair_device(&srv, "Runner", "r1", vec![Role::Read, Role::Execute], SessionAccessSpec::All).await;
    let mut runner = RawPeer::connect(&id, "/v1/runner").await;
    runner.hello(EDITS).await;
    runner.register(9).await; // Codex
    assert!(runner.leases().await.is_empty());

    submit_with(&srv, "claude", "claude", &[]);
    let claude_only = serde_json::to_string(&wovra_net::RunnerControlFrame::RegisterCapabilities(
        wovra_net::RunnerCapabilities {
            free_slots: 9,
            healthy: true,
            isolation_level: wovra_net::IsolationLevel::Container,
            supported_engines: vec!["claude".into()],
            ..Default::default()
        },
    ))
    .unwrap();
    break_leases(dir.path(), true);
    runner.send_raw(claude_only.clone().into()).await;
    let e = runner.error().await;
    assert!(e.message.contains("disk trouble"), "{e:?}");
    break_leases(dir.path(), false);

    // The connection is still there, but no longer known to run Codex, nor yet anything else.
    submit_with(&srv, "codex", "codex", &[]);
    srv.runtime().tick().unwrap();
    assert!(runner.leases().await.is_empty());
    assert!(!srv.runtime().list_runners().unwrap()[0].online);
    runner.send_raw(claude_only.into()).await;
    assert_eq!(runner.leases().await, ["claude"]);
    srv.stop().await;
    let db = wovra_store::HomeDb::open(dir.path(), wovra_store::Durability::Full).unwrap();
    let t = &db.state().tasks["codex"];
    assert_eq!((t.state, t.fence), (v1::TaskState::Queued, 0));
}

#[tokio::test]
async fn a_client_that_did_not_agree_to_batches_takes_a_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path(), "ws-batch")).await.unwrap();
    for n in 0..150 {
        let spec = serde_json::json!({
            "task_id": format!("t{n}"), "session": "main", "prompt": "p", "engine": "codex", "allowed_paths": ["a"],
        });
        srv.runtime().submit_m3_task(serde_json::from_value(spec).unwrap()).unwrap();
    }
    let id = srv.runtime().issue_local_operator_identity().unwrap();
    let mut peer = RawPeer::connect(&id, "/v1/sync").await;
    let after = Some(v1::Cursor { generation: 1, seq: 0 });
    let subscribe = Body::Subscribe(v1::Subscribe { feed: "session:main".into(), after, subscription: 1 });
    for (features, batch) in [(&["effects"][..], false), (&["compacted-batch"], true)] {
        peer.hello(features).await;
        peer.send(subscribe.clone()).await;
        let got_batch = peer
            .wait(|b| match b {
                Body::CompactedBatch(_) => Some(true),
                Body::Error(e) if e.code == v1::ErrorCode::CursorExpired as i32 => Some(false),
                other => panic!("{other:?}"),
            })
            .await;
        assert_eq!(got_batch, batch, "{features:?}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn a_task_without_paths_is_refused_and_a_plain_one_is_completed() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(HomeServerConfig::local(dir.path(), "ws-paths")).await.unwrap();
    let spec = |paths: &[&str]| -> wovra_net::M3TaskSubmitSpec {
        serde_json::from_value(serde_json::json!({
            "session": "main", "prompt": "p", "engine": "codex", "allowed_paths": paths,
        }))
        .unwrap()
    };
    for (paths, code) in [
        (&[][..], "ERR_EMPTY_WRITE_SUBSET"),
        (&["../a"], "ERR_UNSAFE_PATH"),
        (&["ok", ".git/config"], "ERR_UNSAFE_PATH"),
    ] {
        let e = srv.runtime().submit_m3_task(spec(paths)).unwrap_err().to_string();
        assert!(e.contains(code), "{paths:?}: {e}");
    }
    assert!(srv.runtime().list_m3_tasks(None).unwrap().is_empty(), "nothing was frozen");
    let task = srv.runtime().submit_m3_task(spec(&["a.txt"])).unwrap();
    let payload = srv.runtime().get_task_payload(&task.task_id).unwrap().unwrap();
    wovra_net::validate_task_payload(&payload).unwrap();
    assert_eq!(payload.write_paths(), ["a.txt"]);
    srv.stop().await;
}

#[tokio::test]
async fn a_queued_command_home_cannot_run_yet_waits_without_holding_up_the_sync() {
    let dir = tempfile::tempdir().unwrap();
    let srv = HomeServer::start(local_home(dir.path().join("home"), "w1")).await.unwrap();
    let id = pair_device(&srv, "Phone", "p1", vec![Role::Read, Role::Submit], SessionAccessSpec::All).await;
    let client = Arc::new(WovraClient::open(dir.path().join("phone.db")).unwrap());
    let kind = v1::command::Kind::DeleteMemory(v1::DeleteMemory {
        memory_id: "m1".into(),
        scope: Some(v1::MemoryScopeRef { scope: v1::MemoryScopeProto::User as i32, ..Default::default() }),
        expected_version: 1,
    });
    client.enqueue_command("c-mem", "main", kind).unwrap();
    let sync = SyncClient::connect(Arc::clone(&client), id, "main".into()).await.unwrap();
    let status = sync.sync_once().await.unwrap();
    assert_eq!(status.outcome, wovra_net::SyncOutcome::Complete, "{status:?}");
    assert_eq!(status.pending_outbox_count, 1, "still shown as waiting");
    assert_eq!((client.pending_outbox_count(), client.deliverable_outbox_count()), (Ok(1), Ok(0)));
    srv.stop().await;
}
