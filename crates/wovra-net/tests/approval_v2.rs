use serde_json::json;
use std::sync::Arc;
use wovra_client::{OpenConfig, WovraClient};
use wovra_core::home::Role;
use wovra_net::{HomeServer, HomeServerConfig, SessionAccessSpec, SyncClient, pair_begin, pair_finish};
use wovra_protocol::v1::VerificationTrust;

#[tokio::test]
async fn approval_v2_keeps_authoritative_session_and_review_objects_through_sync() {
    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().join("home");
    let mut cfg = HomeServerConfig::local(&home_dir, "ws-review");
    cfg.project_defaults.default_allowed_paths = vec!["note.txt".into()];
    let home = HomeServer::start(cfg).await.unwrap();
    let runtime = home.runtime();
    let session = "review";
    runtime.submit_as_operator("review-task", session, "Review the candidate change").unwrap();
    let diff =
        b"diff --git a/note.txt b/note.txt\n--- a/note.txt\n+++ b/note.txt\n@@ -1 +1 @@\n-before\n+after\n";
    let (diff_id, _) = runtime.put_object_for_session(diff, session).unwrap();
    let (log_id, _) = runtime.put_object_for_session(b"Tests passed\n", session).unwrap();
    let (request, _) = runtime.put_object_for_session(b"{}", session).unwrap();
    let policy = runtime.status(true).unwrap().policy_generation;
    let expiry = wovra_net::pairing::now_wall_ms() + 30_000;
    {
        let connection = rusqlite::Connection::open(home_dir.join("home.db")).unwrap();
        connection.execute(
            "INSERT INTO effect_v2 (effect_id, intent_key, session, task_id, kind, state, send_gen, last_send_gen,
                 params_digest, request_object, diff_object_sha256, test_log_object, rev)
             VALUES ('publish-review', 'intent-review', ?1, 'review-task', 2, 3, 3, 3, ?2, ?3, ?4, ?5, 1)",
            rusqlite::params![session, &[7_u8; 32][..], request, diff_id, log_id],
        ).unwrap();
        connection.execute(
            "INSERT INTO approval_v2 (approval_id, effect_id, binding_digest, policy_generation, expires_at_ms, state, consumed_send_gen, body)
             VALUES ('ap/1.3', 'publish-review', ?1, ?2, ?3, 4, 3, ?4)",
            rusqlite::params![&[8_u8; 32][..], policy as i64, expiry as i64,
                json!({ "diff_complete": true, "verification_trust": VerificationTrust::IndependentVerified as i32 }).to_string()],
        ).unwrap();
        connection.execute(
            "INSERT INTO effect_v2 (effect_id, intent_key, session, task_id, kind, state, params_digest, request_object, rev)
             VALUES ('orphan', 'intent-orphan', 'main', 'missing-task', 2, 1, ?1, ?2, 1)",
            rusqlite::params![&[9_u8; 32][..], request],
        ).unwrap();
        connection.execute(
            "INSERT INTO approval_v2 (approval_id, effect_id, binding_digest, policy_generation, expires_at_ms, state, body)
             VALUES ('ap/1.4', 'orphan', ?1, ?2, ?3, 1, '{}')",
            rusqlite::params![&[0_u8; 32][..], policy as i64, expiry as i64],
        ).unwrap();
    }
    assert!(matches!(runtime.get_approval_view("ap/1.4"), Err(wovra_net::NetError::NotFound(_))));

    let invite = runtime.create_invite(Some(120)).unwrap();
    let pairing = pair_begin(&invite.qr_payload, "Review fixture").await.unwrap();
    runtime
        .approve_pairing(
            &pairing.pairing_id,
            &pairing.short_code,
            Some("reviewer"),
            vec![Role::Read],
            SessionAccessSpec::Only { sessions: vec![session.into(), "main".into()] },
        )
        .unwrap();
    let identity = pair_finish(&pairing).await.unwrap();
    let replica = Arc::new(
        WovraClient::open_with(
            dir.path().join("client.db"),
            OpenConfig { workspace: "ws-review".into(), ..Default::default() },
        )
        .unwrap(),
    );
    let sync = SyncClient::connect(Arc::clone(&replica), identity, session.into()).await.unwrap();
    let approvals = sync.list_approvals().await.unwrap();
    assert_eq!(approvals.len(), 1);
    let approval = &approvals[0];
    assert_eq!(
        (approval.session.as_str(), approval.policy_generation, approval.expires_at_ms),
        (session, policy, expiry)
    );
    let metadata = approval.metadata_v2.as_ref().unwrap();
    assert_eq!(metadata.diff_object_sha256.as_deref(), Some(diff_id.as_str()));
    assert_eq!(metadata.test_log_object.as_deref(), Some(log_id.as_str()));
    assert!(metadata.diff_complete);
    assert_eq!(metadata.send_gen, Some(3));
    assert_eq!(metadata.verification_trust, VerificationTrust::IndependentVerified);
    assert_eq!(sync.fetch_object_diff(&diff_id, session).await.unwrap().as_bytes(), diff);
    assert_eq!(replica.get_approval("ap/1.3").unwrap().as_ref(), Some(approval));
    sync.shutdown().await;
    home.stop().await;
}
