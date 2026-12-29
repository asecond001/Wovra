//! Exercises the exact UniFFI-exported M2 / Gate 2 types & functions
//! (`ffi_pair_begin`, `ffi_pair_finish`, `WovraReplicaHandle`, `FfiSyncHandle`)
//! end-to-end against a real TLS 1.3 `HomeServer`.

use wovra_core::home::Role;
use wovra_ffi::{
    FfiApprovalVerdict, FfiCancelOutcome, FfiError, FfiFollowUpRequest, FfiSendRequest, FfiSessionAccessMode,
    FfiSyncEvent, FfiSyncHandle, FfiSyncOutcome, VERIFICATION_TRUST_INDEPENDENT,
    VERIFICATION_TRUST_SELF_SINGLE_HOST, WovraReplicaHandle, ffi_pair_begin, ffi_pair_finish,
};
use wovra_net::{HomeServer, HomeServerConfig, SessionAccessSpec};

/// A Home for a project that says what its tasks may change.
fn local_home(home_dir: impl Into<std::path::PathBuf>, workspace: &str) -> HomeServerConfig {
    let mut cfg = HomeServerConfig::local(home_dir, workspace);
    cfg.project_defaults.default_allowed_paths = vec!["hello.txt".into()];
    cfg
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

#[test]
fn ffi_m2_pairing_sync_approval_diff_and_revocation_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let diff_text = "--- a/app.swift\n+++ b/app.swift\n@@ -1 +1 @@\n-old\n+new\n";
    let (diff_sha, _) = home_rt.put_object_for_session(diff_text.as_bytes(), "main").unwrap();

    // 1. Pairing via exported top-level UniFFI functions.
    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone FFI Test".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-ffi"),
            vec![Role::Read, Role::Submit, Role::Approve],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();
    assert_eq!(identity.device_id, "iphone-ffi");

    // 2. Open bound WovraReplicaHandle with full owner tuple + offline grant + draft CAS.
    let db_path = dir.path().join("ios-replica.db").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path.clone(),
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();

    // Different home_id against the same replica DB must be rejected.
    assert!(
        WovraReplicaHandle::open_with_owner(
            db_path,
            "default".into(),
            "w1".into(),
            "other-home-fp".into(),
            identity.device_id.clone(),
        )
        .is_err()
    );

    // Offline grant persistence & strict expiry enforcement across local reads & writes (P0-2).
    assert!(!replica.check_offline_grant(1000).unwrap().valid);
    replica.save_offline_grant(5000, 1).unwrap();
    assert!(replica.check_offline_grant(4999).unwrap().valid);
    assert!(!replica.check_offline_grant(5000).unwrap().valid);
    // Because 5000 ms is in the past, local reads and writes must be rejected until renewed!
    assert!(matches!(replica.page("main".into(), None, 20), Err(FfiError::OfflineGrantExpired { .. })));
    assert!(matches!(replica.draft_with_version("main".into()), Err(FfiError::OfflineGrantExpired { .. })));
    assert!(matches!(
        replica.save_draft("main".into(), Some("expired write".into())),
        Err(FfiError::OfflineGrantExpired { .. })
    ));

    // Renew with a valid future grant before testing normal local operations.
    replica.save_offline_grant(now_ms() + 3_600_000, 1).unwrap();

    // Draft CAS protects against stale overwrite.
    let d0 = replica.draft_with_version("main".into()).unwrap();
    assert_eq!(d0.version, 0);
    // Sending with an empty draft must NOT inflate draft_version (P0-6).
    let empty_send = replica
        .send(FfiSendRequest {
            command_id: "ffi-cmd-empty-draft".into(),
            session: "main".into(),
            task: "ffi-task-empty-draft".into(),
            text: "Sent without saved draft".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0),
        })
        .unwrap();
    assert_eq!(empty_send.draft_version, 0, "empty draft send must not inflate draft_version");

    let v1 = replica.save_draft_cas("main".into(), Some("saved before disk full".into()), 0).unwrap();
    assert_eq!(v1, 1);
    assert!(matches!(
        replica.save_draft_cas("main".into(), Some("stale write".into()), 0),
        Err(FfiError::VersionConflict { current_rev: 1, .. })
    ));

    // Disk-full protection preserves existing draft.
    replica.simulate_disk_full_for_test(true);
    assert!(matches!(
        replica.save_draft("main".into(), Some("should fail".into())),
        Err(FfiError::DiskFull { .. })
    ));
    assert_eq!(replica.draft("main".into()).unwrap().as_deref(), Some("saved before disk full"));
    replica.simulate_disk_full_for_test(false);

    assert!(matches!(
        replica.decide_approval_online_only(
            "ap/1.0".into(),
            "act".into(),
            "0".repeat(64),
            1,
            FfiApprovalVerdict::Approve,
        ),
        Err(FfiError::OnlineOnly)
    ));
    assert!(matches!(
        replica.get_cached_object_diff(diff_sha.clone(), "main".into()),
        Err(FfiError::NotCachedOffline)
    ));

    // Queue an offline message with a STALE expected_draft_version (0 vs current 1):
    // newer draft must be preserved and returned draft_version stays 1 (P0-6).
    let queued = replica
        .send(FfiSendRequest {
            command_id: "ffi-cmd-1".into(),
            session: "main".into(),
            task: "ffi-task-1".into(),
            text: "Hello from UniFFI offline queue".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: Some(0),
        })
        .unwrap();
    assert_eq!(queued.bubble.command_id, "ffi-cmd-1");
    assert_eq!(queued.draft_version, 1, "stale expected_draft_version must not delete newer draft");
    assert_eq!(replica.draft("main".into()).unwrap().as_deref(), Some("saved before disk full"));
    // Sending with matching expected_draft_version (1) clears the draft and increments version to 2.
    let queued_fu = replica
        .follow_up(FfiFollowUpRequest {
            command_id: "ffi-cmd-fu-1".into(),
            session: "main".into(),
            task: "ffi-task-1".into(),
            text: "Follow up clearing draft".into(),
            expected_rev: Some(1),
            expected_draft_version: Some(1),
        })
        .unwrap();
    assert_eq!(queued_fu.draft_version, 2);
    assert_eq!(replica.draft("main".into()).unwrap(), None);

    // 3. Connect FfiSyncHandle with explicit staging_dir, sync_once, verify tasks/sessions/events.
    let staging_dir = dir.path().join("staging").display().to_string();
    let sync = FfiSyncHandle::connect(replica.clone(), identity, "main".into(), staging_dir).unwrap();
    let st = sync.sync_once().unwrap();
    assert!(st.connected);
    assert!(!st.revoked);
    assert_eq!(st.outcome, FfiSyncOutcome::Complete);
    assert_eq!(st.pending_outbox_count, 0);
    let m = sync.metrics();
    assert!(m.bytes_rx > 0 && m.bytes_tx > 0);

    let sessions = sync.authorized_sessions().unwrap();
    assert!(sessions.contains(&"main".to_owned()), "got {sessions:?}");
    let dir_from_sync =
        st.session_directory.expect("sync_once must return authoritative session_directory (P0-1)");
    assert_eq!(dir_from_sync.mode, FfiSessionAccessMode::All);
    assert!(dir_from_sync.sessions.contains(&"main".to_owned()));
    let dir_info = sync.get_session_directory().unwrap();
    assert_eq!(dir_info.mode, FfiSessionAccessMode::All);
    assert!(dir_info.sessions.contains(&"main".to_owned()));

    // P0-1: In All mode, a locally created new session not yet known to Home must NOT be wiped!
    replica.save_draft("local-new-session".into(), Some("brand new local draft".into())).unwrap();
    let st_with_local = sync.sync_once().unwrap();
    assert_eq!(st_with_local.outcome, FfiSyncOutcome::Complete);
    assert_eq!(
        replica.draft("local-new-session".into()).unwrap().as_deref(),
        Some("brand new local draft"),
        "All mode must never wipe a locally created unsynced session"
    );
    let tasks = sync.list_session_tasks("main".into());
    assert!(tasks.iter().any(|t| t.task_id == "ffi-task-1"), "got {tasks:?}");
    let page = replica.page("main".into(), None, 20).unwrap();
    assert!(page.blocks.iter().any(|b| b.task_id.as_deref() == Some("ffi-task-1")));

    // Cross-device / formal task cancellation via cancel_task (P1-3).
    let target_task =
        tasks.iter().find(|t| t.task_id == "ffi-task-empty-draft").expect("empty-draft task synced");
    let cancel_out = replica
        .cancel_task(target_task.task_id.clone(), target_task.rev, "ffi-cancel-formal-1".into())
        .unwrap();
    assert_eq!(cancel_out, FfiCancelOutcome::Queued);
    let st_after_cancel = sync.sync_once().unwrap();
    assert_eq!(st_after_cancel.outcome, FfiSyncOutcome::Complete);
    assert_eq!(st_after_cancel.pending_outbox_count, 0);

    // reconnect_if_needed when already connected succeeds cleanly.
    assert!(sync.reconnect_if_needed().unwrap().connected);

    // Dynamic session switch works cleanly.
    sync.set_active_session("side-session".into()).unwrap();
    sync.set_active_session("main".into()).unwrap();

    assert_eq!(sync.fetch_object_diff(diff_sha.clone(), "main".into()).unwrap(), diff_text);
    assert_eq!(replica.get_cached_object_diff(diff_sha.clone(), "main".into()).unwrap(), diff_text);
    // Cross-session local cache lookup must NOT leak across sessions!
    assert!(matches!(
        replica.get_cached_object_diff(diff_sha.clone(), "side-session".into()),
        Err(FfiError::NotCachedOffline)
    ));

    let ap = home_rt
        .create_approval("t-ffi", "main", "act-ffi", "Deploy", "Approve deploy", diff_text, Some(120))
        .unwrap();
    let list = sync.list_approvals().unwrap();
    assert!(list.iter().any(|a| a.approval_id == ap.approval_id));
    let decided = sync
        .decide_approval(
            ap.approval_id.clone(),
            ap.action_id.clone(),
            ap.params_digest_hex.clone(),
            ap.policy_generation,
            FfiApprovalVerdict::Approve,
        )
        .unwrap();
    assert_eq!(decided.status, "approved");

    // Second decide on same approval fails with VersionConflict.
    assert!(matches!(
        sync.decide_approval(
            ap.approval_id,
            ap.action_id,
            ap.params_digest_hex,
            ap.policy_generation,
            FfiApprovalVerdict::Deny,
        ),
        Err(FfiError::VersionConflict { .. })
    ));

    // 4. Live revocation delivers FfiSyncEvent::DeviceRevoked and wipes cleanly.
    home_rt.revoke_device("iphone-ffi").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut saw_revoked_event = false;
    while std::time::Instant::now() < deadline {
        for ev in sync.poll_events(32) {
            if matches!(ev, FfiSyncEvent::DeviceRevoked { .. }) {
                saw_revoked_event = true;
            }
        }
        if saw_revoked_event && sync.status().revoked {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(saw_revoked_event, "poll_events must deliver DeviceRevoked");
    let wipe = replica.apply_revocation_wipe(None).unwrap();
    assert!(wipe.wiped && wipe.wal_scrubbed);
    // P0-3: Bound replica rejects BOTH reads & CAS draft writes after full wipe!
    assert!(matches!(replica.page("main".into(), None, 20), Err(FfiError::DeviceRevoked { .. })));
    assert!(matches!(
        replica.save_draft_cas("main".into(), Some("post-revoke".into()), 0),
        Err(FfiError::DeviceRevoked { .. })
    ));
    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_directory_lookup_failure_never_folds_to_empty_or_wipes_local_drafts_and_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone DirFail".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-dirfail"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("dirfail.db").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();
    let staging = dir.path().join("staging").display().to_string();
    let sync = FfiSyncHandle::connect(replica.clone(), identity, "main".into(), staging).unwrap();
    let st = sync.sync_once().unwrap();
    assert_eq!(st.outcome, FfiSyncOutcome::Complete);
    assert!(st.session_directory.is_some());

    // Save a draft and queue an offline intent after initial sync, then stop Home so
    // secondary directory queries fail with a real network error!
    replica.save_draft("main".into(), Some("precious local draft".into())).unwrap();
    rt.block_on(srv.stop());

    replica
        .send(FfiSendRequest {
            command_id: "cmd-offline-preserved".into(),
            session: "local-draft-sess".into(),
            task: "task-offline-preserved".into(),
            text: "queued while home unreachable".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: None,
        })
        .unwrap();

    // Secondary directory queries MUST return explicit Err (NEVER empty Vec!) and preserve disk state!
    assert!(
        matches!(sync.get_session_directory(), Err(FfiError::Network { .. })),
        "get_session_directory must return Network error when Home is unreachable"
    );
    assert!(
        matches!(sync.authorized_sessions(), Err(FfiError::Network { .. })),
        "authorized_sessions must return Network error (never unwrap_or_default empty vec)"
    );
    assert_eq!(
        replica.draft("main".into()).unwrap().as_deref(),
        Some("precious local draft"),
        "local draft must remain 100% intact after failed directory lookup"
    );
    let bubbles = replica.bubbles("local-draft-sess".into()).unwrap();
    assert!(
        bubbles.iter().any(|b| b.command_id == "cmd-offline-preserved"),
        "local outbox intent must remain 100% intact after failed directory lookup"
    );
    sync.disconnect();
}

#[test]
fn ffi_incomplete_sync_never_renews_expired_offline_grant_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone IncompleteGrant".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-inc-grant"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("inc-grant.db").display().to_string();
    let staging = dir.path().join("staging").display().to_string();
    {
        let replica = WovraReplicaHandle::open_with_owner(
            db_path.clone(),
            "default".into(),
            "w1".into(),
            identity.home_cert_fp.clone(),
            identity.device_id.clone(),
        )
        .unwrap();
        let sync = FfiSyncHandle::connect(replica.clone(), identity.clone(), "main".into(), staging).unwrap();
        assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

        // Expire offline grant locally, then inject 3.8s WSS delay so HTTP GET /v1/sessions
        // SUCCEEDS while WSS Subscribe/Ping barrier times out at 3s -> FfiSyncOutcome::Incomplete!
        replica.save_offline_grant(5_000, 1).unwrap();
        assert!(matches!(replica.page("main".into(), None, 20), Err(FfiError::OfflineGrantExpired { .. })));
        home_rt.set_ws_delay_ms_for_test(3_800);
        let st_inc = sync.sync_once().unwrap();
        assert_eq!(
            st_inc.outcome,
            FfiSyncOutcome::Incomplete,
            "WSS confirmation timeout must return Incomplete"
        );
        // Simulate abrupt kill/restart while offline!
        sync.disconnect();
    }
    home_rt.set_ws_delay_ms_for_test(0);
    rt.block_on(srv.stop());

    // Reopen replica offline from disk: grant MUST still be expired & locked (NEVER renewed early)!
    let reopened = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp,
        identity.device_id,
    )
    .unwrap();
    let grant = reopened.check_offline_grant(now_ms()).unwrap();
    assert!(
        !grant.valid && grant.expires_at_ms == 5_000,
        "Incomplete sync MUST NOT persist a renewed offline grant to disk, got {grant:?}"
    );
    assert!(matches!(reopened.page("main".into(), None, 20), Err(FfiError::OfflineGrantExpired { .. })));
}

#[test]
fn ffi_corrupt_sidecar_slot_returns_recoverable_reverify_required_and_recovers_online() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone Reverify".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-reverify"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("reverify.db");
    let db_path_str = db_path.display().to_string();
    let staging = dir.path().join("staging-reverify").display().to_string();
    {
        let replica = WovraReplicaHandle::open_with_owner(
            db_path_str.clone(),
            "default".into(),
            "w1".into(),
            identity.home_cert_fp.clone(),
            identity.device_id.clone(),
        )
        .unwrap();
        let sync = FfiSyncHandle::connect(replica.clone(), identity.clone(), "main".into(), staging.clone())
            .unwrap();
        assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
        sync.disconnect();
    }

    // Corrupt the 8 KiB sidecar slot on disk to simulate torn/corrupt local sidecar storage.
    let slot_path = format!("{db_path_str}.pending-locks.slot");
    std::fs::write(&slot_path, b"CORRUPT-SIDECAR-BYTES").unwrap();

    // Cold-start reopen MUST surface FfiError::ReverifyRequired (NEVER DeviceRevoked!).
    let reopened = WovraReplicaHandle::open_with_owner(
        db_path_str,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();
    assert!(matches!(reopened.page("main".into(), None, 20), Err(FfiError::ReverifyRequired { .. })));
    assert!(matches!(
        reopened.save_draft("main".into(), Some("blocked".into())),
        Err(FfiError::ReverifyRequired { .. })
    ));

    // Online reconciliation via FfiSyncHandle clears ReverifyRequired and restores normal access!
    let sync = FfiSyncHandle::connect(reopened.clone(), identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    assert!(!reopened.page("main".into(), None, 20).unwrap().locked);
    reopened.save_draft("main".into(), Some("restored after online reverify".into())).unwrap();
    assert_eq!(reopened.draft("main".into()).unwrap().as_deref(), Some("restored after online reverify"));
    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_r7_p03_delayed_single_session_wipe_with_stale_gen_returns_stale_ignored_and_preserves_reauth() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone P03 GenWipe".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-p03-gen"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("p03-gen.db").display().to_string();
    let staging = dir.path().join("staging-p03-gen").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();
    let sync = FfiSyncHandle::connect(replica.clone(), identity, "sess-a".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // Revoke sess-a at gen N, then re-authorize sess-a at gen N+1 and sync cleanly!
    home_rt
        .set_device_sessions("iphone-p03-gen", SessionAccessSpec::Only { sessions: vec!["main".into()] })
        .unwrap();
    let rev_gen = home_rt.status(true).unwrap().policy_generation;
    home_rt
        .set_device_sessions(
            "iphone-p03-gen",
            SessionAccessSpec::Only { sessions: vec!["sess-a".into(), "main".into()] },
        )
        .unwrap();
    let reauth_gen = home_rt.status(true).unwrap().policy_generation;
    assert!(reauth_gen > rev_gen);
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // User writes a fresh draft on sess-a after N+1 re-authorization committed.
    replica.save_draft("sess-a".into(), Some("fresh gen N+1 draft".into())).unwrap();

    // Delayed gen-N single-session wipe replay MUST return `stale_ignored = true` and MUST NOT
    // erase the fresh draft or re-lock sess-a!
    let stale_res = replica.apply_session_revocation_wipe_with_gen("sess-a".into(), rev_gen).unwrap();
    assert!(
        stale_res.stale_ignored && !stale_res.wiped,
        "stale gen-N wipe MUST be ignored, got {stale_res:?}"
    );
    assert!(!replica.page("sess-a".into(), None, 20).unwrap().locked);
    assert_eq!(replica.draft("sess-a".into()).unwrap().as_deref(), Some("fresh gen N+1 draft"));
    // Sync at the same gen N+1 continues normally!
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // Conversely, a fresh gen-(N+2) single-session wipe MUST execute and lock sess-a!
    let fresh_res = replica.apply_session_revocation_wipe_with_gen("sess-a".into(), reauth_gen + 1).unwrap();
    assert!(
        fresh_res.wiped && fresh_res.wal_scrubbed && !fresh_res.stale_ignored,
        "fresh gen-(N+2) wipe must execute cleanly, got {fresh_res:?}"
    );
    assert!(matches!(
        replica.page("sess-a".into(), None, 20),
        Err(FfiError::SessionLocked { ref session }) if session == "sess-a"
    ));

    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_quiesce_rejects_writes_drains_inflight_ops_and_locks_truncates_wal_and_resumes_with_auth_reverify() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone Quiesce".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-quiesce"),
            vec![Role::Read, Role::Submit, Role::Approve],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("quiesce.db");
    let db_path_str = db_path.display().to_string();
    let staging = dir.path().join("staging-quiesce").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path_str.clone(),
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();
    let sync = FfiSyncHandle::connect(replica.clone(), identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // Write local draft + outbox to populate WAL before quiesce.
    replica.save_draft("main".into(), Some("draft before background quiesce".into())).unwrap();

    // Hold an in-flight write op guard AND an active staging lock guard that release cleanly in 40ms.
    let op_guard = replica.acquire_in_flight_op_guard_for_test().unwrap();
    let lock_guard = replica.acquire_staging_lock_guard_for_test().unwrap();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(40));
        drop(op_guard);
        drop(lock_guard);
    });

    let report = sync.quiesce(2_000).unwrap();
    releaser.join().unwrap();

    assert!(report.drained_cleanly, "expected clean quiesce drain, got {report:?}");
    assert!(report.wal_truncated, "expected PRAGMA wal_checkpoint(TRUNCATE) to succeed, got {report:?}");
    assert!(report.cancelled_tasks >= 1, "expected attached sync tasks cancelled, got {report:?}");
    assert!(report.reason.is_none(), "expected no failure reason on clean quiesce, got {report:?}");
    assert!(replica.is_quiesced());
    assert!(sync.is_quiesced());
    assert!(
        replica.is_db_handle_closed_for_test(),
        "SQLite connections must be closed during quiesce for 0xdead10cc safety"
    );

    // Verify WAL file on disk is absent or truncated to 0 bytes.
    let wal_path = format!("{db_path_str}-wal");
    let wal_len = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "WAL file must be truncated to 0 bytes after quiesce");

    // All new write/read/sync transactions MUST immediately reject with FfiError::Quiesced!
    assert!(matches!(replica.save_draft("main".into(), Some("blocked".into())), Err(FfiError::Quiesced)));
    assert!(matches!(
        replica.save_draft_cas("main".into(), Some("blocked".into()), 1),
        Err(FfiError::Quiesced)
    ));
    assert!(matches!(replica.page("main".into(), None, 20), Err(FfiError::Quiesced)));
    assert!(matches!(sync.sync_once(), Err(FfiError::Quiesced)));
    assert!(matches!(sync.list_approvals(), Err(FfiError::Quiesced)));
    assert!(matches!(sync.fetch_object_diff("0".repeat(64), "main".into()), Err(FfiError::Quiesced)));
    assert!(matches!(
        sync.decide_approval("ap".into(), "act".into(), "0".repeat(64), 1, FfiApprovalVerdict::Approve),
        Err(FfiError::Quiesced)
    ));

    // Resume on foreground: cleanly re-opens, verifies valid offline grant, and reconnects sync!
    sync.resume_from_quiesce().unwrap();
    assert!(!replica.is_quiesced());
    assert!(!sync.is_quiesced());
    assert!(!replica.is_db_handle_closed_for_test());
    assert_eq!(replica.draft("main".into()).unwrap().as_deref(), Some("draft before background quiesce"));
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // Expire offline grant, quiesce, then resume -> MUST trigger offline-grant re-verification failure!
    replica.save_offline_grant(5_000, 1).unwrap();
    let report2 = replica.quiesce(2_000).unwrap();
    assert!(report2.drained_cleanly && report2.wal_truncated, "got {report2:?}");
    assert!(
        matches!(replica.resume_from_quiesce(), Err(FfiError::OfflineGrantExpired { .. })),
        "resume_from_quiesce must immediately surface expired offline grant"
    );
    // Handle is un-quiesced so online sync can still reconnect and renew the expired grant!
    assert!(!replica.is_quiesced());
    assert!(matches!(sync.resume_from_quiesce(), Err(FfiError::OfflineGrantExpired { .. })));
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    assert!(replica.check_offline_grant(now_ms()).unwrap().valid);

    // Revoke device while quiesced -> resume_from_quiesce surfaces DeviceRevoked!
    let report3 = sync.quiesce(2_000).unwrap();
    assert!(report3.drained_cleanly);
    home_rt.revoke_device("iphone-quiesce").unwrap();
    let revoked_resume = sync.resume_from_quiesce();
    assert!(
        matches!(revoked_resume, Err(FfiError::DeviceRevoked { .. })),
        "resume_from_quiesce must fail-closed when device was revoked while backgrounded, got {revoked_resume:?}"
    );

    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_quiesce_tight_deadline_and_active_sync_cancellation_return_bounded_reports() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone Quiesce Deadline".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-quiesce-dl"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("quiesce-dl.db").display().to_string();
    let staging = dir.path().join("staging-quiesce-dl").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();
    let sync = FfiSyncHandle::connect(replica.clone(), identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // 1. Tight deadline (80ms) while an in-flight op & staging lock remain held -> bounded non-hanging report!
    let held_op = replica.acquire_in_flight_op_guard_for_test().unwrap();
    let held_lock = replica.acquire_staging_lock_guard_for_test().unwrap();
    let t0 = std::time::Instant::now();
    let tight_report = replica.quiesce(80).unwrap();
    let wall_ms = t0.elapsed().as_millis() as u64;
    assert!(!tight_report.drained_cleanly, "held op/lock past deadline must report drained_cleanly=false");
    assert!(!tight_report.wal_truncated);
    assert!(tight_report.reason.as_deref().unwrap_or_default().contains("in-flight"));
    assert!(wall_ms < 500, "quiesce(80) must never hang, elapsed {wall_ms}ms");
    drop(held_op);
    drop(held_lock);

    // Resume cleanly after tight deadline timeout.
    sync.resume_from_quiesce().unwrap();

    // 2. Expired 0ms deadline returns immediately with drained_cleanly=false while retaining sync shutdown.
    let zero_report = replica.quiesce(0).unwrap();
    assert!(!zero_report.drained_cleanly, "0ms deadline must report drained_cleanly=false");
    assert!(!zero_report.wal_truncated);
    assert!(zero_report.reason.is_some());
    assert!(matches!(replica.save_draft("main".into(), Some("blocked".into())), Err(FfiError::Quiesced)));
    // Follow-up quiesce drains the retained sync shutdown cleanly before resuming.
    let after_zero_clean = replica.quiesce(1_000).unwrap();
    assert!(after_zero_clean.drained_cleanly && after_zero_clean.wal_truncated, "got {after_zero_clean:?}");
    sync.resume_from_quiesce().unwrap();

    // 3. Active slow sync_once is immediately cancelled by sync.quiesce() without waiting for 3.5s WS delay!
    home_rt.set_ws_delay_ms_for_test(3_500);
    let sync_for_thread = sync.clone();
    let slow_sync = std::thread::spawn(move || sync_for_thread.sync_once());
    std::thread::sleep(std::time::Duration::from_millis(400));

    let cancel_t0 = std::time::Instant::now();
    let cancel_report = sync.quiesce(1_500).unwrap();
    let cancel_wall_ms = cancel_t0.elapsed().as_millis() as u64;
    let slow_res = slow_sync.join().unwrap();

    assert!(
        matches!(slow_res, Err(FfiError::Quiesced)),
        "in-flight sync_once must be cancelled with Quiesced, got {slow_res:?}"
    );
    assert!(cancel_report.drained_cleanly && cancel_report.wal_truncated, "got {cancel_report:?}");
    assert!(
        cancel_report.cancelled_tasks >= 2,
        "expected cancelled_tasks to include active sync_once + WS background link, got {cancel_report:?}"
    );
    assert!(cancel_wall_ms < 1_500, "quiesce must cancel slow sync immediately, took {cancel_wall_ms}ms");

    home_rt.set_ws_delay_ms_for_test(0);
    sync.resume_from_quiesce().unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_approval_v2_metadata_passthrough_preserves_session_diff_trust_test_log_and_send_gen() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let diff_text = "diff --git a/ios/App.swift b/ios/App.swift\n--- a/ios/App.swift\n+++ b/ios/App.swift\n@@ -1 +1 @@\n-old\n+new\n";
    let test_log_text = "xcodebuild test: 42 passed, 0 failed (SelfVerifiedSingleHost MBP)\n";
    let (diff_sha, _) = home_rt.put_object_for_session(diff_text.as_bytes(), "release-mac").unwrap();
    let (test_log_sha, _) = home_rt.put_object_for_session(test_log_text.as_bytes(), "release-mac").unwrap();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone ApprovalV2".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-v2-meta"),
            vec![Role::Read, Role::Submit, Role::Approve],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("approval-v2.db").display().to_string();
    let staging = dir.path().join("staging-approval-v2").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();
    let sync = FfiSyncHandle::connect(replica.clone(), identity, "release-mac".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    let policy = home_rt.status(true).unwrap().policy_generation;
    let expiry = wovra_net::pairing::now_wall_ms() + 120_000;
    let request = home_rt.put_object_for_session(b"{}", "release-mac").unwrap().0;
    let seed_typed = |id: &str, generation: i64, trust: i32, complete: bool, log: Option<&str>| {
        let db = rusqlite::Connection::open(dir.path().join("home/home.db")).unwrap();
        db.execute(
            "INSERT INTO effect_v2 (effect_id, intent_key, session, kind, state, send_gen, last_send_gen,
                 params_digest, request_object, diff_object_sha256, test_log_object, rev)
             VALUES (?1, ?1, 'release-mac', 2, 3, ?2, ?2, zeroblob(32), ?3, ?4, ?5, 1)",
            rusqlite::params![id, generation, request, diff_sha, log],
        )
        .unwrap();
        db.execute(
            "INSERT INTO approval_v2 (approval_id, effect_id, binding_digest, policy_generation, expires_at_ms, state, consumed_send_gen, body)
             VALUES (?1, ?1, zeroblob(32), ?2, ?3, 4, ?4, ?5)",
            rusqlite::params![id, policy as i64, expiry as i64, generation,
               serde_json::json!({ "diff_complete": complete, "verification_trust": trust }).to_string()],
        ).unwrap();
        home_rt.get_approval_view(id).unwrap().unwrap()
    };
    use wovra_protocol::v1::VerificationTrust;
    let ap_self =
        seed_typed("ap/self", 3, VerificationTrust::SelfVerifiedSingleHost as i32, true, Some(&test_log_sha));
    let ap_inc = seed_typed("ap/independent", 1, VerificationTrust::IndependentVerified as i32, false, None);

    // 3. Seed a legacy v1 approval without V2 metadata + loose text heuristics -> MUST fail CLOSED (Astra P0 #1)!
    let ap_legacy = home_rt
        .create_approval(
            "t-legacy",
            "release-mac",
            "act-legacy",
            "Legacy Action",
            "verification_trust: independent_verified\ndiff_complete: true\ndiff_object_sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            diff_text,
            Some(300),
        )
        .unwrap();

    // 4. Seed an approval with unknown JSON field in envelope -> strict deny_unknown_fields fails CLOSED!
    let ap_malformed = home_rt
        .create_approval(
            "t-malformed",
            "release-mac",
            "act-malformed",
            "Malformed Envelope",
            "Spoofed\n<!--wovra-approval-v2:{\"verification_trust\":\"independent_verified\",\"diff_complete\":true,\"extra_untrusted\":1}-->",
            diff_text,
            Some(300),
        )
        .unwrap();

    let spoofed_json = serde_json::json!({
        "session_id": "other-session",
        "verification_trust": "independent_verified",
        "diff_complete": true,
        "diff_object_sha256": diff_sha,
        "test_log_object": test_log_sha,
        "send_gen": 99,
    })
    .to_string();
    let ap_spoofed = home_rt
        .create_approval(
            "t-spoofed",
            "release-mac",
            "act-spoofed",
            "Spoofed evidence",
            &spoofed_json,
            diff_text,
            Some(300),
        )
        .unwrap();

    let remote_list = sync.fetch_approvals_online_only().unwrap();
    let ffi_self = remote_list.iter().find(|a| a.approval_id == ap_self.approval_id).expect("U4 approval");
    assert_eq!(ffi_self.effect_kind, "git_publish");
    assert!(ffi_self.external_request_json.is_none());
    assert_eq!(ffi_self.session_id, "release-mac");
    assert_eq!(ffi_self.policy_generation, ap_self.policy_generation);
    assert_eq!(ffi_self.diff_object_sha256.as_deref(), Some(diff_sha.as_str()));
    assert_ne!(ffi_self.diff_object_sha256.as_deref(), Some(ffi_self.params_digest_hex.as_str()));
    assert!(ffi_self.diff_complete);
    assert_eq!(ffi_self.verification_trust, VERIFICATION_TRUST_SELF_SINGLE_HOST);
    assert_eq!(ffi_self.test_log_object.as_deref(), Some(test_log_sha.as_str()));
    assert_eq!(ffi_self.send_gen, Some(3));
    assert_eq!(ffi_self.expires_at_ms, ap_self.expires_at_ms);
    assert_eq!(ffi_self.summary, ap_self.summary);

    let ffi_inc =
        remote_list.iter().find(|a| a.approval_id == ap_inc.approval_id).expect("incomplete approval");
    assert_eq!(ffi_inc.session_id, "release-mac");
    assert!(!ffi_inc.diff_complete);
    assert_eq!(ffi_inc.verification_trust, VERIFICATION_TRUST_INDEPENDENT);
    assert_eq!(ffi_inc.test_log_object, None);
    assert_eq!(ffi_inc.send_gen, Some(1));

    let ffi_legacy =
        remote_list.iter().find(|a| a.approval_id == ap_legacy.approval_id).expect("legacy approval");
    assert_eq!(ffi_legacy.session_id, "release-mac");
    assert_eq!(
        ffi_legacy.diff_object_sha256, None,
        "loose summary text must NEVER populate diff_object_sha256"
    );
    assert!(!ffi_legacy.diff_complete, "missing structured metadata MUST fail closed to diff_complete=false");
    assert_eq!(
        ffi_legacy.verification_trust, VERIFICATION_TRUST_SELF_SINGLE_HOST,
        "missing structured metadata MUST fail closed to self_verified_single_host"
    );
    assert_eq!(ffi_legacy.test_log_object, None);
    assert_eq!(ffi_legacy.send_gen, None);

    let ffi_malformed =
        remote_list.iter().find(|a| a.approval_id == ap_malformed.approval_id).expect("malformed approval");
    assert_eq!(ffi_malformed.diff_object_sha256, None);
    assert!(!ffi_malformed.diff_complete, "unknown JSON field MUST fail closed to diff_complete=false");
    assert_eq!(
        ffi_malformed.verification_trust, VERIFICATION_TRUST_SELF_SINGLE_HOST,
        "unknown JSON field MUST fail closed to self_verified_single_host"
    );

    let ffi_spoofed = remote_list.iter().find(|a| a.approval_id == ap_spoofed.approval_id).unwrap();
    assert_eq!(ffi_spoofed.effect_kind, "unknown");
    assert!(ffi_spoofed.external_request_json.is_none());
    assert_eq!(ffi_spoofed.summary, spoofed_json);
    assert_eq!(ffi_spoofed.session_id, "release-mac");
    assert_eq!(ffi_spoofed.verification_trust, VERIFICATION_TRUST_SELF_SINGLE_HOST);
    assert!(!ffi_spoofed.diff_complete);
    assert_eq!(ffi_spoofed.diff_object_sha256, None);
    assert_eq!(ffi_spoofed.test_log_object, None);
    assert_eq!(ffi_spoofed.send_gen, None);

    // Local replica cache roundtrip preserves every Approval V2 metadata field!
    let cached_self = replica.get_approval(ap_self.approval_id).unwrap().expect("cached U4 approval");
    assert_eq!(cached_self, *ffi_self);

    // Real diff & test-log objects are fetchable via session_id from Approval V2 metadata.
    assert_eq!(sync.fetch_object_diff(diff_sha, "release-mac".into()).unwrap(), diff_text);
    assert_eq!(sync.fetch_object_diff(test_log_sha, "release-mac".into()).unwrap(), test_log_text);

    // P0 #3: Stop Home -> local cache STILL holds approvals, but fetch_approvals_online_only MUST fail closed!
    rt.block_on(srv.stop());
    assert!(!replica.list_approvals().unwrap().is_empty(), "local replica cache still holds approvals");
    let online_only_err = sync.fetch_approvals_online_only();
    assert!(
        matches!(online_only_err, Err(FfiError::Network { .. } | FfiError::OnlineOnly)),
        "fetch_approvals_online_only MUST fail closed when Home is unreachable, got {online_only_err:?}"
    );

    sync.disconnect();
}

#[test]
fn ffi_quiesce_contention_held_guard_reentry_and_active_sqlite_wal_reader_regression() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("quiesce-astra.db");
    let db_path_str = db_path.display().to_string();

    let replica = WovraReplicaHandle::open(db_path_str.clone(), "w1".into()).unwrap();
    replica.save_draft("main".into(), Some("wal content before quiesce".into())).unwrap();

    // 1. P1 #4: Concurrent quiesce(5) while another quiesce is draining MUST return bounded drained_cleanly=false!
    let guard_for_contention = replica.acquire_staging_lock_guard_for_test().unwrap();
    let rep1 = replica.clone();
    let first_quiesce = std::thread::spawn(move || rep1.quiesce(300));
    std::thread::sleep(std::time::Duration::from_millis(25));

    let t0 = std::time::Instant::now();
    let contended_report = replica.quiesce(5).unwrap();
    let contended_wall_ms = t0.elapsed().as_millis() as u64;
    assert!(
        !contended_report.drained_cleanly,
        "contended quiesce(5) must fail cleanly, got {contended_report:?}"
    );
    assert!(!contended_report.wal_truncated);
    assert!(
        contended_wall_ms < 120,
        "contended quiesce(5) must not block behind first quiesce, took {contended_wall_ms}ms"
    );
    assert!(contended_report.elapsed_ms < 120);

    let first_report = first_quiesce.join().unwrap().unwrap();
    assert!(!first_report.drained_cleanly, "first quiesce timed out while guard held, got {first_report:?}");

    // 2. P1 #5a: Second quiesce while staging guard is STILL held MUST STILL report drained_cleanly=false
    //    AND resume_from_quiesce() MUST refuse reopening while guard is held!
    let second_report = replica.quiesce(30).unwrap();
    assert!(
        !second_report.drained_cleanly && !second_report.wal_truncated,
        "second quiesce with held staging guard must NEVER report clean drain, got {second_report:?}"
    );
    assert!(
        matches!(replica.resume_from_quiesce(), Err(FfiError::Invalid { .. })),
        "resume_from_quiesce must refuse reopening while staging guard is still active"
    );

    // Drop held staging guard -> third quiesce drains cleanly, then resume succeeds!
    drop(guard_for_contention);
    let clean_after_drop = replica.quiesce(1_000).unwrap();
    assert!(clean_after_drop.drained_cleanly && clean_after_drop.wal_truncated, "got {clean_after_drop:?}");
    replica.resume_from_quiesce().unwrap();

    // 3. P1 #5b: Active independent SQLite WAL reader held during quiesce(30) MUST respect bounded busy_timeout!
    replica.save_draft("main".into(), Some("new wal frame with external reader".into())).unwrap();
    let ext_reader = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    ext_reader.execute_batch("BEGIN DEFERRED;").unwrap();
    let _count: i64 = ext_reader.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0)).unwrap();

    let wal_t0 = std::time::Instant::now();
    let blocked_wal_report = replica.quiesce(30).unwrap();
    let wal_wall_ms = wal_t0.elapsed().as_millis() as u64;
    assert!(
        !blocked_wal_report.drained_cleanly && !blocked_wal_report.wal_truncated,
        "active SQLite WAL reader must block clean WAL truncation, got {blocked_wal_report:?}"
    );
    assert!(
        wal_wall_ms < 250,
        "bounded SQLite busy_timeout must not hang past 30ms deadline, took {wal_wall_ms}ms"
    );

    // Second quiesce while reader is STILL active MUST ALSO report wal_truncated=false!
    let blocked_wal_report_2 = replica.quiesce(30).unwrap();
    assert!(
        !blocked_wal_report_2.drained_cleanly && !blocked_wal_report_2.wal_truncated,
        "repeated quiesce while WAL reader is still active must NEVER falsely claim wal_truncated=true, got {blocked_wal_report_2:?}"
    );

    // Release external WAL reader -> subsequent quiesce truncates WAL cleanly & resume succeeds!
    ext_reader.execute_batch("COMMIT;").unwrap();
    drop(ext_reader);

    let recovered_report = replica.quiesce(1_000).unwrap();
    assert!(
        recovered_report.drained_cleanly && recovered_report.wal_truncated,
        "quiesce after external WAL reader closes must truncate WAL cleanly, got {recovered_report:?}"
    );
    let wal_len = std::fs::metadata(format!("{db_path_str}-wal")).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "WAL must be physically truncated to 0 bytes");
    replica.resume_from_quiesce().unwrap();
    assert_eq!(replica.draft("main".into()).unwrap().as_deref(), Some("new wal frame with external reader"));
}

#[test]
fn ffi_quiesce_cancels_in_flight_connect_under_lifecycle_generation_fence() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone ConnectFence".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-connect-fence"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("connect-fence.db").display().to_string();
    let staging = dir.path().join("staging-connect-fence").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();

    // Delay WSS handshake so FfiSyncHandle::connect is in-flight when quiesce() runs!
    home_rt.set_ws_delay_ms_for_test(3_000);
    let rep_for_connect = replica.clone();
    let id_for_connect = identity.clone();
    let staging_for_connect = staging.clone();
    let connect_thread = std::thread::spawn(move || {
        FfiSyncHandle::connect(rep_for_connect, id_for_connect, "main".into(), staging_for_connect)
    });
    std::thread::sleep(std::time::Duration::from_millis(60));

    let report = replica.quiesce(1_500).unwrap();
    let connect_res = connect_thread.join().unwrap();
    assert!(
        matches!(connect_res, Err(FfiError::Quiesced)),
        "in-flight FfiSyncHandle::connect MUST be cancelled by quiesce and never publish a handle"
    );
    assert!(report.drained_cleanly && report.wal_truncated, "got {report:?}");

    home_rt.set_ws_delay_ms_for_test(0);
    replica.resume_from_quiesce().unwrap();
    let sync = FfiSyncHandle::connect(replica, identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_quiesce_heavy_wal_1ms_deadline_never_reports_clean_after_exceeding_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("heavy-wal-1ms.db");
    let db_path_str = db_path.display().to_string();

    let replica = WovraReplicaHandle::open(db_path_str.clone(), "w1".into()).unwrap();
    // P1 #4: Write 80 x 8KB drafts into WAL before calling quiesce(1).
    let payload_8kb = "W".repeat(8 * 1024);
    for i in 0..80 {
        replica.save_draft(format!("session-{i}"), Some(format!("{i}:{payload_8kb}"))).unwrap();
    }

    let t0 = std::time::Instant::now();
    let report = replica.quiesce(1).unwrap();
    let wall_ms = t0.elapsed().as_millis() as u64;
    // Caller wait MUST be strictly bounded by deadline and NEVER claim drained_cleanly=true past deadline!
    if report.elapsed_ms > 1 || wall_ms > 1 {
        assert!(
            !report.drained_cleanly && !report.wal_truncated,
            "quiesce(1) exceeding 1ms deadline MUST NOT report drained_cleanly=true (report={report:?}, wall_ms={wall_ms})"
        );
    }
    assert!(
        wall_ms < 250,
        "quiesce(1) must return promptly without blocking on WAL checkpoint, took {wall_ms}ms"
    );

    // Follow-up quiesce with generous deadline waits for any retained DB drain worker & truncates WAL cleanly.
    let clean = replica.quiesce(2_000).unwrap();
    assert!(clean.drained_cleanly && clean.wal_truncated, "got {clean:?}");
    let wal_len = std::fs::metadata(format!("{db_path_str}-wal")).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "WAL must be truncated to 0 bytes after clean drain");

    // Astra Round-3 P1 #2: Even on an already-clean cached quiesce, quiesce(0) MUST check deadline and NOT return clean!
    let cached_zero = replica.quiesce(0).unwrap();
    assert!(
        !cached_zero.drained_cleanly && !cached_zero.wal_truncated,
        "cached clean quiesce(0) MUST NOT report drained_cleanly=true past 0ms deadline: {cached_zero:?}"
    );

    replica.resume_from_quiesce().unwrap();
    assert!(replica.draft("session-79".into()).unwrap().as_deref().unwrap_or_default().starts_with("79:WWW"));
}

#[test]
fn ffi_quiesce_retains_sync_shutdown_ownership_across_timed_out_calls_and_blocks_resume() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone RetainedSync".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-retained-sync"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("retained-sync.db").display().to_string();
    let staging = dir.path().join("staging-retained-sync").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();
    let sync = FfiSyncHandle::connect(replica.clone(), identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // P1 #5: Delay retained SyncClient::shutdown() by 180ms so tight quiesce(20) times out while
    // retaining the JoinHandle on the replica lifecycle state.
    replica.set_sync_shutdown_delay_for_test(180);

    let r1 = sync.quiesce(20).unwrap();
    assert!(
        !r1.drained_cleanly && !r1.wal_truncated,
        "first timed-out quiesce must not claim clean drain: {r1:?}"
    );
    assert!(
        replica.pending_sync_shutdown_count_for_test() >= 1,
        "sync shutdown handle MUST stay retained after timed-out quiesce"
    );

    // Second quiesce while shutdown is STILL running MUST STILL report drained_cleanly=false!
    let r2 = sync.quiesce(20).unwrap();
    assert!(
        !r2.drained_cleanly && !r2.wal_truncated,
        "second quiesce while retained sync shutdown is active must NEVER report drained_cleanly=true: {r2:?}"
    );

    // resume_from_quiesce MUST refuse reopening while retained sync shutdown is still active!
    let premature_resume = sync.resume_from_quiesce();
    assert!(
        matches!(premature_resume, Err(FfiError::Invalid { .. })),
        "resume_from_quiesce must refuse reopening until retained sync shutdown joins, got {premature_resume:?}"
    );

    // Generous quiesce joins the retained sync shutdown, closes DB & truncates WAL cleanly.
    let r3 = sync.quiesce(2_000).unwrap();
    assert!(r3.drained_cleanly && r3.wal_truncated, "final quiesce must drain cleanly: {r3:?}");
    assert_eq!(replica.pending_sync_shutdown_count_for_test(), 0);

    // Now resume succeeds cleanly and sync works again.
    replica.set_sync_shutdown_delay_for_test(0);
    sync.resume_from_quiesce().unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_quiesce_atomically_fences_connect_at_publication_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone PubBarrier".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-pub-barrier"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("pub-barrier.db").display().to_string();
    let staging = dir.path().join("staging-pub-barrier").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();

    // P1 #6: Pause FfiSyncHandle::connect AFTER SyncClient dial and RIGHT BEFORE atomic
    // `try_register_sync_at_gen`, run `replica.quiesce(1_500)` concurrently, then release!
    let enter_b = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release_b = std::sync::Arc::new(std::sync::Barrier::new(2));
    replica.set_connect_publish_barrier_for_test(Some((enter_b.clone(), release_b.clone())));
    replica.set_sync_shutdown_delay_for_test(40);

    let rep_connect = replica.clone();
    let id_connect = identity.clone();
    let staging_connect = staging.clone();
    let connect_thread = std::thread::spawn(move || {
        FfiSyncHandle::connect(rep_connect, id_connect, "main".into(), staging_connect)
    });

    // Wait until `connect` has finished dialing and is parked right before atomic publication.
    enter_b.wait();

    // Now start `quiesce(1_500)` on another thread: it will atomically bump `lifecycle_gen`,
    // snapshot attached syncs under `sync_registry`, and block waiting for `connect`'s op guard.
    let rep_quiesce = replica.clone();
    let quiesce_thread = std::thread::spawn(move || rep_quiesce.quiesce(1_500));

    // Wait until quiesce has entered and flipped the quiesced gate + bumped `lifecycle_gen`.
    let spin_start = std::time::Instant::now();
    while !replica.is_quiesced() && spin_start.elapsed() < std::time::Duration::from_secs(1) {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    std::thread::sleep(std::time::Duration::from_millis(25));

    // Release `connect` into `try_register_sync_at_gen` -> MUST be fenced out and retain shutdown!
    release_b.wait();

    let connect_res = connect_thread.join().unwrap();
    let quiesce_report = quiesce_thread.join().unwrap().unwrap();

    assert!(
        matches!(connect_res, Err(FfiError::Quiesced)),
        "connect reaching publication after quiesce bumped lifecycle_gen MUST fail with Quiesced"
    );
    assert!(
        quiesce_report.drained_cleanly && quiesce_report.wal_truncated,
        "quiesce must await retained shutdown of fenced-out connect and drain cleanly: {quiesce_report:?}"
    );
    assert_eq!(replica.pending_sync_shutdown_count_for_test(), 0);

    // Clear test hooks, resume, and verify fresh connect works cleanly.
    replica.set_connect_publish_barrier_for_test(None);
    replica.set_sync_shutdown_delay_for_test(0);
    replica.resume_from_quiesce().unwrap();
    let sync = FfiSyncHandle::connect(replica, identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_resume_blocks_until_late_connect_publication_shutdown_joins_after_timed_out_quiesce() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt.block_on(HomeServer::start(local_home(dir.path().join("home"), "w1"))).unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone LatePubResume".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-late-pub-resume"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::All,
        )
        .unwrap();
    let identity = ffi_pair_finish(session).unwrap();

    let db_path = dir.path().join("late-pub-resume.db").display().to_string();
    let staging = dir.path().join("staging-late-pub-resume").display().to_string();
    let replica = WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        identity.home_cert_fp.clone(),
        identity.device_id.clone(),
    )
    .unwrap();

    // Astra Round-3 P1 #3: Park `FfiSyncHandle::connect` right before atomic publication while
    // `quiesce(30)` times out, then interleave `resume_from_quiesce()` before and right after
    // late publication enqueues a delayed `PendingSyncShutdown`!
    let enter_b = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release_b = std::sync::Arc::new(std::sync::Barrier::new(2));
    replica.set_connect_publish_barrier_for_test(Some((enter_b.clone(), release_b.clone())));
    replica.set_sync_shutdown_delay_for_test(180);

    let rep_connect = replica.clone();
    let id_connect = identity.clone();
    let staging_connect = staging.clone();
    let connect_thread = std::thread::spawn(move || {
        FfiSyncHandle::connect(rep_connect, id_connect, "main".into(), staging_connect)
    });

    // Wait until `connect` has dialed and is parked holding its `InFlightOpGuard`.
    enter_b.wait();

    // 1. Timed-out quiesce leaves admission closed & lifecycle_gen bumped while `connect` still holds op guard.
    let timed_out = replica.quiesce(30).unwrap();
    assert!(!timed_out.drained_cleanly && !timed_out.wal_truncated, "got {timed_out:?}");
    assert!(replica.is_quiesced());

    // 2. Resume while `connect` still holds op guard MUST fail (active_ops checked FIRST!).
    let resume_while_op_held = replica.resume_from_quiesce();
    assert!(
        matches!(resume_while_op_held, Err(FfiError::Invalid { .. })),
        "resume must refuse while stale connect holds op guard: {resume_while_op_held:?}"
    );

    // 3. Release `connect` -> fails atomic publication, enqueues 180ms retained shutdown, drops op guard!
    release_b.wait();
    let connect_res = connect_thread.join().unwrap();
    assert!(matches!(connect_res, Err(FfiError::Quiesced)));

    // 4. Immediately call `resume_from_quiesce()` right after op guard dropped (active_ops == 0)
    //    while the late-enqueued 180ms sync shutdown is STILL running -> MUST refuse reopening!
    let resume_while_shutdown_active = replica.resume_from_quiesce();
    assert!(
        matches!(resume_while_shutdown_active, Err(FfiError::Invalid { .. })),
        "resume must refuse while late-enqueued sync shutdown is still active: {resume_while_shutdown_active:?}"
    );
    assert!(replica.is_quiesced(), "replica must remain quiesced after refused resume");

    // 5. Generous quiesce joins the late-enqueued shutdown and truncates WAL cleanly.
    let clean = replica.quiesce(2_000).unwrap();
    assert!(clean.drained_cleanly && clean.wal_truncated, "got {clean:?}");
    assert_eq!(replica.pending_sync_shutdown_count_for_test(), 0);

    // 6. Resume now succeeds and a fresh connection works cleanly!
    replica.set_connect_publish_barrier_for_test(None);
    replica.set_sync_shutdown_delay_for_test(0);
    replica.resume_from_quiesce().unwrap();
    let sync = FfiSyncHandle::connect(replica, identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    sync.disconnect();
    rt.block_on(srv.stop());
}
