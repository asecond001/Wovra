//! Exercises the exact UniFFI-exported M2 / Gate 2 types & functions
//! (`ffi_pair_begin`, `ffi_pair_finish`, `WovraReplicaHandle`, `FfiSyncHandle`)
//! end-to-end against a real TLS 1.3 `HomeServer`.

use wovra_core::home::Role;
use wovra_ffi::{
    FfiApprovalVerdict, FfiCancelOutcome, FfiError, FfiFollowUpRequest, FfiSendRequest,
    FfiSessionAccessMode, FfiSyncEvent, FfiSyncHandle, FfiSyncOutcome, WovraReplicaHandle,
    ffi_pair_begin, ffi_pair_finish,
};
use wovra_net::{HomeServer, HomeServerConfig, SessionAccessSpec};

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[test]
fn ffi_m2_pairing_sync_approval_diff_and_revocation_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt
        .block_on(HomeServer::start(HomeServerConfig::local(
            dir.path().join("home"),
            "w1",
        )))
        .unwrap();
    let home_rt = srv.runtime();

    let diff_text = "--- a/app.swift\n+++ b/app.swift\n@@ -1 +1 @@\n-old\n+new\n";
    let (diff_sha, _) = home_rt
        .put_object_for_session(diff_text.as_bytes(), "main")
        .unwrap();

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
    assert!(WovraReplicaHandle::open_with_owner(
        db_path,
        "default".into(),
        "w1".into(),
        "other-home-fp".into(),
        identity.device_id.clone(),
    )
    .is_err());

    // Offline grant persistence & strict expiry enforcement across local reads & writes (P0-2).
    assert!(!replica.check_offline_grant(1000).unwrap().valid);
    replica.save_offline_grant(5000, 1).unwrap();
    assert!(replica.check_offline_grant(4999).unwrap().valid);
    assert!(!replica.check_offline_grant(5000).unwrap().valid);
    // Because 5000 ms is in the past, local reads and writes must be rejected until renewed!
    assert!(matches!(
        replica.page("main".into(), None, 20),
        Err(FfiError::OfflineGrantExpired { .. })
    ));
    assert!(matches!(
        replica.draft_with_version("main".into()),
        Err(FfiError::OfflineGrantExpired { .. })
    ));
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

    let v1 = replica
        .save_draft_cas("main".into(), Some("saved before disk full".into()), 0)
        .unwrap();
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
    assert_eq!(
        replica.draft("main".into()).unwrap().as_deref(),
        Some("saved before disk full")
    );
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
    assert_eq!(
        replica.draft("main".into()).unwrap().as_deref(),
        Some("saved before disk full")
    );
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
    let dir_from_sync = st
        .session_directory
        .expect("sync_once must return authoritative session_directory (P0-1)");
    assert_eq!(dir_from_sync.mode, FfiSessionAccessMode::All);
    assert!(dir_from_sync.sessions.contains(&"main".to_owned()));
    let dir_info = sync.get_session_directory().unwrap();
    assert_eq!(dir_info.mode, FfiSessionAccessMode::All);
    assert!(dir_info.sessions.contains(&"main".to_owned()));

    // P0-1: In All mode, a locally created new session not yet known to Home must NOT be wiped!
    replica
        .save_draft("local-new-session".into(), Some("brand new local draft".into()))
        .unwrap();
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
    let target_task = tasks
        .iter()
        .find(|t| t.task_id == "ffi-task-empty-draft")
        .expect("empty-draft task synced");
    let cancel_out = replica
        .cancel_task(
            target_task.task_id.clone(),
            target_task.rev,
            "ffi-cancel-formal-1".into(),
        )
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

    assert_eq!(
        sync.fetch_object_diff(diff_sha.clone(), "main".into()).unwrap(),
        diff_text
    );
    assert_eq!(
        replica.get_cached_object_diff(diff_sha.clone(), "main".into()).unwrap(),
        diff_text
    );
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
    assert!(matches!(
        replica.page("main".into(), None, 20),
        Err(FfiError::DeviceRevoked { .. })
    ));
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
    let srv = rt
        .block_on(HomeServer::start(HomeServerConfig::local(
            dir.path().join("home"),
            "w1",
        )))
        .unwrap();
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
    replica
        .save_draft("main".into(), Some("precious local draft".into()))
        .unwrap();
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
    let srv = rt
        .block_on(HomeServer::start(HomeServerConfig::local(
            dir.path().join("home"),
            "w1",
        )))
        .unwrap();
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
        let sync = FfiSyncHandle::connect(replica.clone(), identity.clone(), "main".into(), staging)
            .unwrap();
        assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

        // Expire offline grant locally, then inject 3.8s WSS delay so HTTP GET /v1/sessions
        // SUCCEEDS while WSS Subscribe/Ping barrier times out at 3s -> FfiSyncOutcome::Incomplete!
        replica.save_offline_grant(5_000, 1).unwrap();
        assert!(matches!(
            replica.page("main".into(), None, 20),
            Err(FfiError::OfflineGrantExpired { .. })
        ));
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
    assert!(matches!(
        reopened.page("main".into(), None, 20),
        Err(FfiError::OfflineGrantExpired { .. })
    ));
}

#[test]
fn ffi_corrupt_sidecar_slot_returns_recoverable_reverify_required_and_recovers_online() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt
        .block_on(HomeServer::start(HomeServerConfig::local(
            dir.path().join("home"),
            "w1",
        )))
        .unwrap();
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
        let sync = FfiSyncHandle::connect(
            replica.clone(),
            identity.clone(),
            "main".into(),
            staging.clone(),
        )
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
    assert!(matches!(
        reopened.page("main".into(), None, 20),
        Err(FfiError::ReverifyRequired { .. })
    ));
    assert!(matches!(
        reopened.save_draft("main".into(), Some("blocked".into())),
        Err(FfiError::ReverifyRequired { .. })
    ));

    // Online reconciliation via FfiSyncHandle clears ReverifyRequired and restores normal access!
    let sync = FfiSyncHandle::connect(reopened.clone(), identity, "main".into(), staging).unwrap();
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);
    assert!(!reopened.page("main".into(), None, 20).unwrap().locked);
    reopened
        .save_draft("main".into(), Some("restored after online reverify".into()))
        .unwrap();
    assert_eq!(
        reopened.draft("main".into()).unwrap().as_deref(),
        Some("restored after online reverify")
    );
    sync.disconnect();
    rt.block_on(srv.stop());
}

#[test]
fn ffi_r7_p03_delayed_single_session_wipe_with_stale_gen_returns_stale_ignored_and_preserves_reauth() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let srv = rt
        .block_on(HomeServer::start(HomeServerConfig::local(
            dir.path().join("home"),
            "w1",
        )))
        .unwrap();
    let home_rt = srv.runtime();

    let invite = home_rt.create_invite(Some(120)).unwrap();
    let session = ffi_pair_begin(invite.qr_payload, "iPhone P03 GenWipe".into()).unwrap();
    home_rt
        .approve_pairing(
            &session.pairing_id,
            &session.short_code,
            Some("iphone-p03-gen"),
            vec![Role::Read, Role::Submit],
            SessionAccessSpec::Only {
                sessions: vec!["sess-a".into(), "main".into()],
            },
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
        .set_device_sessions(
            "iphone-p03-gen",
            SessionAccessSpec::Only {
                sessions: vec!["main".into()],
            },
        )
        .unwrap();
    let rev_gen = home_rt.status(true).unwrap().policy_generation;
    home_rt
        .set_device_sessions(
            "iphone-p03-gen",
            SessionAccessSpec::Only {
                sessions: vec!["sess-a".into(), "main".into()],
            },
        )
        .unwrap();
    let reauth_gen = home_rt.status(true).unwrap().policy_generation;
    assert!(reauth_gen > rev_gen);
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // User writes a fresh draft on sess-a after N+1 re-authorization committed.
    replica
        .save_draft("sess-a".into(), Some("fresh gen N+1 draft".into()))
        .unwrap();

    // Delayed gen-N single-session wipe replay MUST return `stale_ignored = true` and MUST NOT
    // erase the fresh draft or re-lock sess-a!
    let stale_res = replica
        .apply_session_revocation_wipe_with_gen("sess-a".into(), rev_gen)
        .unwrap();
    assert!(
        stale_res.stale_ignored && !stale_res.wiped,
        "stale gen-N wipe MUST be ignored, got {stale_res:?}"
    );
    assert!(!replica.page("sess-a".into(), None, 20).unwrap().locked);
    assert_eq!(
        replica.draft("sess-a".into()).unwrap().as_deref(),
        Some("fresh gen N+1 draft")
    );
    // Sync at the same gen N+1 continues normally!
    assert_eq!(sync.sync_once().unwrap().outcome, FfiSyncOutcome::Complete);

    // Conversely, a fresh gen-(N+2) single-session wipe MUST execute and lock sess-a!
    let fresh_res = replica
        .apply_session_revocation_wipe_with_gen("sess-a".into(), reauth_gen + 1)
        .unwrap();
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
