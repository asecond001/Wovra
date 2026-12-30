//! Replica requests over the local transport, across client reconnects and per-request auth tokens.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tokio::{io::AsyncWriteExt, net::UnixStream};
#[cfg(unix)]
use wovra_protocol::{
    DEFAULT_MAX_FRAME, decode, encode, envelope,
    v1::{self, envelope::Body},
};
#[cfg(any(unix, windows))]
use wovrad::LocalListener;
use wovrad::{
    DaemonConfig, DaemonState, LocalConnection,
    local_v1::{
        LocalRequest, LocalResponse, PingRequest, local_request::Body as ReqBody,
        local_response::Body as ResBody,
    },
    read_frame, serve_connection, write_frame,
};
#[cfg(unix)]
use wovrad::{
    MAX_LOCAL_FRAME,
    local_v1::{
        CancelOutcome, DraftRequest, FollowUpRequest, NextKind, PageRequest, ReceiveRequest,
        SaveDraftRequest, ScrubRequest, SendRequest, SetViewportRequest,
    },
    serve_listener,
};

#[cfg(unix)]
async fn rpc(stream: &mut UnixStream, id: u64, body: ReqBody) -> LocalResponse {
    write_frame(stream, &LocalRequest { request_id: id, auth_token: String::new(), body: Some(body) })
        .await
        .unwrap();
    read_frame::<_, LocalResponse>(stream).await.unwrap().unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_permissions_persistence_across_reconnect_and_block_diffs() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");

    let state = DaemonState::open(DaemonConfig::new(&db_path, "w1", &sock_path)).unwrap();
    let listener = LocalListener::bind(&sock_path).unwrap();

    // 1. Verify owner-only permissions on socket (0600) and parent dir (0700).
    let sock_mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    let dir_mode = std::fs::metadata(sock_path.parent().unwrap()).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "socket must be owner-only rw");
    assert_eq!(dir_mode, 0o700, "socket directory must be owner-only rwx");

    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_listener(listener, state, rx));

    // 2. Client #1 connects, verifies ping, writes draft + pending bubble, ingests blocks, then disconnects.
    let mut c1 = UnixStream::connect(&sock_path).await.unwrap();
    let ping1 = match rpc(&mut c1, 1, ReqBody::Ping(PingRequest {})).await.body {
        Some(ResBody::Ping(p)) => p,
        other => panic!("unexpected ping: {other:?}"),
    };
    assert_eq!(ping1.pid, std::process::id());

    // Save draft and verify readback
    rpc(
        &mut c1,
        2,
        ReqBody::SaveDraft(SaveDraftRequest {
            session: "main".into(),
            has_text: true,
            text: "survives window close".into(),
            expected_version: None,
            supersede_command_id: None,
        }),
    )
    .await;

    // Seed blocks via real protocol frames (Outgoing -> Snapshot -> SetViewport -> HistoryPage)
    let out = match rpc(
        &mut c1,
        3,
        ReqBody::Outgoing(wovrad::local_v1::OutgoingRequest {
            active_session: "main".into(),
            feeds: vec![],
            tail: 40,
            page_size: 200,
            max_commands: 32,
        }),
    )
    .await
    .body
    {
        Some(ResBody::Frames(f)) => f.frames,
        other => panic!("unexpected outgoing: {other:?}"),
    };
    let sub = match decode(&out[0], DEFAULT_MAX_FRAME).unwrap().body {
        Some(Body::SnapshotRequest(s)) => s.subscription,
        other => panic!("unexpected req: {other:?}"),
    };
    let snap = encode(&envelope(
        "w1",
        "s1",
        Body::Snapshot(v1::Snapshot {
            feed: "session:main".into(),
            generation: 1,
            subscription: sub,
            watermark: 5,
            blocks: vec![v1::Block {
                block_id: "blk-10".into(),
                ord: 10,
                rev: 1,
                text: "tail block".into(),
                sealed: true,
                deleted: false,
                author: 2,
            }],
            covers_from: 10,
            covers_to: 10,
            items: vec![],
        }),
    ))
    .unwrap();
    rpc(
        &mut c1,
        4,
        ReqBody::Receive(ReceiveRequest {
            frame: snap,
            has_viewport_first_ord: false,
            viewport_first_ord: 0,
        }),
    )
    .await;
    rpc(
        &mut c1,
        5,
        ReqBody::SetViewport(SetViewportRequest {
            session: "main".into(),
            has_first_visible_ord: true,
            first_visible_ord: 10,
        }),
    )
    .await;
    let hist = encode(&envelope(
        "w1",
        "h1",
        Body::HistoryPage(v1::HistoryPage {
            feed: "session:main".into(),
            generation: 1,
            subscription: sub,
            blocks: vec![v1::Block {
                block_id: "blk-9".into(),
                ord: 9,
                rev: 1,
                text: "older block".into(),
                sealed: true,
                deleted: false,
                author: 1,
            }],
            covers_from: 9,
            covers_to: 9,
        }),
    ))
    .unwrap();
    let next = match rpc(
        &mut c1,
        6,
        ReqBody::Receive(ReceiveRequest {
            frame: hist,
            has_viewport_first_ord: false,
            viewport_first_ord: 0,
        }),
    )
    .await
    .body
    {
        Some(ResBody::Next(n)) => n,
        other => panic!("unexpected next: {other:?}"),
    };
    assert_eq!(next.kind, NextKind::Changed as i32);
    assert!(next.any_before_viewport);
    assert_eq!(next.changes.len(), 1);
    assert_eq!(next.changes[0].block_id, "blk-9");
    assert_eq!(next.changes[0].insert_index, 0);

    // Send a bubble, chain a follow-up, then keep draft separately
    rpc(
        &mut c1,
        7,
        ReqBody::Send(SendRequest {
            command_id: "d-cmd-1".into(),
            session: "main".into(),
            task: "d-task-1".into(),
            text: "queued from window 1".into(),
            budget_units: 5,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: None,
            supersede_command_id: None,
        }),
    )
    .await;
    rpc(
        &mut c1,
        8,
        ReqBody::FollowUp(FollowUpRequest {
            command_id: "d-cmd-2".into(),
            session: "main".into(),
            task: "d-task-1".into(),
            has_expected_rev: false,
            expected_rev: 0,
            text: "follow up from window 1".into(),
            expected_draft_version: None,
            supersede_command_id: None,
        }),
    )
    .await;
    rpc(
        &mut c1,
        9,
        ReqBody::SaveDraft(SaveDraftRequest {
            session: "main".into(),
            has_text: true,
            text: "draft after send".into(),
            expected_version: None,
            supersede_command_id: None,
        }),
    )
    .await;

    // Close window #1 completely — wovrad keeps running!
    drop(c1);

    // 3. Client #2 connects to the SAME running wovrad instance and sees everything intact.
    let mut c2 = UnixStream::connect(&sock_path).await.unwrap();
    let ping2 = match rpc(&mut c2, 10, ReqBody::Ping(PingRequest {})).await.body {
        Some(ResBody::Ping(p)) => p,
        other => panic!("unexpected ping2: {other:?}"),
    };
    assert_eq!(ping1.pid, ping2.pid, "daemon must remain alive across window close/reopen");

    let page = match rpc(
        &mut c2,
        11,
        ReqBody::Page(PageRequest { session: "main".into(), has_before: false, before_ord: 0, limit: 60 }),
    )
    .await
    .body
    {
        Some(ResBody::Page(p)) => p,
        other => panic!("unexpected page: {other:?}"),
    };
    assert_eq!(page.blocks.len(), 2);
    assert_eq!(page.gaps.len(), 1);
    assert_eq!((page.gaps[0].start, page.gaps[0].end), (1, 8));

    let draft = match rpc(&mut c2, 12, ReqBody::Draft(DraftRequest { session: "main".into() })).await.body {
        Some(ResBody::Draft(d)) => d,
        other => panic!("unexpected draft: {other:?}"),
    };
    assert!(draft.has_draft);
    assert_eq!(draft.text, "draft after send");

    let bubbles =
        match rpc(&mut c2, 13, ReqBody::Bubbles(wovrad::local_v1::BubblesRequest { session: "main".into() }))
            .await
            .body
        {
            Some(ResBody::Bubbles(b)) => b.bubbles,
            other => panic!("unexpected bubbles: {other:?}"),
        };
    assert_eq!(bubbles.len(), 2);

    let cancel = match rpc(
        &mut c2,
        14,
        ReqBody::Cancel(wovrad::local_v1::CancelRequest {
            submit_command_id: "d-cmd-1".into(),
            cancel_command_id: "d-cancel-1".into(),
        }),
    )
    .await
    .body
    {
        Some(ResBody::Cancel(c)) => c,
        other => panic!("unexpected cancel: {other:?}"),
    };
    assert_eq!(cancel.outcome, CancelOutcome::Withdrawn as i32);

    let scrub = match rpc(&mut c2, 15, ReqBody::Scrub(ScrubRequest {})).await.body {
        Some(ResBody::Scrub(s)) => s,
        other => panic!("unexpected scrub: {other:?}"),
    };
    assert!(scrub.clean);

    // 4. Hostile oversized length prefix is rejected without crashing daemon.
    let mut bad = UnixStream::connect(&sock_path).await.unwrap();
    let mut prefix = Vec::new();
    prost::encoding::encode_varint((MAX_LOCAL_FRAME + 1) as u64, &mut prefix);
    bad.write_all(&prefix).await.unwrap();
    bad.flush().await.unwrap();
    drop(bad);

    // Daemon still serves healthy requests afterwards.
    let ping3 = match rpc(&mut c2, 16, ReqBody::Ping(PingRequest {})).await.body {
        Some(ResBody::Ping(p)) => p,
        other => panic!("unexpected ping3: {other:?}"),
    };
    assert_eq!(ping3.pid, ping1.pid);

    drop(c2);
    let _ = tx.send(());
    server.await.unwrap();
    assert!(!sock_path.exists(), "a clean stop removes the socket");
}

#[cfg(unix)]
async fn call_m2(
    stream: &mut UnixStream,
    seq: &mut u64,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let id = *seq;
    *seq += 1;
    let resp = rpc(
        stream,
        id,
        ReqBody::M1Call(wovrad::local_v1::M1CallRequest {
            method: method.to_owned(),
            params_json: params.to_string(),
        }),
    )
    .await;
    match resp.body {
        Some(ResBody::M1Call(r)) => serde_json::from_str(&r.result_json).unwrap(),
        other => panic!("unexpected m2 response for {method}: {other:?}"),
    }
}

/// A daemon for a project that says what its tasks may change.
#[cfg(unix)]
fn project_config(dir: &std::path::Path, db: &std::path::Path, sock: &std::path::Path) -> DaemonConfig {
    let project = dir.join("project");
    std::fs::create_dir_all(project.join(".wovra")).unwrap();
    std::fs::write(project.join(".wovra/m3-policy.json"), r#"{"allowed_paths":["hello.txt"]}"#).unwrap();
    let mut cfg = DaemonConfig::new(db, "w1", sock);
    cfg.workspace_dir = Some(project);
    cfg
}

#[cfg(unix)]
#[tokio::test]
async fn m2_desktop_background_attach_recovers_without_second_start_and_survives_24h_idle() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");

    let state = DaemonState::open(project_config(dir.path(), &db_path, &sock_path)).unwrap();
    let desktop_client = state.desktop_client_for_test();
    // P1-3: Inject 2 transient initial local-sync attach failures so m2.home.start initially
    // reports desktop_sync_connected=false and relies SOLELY on the lifecycle-managed background
    // retry task to recover!
    state.inject_m2_attach_failures_for_test(2);

    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_listener(listener, state, rx));

    let mut desk = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq = 1u64;

    // 1. Start Home ONCE -> initial attach failed as injected!
    let st_start = call_m2(
        &mut desk,
        &mut seq,
        "m2.home.start",
        serde_json::json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }),
    )
    .await;
    assert_eq!(st_start["running"], true);
    assert_eq!(st_start["desktop_sync_connected"], false);
    assert!(st_start["desktop_sync_error"].as_str().is_some());

    // 2. Pair a mobile client (WITHOUT calling a second m2.home.start or desktop Send!).
    let inv =
        call_m2(&mut desk, &mut seq, "m2.pairing.create_invite", serde_json::json!({ "ttl_secs": 120 }))
            .await;
    let qr = inv["qr_payload"].as_str().unwrap().to_owned();
    let sess = wovra_net::pair_begin(&qr, "iPhone P1-3").await.unwrap();
    call_m2(
        &mut desk,
        &mut seq,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": sess.pairing_id,
            "short_code": sess.short_code,
            "device_id": "iphone-p13",
            "roles": ["read", "submit"],
            "session_access": { "mode": "all" }
        }),
    )
    .await;
    let id = wovra_net::pair_finish(&sess).await.unwrap();

    // Mobile sends a message to Home!
    let mob_dir = tempfile::tempdir().unwrap();
    let mob_client =
        std::sync::Arc::new(wovra_client::WovraClient::open(mob_dir.path().join("mob.db")).unwrap());
    mob_client
        .send(wovra_client::SendRequest {
            command_id: "mob-p13-cmd-1".into(),
            session: "main".into(),
            task: "mob-p13-task-1".into(),
            text: "Arrived automatically via background attach retry".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: None,
            supersede_command_id: None,
        })
        .unwrap();
    let mob_sync =
        wovra_net::SyncClient::connect(std::sync::Arc::clone(&mob_client), id, "main".into()).await.unwrap();
    mob_sync.sync_once().await.unwrap();

    // 3. Without any second start/send on desktop, wait for the single background retry task to
    //    attach and automatically project the mobile message into desktop's Page!
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut arrived = false;
    while std::time::Instant::now() < deadline {
        let req_id = seq;
        seq += 1;
        if let Some(ResBody::Page(p)) = rpc(
            &mut desk,
            req_id,
            ReqBody::Page(PageRequest {
                session: "main".into(),
                has_before: false,
                before_ord: 0,
                limit: 20,
            }),
        )
        .await
        .body
            && p.blocks.iter().any(|b| b.text == "Arrived automatically via background attach retry")
        {
            arrived = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    assert!(
        arrived,
        "background attach retry task must connect and deliver mobile message without a second start/send"
    );
    // `Page` may observe the synced block slightly before `connect_with_options` finishes returning
    // and stores `slot.client = Some(sync)` in the background attach task.
    let status_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut st_recovered = call_m2(&mut desk, &mut seq, "m2.home.status", serde_json::json!({})).await;
    while st_recovered["desktop_sync_connected"] != true && std::time::Instant::now() < status_deadline {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        st_recovered = call_m2(&mut desk, &mut seq, "m2.home.status", serde_json::json!({})).await;
    }
    assert_eq!(st_recovered["desktop_sync_connected"], true);
    assert!(st_recovered["desktop_sync_error"].is_null());

    // 4. P1-1: Advance desktop clock by +25 hours (idle > 24h) -> HomeLocal desktop operator
    //    MUST NOT hit mobile 24h offline grant lockout; desktop Send succeeds and reaches mobile!
    desktop_client.advance_clock_ms_for_test(25 * 3600 * 1000);
    let send_id = seq;
    seq += 1;
    let send_resp = rpc(
        &mut desk,
        send_id,
        ReqBody::Send(SendRequest {
            command_id: "desk-after-25h-cmd".into(),
            session: "main".into(),
            task: "desk-after-25h-task".into(),
            text: "Desktop send after 25h idle".into(),
            budget_units: 1,
            pinned_runner: String::new(),
            retry_safe: true,
            expected_draft_version: None,
            supersede_command_id: None,
        }),
    )
    .await;
    assert!(
        matches!(send_resp.body, Some(ResBody::Bubble(_))),
        "desktop HomeLocal send must succeed after >24h idle, got: {:?}",
        send_resp.body
    );
    mob_sync.sync_once().await.unwrap();
    assert!(
        mob_client
            .page("main", None, 20)
            .unwrap()
            .blocks
            .iter()
            .any(|b| b.text == "Desktop send after 25h idle"),
        "desktop message sent after 25h idle must sync to mobile"
    );

    // 5. Stop Home cleanly (cancels & awaits background attach task).
    mob_sync.shutdown().await;
    let st_stopped = call_m2(&mut desk, &mut seq, "m2.home.stop", serde_json::json!({})).await;
    assert_eq!(st_stopped["running"], false);

    drop(desk);
    let _ = tx.send(());
    server.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn m2_desktop_background_task_continues_automatically_after_incomplete_until_complete() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");

    let state = DaemonState::open(project_config(dir.path(), &db_path, &sock_path)).unwrap();
    // Cap desktop local sync to 1 pass and 1 command per pass so 3 queued batches FORCE
    // `SyncOutcome::Incomplete` on initial attach (connected=true, outcome=Incomplete)!
    state.set_m2_local_sync_limits_for_test(1, 1, std::time::Duration::from_secs(2));
    let state_for_test = std::sync::Arc::clone(&state);

    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_listener(listener, state, rx));

    let mut desk = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq = 1u64;

    // 1. Queue 3 offline desktop tasks BEFORE Home starts so single-pass attach returns Incomplete!
    for i in 1..=3 {
        let req_id = seq;
        seq += 1;
        let r = rpc(
            &mut desk,
            req_id,
            ReqBody::Send(SendRequest {
                command_id: format!("desk-batch-cmd-{i}"),
                session: "main".into(),
                task: format!("desk-batch-task-{i}"),
                text: format!("Batch desktop task #{i}"),
                budget_units: 1,
                pinned_runner: String::new(),
                retry_safe: true,
                expected_draft_version: None,
                supersede_command_id: None,
            }),
        )
        .await;
        assert!(matches!(r.body, Some(ResBody::Bubble(_))));
    }

    // 2. Call m2.home.start ONCE: initial attach drains only batch #1 and stops at Incomplete
    //    (connected=true, desktop_sync_error=Some(...)).
    let st_start = call_m2(
        &mut desk,
        &mut seq,
        "m2.home.start",
        serde_json::json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }),
    )
    .await;
    assert_eq!(st_start["running"], true);
    assert_eq!(st_start["desktop_sync_connected"], true);
    assert!(
        st_start["desktop_sync_error"].as_str().is_some(),
        "initial 1-pass attach with 3 queued tasks must report Incomplete error, got {st_start}"
    );

    // 3. Do NOT call any second start or send! Wait for the single background task to keep
    //    retrying with backoff until all 3 batches drain and desktop_sync_error clears!
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut all_caught_up = false;
    while std::time::Instant::now() < deadline {
        let st = call_m2(&mut desk, &mut seq, "m2.home.status", serde_json::json!({})).await;
        let req_id = seq;
        seq += 1;
        if st["desktop_sync_error"].is_null()
            && let Some(ResBody::Page(p)) = rpc(
                &mut desk,
                req_id,
                ReqBody::Page(PageRequest {
                    session: "main".into(),
                    has_before: false,
                    before_ord: 0,
                    limit: 20,
                }),
            )
            .await
            .body
            && (1..=3).all(|i| p.blocks.iter().any(|b| b.text == format!("Batch desktop task #{i}")))
        {
            all_caught_up = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        all_caught_up,
        "desktop background task must automatically resume after Incomplete until all 3 batches complete"
    );

    // 4. Also verify Home-side history catchup after a transient Incomplete (no second start/send):
    let rt = state_for_test.m2_home_runtime_for_test().await.unwrap();
    for i in 1..=5 {
        rt.submit_as_operator(&format!("home-hist-{i}"), "main", &format!("Home history block #{i}"))
            .unwrap();
    }
    let deadline2 = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut hist_caught_up = false;
    while std::time::Instant::now() < deadline2 {
        let req_id = seq;
        seq += 1;
        if let Some(ResBody::Page(p)) = rpc(
            &mut desk,
            req_id,
            ReqBody::Page(PageRequest {
                session: "main".into(),
                has_before: false,
                before_ord: 0,
                limit: 40,
            }),
        )
        .await
        .body
            && (1..=5).all(|i| p.blocks.iter().any(|b| b.text == format!("Home history block #{i}")))
        {
            hist_caught_up = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(hist_caught_up, "desktop background sync must catch up all Home history blocks");

    let st_stopped = call_m2(&mut desk, &mut seq, "m2.home.stop", serde_json::json!({})).await;
    assert_eq!(st_stopped["running"], false);

    drop(desk);
    let _ = tx.send(());
    server.await.unwrap();
}

/// Cross-platform (runs on macOS, Linux, AND Windows): verifies that when a connection requires
/// a per-daemon `expected_auth_token` (as every Windows Named Pipe connection does), missing or
/// mismatched `LocalRequest.auth_token` values are rejected immediately with `ERR_UNAUTHORIZED_IPC`
/// on every single request while exact tokens succeed.
#[tokio::test]
async fn ipc_auth_token_enforced_per_request_rejects_missing_or_wrong_and_accepts_exact() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("wovrad.sock");
    let state = DaemonState::open(DaemonConfig::new(&db_path, "w-tok", &sock_path)).unwrap();

    let secret_token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_owned();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let conn = LocalConnection {
        reader: Box::new(srv_r),
        writer: Box::new(srv_w),
        user: wovra_m1::UserSession::from_verified_peer(0),
        expected_auth_token: Some(secret_token.clone()),
    };
    let server = tokio::spawn(serve_connection(conn, state));
    let mut client = client_io;

    // 1. Missing token -> ERR_UNAUTHORIZED_IPC
    write_frame(
        &mut client,
        &LocalRequest { request_id: 1, auth_token: String::new(), body: Some(ReqBody::Ping(PingRequest {})) },
    )
    .await
    .unwrap();
    let r1 = read_frame::<_, LocalResponse>(&mut client).await.unwrap().unwrap();
    assert_eq!(r1.request_id, 1);
    assert!(
        matches!(r1.body, Some(ResBody::Error(ref e)) if e.message.contains("ERR_UNAUTHORIZED_IPC")),
        "missing token must be rejected with ERR_UNAUTHORIZED_IPC, got: {:?}",
        r1.body
    );

    // 2. Wrong token -> ERR_UNAUTHORIZED_IPC
    write_frame(
        &mut client,
        &LocalRequest {
            request_id: 2,
            auth_token: "0000000000000000000000000000000000000000000000000000000000000000".into(),
            body: Some(ReqBody::Ping(PingRequest {})),
        },
    )
    .await
    .unwrap();
    let r2 = read_frame::<_, LocalResponse>(&mut client).await.unwrap().unwrap();
    assert!(
        matches!(r2.body, Some(ResBody::Error(ref e)) if e.message.contains("ERR_UNAUTHORIZED_IPC")),
        "wrong token must be rejected with ERR_UNAUTHORIZED_IPC, got: {:?}",
        r2.body
    );

    // 3. Exact matching token -> succeeds (PingResponse)
    write_frame(
        &mut client,
        &LocalRequest {
            request_id: 3,
            auth_token: secret_token.clone(),
            body: Some(ReqBody::Ping(PingRequest {})),
        },
    )
    .await
    .unwrap();
    let r3 = read_frame::<_, LocalResponse>(&mut client).await.unwrap().unwrap();
    assert!(
        matches!(r3.body, Some(ResBody::Ping(ref p)) if p.workspace == "w-tok"),
        "exact token must succeed, got: {:?}",
        r3.body
    );

    // 4. Subsequent request on the SAME connection with a tampered token -> rejected again!
    write_frame(
        &mut client,
        &LocalRequest {
            request_id: 4,
            auth_token: format!("{secret_token}x"),
            body: Some(ReqBody::Ping(PingRequest {})),
        },
    )
    .await
    .unwrap();
    let r4 = read_frame::<_, LocalResponse>(&mut client).await.unwrap().unwrap();
    assert!(
        matches!(r4.body, Some(ResBody::Error(ref e)) if e.message.contains("ERR_UNAUTHORIZED_IPC")),
        "per-request auth check must reject tampered follow-up token, got: {:?}",
        r4.body
    );

    drop(client);
    server.await.unwrap().unwrap();
}

/// Live Windows Named Pipe integration test (executes on Windows CI / real Windows PC):
/// verifies `first_pipe_instance(true)` single-instance lock, `ipc.token` creation & cleanup,
/// per-request `ERR_UNAUTHORIZED_IPC` enforcement, and successful Ping with valid token.
#[cfg(windows)]
#[tokio::test]
async fn windows_named_pipe_requires_token_and_blocks_second_instance() {
    use tokio::net::windows::named_pipe::ClientOptions;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let token_dir = dir.path().join("priv-state");
    let pipe_name = wovrad::windows_default_pipe_name("win-test", &format!("ws-{}", std::process::id()));
    let pipe_path = std::path::PathBuf::from(&pipe_name);

    let state = DaemonState::open(DaemonConfig::new(&db_path, "w-win", &pipe_path)).unwrap();
    let listener = LocalListener::bind_with_token_dir(&pipe_path, &token_dir).unwrap();
    let tok_path = listener.token_path().expect("Windows listener must create ipc.token").to_path_buf();
    let token = std::fs::read_to_string(&tok_path).unwrap();
    assert_eq!(token.len(), 64);

    // Second instance on the same pipe/token_dir must fail (single-instance lock / first_pipe_instance).
    assert!(LocalListener::bind_with_token_dir(&pipe_path, &token_dir).is_err());

    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(wovrad::serve_listener(listener, state, rx));

    let mut client = ClientOptions::new().open(&pipe_name).unwrap();
    write_frame(
        &mut client,
        &LocalRequest { request_id: 1, auth_token: String::new(), body: Some(ReqBody::Ping(PingRequest {})) },
    )
    .await
    .unwrap();
    let r1 = read_frame::<_, LocalResponse>(&mut client).await.unwrap().unwrap();
    assert!(matches!(r1.body, Some(ResBody::Error(ref e)) if e.message.contains("ERR_UNAUTHORIZED_IPC")));

    write_frame(
        &mut client,
        &LocalRequest { request_id: 2, auth_token: token, body: Some(ReqBody::Ping(PingRequest {})) },
    )
    .await
    .unwrap();
    let r2 = read_frame::<_, LocalResponse>(&mut client).await.unwrap().unwrap();
    assert!(matches!(r2.body, Some(ResBody::Ping(ref p)) if p.workspace == "w-win"));

    drop(client);
    let _ = tx.send(());
    server.await.unwrap();
    assert!(!tok_path.exists(), "ipc.token must be removed on listener drop");
}

/// A new relay needs the Home to start again. While something runs on it, nothing changes, neither
/// in the settings nor for the tasks that come next.
#[cfg(unix)]
async fn relay_change_is_refused(stream: &mut UnixStream, seq: &mut u64) {
    let before = call_m1_raw(stream, seq, "v2.home.status", serde_json::json!({})).await.unwrap();
    let paused = call_m1_raw(stream, seq, "daemon.update.preflight", serde_json::json!({})).await.unwrap();
    let relay = serde_json::json!({ "relay_url": "wss://relay.example" });
    let e = call_m1_raw(stream, seq, "v2.home.configure_relay", relay).await.unwrap_err();
    assert!(e.contains("ERR_ACTIVE_TASKS_RUNNING"), "got: {e}");
    let after = call_m1_raw(stream, seq, "v2.home.status", serde_json::json!({})).await.unwrap();
    assert_eq!((&after["relay"], &after["autostart"]), (&before["relay"], &before["autostart"]));
    assert_eq!(after["home"]["sync_addr"], before["home"]["sync_addr"], "the Home was started again");
    let still = call_m1_raw(stream, seq, "daemon.update.preflight", serde_json::json!({})).await.unwrap();
    assert_eq!(still["paused_new_tasks"], paused["paused_new_tasks"], "new tasks stayed refused");
}

#[cfg(unix)]
async fn call_m1_raw(
    stream: &mut UnixStream,
    seq: &mut u64,
    method: &str,
    params: serde_json::Value,
) -> std::result::Result<serde_json::Value, String> {
    let id = *seq;
    *seq += 1;
    let resp = rpc(
        stream,
        id,
        ReqBody::M1Call(wovrad::local_v1::M1CallRequest {
            method: method.to_owned(),
            params_json: params.to_string(),
        }),
    )
    .await;
    match resp.body {
        Some(ResBody::M1Call(r)) => Ok(serde_json::from_str(&r.result_json).unwrap()),
        Some(ResBody::Error(e)) => Err(e.message),
        other => panic!("unexpected response for {method}: {other:?}"),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_update_preflight_detects_past_pagination_verifying_m3_draining_and_graceful_shutdown() {
    use std::process::Command;
    use std::sync::Arc;
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, RunnerAgent, RunnerConfig, TaskExecutionContext,
        TaskExecutionOutput, TaskExecutor, agent::DisabledVerifier, probe_platform_isolation,
    };

    struct HoldExecutor {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl TaskExecutor for HoldExecutor {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<wovra_runner::Result<TaskExecutionOutput>> {
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                entered.notify_waiters();
                release.notified().await;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: "0000000000000000000000000000000000000000".into(),
                        result_commit_or_patch: "1111111111111111111111111111111111111111".into(),
                        toolchain: "test".into(),
                        test_cmd: String::new(),
                        test_exit_code: 0,
                        log_object: "0".repeat(64),
                        bundle_or_patch_object: "0".repeat(64),
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@wovra.local"][..],
        &["config", "user.name", "Wovra Test"][..],
    ] {
        assert!(Command::new("git").args(args).current_dir(&repo_dir).status().unwrap().success());
    }
    std::fs::write(repo_dir.join("hello.txt"), "hello\n").unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(&repo_dir).status().unwrap().success());
    assert!(
        Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo_dir).status().unwrap().success()
    );
    let head_sha = String::from_utf8(
        Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo_dir).output().unwrap().stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "w-upd", &sock_path);
    cfg.workspace_dir = Some(repo_dir.clone());
    cfg.state_dir = Some(dir.path().join("state"));

    let state = DaemonState::open(cfg).unwrap();
    let expected_instance_id = state.daemon_instance_id().to_owned();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(tx);
    let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), rx));

    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq = 1u64;

    // 1. Clean idle preflight
    let pre0 =
        call_m1_raw(&mut client, &mut seq, "daemon.update.preflight", serde_json::json!({})).await.unwrap();
    assert_eq!(pre0["can_install"], true);
    assert_eq!(pre0["active_tasks"].as_array().unwrap().len(), 0);
    assert_eq!(pre0["paused_new_tasks"], false);
    assert_eq!(pre0["daemon_instance_id"], expected_instance_id);
    assert_eq!(pre0["daemon_pid"], std::process::id());

    // 2. Pagination bypass (>40 graphs): create 45 graphs; discard nodes on #2..#45 so ONLY #1
    //    (the oldest graph, beyond the 40-item overview page) remains Running.
    let mut oldest_id = String::new();
    for i in 0..45 {
        let g = call_m1_raw(
            &mut client,
            &mut seq,
            "m1.graph.create",
            serde_json::json!({
                "title": format!("graph-{i:02}"),
                "prompt": "noop",
                "allowed_paths": ["hello.txt"],
                "engine": "codex"
            }),
        )
        .await
        .unwrap();
        let gid = g["id"].as_str().unwrap().to_owned();
        if i == 0 {
            oldest_id = gid;
        } else {
            call_m1_raw(
                &mut client,
                &mut seq,
                "m1.graph.discard_node",
                serde_json::json!({ "graph_id": gid, "node_id": "worker-1" }),
            )
            .await
            .unwrap();
        }
    }
    let pre_page = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(pre_page["can_install"], false);
    // pause_new_tasks must NOT engage while active tasks exist!
    assert_eq!(pre_page["paused_new_tasks"], false);
    let active = pre_page["active_tasks"].as_array().unwrap();
    assert!(
        active.iter().any(|t| t["kind"] == "m1_graph" && t["id"] == oldest_id && t["status"] == "running"),
        "preflight must find oldest running graph past 40-item overview limit, got: {active:?}"
    );

    // daemon.shutdown must refuse wrong instance_id AND refuse while active tasks exist
    let err_wrong = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": "daemon-wrong", "force_with_active_tasks": false }),
    )
    .await
    .unwrap_err();
    assert!(err_wrong.contains("ERR_DAEMON_INSTANCE_MISMATCH"), "got: {err_wrong}");

    let err_active = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({
            "daemon_instance_id": expected_instance_id,
            "force_with_active_tasks": false
        }),
    )
    .await
    .unwrap_err();
    assert!(err_active.contains("ERR_ACTIVE_TASKS_RUNNING"), "got: {err_active}");

    // Discard oldest graph -> idle again
    call_m1_raw(
        &mut client,
        &mut seq,
        "m1.graph.discard_node",
        serde_json::json!({ "graph_id": oldest_id, "node_id": "worker-1" }),
    )
    .await
    .unwrap();

    // 3. ReadyToIntegrate + active combo test (`verifying`) detection
    let slow_plan = wovra_m1::TaskGraphPlan {
        id: "graph-slow-combo".into(),
        buddy_id: "buddy-lead".into(),
        title: "slow combo test".into(),
        goal: "verify combo preflight".into(),
        repo_path: repo_dir.display().to_string(),
        target_branch: None,
        budget_total: 100,
        max_concurrency: Some(1),
        max_depth: Some(1),
        combo_test_cmd: Some("python3 -c 'import time; time.sleep(1.5)'".into()),
        nodes: vec![wovra_m1::TaskNodeSpec {
            id: "worker-1".into(),
            title: "edit".into(),
            goal: "edit hello".into(),
            non_goals: vec![],
            deps: vec![],
            allowed_paths: vec!["hello.txt".into()],
            allowed_read_paths: None,
            verify_cmd: None,
            budget_units: 10,
            engine: wovra_m1::EngineSpec::Scripted {
                edits: vec![wovra_m1::FileEdit { path: "hello.txt".into(), content: "updated\n".into() }],
                delay_ms: 0,
            },
        }],
    };
    state.engine().unwrap().create_graph(slow_plan).unwrap();
    let ran = state.engine().unwrap().run_graph("graph-slow-combo").unwrap();
    assert_eq!(ran.status, wovra_m1::GraphStatus::ReadyToIntegrate);

    // Start combo test on a second IPC connection while polling preflight on connection #1!
    let sock_for_combo = sock_path.clone();
    let combo_task = tokio::spawn(async move {
        let mut c2 = UnixStream::connect(&sock_for_combo).await.unwrap();
        let mut s2 = 1000u64;
        call_m1_raw(
            &mut c2,
            &mut s2,
            "m1.graph.integrate",
            serde_json::json!({ "graph_id": "graph-slow-combo", "approve_merge": false }),
        )
        .await
        .unwrap()
    });

    let mut saw_verifying = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while std::time::Instant::now() < deadline {
        let pre = call_m1_raw(&mut client, &mut seq, "daemon.update.preflight", serde_json::json!({}))
            .await
            .unwrap();
        if pre["active_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == "graph-slow-combo" && t["status"] == "verifying")
        {
            assert_eq!(pre["can_install"], false);
            saw_verifying = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(saw_verifying, "preflight must detect ReadyToIntegrate graph while combo test is verifying");
    let _ = combo_task.await.unwrap();

    // 4. M3 transitional task detection (`leased` / `claimed` / `running`)
    call_m1_raw(
        &mut client,
        &mut seq,
        "m2.home.start",
        serde_json::json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }),
    )
    .await
    .unwrap();
    let inv = call_m1_raw(
        &mut client,
        &mut seq,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
    .await
    .unwrap();
    let qr = inv["qr_payload"].as_str().unwrap().to_owned();
    let ps = wovra_net::pair_begin(&qr, "Preflight Runner").await.unwrap();
    call_m1_raw(
        &mut client,
        &mut seq,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": ps.pairing_id,
            "short_code": ps.short_code,
            "device_id": "runner-preflight",
            "roles": ["read", "execute"],
            "session_access": { "mode": "all" }
        }),
    )
    .await
    .unwrap();
    let runner_id = wovra_net::pair_finish(&ps).await.unwrap();

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let iso = probe_platform_isolation(wovra_net::IsolationLevel::Worktree, None);
    let caps = wovra_net::RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        models: vec!["codex".into()],
        supported_engines: vec!["codex".into()],
        can_execute: true,
        can_verify: false,
        isolation_level: wovra_net::IsolationLevel::Worktree,
        verified_platform: true,
        arbitrary_cli_allowed: true,
        free_slots: 1,
        on_ac_power: true,
        cost_tier: 1,
        ..Default::default()
    };
    let mut r_cfg = RunnerConfig::new(
        "runner-preflight",
        runner_id,
        dir.path().join("runner-db").join("runner.db"),
        dir.path().join("runner-work"),
        caps,
        iso,
        Arc::new(HoldExecutor { entered: Arc::clone(&entered), release: Arc::clone(&release) }),
        Arc::new(DisabledVerifier),
    );
    r_cfg.heartbeat_interval = std::time::Duration::from_millis(100);
    let agent = RunnerAgent::start(r_cfg).await.unwrap();

    // Wait for runner heartbeat to register
    let hb_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < hb_deadline {
        let rl = call_m1_raw(&mut client, &mut seq, "m3.runner.list", serde_json::json!({})).await.unwrap();
        if rl["runners"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    call_m1_raw(
        &mut client,
        &mut seq,
        "m3.task.submit",
        serde_json::json!({
            "task_id": "m3-preflight-1",
            "session": "main",
            "prompt": "hold active",
            "engine": "codex",
            "repo_baseline": head_sha,
            "verify_cmd": "true",
            "allowed_paths": ["hello.txt"],
            "min_isolation_level": "worktree"
        }),
    )
    .await
    .unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(4), entered.notified())
        .await
        .expect("runner should start executing m3-preflight-1");

    let pre_m3 =
        call_m1_raw(&mut client, &mut seq, "daemon.update.preflight", serde_json::json!({})).await.unwrap();
    assert_eq!(pre_m3["can_install"], false);
    assert!(
        pre_m3["active_tasks"].as_array().unwrap().iter().any(|t| {
            t["kind"] == "m3_task"
                && t["id"] == "m3-preflight-1"
                && matches!(
                    t["status"].as_str(),
                    Some("leased" | "claimed" | "running" | "verifying" | "reconciling" | "cancel_requested")
                )
        }),
        "preflight must detect transitional M3 task, got: {:?}",
        pre_m3["active_tasks"]
    );

    // Release runner and stop M2 Home so everything settles cleanly
    release.notify_waiters();
    agent.stop().await;
    call_m1_raw(&mut client, &mut seq, "m2.home.stop", serde_json::json!({})).await.unwrap();

    // 5. pause_new_tasks = true -> blocks new M1 & M3 starts with ERR_DAEMON_DRAINING_FOR_UPDATE
    let pre_pause = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(pre_pause["can_install"], true);
    assert_eq!(pre_pause["paused_new_tasks"], true);

    let err_m1 = call_m1_raw(
        &mut client,
        &mut seq,
        "m1.demo.setup_dual_worker",
        serde_json::json!({ "mode": "clean_merge" }),
    )
    .await
    .unwrap_err();
    assert!(err_m1.contains("ERR_DAEMON_DRAINING_FOR_UPDATE"), "got: {err_m1}");

    let err_m3 = call_m1_raw(
        &mut client,
        &mut seq,
        "m3.task.submit",
        serde_json::json!({ "task_id": "m3-blocked", "session": "main", "prompt": "blocked" }),
    )
    .await
    .unwrap_err();
    assert!(err_m3.contains("ERR_DAEMON_DRAINING_FOR_UPDATE"), "got: {err_m3}");

    // Unpause -> can create again (then keep clean for shutdown)
    let pre_unpause = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": false }),
    )
    .await
    .unwrap();
    assert_eq!(pre_unpause["paused_new_tasks"], false);

    // 6. Graceful shutdown via IPC `daemon.shutdown` stops `serve_listener` cleanly!
    let shut = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({
            "daemon_instance_id": expected_instance_id,
            "force_with_active_tasks": false
        }),
    )
    .await
    .unwrap();
    assert_eq!(shut["ok"], true);
    assert_eq!(shut["shutting_down"], true);
    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(3), server)
        .await
        .expect("serve_listener must exit cleanly after daemon.shutdown")
        .unwrap();
    assert!(!sock_path.exists(), "graceful IPC shutdown must remove socket");
}

/// Cross-platform test (runs on BOTH macOS/Linux and Windows CI) verifying
/// `daemon.update.preflight`, `pause_new_tasks` draining lock, `ERR_DAEMON_INSTANCE_MISMATCH`,
/// and `daemon.shutdown` triggering the attached shutdown channel cleanly.
#[tokio::test]
async fn daemon_update_preflight_and_shutdown_cross_platform() {
    use std::sync::Arc;
    use tokio::io::duplex;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("unused.sock");
    let mut cfg = DaemonConfig::new(&db_path, "w-xplat", &sock_path);
    cfg.state_dir = Some(dir.path().join("state"));

    let state = DaemonState::open(cfg).unwrap();
    let instance_id = state.daemon_instance_id().to_owned();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(tx);

    let (mut client, server_side) = duplex(64 * 1024);
    let (reader, writer) = tokio::io::split(server_side);
    let conn = LocalConnection {
        reader: Box::new(reader),
        writer: Box::new(writer),
        user: wovra_m1::UserSession::from_verified_peer(0),
        expected_auth_token: None,
    };
    let server = tokio::spawn(serve_connection(conn, Arc::clone(&state)));

    async fn call_duplex(
        s: &mut tokio::io::DuplexStream,
        id: u64,
        method: &str,
        params: serde_json::Value,
    ) -> std::result::Result<serde_json::Value, String> {
        write_frame(
            s,
            &LocalRequest {
                request_id: id,
                auth_token: String::new(),
                body: Some(ReqBody::M1Call(wovrad::local_v1::M1CallRequest {
                    method: method.to_owned(),
                    params_json: params.to_string(),
                })),
            },
        )
        .await
        .unwrap();
        match read_frame::<_, LocalResponse>(s).await.unwrap().unwrap().body {
            Some(ResBody::M1Call(r)) => Ok(serde_json::from_str(&r.result_json).unwrap()),
            Some(ResBody::Error(e)) => Err(e.message),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    // 1. Idle preflight with pause_new_tasks=true engages draining lock
    let pre = call_duplex(
        &mut client,
        1,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(pre["can_install"], true);
    assert_eq!(pre["paused_new_tasks"], true);
    assert_eq!(pre["daemon_instance_id"], instance_id);

    // 2. New M1 demo / M3 task submit rejected while draining
    let err = call_duplex(
        &mut client,
        2,
        "m1.demo.setup_dual_worker",
        serde_json::json!({ "mode": "clean_merge" }),
    )
    .await
    .unwrap_err();
    assert!(err.contains("ERR_DAEMON_DRAINING_FOR_UPDATE"), "got: {err}");

    // 3. Wrong daemon_instance_id rejected
    let err_id = call_duplex(
        &mut client,
        3,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": "daemon-bogus", "force_with_active_tasks": false }),
    )
    .await
    .unwrap_err();
    assert!(err_id.contains("ERR_DAEMON_INSTANCE_MISMATCH"), "got: {err_id}");

    // 4. Correct daemon_instance_id succeeds and fires shutdown channel cleanly
    let shut = call_duplex(
        &mut client,
        4,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": instance_id, "force_with_active_tasks": false }),
    )
    .await
    .unwrap();
    assert_eq!(shut["ok"], true);
    assert_eq!(shut["shutting_down"], true);
    tokio::time::timeout(std::time::Duration::from_secs(2), rx)
        .await
        .expect("shutdown oneshot must resolve")
        .unwrap();

    drop(client);
    server.await.unwrap().unwrap();
}

/// Helper sending a single raw `CommandFrame` over mTLS 1.3 WSS `/v1/sync` and returning the
/// server's direct `Body` reply (`Accepted` or `Error`).
#[cfg(unix)]
async fn send_raw_wss_command(
    id: &wovra_net::PairedIdentity,
    frame: wovra_protocol::v1::CommandFrame,
) -> wovra_protocol::v1::envelope::Body {
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::{Message as WsMessage, client::IntoClientRequest};
    use wovra_protocol::{KNOWN_FEATURES, PROTOCOL_VERSION};

    let tls_cfg =
        wovra_net::pki::mtls_client_config(&id.home_cert_fp, &id.client_cert_pem, &id.client_key_pem)
            .unwrap();
    let tcp = TcpStream::connect(&id.sync_addr).await.unwrap();
    let sni = wovra_net::pki::server_name_for_addr(&id.sync_addr).unwrap();
    let tls = TlsConnector::from(tls_cfg).connect(sni, tcp).await.unwrap();
    let req = format!("wss://{}/v1/sync", id.sync_addr).into_client_request().unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
    let hello = envelope(
        &id.workspace,
        format!("hello-{}", frame.command_id),
        Body::Hello(v1::Hello {
            versions: vec![PROTOCOL_VERSION],
            features: KNOWN_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
            max_frame_bytes: DEFAULT_MAX_FRAME as u32,
            known_home: None,
            cursors: Default::default(),
        }),
    );
    ws.send(WsMessage::Binary(encode(&hello).unwrap().into())).await.unwrap();
    let _welcome = ws.next().await.unwrap().unwrap();
    let cmd_env = envelope(&id.workspace, format!("cmd-{}", frame.command_id), Body::Command(frame));
    ws.send(WsMessage::Binary(encode(&cmd_env).unwrap().into())).await.unwrap();
    while let Some(Ok(msg)) = ws.next().await {
        if let WsMessage::Binary(bin) = msg {
            let env = decode(&bin, DEFAULT_MAX_FRAME).unwrap();
            if let Some(b @ (Body::Accepted(_) | Body::Error(_))) = env.body {
                let _ = ws.close(None).await;
                return b;
            }
        }
    }
    panic!("WSS closed before Accepted/Error reply");
}

/// P0-1 regression: an M3 task in `pause_requested` (waiting for runner stop confirmation) MUST
/// block both `daemon.update.preflight` and non-forced `daemon.shutdown`, and unblock cleanly
/// once the runner confirms stop and the task transitions to `paused`.
#[cfg(unix)]
#[tokio::test]
async fn m3_pause_requested_blocks_preflight_and_shutdown_until_paused_confirmed() {
    use std::process::Command;
    use std::sync::Arc;
    use wovra_runner::{
        BoxFuture, RunnerAgent, RunnerConfig, RunnerError, TaskExecutionContext, TaskExecutionOutput,
        TaskExecutor, agent::DisabledVerifier, probe_platform_isolation,
    };

    struct PauseHoldExecutor {
        started: Arc<tokio::sync::Notify>,
        saw_stop: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl TaskExecutor for PauseHoldExecutor {
        fn execute(
            &self,
            mut ctx: TaskExecutionContext,
        ) -> BoxFuture<wovra_runner::Result<TaskExecutionOutput>> {
            let started = Arc::clone(&self.started);
            let saw_stop = Arc::clone(&self.saw_stop);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                started.notify_waiters();
                let _ = ctx.cancel_rx.changed().await;
                saw_stop.notify_waiters();
                // Stay alive in PauseRequested until the test explicitly releases stop confirmation.
                release.notified().await;
                Err(RunnerError::Cancelled("stopped at safe point".into()))
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@wovra.local"][..],
        &["config", "user.name", "Wovra Test"][..],
    ] {
        assert!(Command::new("git").args(args).current_dir(&repo_dir).status().unwrap().success());
    }
    std::fs::write(repo_dir.join("hello.txt"), "pause-test\n").unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(&repo_dir).status().unwrap().success());
    assert!(
        Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo_dir).status().unwrap().success()
    );
    let head_sha = String::from_utf8(
        Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo_dir).output().unwrap().stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "w-pause", &sock_path);
    cfg.workspace_dir = Some(repo_dir);
    cfg.state_dir = Some(dir.path().join("state"));

    let state = DaemonState::open(cfg).unwrap();
    let instance_id = state.daemon_instance_id().to_owned();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(tx);
    let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), rx));

    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq = 1u64;

    call_m1_raw(
        &mut client,
        &mut seq,
        "m2.home.start",
        serde_json::json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }),
    )
    .await
    .unwrap();

    // Pair runner + mobile operator client
    let inv1 = call_m1_raw(
        &mut client,
        &mut seq,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
    .await
    .unwrap();
    let ps_r = wovra_net::pair_begin(inv1["qr_payload"].as_str().unwrap(), "Pause Runner").await.unwrap();
    call_m1_raw(
        &mut client,
        &mut seq,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": ps_r.pairing_id,
            "short_code": ps_r.short_code,
            "device_id": "runner-pause",
            "roles": ["read", "execute"],
            "session_access": { "mode": "all" }
        }),
    )
    .await
    .unwrap();
    let runner_id = wovra_net::pair_finish(&ps_r).await.unwrap();

    let inv2 = call_m1_raw(
        &mut client,
        &mut seq,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
    .await
    .unwrap();
    let ps_m = wovra_net::pair_begin(inv2["qr_payload"].as_str().unwrap(), "Mobile Pause").await.unwrap();
    call_m1_raw(
        &mut client,
        &mut seq,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": ps_m.pairing_id,
            "short_code": ps_m.short_code,
            "device_id": "mobile-pause",
            "roles": ["read", "submit"],
            "session_access": { "mode": "all" }
        }),
    )
    .await
    .unwrap();
    let mobile_id = wovra_net::pair_finish(&ps_m).await.unwrap();

    let started = Arc::new(tokio::sync::Notify::new());
    let saw_stop = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let iso = probe_platform_isolation(wovra_net::IsolationLevel::Worktree, None);
    let caps = wovra_net::RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        models: vec!["codex".into()],
        supported_engines: vec!["codex".into()],
        can_execute: true,
        can_verify: false,
        isolation_level: wovra_net::IsolationLevel::Worktree,
        verified_platform: true,
        arbitrary_cli_allowed: true,
        free_slots: 1,
        on_ac_power: true,
        cost_tier: 1,
        ..Default::default()
    };
    let mut r_cfg = RunnerConfig::new(
        "runner-pause",
        runner_id,
        dir.path().join("r-db").join("runner.db"),
        dir.path().join("r-work"),
        caps,
        iso,
        Arc::new(PauseHoldExecutor {
            started: Arc::clone(&started),
            saw_stop: Arc::clone(&saw_stop),
            release: Arc::clone(&release),
        }),
        Arc::new(DisabledVerifier),
    );
    r_cfg.heartbeat_interval = std::time::Duration::from_millis(80);
    let agent = RunnerAgent::start(r_cfg).await.unwrap();

    // Wait for runner registration
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        let rl = call_m1_raw(&mut client, &mut seq, "m3.runner.list", serde_json::json!({})).await.unwrap();
        if rl["runners"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    call_m1_raw(
        &mut client,
        &mut seq,
        "m3.task.submit",
        serde_json::json!({
            "task_id": "m3-pause-1",
            "session": "main",
            "prompt": "pause test",
            "engine": "codex",
            "repo_baseline": head_sha,
            "verify_cmd": "true",
            "allowed_paths": ["hello.txt"],
            "min_isolation_level": "worktree"
        }),
    )
    .await
    .unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(4), started.notified())
        .await
        .expect("runner should start m3-pause-1");

    // Wait until task state reaches `claimed` or `running` so `Pause` transitions to `pause_requested`
    let mut task_rev = 0u64;
    let run_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < run_deadline {
        let tl = call_m1_raw(&mut client, &mut seq, "m3.task.list", serde_json::json!({})).await.unwrap();
        if let Some(t) = tl["tasks"].as_array().unwrap().iter().find(|x| x["task_id"] == "m3-pause-1")
            && matches!(t["state"].as_str(), Some("claimed" | "running"))
        {
            task_rev = t["rev"].as_u64().unwrap();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    assert!(task_rev > 0, "task must reach claimed/running before Pause");

    // Send real WSS `Pause` command -> transitions to `pause_requested`!
    let pause_frame = wovra_protocol::freeze_command(
        "cmd-pause-1",
        v1::command::Kind::Pause(v1::Pause { task: "m3-pause-1".into(), expected_rev: task_rev }),
    )
    .unwrap();
    let pause_reply = send_raw_wss_command(&mobile_id, pause_frame).await;
    assert!(matches!(pause_reply, Body::Accepted(_)), "expected Accepted for Pause, got {pause_reply:?}");
    tokio::time::timeout(std::time::Duration::from_secs(3), saw_stop.notified())
        .await
        .expect("runner must receive StopOrder while task is PauseRequested");

    // During `pause_requested` (before runner stop confirmation): BOTH preflight and non-forced
    // shutdown MUST block!
    let pre_pr = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(pre_pr["can_install"], false);
    assert_eq!(pre_pr["paused_new_tasks"], false);
    assert!(
        pre_pr["active_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["kind"] == "m3_task" && t["id"] == "m3-pause-1" && t["status"] == "pause_requested"),
        "preflight MUST report pause_requested task as active blocker, got: {:?}",
        pre_pr["active_tasks"]
    );

    let shut_err = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({
            "daemon_instance_id": instance_id,
            "force_with_active_tasks": false
        }),
    )
    .await
    .unwrap_err();
    assert!(shut_err.contains("ERR_ACTIVE_TASKS_RUNNING"), "got: {shut_err}");
    relay_change_is_refused(&mut client, &mut seq).await;

    // Release runner stop confirmation -> task transitions to `paused` -> preflight unblocks!
    release.notify_waiters();
    let paused_deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    let mut unblocked = false;
    while std::time::Instant::now() < paused_deadline {
        let pre = call_m1_raw(&mut client, &mut seq, "daemon.update.preflight", serde_json::json!({}))
            .await
            .unwrap();
        if pre["can_install"] == true && pre["active_tasks"].as_array().unwrap().is_empty() {
            unblocked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(unblocked, "preflight must unblock once runner confirms stop and task enters Paused");

    agent.stop().await;
    call_m1_raw(&mut client, &mut seq, "m2.home.stop", serde_json::json!({})).await.unwrap();
    let shut = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({
            "daemon_instance_id": instance_id,
            "force_with_active_tasks": false
        }),
    )
    .await
    .unwrap();
    assert_eq!(shut["ok"], true);
    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(3), server).await.unwrap().unwrap();
}

/// P0-2 regressions:
/// (a) While `draining_for_update` is active, local Home rejects mobile WSS `/v1/sync` `Submit`,
///     rejects admin HTTP `/v1/admin/tasks/submit`, and holds queued tasks without dispatching
///     new leases even when a runner is actively heartbeating; releasing immediately resumes dispatch.
/// (b) Disconnecting the client that paused OR letting the safety lease timeout expire
///     automatically releases `draining_for_update` so Home & M1 resume accepting work.
#[cfg(unix)]
#[tokio::test]
async fn draining_blocks_mobile_wss_admin_and_queued_dispatch_and_auto_releases_on_disconnect_and_timeout() {
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, RunnerAgent, RunnerConfig, TaskExecutionContext,
        TaskExecutionOutput, TaskExecutor, agent::DisabledVerifier, probe_platform_isolation,
    };

    struct CountExecutor {
        launches: Arc<AtomicUsize>,
    }

    impl TaskExecutor for CountExecutor {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<wovra_runner::Result<TaskExecutionOutput>> {
            let launches = Arc::clone(&self.launches);
            Box::pin(async move {
                launches.fetch_add(1, Ordering::SeqCst);
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: "0".repeat(40),
                        result_commit_or_patch: "1".repeat(40),
                        toolchain: "test".into(),
                        test_cmd: String::new(),
                        test_exit_code: 0,
                        log_object: "0".repeat(64),
                        bundle_or_patch_object: "0".repeat(64),
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@wovra.local"][..],
        &["config", "user.name", "Wovra Test"][..],
    ] {
        assert!(Command::new("git").args(args).current_dir(&repo_dir).status().unwrap().success());
    }
    std::fs::write(repo_dir.join("hello.txt"), "drain-test\n").unwrap();
    std::fs::create_dir_all(repo_dir.join(".wovra")).unwrap();
    std::fs::write(
        repo_dir.join(".wovra/verify.json"),
        serde_json::json!({ "verify_cmd": "true" }).to_string(),
    )
    .unwrap();
    std::fs::write(repo_dir.join(".wovra/m3-policy.json"), r#"{"allowed_paths":["hello.txt"]}"#).unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(&repo_dir).status().unwrap().success());
    assert!(
        Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo_dir).status().unwrap().success()
    );
    let head_sha = String::from_utf8(
        Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo_dir).output().unwrap().stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "w-drain", &sock_path);
    cfg.workspace_dir = Some(repo_dir);
    cfg.state_dir = Some(dir.path().join("state"));

    let state = DaemonState::open(cfg).unwrap();
    let instance_id = state.daemon_instance_id().to_owned();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(tx);
    let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), rx));

    let mut client_a = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq_a = 1u64;

    call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.home.start",
        serde_json::json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }),
    )
    .await
    .unwrap();

    // Pair mobile (read+submit), admin (manage+submit), and runner (read+execute)
    let inv_m = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
    .await
    .unwrap();
    let ps_m = wovra_net::pair_begin(inv_m["qr_payload"].as_str().unwrap(), "Mobile Drain").await.unwrap();
    call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": ps_m.pairing_id,
            "short_code": ps_m.short_code,
            "device_id": "mobile-drain",
            "roles": ["read", "submit"],
            "session_access": { "mode": "all" }
        }),
    )
    .await
    .unwrap();
    let mobile_id = wovra_net::pair_finish(&ps_m).await.unwrap();

    let inv_adm = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
    .await
    .unwrap();
    let ps_adm = wovra_net::pair_begin(inv_adm["qr_payload"].as_str().unwrap(), "Admin Drain").await.unwrap();
    call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": ps_adm.pairing_id,
            "short_code": ps_adm.short_code,
            "device_id": "admin-drain",
            "roles": ["read", "submit", "manage"],
            "session_access": { "mode": "all" }
        }),
    )
    .await
    .unwrap();
    let admin_id = wovra_net::pair_finish(&ps_adm).await.unwrap();

    let inv_r = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
    .await
    .unwrap();
    let ps_r = wovra_net::pair_begin(inv_r["qr_payload"].as_str().unwrap(), "Runner Drain").await.unwrap();
    call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": ps_r.pairing_id,
            "short_code": ps_r.short_code,
            "device_id": "runner-drain",
            "roles": ["read", "execute"],
            "session_access": { "mode": "all" }
        }),
    )
    .await
    .unwrap();
    let runner_id = wovra_net::pair_finish(&ps_r).await.unwrap();

    // 1. Submit a queued task BEFORE runner connects (stays `queued`, no active attempt).
    let sub_q = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m3.task.submit",
        serde_json::json!({
            "task_id": "m3-queued-hold",
            "session": "main",
            "prompt": "stay queued during drain",
            "engine": "codex",
            "repo_baseline": head_sha,
            "verify_cmd": "true",
            "allowed_paths": ["hello.txt"],
            "min_isolation_level": "worktree"
        }),
    )
    .await
    .unwrap();
    assert_eq!(sub_q["state"], "queued");

    // 2. Client A enables update draining (`pause_new_tasks: true`)!
    let pre_on = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(pre_on["can_install"], true);
    assert_eq!(pre_on["paused_new_tasks"], true);

    // 3. Connect runner while draining: even after multiple heartbeats + Home ticks, the queued
    //    task MUST NOT receive a new lease!
    let launches = Arc::new(AtomicUsize::new(0));
    let iso = probe_platform_isolation(wovra_net::IsolationLevel::Worktree, None);
    let caps = wovra_net::RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        models: vec!["codex".into()],
        supported_engines: vec!["codex".into()],
        can_execute: true,
        can_verify: false,
        isolation_level: wovra_net::IsolationLevel::Worktree,
        verified_platform: true,
        arbitrary_cli_allowed: true,
        free_slots: 2,
        on_ac_power: true,
        cost_tier: 1,
        ..Default::default()
    };
    let mut r_cfg = RunnerConfig::new(
        "runner-drain",
        runner_id,
        dir.path().join("rd-db").join("runner.db"),
        dir.path().join("rd-work"),
        caps,
        iso,
        Arc::new(CountExecutor { launches: Arc::clone(&launches) }),
        Arc::new(DisabledVerifier),
    );
    r_cfg.heartbeat_interval = std::time::Duration::from_millis(80);
    let agent = RunnerAgent::start(r_cfg).await.unwrap();

    // Wait for runner heartbeat to register on Home
    let hb_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < hb_deadline {
        let rl =
            call_m1_raw(&mut client_a, &mut seq_a, "m3.runner.list", serde_json::json!({})).await.unwrap();
        if rl["runners"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        launches.load(Ordering::SeqCst),
        0,
        "queued task MUST NOT be leased to online runner while draining_for_update=true"
    );

    // 4. Mobile WSS `/v1/sync` new `Submit` MUST be rejected with ERR_DAEMON_DRAINING_FOR_UPDATE!
    let mob_sub_frame = wovra_protocol::freeze_command(
        "mob-drain-cmd-1",
        v1::command::Kind::Submit(v1::Submit {
            task: "mob-drain-task-1".into(),
            session: "main".into(),
            text: "mobile submit during drain".into(),
            input: String::new(),
            base: head_sha.clone(),
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: true,
        }),
    )
    .unwrap();
    let mob_reply = send_raw_wss_command(&mobile_id, mob_sub_frame).await;
    assert!(
        matches!(mob_reply, Body::Error(ref e) if e.message.contains("ERR_DAEMON_DRAINING_FOR_UPDATE")),
        "mobile WSS Submit during drain must fail with ERR_DAEMON_DRAINING_FOR_UPDATE, got: {mob_reply:?}"
    );

    // 5. Admin HTTP `POST /v1/admin/tasks/submit` MUST also be rejected with ERR_DAEMON_DRAINING_FOR_UPDATE!
    let adm_err = wovra_net::admin_submit_m3_task(
        &admin_id,
        &wovra_net::M3TaskSubmitSpec {
            task_id: Some("adm-drain-task-1".into()),
            session: "main".into(),
            prompt: "admin submit during drain".into(),
            needs: vec![],
            pinned_runner: None,
            verifier_runner: None,
            engine: "codex".into(),
            required_model: None,
            residency: None,
            min_isolation_level: Some(wovra_net::IsolationLevel::Worktree),
            repo_baseline: Some(head_sha.clone()),
            allowed_paths: vec!["hello.txt".into()],
            verify_cmd: Some("true".into()),
            budget_units: 1,
            retry_safe: true,
            history_access: true,
        },
    )
    .await
    .unwrap_err();
    assert!(
        adm_err.to_string().contains("ERR_DAEMON_DRAINING_FOR_UPDATE"),
        "admin HTTP submit during drain must fail with ERR_DAEMON_DRAINING_FOR_UPDATE, got: {adm_err}"
    );

    // 6. Auto-release on client disconnect: Client A disconnects WITHOUT shutting down ->
    //    Client B observes `paused_new_tasks == false`, queued task immediately dispatches to
    //    the online runner, and mobile WSS Submit succeeds!
    let mut client_b = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq_b = 100u64;
    drop(client_a);

    let rel_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut released = false;
    while std::time::Instant::now() < rel_deadline {
        let pre = call_m1_raw(&mut client_b, &mut seq_b, "daemon.update.preflight", serde_json::json!({}))
            .await
            .unwrap();
        if pre["paused_new_tasks"] == false && launches.load(Ordering::SeqCst) >= 1 {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        released,
        "disconnecting the pausing client must auto-release draining and resume queued task dispatch"
    );

    let mob_sub_after = wovra_protocol::freeze_command(
        "mob-drain-cmd-2",
        v1::command::Kind::Submit(v1::Submit {
            task: "mob-drain-task-2".into(),
            session: "main".into(),
            text: "mobile submit after disconnect release".into(),
            input: String::new(),
            base: head_sha,
            needs: vec![],
            pinned_runner: String::new(),
            budget_units: 1,
            retry_safe: true,
        }),
    )
    .unwrap();
    let mob_reply_after = send_raw_wss_command(&mobile_id, mob_sub_after).await;
    assert!(
        matches!(mob_reply_after, Body::Accepted(_)),
        "mobile WSS Submit must succeed after auto-release, got: {mob_reply_after:?}"
    );

    // Stop runner & Home so daemon is idle before testing lease timeout auto-release
    agent.stop().await;
    call_m1_raw(&mut client_b, &mut seq_b, "m2.home.stop", serde_json::json!({})).await.unwrap();

    // 7. Auto-release on safety lease timeout (without disconnecting Client B!)
    state.set_drain_lease_ttl_for_test(std::time::Duration::from_millis(200));
    let pre_ttl = call_m1_raw(
        &mut client_b,
        &mut seq_b,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(pre_ttl["paused_new_tasks"], true);
    let blocked_now = call_m1_raw(
        &mut client_b,
        &mut seq_b,
        "m1.demo.setup_dual_worker",
        serde_json::json!({ "mode": "clean_merge" }),
    )
    .await
    .unwrap_err();
    assert!(blocked_now.contains("ERR_DAEMON_DRAINING_FOR_UPDATE"));

    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    let pre_expired =
        call_m1_raw(&mut client_b, &mut seq_b, "daemon.update.preflight", serde_json::json!({}))
            .await
            .unwrap();
    assert_eq!(
        pre_expired["paused_new_tasks"], false,
        "draining lease must auto-release after safety TTL expires"
    );
    let ok_after_ttl = call_m1_raw(
        &mut client_b,
        &mut seq_b,
        "m1.demo.setup_dual_worker",
        serde_json::json!({ "mode": "clean_merge" }),
    )
    .await;
    assert!(ok_after_ttl.is_ok(), "new M1 tasks must succeed after lease timeout: {ok_after_ttl:?}");

    // Clean shutdown (force because demo graph was created above)
    let shut = call_m1_raw(
        &mut client_b,
        &mut seq_b,
        "daemon.shutdown",
        serde_json::json!({
            "daemon_instance_id": instance_id,
            "force_with_active_tasks": true
        }),
    )
    .await
    .unwrap();
    assert_eq!(shut["ok"], true);
    drop(client_b);
    tokio::time::timeout(std::time::Duration::from_secs(3), server).await.unwrap().unwrap();
}

/// P0-2 regressions: RAII in-flight guards under the SAME pause lock block non-forced
/// `daemon.shutdown` (and report active blockers in `daemon.update.preflight`) during:
///   (a) M1 candidate compose (`integrate_graph(approve=false)` before `running_in` is written),
///   (b) M1 before merge-intent write (`integrate_graph(approve=true)` before `Merging` is written),
///   (c) M3 artifact download / CAS publish (`m3.task.merge`),
/// and every original operation completes cleanly once unblocked!
#[cfg(unix)]
#[tokio::test]
async fn in_flight_m1_compose_merge_intent_and_m3_cas_publish_block_non_forced_shutdown_and_complete() {
    use std::process::Command;
    use std::sync::{Arc, Condvar, Mutex};
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, RunnerAgent, RunnerConfig, TaskExecutionContext,
        TaskExecutionOutput, TaskExecutor, TaskVerificationContext, TaskVerificationOutput, TaskVerifier,
        agent::DisabledVerifier, create_git_bundle_from_worktree, probe_platform_isolation,
        upload_artifact_bytes, verify_git_bundle_in_workdir_async,
    };

    struct StageGate {
        target: &'static str,
        entered: Mutex<bool>,
        released: Mutex<bool>,
        cv: Condvar,
    }

    impl StageGate {
        fn new(target: &'static str) -> Arc<Self> {
            Arc::new(Self {
                target,
                entered: Mutex::new(false),
                released: Mutex::new(false),
                cv: Condvar::new(),
            })
        }

        fn hook(self: &Arc<Self>) -> Arc<dyn Fn(&str) + Send + Sync> {
            let g = Arc::clone(self);
            Arc::new(move |stage: &str| {
                if stage != g.target {
                    return;
                }
                {
                    let mut ent = g.entered.lock().unwrap();
                    *ent = true;
                    g.cv.notify_all();
                }
                let mut rel = g.released.lock().unwrap();
                while !*rel {
                    rel = g.cv.wait(rel).unwrap();
                }
            })
        }

        async fn wait_entered(&self) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if *self.entered.lock().unwrap() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            panic!("timed out waiting to enter stage {}", self.target);
        }

        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.cv.notify_all();
        }
    }

    struct RealBundleExec {
        repo: std::path::PathBuf,
    }
    impl TaskExecutor for RealBundleExec {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<wovra_runner::Result<TaskExecutionOutput>> {
            let repo = self.repo.clone();
            Box::pin(async move {
                let pl = ctx.payload.expect("frozen payload");
                let base = pl.baseline_commit.expect("baseline");
                let handoff = create_git_bundle_from_worktree(
                    &repo,
                    &base,
                    &ctx.attempt_id,
                    "feat: m3 inflight cas merge test",
                    |iso| {
                        std::fs::write(iso.join("hello.txt"), "inflight-base\nm3-verified-change\n")?;
                        Ok(())
                    },
                )?;
                let bundle_sha =
                    upload_artifact_bytes(&ctx.identity, &ctx.session, &handoff.bundle_bytes).await?;
                let log_sha = upload_artifact_bytes(&ctx.identity, &ctx.session, b"exec ok\n").await?;
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: base,
                        result_commit_or_patch: handoff.result_commit,
                        toolchain: "git+sandbox".into(),
                        test_cmd: pl.verify_cmd.unwrap_or_else(|| "true".into()),
                        test_exit_code: 0,
                        log_object: log_sha,
                        bundle_or_patch_object: bundle_sha,
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    struct RealBundleVer {
        repo: std::path::PathBuf,
    }
    impl TaskVerifier for RealBundleVer {
        fn verify(
            &self,
            ctx: TaskVerificationContext,
        ) -> BoxFuture<wovra_runner::Result<TaskVerificationOutput>> {
            let repo = self.repo.clone();
            Box::pin(async move {
                assert!(ctx.uses_job_objects);
                let bytes = wovra_net::fetch_verification_job_object(
                    &ctx.identity,
                    &ctx.assignment_id,
                    &ctx.manifest.bundle_or_patch_object,
                )
                .await?;
                let (_deadline, stop) = tokio::sync::watch::channel(None);
                let res = verify_git_bundle_in_workdir_async(
                    &repo,
                    &ctx.manifest.baseline_commit,
                    &bytes,
                    &ctx.manifest.test_cmd,
                    &ctx.expected_allowed_paths,
                    &ctx.work_dir,
                    &ctx.isolation,
                    ctx.cancel_rx,
                    stop,
                )
                .await?;
                let log_sha =
                    wovra_net::upload_verification_job_log(&ctx.identity, &ctx.assignment_id, &res.log_bytes)
                        .await?;
                Ok(TaskVerificationOutput {
                    passed: res.passed,
                    exit_code: res.exit_code,
                    log_object: Some(log_sha),
                    result_commit_or_patch: res.result_commit,
                    summary: "verified".into(),
                })
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@wovra.local"][..],
        &["config", "user.name", "Wovra Test"][..],
    ] {
        assert!(Command::new("git").args(args).current_dir(&repo_dir).status().unwrap().success());
    }
    std::fs::write(repo_dir.join("hello.txt"), "inflight-base\n").unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(&repo_dir).status().unwrap().success());
    assert!(
        Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo_dir).status().unwrap().success()
    );
    let head_sha = String::from_utf8(
        Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo_dir).output().unwrap().stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "w-inflight", &sock_path);
    cfg.workspace_dir = Some(repo_dir.clone());
    cfg.state_dir = Some(dir.path().join("state"));

    let state = DaemonState::open(cfg).unwrap();
    let instance_id = state.daemon_instance_id().to_owned();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(tx);
    let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), rx));

    let mut ctrl = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq = 1u64;

    // Prepare an M1 ReadyToIntegrate graph
    let plan = wovra_m1::TaskGraphPlan {
        id: "graph-inflight-1".into(),
        buddy_id: "buddy-lead".into(),
        title: "inflight integration test".into(),
        goal: "test inflight guards".into(),
        repo_path: repo_dir.display().to_string(),
        target_branch: None,
        budget_total: 100,
        max_concurrency: Some(1),
        max_depth: Some(1),
        combo_test_cmd: Some("python3 -c 'print(123)'".into()),
        nodes: vec![wovra_m1::TaskNodeSpec {
            id: "worker-1".into(),
            title: "edit".into(),
            goal: "edit hello".into(),
            non_goals: vec![],
            deps: vec![],
            allowed_paths: vec!["hello.txt".into()],
            allowed_read_paths: None,
            verify_cmd: None,
            budget_units: 10,
            engine: wovra_m1::EngineSpec::Scripted {
                edits: vec![wovra_m1::FileEdit {
                    path: "hello.txt".into(),
                    content: "inflight-base\nm1-edit\n".into(),
                }],
                delay_ms: 0,
            },
        }],
    };
    state.engine().unwrap().create_graph(plan).unwrap();
    let ran = state.engine().unwrap().run_graph("graph-inflight-1").unwrap();
    assert_eq!(ran.status, wovra_m1::GraphStatus::ReadyToIntegrate);

    // (a) M1 candidate compose window: paused AFTER `begin_verification` (integration cleared!)
    //     and BEFORE `repo.compose` / `running_in = Some(...)`!
    let compose_gate = StageGate::new("compose");
    state.engine().unwrap().set_integrate_stage_hook_for_test(Some(compose_gate.hook()));
    let sock_a = sock_path.clone();
    let verify_task = tokio::spawn(async move {
        let mut c = UnixStream::connect(&sock_a).await.unwrap();
        let mut s = 100u64;
        call_m1_raw(
            &mut c,
            &mut s,
            "m1.graph.integrate",
            serde_json::json!({ "graph_id": "graph-inflight-1", "approve_merge": false }),
        )
        .await
    });
    compose_gate.wait_entered().await;

    let pre_compose =
        call_m1_raw(&mut ctrl, &mut seq, "daemon.update.preflight", serde_json::json!({})).await.unwrap();
    assert_eq!(pre_compose["can_install"], false);
    assert!(
        pre_compose["active_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["kind"] == "m1_graph" && t["id"] == "graph-inflight-1" && t["status"] == "verifying"),
        "preflight must detect in-flight M1 compose, got: {:?}",
        pre_compose["active_tasks"]
    );
    let shut_compose = call_m1_raw(
        &mut ctrl,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": instance_id, "force_with_active_tasks": false }),
    )
    .await
    .unwrap_err();
    assert!(shut_compose.contains("ERR_ACTIVE_TASKS_RUNNING"), "got: {shut_compose}");

    compose_gate.release();
    state.engine().unwrap().set_integrate_stage_hook_for_test(None);
    let verified_res = verify_task.await.unwrap().expect("M1 verify must complete cleanly");
    let binding = serde_json::json!({
        "candidate_sha": verified_res["candidate_sha"],
        "expected_target_sha": verified_res["expected_target_sha"],
        "test_digest": verified_res["test_digest"],
    });

    // (b) M1 before merge-intent write: paused BEFORE `m1_merge_ledger` / `GraphStatus::Merging`!
    let merge_gate = StageGate::new("before_merge_intent");
    state.engine().unwrap().set_integrate_stage_hook_for_test(Some(merge_gate.hook()));
    let sock_b = sock_path.clone();
    let binding_clone = binding.clone();
    let approve_task = tokio::spawn(async move {
        let mut c = UnixStream::connect(&sock_b).await.unwrap();
        let mut s = 200u64;
        call_m1_raw(
            &mut c,
            &mut s,
            "m1.graph.integrate",
            serde_json::json!({
                "graph_id": "graph-inflight-1",
                "approve_merge": true,
                "approval_binding": binding_clone
            }),
        )
        .await
    });
    merge_gate.wait_entered().await;

    let pre_merge =
        call_m1_raw(&mut ctrl, &mut seq, "daemon.update.preflight", serde_json::json!({})).await.unwrap();
    assert_eq!(pre_merge["can_install"], false);
    assert!(
        pre_merge["active_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["kind"] == "m1_graph" && t["id"] == "graph-inflight-1" && t["status"] == "merging"),
        "preflight must detect in-flight M1 approve before merge intent, got: {:?}",
        pre_merge["active_tasks"]
    );
    let shut_merge = call_m1_raw(
        &mut ctrl,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": instance_id, "force_with_active_tasks": false }),
    )
    .await
    .unwrap_err();
    assert!(shut_merge.contains("ERR_ACTIVE_TASKS_RUNNING"), "got: {shut_merge}");

    merge_gate.release();
    state.engine().unwrap().set_integrate_stage_hook_for_test(None);
    let merged_res = approve_task.await.unwrap().expect("M1 approve/publish must complete cleanly");
    assert_eq!(merged_res["graph_status"], "merged");

    // (c) M3 artifact download + CAS publish (`m3.task.merge`)
    call_m1_raw(
        &mut ctrl,
        &mut seq,
        "m2.home.start",
        serde_json::json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }),
    )
    .await
    .unwrap();

    // Pair executor runner + independent verifier runner
    let pair_runner = |dev: &str| {
        let sock_p = sock_path.clone();
        let dev = dev.to_owned();
        async move {
            let mut c = UnixStream::connect(&sock_p).await.unwrap();
            let mut s = 500u64;
            let inv = call_m1_raw(
                &mut c,
                &mut s,
                "m2.pairing.create_invite",
                serde_json::json!({ "ttl_secs": 120 }),
            )
            .await
            .unwrap();
            let ps = wovra_net::pair_begin(inv["qr_payload"].as_str().unwrap(), &dev).await.unwrap();
            call_m1_raw(
                &mut c,
                &mut s,
                "m2.pairing.approve",
                serde_json::json!({
                    "pairing_id": ps.pairing_id,
                    "short_code": ps.short_code,
                    "device_id": dev,
                    "roles": ["read", "execute"],
                    "session_access": { "mode": "all" }
                }),
            )
            .await
            .unwrap();
            wovra_net::pair_finish(&ps).await.unwrap()
        }
    };
    let exec_id = pair_runner("runner-exec-inf").await;
    let ver_id = pair_runner("runner-ver-inf").await;

    let mut bindings = Vec::new();
    for device in [&exec_id.device_id, &ver_id.device_id] {
        let os = std::env::consts::OS;
        let response = call_m1_raw(
            &mut ctrl,
            &mut seq,
            "m3.runner.bind_host",
            serde_json::json!({
                "device_id": device,
                "fingerprint": wovra_store::host_fingerprint("w-inflight", "home-1", os, device),
                "choice": { "New": { "label": format!("fixture {device}"), "os_family": os } },
            }),
        )
        .await
        .unwrap();
        bindings.push(serde_json::from_value::<wovra_store::DeviceHost>(response).unwrap());
    }

    let iso = probe_platform_isolation(wovra_net::IsolationLevel::WorkspaceSandbox, None);
    let exec_caps = wovra_net::RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        models: vec!["codex".into()],
        supported_engines: vec!["codex".into()],
        can_execute: true,
        can_verify: false,
        isolation_level: iso.isolation_level,
        verified_platform: iso.verified_platform,
        arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
        free_slots: 1,
        on_ac_power: true,
        cost_tier: 1,
        ..Default::default()
    };
    let ver_caps = wovra_net::RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        can_execute: false,
        can_verify: true,
        isolation_level: iso.isolation_level,
        verified_platform: iso.verified_platform,
        arbitrary_cli_allowed: iso.arbitrary_cli_allowed,
        free_slots: 1,
        on_ac_power: true,
        cost_tier: 1,
        ..Default::default()
    };
    let mut r_exec_cfg = RunnerConfig::new(
        "runner-exec-inf",
        exec_id,
        dir.path().join("re-db").join("r.db"),
        dir.path().join("re-work"),
        exec_caps,
        iso.clone(),
        Arc::new(RealBundleExec { repo: repo_dir.clone() }),
        Arc::new(DisabledVerifier),
    )
    .with_host_binding(bindings[0].host_id.clone(), bindings[0].binding_gen);
    r_exec_cfg.heartbeat_interval = std::time::Duration::from_millis(80);
    let mut r_ver_cfg = RunnerConfig::new(
        "runner-ver-inf",
        ver_id,
        dir.path().join("rv-db").join("r.db"),
        dir.path().join("rv-work"),
        ver_caps,
        iso,
        Arc::new(RealBundleExec { repo: repo_dir.clone() }),
        Arc::new(RealBundleVer { repo: repo_dir.clone() }),
    )
    .with_host_binding(bindings[1].host_id.clone(), bindings[1].binding_gen);
    r_ver_cfg.heartbeat_interval = std::time::Duration::from_millis(80);
    let agent_exec = RunnerAgent::start(r_exec_cfg).await.unwrap();
    let agent_ver = RunnerAgent::start(r_ver_cfg).await.unwrap();

    // Wait for both runners
    let hb_deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while std::time::Instant::now() < hb_deadline {
        let rl = call_m1_raw(&mut ctrl, &mut seq, "m3.runner.list", serde_json::json!({})).await.unwrap();
        if rl["runners"].as_array().is_some_and(|a| a.len() >= 2) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    call_m1_raw(
        &mut ctrl,
        &mut seq,
        "m3.task.submit",
        serde_json::json!({
            "task_id": "m3-cas-inf",
            "session": "main",
            "prompt": "verify then merge",
            "engine": "codex",
            "repo_baseline": head_sha,
            "verify_cmd": "true",
            "allowed_paths": ["hello.txt"],
            "min_isolation_level": "worktree"
        }),
    )
    .await
    .unwrap();

    // Wait for task to reach `succeeded` + `verified`
    let mut cand_sha = String::new();
    let mut bundle_sha = String::new();
    let ver_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < ver_deadline {
        let tl = call_m1_raw(&mut ctrl, &mut seq, "m3.task.list", serde_json::json!({})).await.unwrap();
        if let Some(t) = tl["tasks"].as_array().unwrap().iter().find(|x| x["task_id"] == "m3-cas-inf")
            && t["state"] == "succeeded"
            && t["verification_status"] == "verified"
        {
            cand_sha = t["artifact_manifest"]["result_commit_or_patch"].as_str().unwrap().to_owned();
            bundle_sha = t["artifact_manifest"]["bundle_or_patch_object"].as_str().unwrap().to_owned();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(!cand_sha.is_empty(), "m3-cas-inf must reach succeeded/verified");

    // Pause RIGHT inside `m3.task.merge` (after download, before CAS publish)!
    let m3_gate = StageGate::new("m3_merge");
    state.set_m3_merge_stage_hook_for_test(Some(m3_gate.hook()));
    let sock_c = sock_path.clone();
    let cand_clone = cand_sha.clone();
    let bundle_clone = bundle_sha.clone();
    let expected_head = head_sha.clone();
    let m3_merge_task = tokio::spawn(async move {
        let mut c = UnixStream::connect(&sock_c).await.unwrap();
        let mut s = 300u64;
        call_m1_raw(
            &mut c,
            &mut s,
            "m3.task.merge",
            serde_json::json!({
                "task_id": "m3-cas-inf",
                "candidate_sha": cand_clone,
                "expected_target_sha": expected_head,
                "bundle_sha256": bundle_clone
            }),
        )
        .await
    });
    m3_gate.wait_entered().await;

    let pre_m3_merge =
        call_m1_raw(&mut ctrl, &mut seq, "daemon.update.preflight", serde_json::json!({})).await.unwrap();
    assert_eq!(pre_m3_merge["can_install"], false);
    assert!(
        pre_m3_merge["active_tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["kind"] == "m3_task" && t["id"] == "m3-cas-inf" && t["status"] == "merging"),
        "preflight must detect in-flight m3.task.merge, got: {:?}",
        pre_m3_merge["active_tasks"]
    );
    let shut_m3_merge = call_m1_raw(
        &mut ctrl,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": instance_id, "force_with_active_tasks": false }),
    )
    .await
    .unwrap_err();
    assert!(shut_m3_merge.contains("ERR_ACTIVE_TASKS_RUNNING"), "got: {shut_m3_merge}");
    relay_change_is_refused(&mut ctrl, &mut seq).await;

    m3_gate.release();
    state.set_m3_merge_stage_hook_for_test(None);
    let m3_merged = m3_merge_task.await.unwrap().expect("m3.task.merge must complete cleanly");
    assert_eq!(m3_merged["merged"], true);

    // Everything settled -> non-forced daemon.shutdown now succeeds cleanly!
    agent_exec.stop().await;
    agent_ver.stop().await;
    call_m1_raw(&mut ctrl, &mut seq, "m2.home.stop", serde_json::json!({})).await.unwrap();
    let shut_ok = call_m1_raw(
        &mut ctrl,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": instance_id, "force_with_active_tasks": false }),
    )
    .await
    .unwrap();
    assert_eq!(shut_ok["ok"], true);
    drop(ctrl);
    tokio::time::timeout(std::time::Duration::from_secs(3), server).await.unwrap().unwrap();
}

/// P1-1 regression: `draining_for_update` pause lease is strictly bound to `owner_conn_id`.
/// Client A acquires pause -> Client B runs `{}` read-only query, tries `false` & `true` (both
/// rejected with `ERR_DRAIN_HELD_BY_OTHER_CLIENT`), and disconnects -> Client A's pause lease
/// remains active throughout and queued tasks are never dispatched until Client A releases!
#[cfg(unix)]
#[tokio::test]
async fn drain_lease_is_bound_to_owner_conn_other_clients_cannot_clear_or_overwrite_and_queued_stays_held() {
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wovra_runner::{
        ArtifactManifest, BoxFuture, HandoffKind, RunnerAgent, RunnerConfig, TaskExecutionContext,
        TaskExecutionOutput, TaskExecutor, agent::DisabledVerifier, probe_platform_isolation,
    };

    struct CountExec {
        launches: Arc<AtomicUsize>,
    }
    impl TaskExecutor for CountExec {
        fn execute(&self, ctx: TaskExecutionContext) -> BoxFuture<wovra_runner::Result<TaskExecutionOutput>> {
            let launches = Arc::clone(&self.launches);
            Box::pin(async move {
                launches.fetch_add(1, Ordering::SeqCst);
                Ok(TaskExecutionOutput {
                    manifest: ArtifactManifest {
                        task_id: ctx.task_id,
                        attempt_id: ctx.attempt_id,
                        baseline_commit: "0".repeat(40),
                        result_commit_or_patch: "1".repeat(40),
                        toolchain: "test".into(),
                        test_cmd: String::new(),
                        test_exit_code: 0,
                        log_object: "0".repeat(64),
                        bundle_or_patch_object: "0".repeat(64),
                        omitted_items: vec![],
                        handoff_kind: HandoffKind::GitBundle,
                    },
                    cost_units: 1,
                })
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@wovra.local"][..],
        &["config", "user.name", "Wovra Test"][..],
    ] {
        assert!(Command::new("git").args(args).current_dir(&repo_dir).status().unwrap().success());
    }
    std::fs::write(repo_dir.join("hello.txt"), "owner-test\n").unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(&repo_dir).status().unwrap().success());
    assert!(
        Command::new("git").args(["commit", "-m", "init"]).current_dir(&repo_dir).status().unwrap().success()
    );
    let head_sha = String::from_utf8(
        Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo_dir).output().unwrap().stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "w-owner", &sock_path);
    cfg.workspace_dir = Some(repo_dir);
    cfg.state_dir = Some(dir.path().join("state"));

    let state = DaemonState::open(cfg).unwrap();
    let instance_id = state.daemon_instance_id().to_owned();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(tx);
    let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), rx));

    let mut client_a = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq_a = 1u64;

    call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.home.start",
        serde_json::json!({ "bind_host": "127.0.0.1", "pairing_port": 0, "sync_port": 0 }),
    )
    .await
    .unwrap();

    let inv_r = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
    .await
    .unwrap();
    let ps_r = wovra_net::pair_begin(inv_r["qr_payload"].as_str().unwrap(), "Runner Owner").await.unwrap();
    call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m2.pairing.approve",
        serde_json::json!({
            "pairing_id": ps_r.pairing_id,
            "short_code": ps_r.short_code,
            "device_id": "runner-owner",
            "roles": ["read", "execute"],
            "session_access": { "mode": "all" }
        }),
    )
    .await
    .unwrap();
    let runner_id = wovra_net::pair_finish(&ps_r).await.unwrap();

    // Queue a task before runner connects
    let sub = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "m3.task.submit",
        serde_json::json!({
            "task_id": "m3-owner-hold",
            "session": "main",
            "prompt": "hold while A owns lease",
            "engine": "codex",
            "repo_baseline": head_sha,
            "verify_cmd": "true",
            "allowed_paths": ["hello.txt"],
            "min_isolation_level": "worktree"
        }),
    )
    .await
    .unwrap();
    assert_eq!(sub["state"], "queued");

    // 1. Client A acquires the pause lease
    let pre_a = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(pre_a["can_install"], true);
    assert_eq!(pre_a["paused_new_tasks"], true);

    // Connect online runner while paused
    let launches = Arc::new(AtomicUsize::new(0));
    let iso = probe_platform_isolation(wovra_net::IsolationLevel::Worktree, None);
    let caps = wovra_net::RunnerCapabilities {
        os: iso.os.clone(),
        arch: iso.arch.clone(),
        models: vec!["codex".into()],
        supported_engines: vec!["codex".into()],
        can_execute: true,
        can_verify: false,
        isolation_level: wovra_net::IsolationLevel::Worktree,
        verified_platform: true,
        arbitrary_cli_allowed: true,
        free_slots: 1,
        on_ac_power: true,
        cost_tier: 1,
        ..Default::default()
    };
    let mut r_cfg = RunnerConfig::new(
        "runner-owner",
        runner_id,
        dir.path().join("ro-db").join("r.db"),
        dir.path().join("ro-work"),
        caps,
        iso,
        Arc::new(CountExec { launches: Arc::clone(&launches) }),
        Arc::new(DisabledVerifier),
    );
    r_cfg.heartbeat_interval = std::time::Duration::from_millis(80);
    let agent = RunnerAgent::start(r_cfg).await.unwrap();

    // Wait for runner registration
    let hb_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < hb_deadline {
        let rl =
            call_m1_raw(&mut client_a, &mut seq_a, "m3.runner.list", serde_json::json!({})).await.unwrap();
        if rl["runners"].as_array().is_some_and(|a| !a.is_empty()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }

    // 2. Client B connects:
    //    - `{}` read-only query succeeds without touching A's lease
    //    - `pause_new_tasks: false` rejected with ERR_DRAIN_HELD_BY_OTHER_CLIENT
    //    - `pause_new_tasks: true` rejected with ERR_DRAIN_HELD_BY_OTHER_CLIENT
    //    - Client B disconnects -> MUST NOT clear A's lease!
    let mut client_b = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq_b = 100u64;

    let b_ro = call_m1_raw(&mut client_b, &mut seq_b, "daemon.update.preflight", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(b_ro["paused_new_tasks"], true);

    let b_false = call_m1_raw(
        &mut client_b,
        &mut seq_b,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": false }),
    )
    .await
    .unwrap_err();
    assert!(b_false.contains("ERR_DRAIN_HELD_BY_OTHER_CLIENT"), "got: {b_false}");

    let b_true = call_m1_raw(
        &mut client_b,
        &mut seq_b,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap_err();
    assert!(b_true.contains("ERR_DRAIN_HELD_BY_OTHER_CLIENT"), "got: {b_true}");

    // Client B disconnects!
    drop(client_b);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    // 3. Assert A's lease is STILL active and queued task was NEVER dispatched!
    let a_check = call_m1_raw(&mut client_a, &mut seq_a, "daemon.update.preflight", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(a_check["paused_new_tasks"], true, "Client B disconnect must NEVER clear Client A's lease");
    assert_eq!(
        launches.load(Ordering::SeqCst),
        0,
        "queued task MUST NOT dispatch while Client A still holds the pause lease"
    );

    // 4. Client A itself can renew AND release -> queued task immediately dispatches!
    let a_renew = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": true }),
    )
    .await
    .unwrap();
    assert_eq!(a_renew["paused_new_tasks"], true);

    let a_rel = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "daemon.update.preflight",
        serde_json::json!({ "pause_new_tasks": false }),
    )
    .await
    .unwrap();
    assert_eq!(a_rel["paused_new_tasks"], false);

    let disp_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < disp_deadline && launches.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    assert!(launches.load(Ordering::SeqCst) >= 1, "queued task must dispatch after owner A releases lease");

    agent.stop().await;
    call_m1_raw(&mut client_a, &mut seq_a, "m2.home.stop", serde_json::json!({})).await.unwrap();
    let shut = call_m1_raw(
        &mut client_a,
        &mut seq_a,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": instance_id, "force_with_active_tasks": false }),
    )
    .await
    .unwrap();
    assert_eq!(shut["ok"], true);
    drop(client_a);
    tokio::time::timeout(std::time::Duration::from_secs(3), server).await.unwrap().unwrap();
}

/// P0-2 (ABBA deadlock regression): verifies the real IPC `daemon.update.preflight({ pause_new_tasks: true })`
/// path completes cleanly within <= 2s without deadlocking when another thread holds `M1Engine::db()`
/// and invokes `check_not_draining()` (which acquires leaf `drain_gate`) before releasing `db()`.
#[cfg(unix)]
#[tokio::test]
async fn daemon_update_preflight_never_deadlocks_with_concurrent_m1_db_holder_checking_draining() {
    use std::sync::{Arc, Barrier};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");
    let mut cfg = DaemonConfig::new(&db_path, "w-abba", &sock_path);
    cfg.state_dir = Some(dir.path().join("state"));

    let state = DaemonState::open(cfg).unwrap();
    let instance_id = state.daemon_instance_id().to_owned();
    let listener = LocalListener::bind(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.attach_shutdown_sender(tx);
    let server = tokio::spawn(serve_listener(listener, Arc::clone(&state), rx));

    let db_held = Arc::new(Barrier::new(2));
    let db_held_bg = Arc::clone(&db_held);
    let m1_bg = Arc::clone(state.engine().unwrap());

    let holder = std::thread::spawn(move || {
        m1_bg.with_db_lock_for_test(|eng| {
            // Signal the test thread that `m1.db` mutex is now held.
            db_held_bg.wait();
            // Wait until the real IPC `daemon.update.preflight({ pause_new_tasks: true })` flips
            // `draining = true` and enters `sync_draining_critical_section()` (blocking on `m1.db`).
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !eng.is_draining_for_update() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for preflight to set draining_for_update=true"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            // Give preflight a moment to reach `db()` wait inside `sync_draining_critical_section()`.
            std::thread::sleep(std::time::Duration::from_millis(50));
            // While STILL holding `m1.db`, call `check_not_draining()` (-> `drain_gate`).
            // Under the old ABBA lock-inversion bug, this permanently deadlocked!
            let err = eng
                .check_not_draining_for_test()
                .expect_err("check_not_draining must reject while preflight holds draining=true");
            assert!(err.message().contains("ERR_DAEMON_DRAINING_FOR_UPDATE"), "unexpected error: {err}");
        });
    });

    // Wait until the background thread holds `m1.db`, then send real IPC `daemon.update.preflight`.
    db_held.wait();
    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    let mut seq = 1u64;
    let pre = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        call_m1_raw(
            &mut client,
            &mut seq,
            "daemon.update.preflight",
            serde_json::json!({ "pause_new_tasks": true }),
        ),
    )
    .await
    .expect("ABBA deadlock: daemon.update.preflight did not finish within 2s")
    .unwrap();
    holder.join().unwrap();

    assert_eq!(pre["can_install"], true);
    assert_eq!(pre["paused_new_tasks"], true);

    let shut = call_m1_raw(
        &mut client,
        &mut seq,
        "daemon.shutdown",
        serde_json::json!({ "daemon_instance_id": instance_id, "force_with_active_tasks": false }),
    )
    .await
    .unwrap();
    assert_eq!(shut["ok"], true);
    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(3), server).await.unwrap().unwrap();
}
