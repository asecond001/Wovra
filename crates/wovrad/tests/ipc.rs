//! Replica requests over the local socket, across client reconnects.

use std::os::unix::fs::PermissionsExt;
use tokio::{io::AsyncWriteExt, net::UnixStream};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, decode, encode, envelope,
    v1::{self, envelope::Body},
};
use wovrad::{
    DaemonConfig, DaemonState, LocalListener, MAX_LOCAL_FRAME,
    local_v1::{
        CancelOutcome, DraftRequest, FollowUpRequest, LocalRequest, LocalResponse, NextKind,
        PageRequest, PingRequest, ReceiveRequest, SaveDraftRequest, ScrubRequest, SendRequest,
        SetViewportRequest, local_request::Body as ReqBody, local_response::Body as ResBody,
    },
    read_frame, serve_listener, write_frame,
};

async fn rpc(stream: &mut UnixStream, id: u64, body: ReqBody) -> LocalResponse {
    write_frame(stream, &LocalRequest { request_id: id, body: Some(body) }).await.unwrap();
    read_frame::<_, LocalResponse>(stream).await.unwrap().unwrap()
}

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
        ReqBody::Page(PageRequest {
            session: "main".into(),
            has_before: false,
            before_ord: 0,
            limit: 60,
        }),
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

    let draft = match rpc(&mut c2, 12, ReqBody::Draft(DraftRequest { session: "main".into() }))
        .await
        .body
    {
        Some(ResBody::Draft(d)) => d,
        other => panic!("unexpected draft: {other:?}"),
    };
    assert!(draft.has_draft);
    assert_eq!(draft.text, "draft after send");

    let bubbles = match rpc(
        &mut c2,
        13,
        ReqBody::Bubbles(wovrad::local_v1::BubblesRequest { session: "main".into() }),
    )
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

#[tokio::test]
async fn m2_desktop_background_attach_recovers_without_second_start_and_survives_24h_idle() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");

    let state = DaemonState::open(DaemonConfig::new(&db_path, "w1", &sock_path)).unwrap();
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
    let inv = call_m2(
        &mut desk,
        &mut seq,
        "m2.pairing.create_invite",
        serde_json::json!({ "ttl_secs": 120 }),
    )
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
    let mob_client = std::sync::Arc::new(
        wovra_client::WovraClient::open(mob_dir.path().join("mob.db")).unwrap(),
    );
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
    let mob_sync = wovra_net::SyncClient::connect(
        std::sync::Arc::clone(&mob_client),
        id,
        "main".into(),
    )
    .await
    .unwrap();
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
            && p.blocks
                .iter()
                .any(|b| b.text == "Arrived automatically via background attach retry")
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
    let mut st_recovered =
        call_m2(&mut desk, &mut seq, "m2.home.status", serde_json::json!({})).await;
    while st_recovered["desktop_sync_connected"] != true
        && std::time::Instant::now() < status_deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        st_recovered =
            call_m2(&mut desk, &mut seq, "m2.home.status", serde_json::json!({})).await;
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

#[tokio::test]
async fn m2_desktop_background_task_continues_automatically_after_incomplete_until_complete() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");

    let state = DaemonState::open(DaemonConfig::new(&db_path, "w1", &sock_path)).unwrap();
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
        rt.submit_as_operator(
            &format!("home-hist-{i}"),
            "main",
            &format!("Home history block #{i}"),
        )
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
