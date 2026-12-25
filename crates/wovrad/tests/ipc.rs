use std::os::unix::fs::PermissionsExt;
use tokio::{io::AsyncWriteExt, net::UnixStream};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, decode, encode, envelope,
    v1::{self, envelope::Body},
};
use wovrad::{
    DaemonState, MAX_LOCAL_FRAME, bind_owner_only,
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

    let state = DaemonState::open(&db_path, "w1", &sock_path).unwrap();
    let listener = bind_owner_only(&sock_path).unwrap();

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
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn m1_background_task_continues_after_client_disconnect_and_detects_semantic_conflict() {
    use wovrad::local_v1::M1CallRequest;

    async fn m1(
        stream: &mut UnixStream,
        id: u64,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let resp = rpc(
            stream,
            id,
            ReqBody::M1Call(M1CallRequest {
                method: method.to_owned(),
                params_json: params.to_string(),
            }),
        )
        .await;
        match resp.body {
            Some(ResBody::M1Call(r)) => {
                Ok(serde_json::from_str::<serde_json::Value>(&r.result_json).unwrap())
            }
            Some(ResBody::Error(e)) => Err(e.message),
            other => panic!("unexpected M1 response: {other:?}"),
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("replica.db");
    let sock_path = dir.path().join("run").join("wovrad.sock");

    let state = DaemonState::open(&db_path, "w1", &sock_path).unwrap();
    let listener = bind_owner_only(&sock_path).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_listener(listener, state, rx));

    // Client #1 sets up a dual-worker semantic-conflict demo with 120ms worker delay,
    // kicks off async execution, and IMMEDIATELY disconnects (simulating closing Electron UI!).
    let mut c1 = UnixStream::connect(&sock_path).await.unwrap();
    let graph = m1(
        &mut c1,
        1,
        "m1.demo.setup_dual_worker",
        serde_json::json!({ "mode": "semantic_conflict", "delay_ms": 120 }),
    )
    .await
    .unwrap();
    let graph_id = graph["id"].as_str().unwrap().to_owned();

    let started = m1(&mut c1, 2, "m1.graph.start", serde_json::json!({ "graph_id": graph_id }))
        .await
        .unwrap();
    assert_eq!(started["started"], true);

    // Close window #1 while workers are still running inside wovrad!
    drop(c1);

    // Reconnect client #2 and poll until background workers finish inside wovrad.
    let mut c2 = UnixStream::connect(&sock_path).await.unwrap();
    let mut ready = false;
    for attempt in 0..30 {
        let g = m1(&mut c2, 10 + attempt, "m1.graph.get", serde_json::json!({ "graph_id": graph_id }))
            .await
            .unwrap();
        if g["status"] == "ready_to_integrate" {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ready, "background workers must finish even after client #1 closed");

    // Integrate -> must catch semantic conflict!
    let integ1 = m1(
        &mut c2,
        100,
        "m1.graph.integrate",
        serde_json::json!({ "graph_id": graph_id, "approve_merge": true }),
    )
    .await
    .unwrap();
    assert_eq!(integ1["outcome"]["status"], "semantic_conflict");

    // Discard conflicting worker -> remaining worker merges cleanly!
    m1(
        &mut c2,
        101,
        "m1.graph.discard_node",
        serde_json::json!({ "graph_id": graph_id, "node_id": "worker-lib" }),
    )
    .await
    .unwrap();
    let integ2 = m1(
        &mut c2,
        102,
        "m1.graph.integrate",
        serde_json::json!({ "graph_id": graph_id, "approve_merge": true }),
    )
    .await
    .unwrap();
    assert_eq!(integ2["outcome"]["status"], "merged");

    // Scoped terminal rejects /etc/passwd and accepts Chinese UTF-8 output
    let bad_term = m1(&mut c2, 103, "m1.terminal.exec", serde_json::json!({ "command": "cat /etc/passwd" }))
        .await;
    assert!(bad_term.is_err());
    let ok_term = m1(&mut c2, 104, "m1.terminal.exec", serde_json::json!({ "command": "printf '终端中文正常'" }))
        .await
        .unwrap();
    assert_eq!(ok_term["stdout"], "终端中文正常");

    drop(c2);
    let _ = tx.send(());
    server.await.unwrap().unwrap();
}
