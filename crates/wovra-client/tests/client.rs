use std::sync::Arc;
use wovra_client::{
    BlockChangeKind, BubbleState, CancelOutcome, ClientError, ClientNext, FollowUpRequest,
    OrdRange, SendRequest, WovraClient,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, decode, encode, envelope,
    v1::{self, command::Kind, envelope::Body, event},
};

fn make_frame(body: Body) -> Vec<u8> {
    encode(&envelope("w1", "m1", body)).unwrap()
}

fn wire_block(ord: u64, rev: u64, text: &str) -> v1::Block {
    v1::Block {
        block_id: format!("b-{ord}"),
        ord,
        rev,
        text: text.to_owned(),
        sealed: true,
        deleted: false,
        author: 2,
    }
}

#[test]
fn open_distinguishes_corrupt_vs_newer_schema() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Corrupt non-SQLite garbage file
    let bad_path = dir.path().join("corrupt.db");
    std::fs::write(&bad_path, b"this is definitely not a sqlite database").unwrap();
    let err = WovraClient::open(&bad_path).err().unwrap();
    assert!(matches!(err, ClientError::Corrupt(_)), "expected Corrupt, got {err:?}");

    // 2. Valid SQLite file with a newer schema version (user_version = 99)
    let newer_path = dir.path().join("newer.db");
    {
        let client = WovraClient::open(&newer_path).unwrap();
        client.close();
        let db = wovra_store::ReplicaDb::open(&newer_path, wovra_store::Durability::Full).unwrap();
        db.connection().execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    let err = WovraClient::open(&newer_path).err().unwrap();
    assert_eq!(err, ClientError::NewerVersion { found: 99, supported: 1 });
}

#[test]
fn block_level_changes_track_insert_index_and_before_viewport() {
    let dir = tempfile::tempdir().unwrap();
    let client = WovraClient::open(dir.path().join("replica.db")).unwrap();

    // Ask outgoing() to initialize subscription for session:s1
    let reqs = client.outgoing_default(Some("s1"), &["directory".into()]).unwrap();
    assert!(!reqs.is_empty());
    let first = decode(&reqs[0], DEFAULT_MAX_FRAME).unwrap();
    let sub = match first.body {
        Some(Body::SnapshotRequest(s)) => {
            assert_eq!(s.feed, "session:s1", "active session must come first");
            s.subscription
        }
        other => panic!("expected SnapshotRequest for active session first, got {other:?}"),
    };

    // Apply tail snapshot covering [10..=12]
    let snap = make_frame(Body::Snapshot(v1::Snapshot {
        feed: "session:s1".into(),
        generation: 1,
        subscription: sub,
        watermark: 20,
        blocks: vec![
            wire_block(10, 1, "ten"),
            wire_block(11, 1, "eleven"),
            wire_block(12, 1, "twelve"),
        ],
        covers_from: 10,
        covers_to: 12,
        items: vec![],
    }));
    let next = client.receive(&snap).unwrap();
    match next {
        ClientNext::Changed { feed, full_reload, changes, any_before_viewport, .. } => {
            assert_eq!(feed, "session:s1");
            assert!(full_reload);
            assert!(!any_before_viewport);
            assert_eq!(changes.len(), 3);
            assert_eq!(changes[0].block_id, "b-10");
            assert_eq!(changes[0].insert_index, 0);
            assert_eq!(changes[2].insert_index, 2);
        }
        other => panic!("expected Changed, got {other:?}"),
    }

    // UI now displays [10..=12], so top visible anchor is ord=10.
    client.set_viewport("s1", Some(10));

    // Page up arrives with historical blocks [8..=9] -> MUST be marked before_viewport!
    let hist = make_frame(Body::HistoryPage(v1::HistoryPage {
        feed: "session:s1".into(),
        generation: 1,
        subscription: sub,
        blocks: vec![wire_block(8, 1, "eight"), wire_block(9, 1, "nine")],
        covers_from: 8,
        covers_to: 9,
    }));
    let next = client.receive(&hist).unwrap();
    match next {
        ClientNext::Changed { full_reload, changes, any_before_viewport, .. } => {
            assert!(!full_reload);
            assert!(any_before_viewport, "history prepends must flag before_viewport for anchor pinning");
            assert_eq!(changes.len(), 2);
            assert_eq!(changes[0].block_id, "b-8");
            assert_eq!(changes[0].kind, BlockChangeKind::Inserted);
            assert_eq!(changes[0].insert_index, 0);
            assert!(changes[0].before_viewport);
            assert_eq!(changes[1].block_id, "b-9");
            assert_eq!(changes[1].insert_index, 1);
            assert!(changes[1].before_viewport);
        }
        other => panic!("expected Changed, got {other:?}"),
    }

    // Live append arrives at tail ord=13 -> NOT before_viewport, exact insert_index = 5
    let live_insert = make_frame(Body::Event(v1::Event {
        feed: "session:s1".into(),
        generation: 1,
        seq: 21,
        cause: "c1".into(),
        kind: Some(event::Kind::BlockAppended(v1::BlockAppended {
            block_id: "b-13".into(),
            ord: 13,
            rev: 1,
            base_offset: 0,
            text: "hello ".into(),
            author: 2,
        })),
    }));
    let next = client.receive(&live_insert).unwrap();
    match next {
        ClientNext::Changed { changes, any_before_viewport, .. } => {
            assert!(!any_before_viewport);
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].block_id, "b-13");
            assert_eq!(changes[0].kind, BlockChangeKind::Inserted);
            assert_eq!(changes[0].insert_index, 5);
            assert!(!changes[0].before_viewport);
        }
        other => panic!("expected Changed, got {other:?}"),
    }

    // Streaming delta updates ord=13 -> Updated (not Inserted)
    let live_update = make_frame(Body::Event(v1::Event {
        feed: "session:s1".into(),
        generation: 1,
        seq: 22,
        cause: "c1".into(),
        kind: Some(event::Kind::BlockAppended(v1::BlockAppended {
            block_id: "b-13".into(),
            ord: 13,
            rev: 2,
            base_offset: 6,
            text: "world".into(),
            author: 2,
        })),
    }));
    let next = client.receive(&live_update).unwrap();
    match next {
        ClientNext::Changed { changes, any_before_viewport, .. } => {
            assert!(!any_before_viewport);
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].block_id, "b-13");
            assert_eq!(changes[0].kind, BlockChangeKind::Updated);
            assert_eq!(changes[0].rev, 2);
            assert_eq!(changes[0].insert_index, 5);
        }
        other => panic!("expected Changed, got {other:?}"),
    }

    // Page query explicitly shows missing gap [1..=7]
    let page = client.page("s1", None, 20).unwrap();
    assert_eq!(page.blocks.len(), 6);
    assert_eq!(page.gaps, vec![OrdRange { start: 1, end: 7 }]);
    assert!(page.has_more);
}

#[test]
fn draft_outbox_follow_up_cancel_and_online_only_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let client = WovraClient::open(dir.path().join("replica.db")).unwrap();

    // Save draft -> persisted immediately
    client.save_draft("s1", Some("draft text")).unwrap();
    assert_eq!(client.draft("s1").unwrap().as_deref(), Some("draft text"));

    // Send clears draft and creates a Saved bubble
    let b1 = client
        .send(SendRequest {
            command_id: "cmd-1".into(),
            session: "s1".into(),
            task: "task-1".into(),
            text: "run tests".into(),
            budget_units: 5,
            pinned_runner: String::new(),
            retry_safe: true,
        })
        .unwrap();
    assert_eq!(b1.state, BubbleState::Saved);
    assert_eq!(client.draft("s1").unwrap(), None);

    // Follow-up chains onto cmd-1
    let b2 = client
        .follow_up(FollowUpRequest {
            command_id: "cmd-2".into(),
            session: "s1".into(),
            task: "task-1".into(),
            expected_rev: None,
            text: "only touch interface layer".into(),
        })
        .unwrap();
    assert_eq!(b2.depends_on.as_deref(), Some("cmd-1"));
    assert_eq!(client.bubbles("s1").unwrap().len(), 2);

    // Cancel before sending withdraws both unsent intents locally
    let outcome = client.cancel("cmd-1", "cancel-1").unwrap();
    assert_eq!(outcome, CancelOutcome::Withdrawn);
    assert!(client.bubbles("s1").unwrap().is_empty());

    // Send another, mark Sent via outgoing(), then cancel -> Queued
    client
        .send(SendRequest {
            command_id: "cmd-3".into(),
            session: "s1".into(),
            task: "task-3".into(),
            text: "deploy staging".into(),
            budget_units: 3,
            pinned_runner: String::new(),
            retry_safe: false,
        })
        .unwrap();
    let out = client.outgoing_default(Some("s1"), &[]).unwrap();
    assert!(out.iter().any(|f| matches!(
        decode(f, DEFAULT_MAX_FRAME).unwrap().body,
        Some(Body::Command(c)) if c.command_id == "cmd-3"
    )));
    assert_eq!(client.cancel("cmd-3", "cancel-3").unwrap(), CancelOutcome::Queued);

    // Approvals cannot be queued offline
    let decide = Kind::Decide(v1::Decide {
        approval: "a1".into(),
        action_id: "act1".into(),
        params_digest: vec![1; 32],
        policy_generation: 1,
        verdict: 1,
    });
    assert_eq!(
        client.enqueue_command("d1", "s1", decide).unwrap_err(),
        ClientError::OnlineOnly
    );

    // connected() produces a valid Hello frame
    let hello = client.connected().unwrap();
    assert!(matches!(decode(&hello, DEFAULT_MAX_FRAME).unwrap().body, Some(Body::Hello(_))));

    // scrub() succeeds cleanly
    assert!(client.scrub().unwrap());
}

#[test]
fn concurrent_readers_and_dedicated_writer_thread() {
    let dir = tempfile::tempdir().unwrap();
    let client = Arc::new(WovraClient::open(dir.path().join("replica.db")).unwrap());
    assert_ne!(std::thread::current().id(), client.writer_thread_id());

    let mut handles = Vec::new();
    for t in 0..4 {
        let c = Arc::clone(&client);
        handles.push(std::thread::spawn(move || {
            for i in 0..10 {
                let id = format!("c-{t}-{i}");
                c.send(SendRequest {
                    command_id: id.clone(),
                    session: "s1".into(),
                    task: format!("task-{t}-{i}"),
                    text: format!("msg {t}-{i}"),
                    budget_units: 1,
                    pinned_runner: String::new(),
                    retry_safe: true,
                })
                .unwrap();
                let bubbles = c.bubbles("s1").unwrap();
                assert!(bubbles.iter().any(|b| b.command_id == id));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(client.bubbles("s1").unwrap().len(), 40);
}

#[test]
fn stash_drain_deletion_lock_and_outdated_home() {
    let dir = tempfile::tempdir().unwrap();
    let client = WovraClient::open(dir.path().join("replica.db")).unwrap();

    // Establish Home epoch = (2 << 32) | 1
    let welcome = make_frame(Body::Welcome(v1::Welcome {
        version: 1,
        features: vec![],
        max_frame_bytes: DEFAULT_MAX_FRAME as u32,
        home: Some(v1::HomeIdentity { home_id: "h-new".into(), epoch: (2 << 32) | 1 }),
        mode: v1::HomeMode::Active as i32,
    }));
    assert_eq!(client.receive(&welcome).unwrap(), ClientNext::Idle);

    // An older Home epoch is rejected with OutdatedHome
    let old_welcome = make_frame(Body::Welcome(v1::Welcome {
        version: 1,
        features: vec![],
        max_frame_bytes: DEFAULT_MAX_FRAME as u32,
        home: Some(v1::HomeIdentity { home_id: "h-old".into(), epoch: (1 << 32) | 9 }),
        mode: v1::HomeMode::Active as i32,
    }));
    assert_eq!(client.receive(&old_welcome).unwrap(), ClientNext::OutdatedHome);

    // Subscribe + snapshot [5..=6] at watermark 10
    let reqs = client.outgoing_default(Some("s1"), &[]).unwrap();
    let sub = match decode(&reqs[0], DEFAULT_MAX_FRAME).unwrap().body {
        Some(Body::SnapshotRequest(s)) => s.subscription,
        other => panic!("unexpected {other:?}"),
    };
    let snap = make_frame(Body::Snapshot(v1::Snapshot {
        feed: "session:s1".into(),
        generation: 1,
        subscription: sub,
        watermark: 10,
        blocks: vec![wire_block(5, 1, "five"), wire_block(6, 1, "six")],
        covers_from: 5,
        covers_to: 6,
        items: vec![],
    }));
    client.receive(&snap).unwrap();
    client.set_viewport("s1", Some(6));

    // Out-of-order seq 12 arrives first -> Behind (stashed)
    let ev12 = make_frame(Body::Event(v1::Event {
        feed: "session:s1".into(),
        generation: 1,
        seq: 12,
        cause: String::new(),
        kind: Some(event::Kind::BlockAppended(v1::BlockAppended {
            block_id: "b-7".into(),
            ord: 7,
            rev: 1,
            base_offset: 0,
            text: "seven".into(),
            author: 2,
        })),
    }));
    assert_eq!(
        client.receive(&ev12).unwrap(),
        ClientNext::Behind { feed: "session:s1".into() }
    );

    // Seq 11 deletes ord=5 (before viewport anchor 6!) and drains stashed seq 12 (ord=7)
    let ev11 = make_frame(Body::Event(v1::Event {
        feed: "session:s1".into(),
        generation: 1,
        seq: 11,
        cause: String::new(),
        kind: Some(event::Kind::BlockDeleted(v1::BlockDeleted {
            block_id: "b-5".into(),
            ord: 5,
            rev: 2,
        })),
    }));
    match client.receive(&ev11).unwrap() {
        ClientNext::Changed { changes, any_before_viewport, .. } => {
            assert!(any_before_viewport);
            assert_eq!(changes.len(), 2);
            assert_eq!(changes[0].block_id, "b-5");
            assert_eq!(changes[0].kind, BlockChangeKind::Deleted);
            assert!(changes[0].before_viewport);
            assert_eq!(changes[1].block_id, "b-7");
            assert_eq!(changes[1].kind, BlockChangeKind::Inserted);
            assert!(!changes[1].before_viewport);
        }
        other => panic!("expected Changed, got {other:?}"),
    }

    // Revoking feed locks it and wipes data
    let revoked = make_frame(Body::Error(v1::Error {
        code: v1::ErrorCode::Revoked as i32,
        ref_id: "session:s1".into(),
        message: "access removed".into(),
        ..Default::default()
    }));
    assert_eq!(
        client.receive(&revoked).unwrap(),
        ClientNext::Locked { feed: "session:s1".into() }
    );
    let page = client.page("s1", None, 20).unwrap();
    assert!(page.locked);
    assert!(page.blocks.is_empty());
}
