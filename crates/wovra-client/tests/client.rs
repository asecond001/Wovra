use std::sync::Arc;
use wovra_client::{
    BlockChangeKind, BubbleState, CancelOutcome, ClientError, ClientNext, DraftState, FollowUpRequest,
    OpenConfig, OrdRange, Owner, SendRequest, WovraClient,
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
    assert_eq!(err, ClientError::NewerVersion { found: 99, supported: 3 });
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
            expected_draft_version: None,
            supersede_command_id: None,
        })
        .unwrap()
        .bubble;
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
            expected_draft_version: None,
            supersede_command_id: None,
        })
        .unwrap()
        .bubble;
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
            expected_draft_version: None,
            supersede_command_id: None,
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
                    expected_draft_version: None,
                    supersede_command_id: None,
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

fn submit(command_id: &str, text: &str, expected_draft_version: Option<u64>) -> SendRequest {
    SendRequest {
        command_id: command_id.into(),
        session: "s1".into(),
        task: format!("task-{command_id}"),
        text: text.into(),
        budget_units: 1,
        pinned_runner: String::new(),
        retry_safe: true,
        expected_draft_version,
        supersede_command_id: None,
    }
}

/// Two windows of one client share a session.
#[test]
fn a_draft_saved_by_another_window_is_never_overwritten_or_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let client = WovraClient::open(&path).unwrap();
    let stored = || {
        let d = client.draft_state("s1").unwrap();
        (d.version, d.text)
    };
    let text = |t: &str| Some(t.to_owned());
    assert_eq!(stored(), (0, None));
    // Clearing what was never there changes nothing.
    let empty = client.save_draft_if("s1", None, Some(0), None).unwrap();
    assert!(empty.applied && empty.draft == DraftState::default());

    let a = client.save_draft_if("s1", Some("A"), Some(0), None).unwrap();
    assert_eq!((a.applied, a.draft.version, a.draft.text), (true, 1, text("A")));

    // Window 2 saves B before window 1 sends A: the command is queued, B stays.
    client.save_draft_if("s1", Some("B"), Some(1), None).unwrap();
    let sent = client.send(submit("c1", "A", Some(1))).unwrap();
    assert_eq!((sent.bubble.text.as_str(), sent.bubble.state), ("A", BubbleState::Saved));
    assert_eq!((sent.draft.version, sent.draft.text), (2, text("B")));

    // Window 1 still thinks it is at version 1 and can neither overwrite nor clear B.
    for stale in [Some("A2"), None] {
        let refused = client.save_draft_if("s1", stale, Some(1), None).unwrap();
        assert_eq!((refused.applied, refused.draft.version, refused.draft.text), (false, 2, text("B")));
    }

    // The version the text came from is still current: queued and cleared in one step.
    let sent = client.send(submit("c2", "B", Some(2))).unwrap();
    assert_eq!((sent.draft.version, sent.draft.text), (3, None));
    // An autosave that left before the send arrives after it: the sent text does not return.
    assert!(!client.save_draft_if("s1", Some("B"), Some(2), None).unwrap().applied);
    // Window 2 types C after the send; repeating the send, whose reply got lost, keeps C.
    client.save_draft_if("s1", Some("C"), Some(3), None).unwrap();
    assert_eq!(client.send(submit("c2", "B", Some(2))).unwrap().draft.text, text("C"));
    let follow_up = client
        .follow_up(FollowUpRequest {
            command_id: "c3".into(),
            session: "s1".into(),
            task: "task-c2".into(),
            expected_rev: None,
            text: "older".into(),
            expected_draft_version: Some(3),
            supersede_command_id: None,
        })
        .unwrap();
    assert_eq!((follow_up.draft.version, follow_up.draft.text), (4, text("C")));
    assert_eq!(client.bubbles("s1").unwrap().len(), 3);

    // Callers that know no versions keep their old behaviour, and counting survives a restart.
    client.send(submit("c4", "x", None)).unwrap();
    assert_eq!(stored(), (5, None));
    client.close();
    let client = WovraClient::open(&path).unwrap();
    assert_eq!(client.draft_state("s1").unwrap(), DraftState { version: 5, text: None });
}

#[test]
fn of_two_windows_saving_at_once_exactly_one_wins() {
    let dir = tempfile::tempdir().unwrap();
    let client = WovraClient::open(dir.path().join("replica.db")).unwrap();
    for round in 0..20 {
        let version = client.draft_state("s1").unwrap().version;
        let texts = [format!("left {round}"), format!("right {round}")];
        let saved: Vec<_> = std::thread::scope(|s| {
            let windows: Vec<_> =
                texts.iter().map(|t| s.spawn(|| client.save_draft_if("s1", Some(t), Some(version), None).unwrap())).collect();
            windows.into_iter().map(|w| w.join().unwrap()).collect()
        });
        let winner = saved.iter().position(|r| r.applied).unwrap();
        assert!(!saved[1 - winner].applied);
        // The loser is shown exactly what won.
        assert!(saved.iter().all(|r| r.draft.version == version + 1 && r.draft.text.as_ref() == Some(&texts[winner])));
    }
}

fn owned(path: &std::path::Path, account: &str, workspace: &str, claim: bool) -> Result<WovraClient, ClientError> {
    let owner = Some(Owner { account_id: account.into(), workspace_id: workspace.into() });
    WovraClient::open_with(path, OpenConfig { owner, claim, ..OpenConfig::default() })
}

#[test]
fn a_replica_belongs_to_its_first_account_and_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let a = owned(&path, "a", "w1", false).unwrap();
    a.send(submit("c1", "private command", None)).unwrap();
    a.save_draft("s1", Some("private draft")).unwrap();
    a.close();

    let mismatch = |r: Result<WovraClient, ClientError>| {
        let e = r.err().expect("must be refused");
        assert!(matches!(e, ClientError::OwnershipMismatch(_)), "{e:?}");
        assert!(e.to_string().starts_with("ERR_REPLICA_OWNERSHIP_MISMATCH"), "{e}");
    };
    // Not even a claim takes over what is recorded as somebody else's.
    for claim in [false, true] {
        mismatch(owned(&path, "b", "w1", claim));
        mismatch(owned(&path, "a", "w2", claim));
    }
    mismatch(WovraClient::open(&path));

    let a = owned(&path, "a", "w1", false).unwrap();
    assert_eq!(a.draft("s1").unwrap().as_deref(), Some("private draft"));
    assert_eq!(a.bubbles("s1").unwrap()[0].text, "private command");
}

/// Turns a replica back into what version 1 of the schema wrote.
fn downgrade(path: &std::path::Path) {
    let db = wovra_store::ReplicaDb::open(path, wovra_store::Durability::Full).unwrap();
    db.connection().execute_batch("DROP TABLE owner; DROP TABLE draft_version; DROP TABLE superseded_commands; PRAGMA user_version = 1;").unwrap();
}

#[test]
fn an_old_replica_with_user_data_has_to_be_claimed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let old = WovraClient::open(&path).unwrap();
    old.save_draft("s1", Some("whose?")).unwrap();
    old.close();
    downgrade(&path);

    let e = owned(&path, "a", "w1", false).err().unwrap();
    assert!(matches!(e, ClientError::Unclaimed(_)), "{e:?}");
    assert!(e.to_string().starts_with("ERR_REPLICA_UNCLAIMED"));
    // The refusal changed nothing: the earlier version could still open it.
    let raw = wovra_store::ReplicaDb::open(&path, wovra_store::Durability::Full).unwrap();
    assert_eq!(raw.owner().unwrap(), None);
    drop(raw);

    let a = owned(&path, "a", "w1", true).unwrap();
    assert_eq!(a.draft_state("s1").unwrap(), DraftState { version: 1, text: Some("whose?".into()) });
    a.close();
    assert!(matches!(owned(&path, "b", "w1", true).err(), Some(ClientError::OwnershipMismatch(_))));

    // One that never held anything of a user, such as the bundled sample, needs no question.
    let sample = dir.path().join("sample.db");
    WovraClient::open(&sample).unwrap().close();
    downgrade(&sample);
    owned(&sample, "a", "w1", false).unwrap().close();
    assert!(matches!(owned(&sample, "b", "w1", false).err(), Some(ClientError::OwnershipMismatch(_))));
}

/// Every way a client reads or writes its replica.
fn assert_shut_out(client: &WovraClient) {
    let follow_up = FollowUpRequest {
        command_id: "late-2".into(),
        session: "s1".into(),
        task: "t".into(),
        expected_rev: None,
        text: "late".into(),
        expected_draft_version: None,
        supersede_command_id: None,
    };
    let cancel = || v1::command::Kind::Cancel(v1::Cancel { task: "t".into(), ..Default::default() });
    let frame = make_frame(Body::Error(v1::Error { code: v1::ErrorCode::Revoked as i32, ref_id: "session:s1".into(), ..Default::default() }));
    let results = [
        ("draft", client.draft("s1").err()),
        ("draft_state", client.draft_state("s1").err()),
        ("page", client.page("s1", None, 10).err()),
        ("bubbles", client.bubbles("s1").err()),
        ("stats", client.stats("s1").err()),
        ("connected", client.connected().err()),
        ("save_draft", client.save_draft("s1", Some("late")).err()),
        ("clear_draft", client.save_draft("s1", None).err()),
        ("save_draft_if", client.save_draft_if("s1", Some("late"), Some(1), Some("theirs")).err()),
        ("send", client.send(submit("late-1", "late", None)).err()),
        ("follow_up", client.follow_up(follow_up).err()),
        ("cancel", client.cancel("theirs", "late-3").err()),
        ("enqueue", client.enqueue_command("late-4", "s1", cancel()).err()),
        ("receive", client.receive(&frame).err()),
        ("outgoing", client.outgoing_default(Some("s1"), &[]).err()),
        ("scrub", client.scrub().err()),
    ];
    for (what, error) in results {
        let error = error.unwrap_or_else(|| panic!("{what} still works"));
        assert!(matches!(error, ClientError::OwnershipMismatch(_)), "{what}: {error:?}");
        assert!(error.to_string().starts_with("ERR_REPLICA_OWNERSHIP_MISMATCH"), "{what}: {error}");
    }
}

/// A client that opened the replica while it belonged to nobody stays open, and somebody else
/// takes it over: without being asked if it held nothing, or by an explicit claim.
#[test]
fn a_client_from_before_the_claim_reads_and_writes_nothing_more() {
    for explicit in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replica.db");
        let old = [WovraClient::open(&path).unwrap(), WovraClient::open(&path).unwrap()];
        if explicit {
            old[0].save_draft("s1", Some("from before")).unwrap();
            assert!(matches!(owned(&path, "b", "w1", false).err(), Some(ClientError::Unclaimed(_))));
        }
        // Refusing somebody else changed nothing for the clients there are.
        assert_eq!(old[1].draft("s1").unwrap().as_deref(), explicit.then_some("from before"));

        let b = owned(&path, "b", "w1", explicit).unwrap();
        old.iter().for_each(assert_shut_out);
        b.save_draft("s1", Some("draft of b")).unwrap();
        b.send(SendRequest { session: "s2".into(), ..submit("theirs", "command of b", None) }).unwrap();
        old.iter().for_each(assert_shut_out);

        assert_eq!(b.draft("s1").unwrap().as_deref(), Some("draft of b"));
        assert_eq!(b.draft_state("s1").unwrap().version, 1 + u64::from(explicit));
        let queued = b.bubbles("s2").unwrap();
        assert_eq!((queued.len(), queued[0].state), (1, BubbleState::Saved));
        assert!(b.bubbles("s1").unwrap().is_empty());
        old.into_iter().for_each(WovraClient::close);
        b.close();
        let b = owned(&path, "b", "w1", false).unwrap();
        assert_eq!(b.draft("s1").unwrap().as_deref(), Some("draft of b"));
    }
}

fn replacing(old: &str, request: SendRequest) -> SendRequest {
    SendRequest { supersede_command_id: Some(old.into()), ..request }
}

/// Window 1 stored its send, but the request has not arrived when window 2 takes over.
#[test]
fn a_send_taken_over_by_another_window_is_never_queued_late() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica.db");
    let client = WovraClient::open(&path).unwrap();
    client.save_draft("s1", Some("A")).unwrap();

    // A save that does not happen gives nothing up.
    let refused = client.save_draft_if("s1", Some("A+"), Some(9), Some("a")).unwrap();
    assert_eq!((refused.applied, refused.already_queued), (false, false));
    let saved = client.save_draft_if("s1", Some("A+"), Some(1), Some("a")).unwrap();
    assert_eq!((saved.applied, saved.already_queued, saved.draft.version), (true, false, 2));
    let late = client.send(submit("a", "A", Some(1))).unwrap_err();
    assert_eq!(late, ClientError::Superseded);
    assert!(late.to_string().starts_with("ERR_COMMAND_SUPERSEDED"), "{late}");
    assert_eq!(client.draft("s1").unwrap().as_deref(), Some("A+"));
    let sent = client.send(submit("b", "A+", Some(2))).unwrap();
    assert_eq!((sent.bubble.command_id.as_str(), sent.already_queued), ("b", false));

    // The replacement can also give the earlier one up itself, and may be repeated.
    for _ in 0..2 {
        let sent = client.send(replacing("c", submit("d", "D", None))).unwrap();
        assert_eq!((sent.bubble.command_id.as_str(), sent.already_queued), ("d", false));
    }
    // It stays given up across restarts, for every kind of command.
    client.close();
    let client = WovraClient::open(&path).unwrap();
    let follow_up = FollowUpRequest {
        command_id: "c".into(),
        session: "s1".into(),
        task: "task-b".into(),
        expected_rev: None,
        text: "late".into(),
        expected_draft_version: None,
        supersede_command_id: None,
    };
    assert_eq!(client.follow_up(follow_up.clone()).unwrap_err(), ClientError::Superseded);
    assert_eq!(client.send(submit("c", "late", None)).unwrap_err(), ClientError::Superseded);
    // A follow-up can replace one as well.
    let sent = client
        .follow_up(FollowUpRequest { command_id: "e".into(), supersede_command_id: Some("x".into()), ..follow_up })
        .unwrap();
    assert!(!sent.already_queued);
    assert_eq!(client.send(submit("x", "late", None)).unwrap_err(), ClientError::Superseded);
    let ids: Vec<_> = client.bubbles("s1").unwrap().into_iter().map(|b| b.command_id).collect();
    assert_eq!(ids, ["b", "d", "e"]);

    for bad in ["", "f"] {
        assert!(matches!(client.send(replacing(bad, submit("f", "F", None))), Err(ClientError::Invalid(_))));
    }
    assert!(client.send(submit("f", "F", None)).is_ok());
}

#[test]
fn a_send_that_arrived_first_is_reported_and_not_doubled() {
    let dir = tempfile::tempdir().unwrap();
    let client = WovraClient::open(dir.path().join("replica.db")).unwrap();
    client.send(submit("a", "A", None)).unwrap();
    client.save_draft("s1", Some("A+")).unwrap();
    let version = client.draft_state("s1").unwrap().version;

    // The send that was to replace it is not queued; the reply shows the one that is.
    let sent = client.send(replacing("a", submit("b", "A+", Some(version)))).unwrap();
    assert_eq!((sent.bubble.command_id.as_str(), sent.bubble.text.as_str(), sent.already_queued), ("a", "A", true));
    assert_eq!((sent.draft.version, sent.draft.text.as_deref()), (version, Some("A+")));

    // While "a" is queued and not withdrawn, a takeover save must not persist a replacement
    // document — whether the expected version matches, differs, or is omitted.
    for expected in [Some(version), Some(version + 9), None] {
        let refused = client.save_draft_if("s1", Some("replacement-doc"), expected, Some("a")).unwrap();
        assert_eq!(
            (refused.applied, refused.already_queued, refused.draft.version, refused.draft.text.as_deref()),
            (false, true, version, Some("A+"))
        );
    }
    // A plain draft edit (no supersede) still saves normally.
    let plain = client.save_draft_if("s1", Some("+"), Some(version), None).unwrap();
    assert_eq!((plain.applied, plain.already_queued, plain.draft.version, plain.draft.text.as_deref()), (true, false, version + 1, Some("+")));

    // Once "a" is withdrawn locally, taking it over in a draft save or send is allowed.
    assert_eq!(client.cancel("a", "cancel-a").unwrap(), CancelOutcome::Withdrawn);
    let version = plain.draft.version;
    // Version mismatch still refuses without applying.
    let stale = client.save_draft_if("s1", Some("A+rebuilt"), Some(version + 5), Some("a")).unwrap();
    assert_eq!((stale.applied, stale.already_queued, stale.draft.version), (false, false, version));
    let rebuilt = client.save_draft_if("s1", Some("A+rebuilt"), Some(version), Some("a")).unwrap();
    assert_eq!(
        (rebuilt.applied, rebuilt.already_queued, rebuilt.draft.version, rebuilt.draft.text.as_deref()),
        (true, false, version + 1, Some("A+rebuilt"))
    );
    let resent = client.send(replacing("a", submit("b", "A+rebuilt", Some(rebuilt.draft.version)))).unwrap();
    assert_eq!((resent.bubble.command_id.as_str(), resent.already_queued), ("b", false));

    // A command that already left this device (Sent) cannot be withdrawn; cancelling queues a
    // Cancel command instead, so takeover saves must still be refused.
    client.save_draft("s1", Some("in-flight")).unwrap();
    let v_flight = client.draft_state("s1").unwrap().version;
    assert!(!client.outgoing(Some("s1"), &[], 10, 10, 10).unwrap().is_empty());
    assert_eq!(client.cancel("b", "cancel-b").unwrap(), CancelOutcome::Queued);
    let refused = client.save_draft_if("s1", Some("dup-after-sent"), Some(v_flight), Some("b")).unwrap();
    assert_eq!(
        (refused.applied, refused.already_queued, refused.draft.version, refused.draft.text.as_deref()),
        (false, true, v_flight, Some("in-flight"))
    );

    // Repeating the queued command still gives its result, and an independent send goes out.
    assert_eq!(client.send(submit("b", "A+rebuilt", None)).unwrap().bubble.command_id, "b");
    client.send(submit("c", "+", None)).unwrap();
    assert_eq!(client.bubbles("s1").unwrap().len(), 2);
}

#[test]
fn of_a_late_send_and_its_replacement_exactly_one_is_queued() {
    let dir = tempfile::tempdir().unwrap();
    let client = WovraClient::open(dir.path().join("replica.db")).unwrap();
    for round in 0..40 {
        let (old, new) = (format!("old-{round}"), format!("new-{round}"));
        let before = client.bubbles("s1").unwrap().len();
        let (first, second) = std::thread::scope(|s| {
            let first = s.spawn(|| client.send(submit(&old, "A", None)));
            let second = s.spawn(|| client.send(replacing(&old, submit(&new, "A+", None))));
            (first.join().unwrap(), second.join().unwrap().unwrap())
        });
        assert_eq!(first.is_ok(), second.already_queued);
        assert_eq!(second.bubble.command_id, if first.is_ok() { old } else { new });
        assert_eq!(client.bubbles("s1").unwrap().len(), before + 1);
    }
}
