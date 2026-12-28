use std::sync::Arc;
use wovra_core::replica::{self, MemReplica, ReplicaTx};
use wovra_protocol::{
    Feed,
    v1::{self, command::Kind, envelope::Body, event},
};
use wovra_store::{Durability, ReplicaDb, StoreError, WriteQueue};

fn follow_up(task: &str, text: &str) -> Kind {
    Kind::FollowUp(v1::FollowUp { task: task.into(), expected_rev: 1, text: text.into() })
}

#[test]
fn write_queue_serialises_callers_and_only_returns_after_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.db");
    let q = Arc::new(WriteQueue::new(ReplicaDb::open(&path, Durability::Full).unwrap(), 4));
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let (q, path) = (q.clone(), path.clone());
            std::thread::spawn(move || {
                let other = ReplicaDb::open(&path, Durability::Full).unwrap();
                for n in 0..20 {
                    let id = format!("c{t}-{n}");
                    let saved = id.clone();
                    q.run(move |db| {
                        db.write::<_, StoreError>(|x| {
                            Ok(replica::save_intent(x, &saved, "s1", follow_up(&saved, "x")).is_ok())
                        })
                    })
                    .unwrap()
                    .unwrap();
                    // Visible to an independent connection as soon as run() returns.
                    assert!(other.read(|x| x.intent(&id)).unwrap().is_some());
                }
            })
        })
        .collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
    let db = Arc::into_inner(q).unwrap().close().unwrap();
    let all = db.read(|x| x.intents(&replica::IntentState::ALL)).unwrap();
    assert_eq!(all.len(), 160);
    assert!(all.windows(2).all(|w| w[0].order < w[1].order));
}

#[test]
fn concurrent_replica_opens_under_sustained_full_durability_writes_never_hit_sqlite_busy() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.db");
    let q = Arc::new(WriteQueue::new(ReplicaDb::open(&path, Durability::Full).unwrap(), 4));
    let done = Arc::new(AtomicBool::new(false));

    // Sustained Durability::Full writer hammering the WAL database while 8 concurrent threads
    // repeatedly open fresh `ReplicaDb::open` connections and read committed intents.
    let writer = {
        let q = Arc::clone(&q);
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let mut seq = 0usize;
            while !done.load(Ordering::Relaxed) || seq < 40 {
                let id = format!("w-{seq}");
                let saved = id.clone();
                q.run(move |db| {
                    db.write::<_, StoreError>(|x| {
                        Ok(replica::save_intent(x, &saved, "s1", follow_up(&saved, "payload")).is_ok())
                    })
                })
                .unwrap()
                .unwrap();
                seq += 1;
                if seq >= 400 {
                    break;
                }
            }
            seq
        })
    };

    let openers: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || {
                for _ in 0..12 {
                    let conn = ReplicaDb::open(&path, Durability::Full)
                        .expect("concurrent ReplicaDb::open must never hit SQLITE_BUSY");
                    let _ = conn.read(|x| x.intents(&replica::IntentState::ALL)).unwrap();
                }
            })
        })
        .collect();

    for h in openers {
        h.join().unwrap();
    }
    done.store(true, Ordering::Relaxed);
    let committed = writer.join().unwrap();
    let db = Arc::into_inner(q).unwrap().close().unwrap();
    assert_eq!(db.read(|x| x.intents(&replica::IntentState::ALL)).unwrap().len(), committed);
}

#[test]
fn a_failed_write_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = ReplicaDb::open(dir.path().join("r.db"), Durability::Full).unwrap();
    db.write::<_, StoreError>(|t| t.set_draft("s1", Some("draft"))).unwrap();
    let r = db.write::<(), StoreError>(|t| {
        assert!(replica::save_intent(t, "c1", "s1", follow_up("t1", "hi")).is_ok());
        assert_eq!(t.draft("s1")?, None);
        Err(StoreError::Corrupt("disk full, say".into()))
    });
    assert!(r.is_err());
    db.read(|t| {
        assert_eq!(t.draft("s1")?.as_deref(), Some("draft"), "the text the user typed was lost");
        assert!(t.intent("c1")?.is_none());
        Ok(())
    })
    .unwrap();
}

#[test]
fn revoked_text_is_gone_from_the_files_themselves() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("r.db");
    let mut db = ReplicaDb::open(&path, Durability::Full).unwrap();
    let secret = "SECRET-7f3a-接口密钥";
    let feed = Feed::session("s1").to_string();
    db.write::<_, StoreError>(|t| {
        let p = replica::begin_subscription(t, &feed)?;
        let blocks: Vec<_> = (1..=50)
            .map(|ord| v1::Block {
                block_id: format!("m{ord}"),
                ord,
                rev: 1,
                text: format!("{secret} {}", "x".repeat(3000)),
                sealed: true,
                deleted: false,
                author: 2,
            })
            .collect();
        replica::receive(
            t,
            &Body::Snapshot(v1::Snapshot {
                feed: feed.clone(),
                generation: 1,
                subscription: p.subscription,
                watermark: 100,
                covers_from: 1,
                covers_to: 50,
                blocks,
                items: vec![],
            }),
        )?;
        t.set_draft("s1", Some(secret))?;
        assert!(replica::save_intent(t, "c1", "s1", follow_up("t1", secret)).is_ok());
        Ok(())
    })
    .unwrap();
    let raw = || {
        ["r.db", "r.db-wal"]
            .iter()
            .filter_map(|f| std::fs::read(dir.path().join(f)).ok())
            .any(|b| b.windows(secret.len()).any(|w| w == secret.as_bytes()))
    };
    assert!(raw(), "test cannot see what it is looking for");
    db.write::<_, StoreError>(|t| replica::revoke_feed(t, &feed)).unwrap();
    assert!(db.scrub().unwrap());
    assert!(!raw(), "revoked text is still on disk");
}

/// The SQLite store and the in-memory reference follow the same rules, so any
/// message sequence must leave them in the same state.
#[test]
fn sqlite_matches_the_reference_model() {
    let mut x = 42u64;
    let mut rnd = move |n: u64| {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (x >> 33) % n
    };
    for _ in 0..30 {
        let dir = tempfile::tempdir().unwrap();
        let mut sql = ReplicaDb::open(dir.path().join("r.db"), Durability::Off).unwrap();
        let mut mem = MemReplica::default();
        let feed = "session:s1".to_owned();
        for step in 0..300 {
            let ord = 1 + rnd(8);
            let (rev, seq, generation) = (1 + rnd(5), 1 + rnd(40), 1 + (rnd(12) == 0) as u64);
            let block = |ord: u64, rev: u64, deleted: bool| v1::Block {
                block_id: format!("m{ord}"),
                ord,
                rev,
                text: if deleted { String::new() } else { "x".repeat(rev as usize) },
                sealed: rev > 3,
                deleted,
                author: 2,
            };
            let ev = |kind| {
                Body::Event(v1::Event {
                    feed: feed.clone(),
                    generation,
                    seq,
                    cause: String::new(),
                    kind: Some(kind),
                })
            };
            let subscription = mem
                .pos(&feed)
                .unwrap()
                .map_or(1, |p| p.subscription)
                .saturating_sub((rnd(6) == 0) as u64)
                .max(1);
            let deleted = rnd(5) == 0;
            let body = match rnd(9) {
                0..4 => ev(event::Kind::BlockAppended(v1::BlockAppended {
                    block_id: format!("m{ord}"),
                    ord,
                    rev,
                    base_offset: rev - 1,
                    text: "x".into(),
                    author: 2,
                })),
                4 => ev(event::Kind::BlockDeleted(v1::BlockDeleted {
                    block_id: format!("m{ord}"),
                    ord,
                    rev: rev + 1,
                })),
                5 => ev(event::Kind::TaskChanged(v1::TaskChanged {
                    task: format!("t{ord}"),
                    rev,
                    state: 1,
                    session: "s1".into(),
                    ..Default::default()
                })),
                6 => Body::HistoryPage(v1::HistoryPage {
                    feed: feed.clone(),
                    generation,
                    subscription,
                    blocks: vec![block(ord, rev, deleted)],
                    covers_from: ord,
                    covers_to: ord,
                }),
                7 => Body::CompactedBatch(v1::CompactedBatch {
                    feed: feed.clone(),
                    generation,
                    subscription,
                    from_seq: seq,
                    to_seq: seq + 3,
                    blocks: vec![block(ord, rev, deleted)],
                    items: vec![],
                }),
                _ => Body::Snapshot(v1::Snapshot {
                    feed: feed.clone(),
                    generation,
                    subscription,
                    watermark: seq,
                    blocks: vec![block(ord, rev, deleted)],
                    covers_from: ord,
                    covers_to: ord,
                    items: vec![],
                }),
            };
            if step == 0 || rnd(40) == 0 {
                let a = replica::begin_subscription(&mut mem, &feed).unwrap();
                let b = sql.write::<_, StoreError>(|t| replica::begin_subscription(t, &feed)).unwrap();
                assert_eq!(a, b);
            }
            let a = replica::receive(&mut mem, &body).unwrap();
            let b = sql.write::<_, StoreError>(|t| replica::receive(t, &body)).unwrap();
            assert_eq!(a, b, "{body:?}");
            sql.read(|t| {
                assert_eq!(t.pos(&feed)?, mem.pos(&feed).unwrap());
                assert_eq!(t.coverage("s1")?, mem.coverage("s1").unwrap());
                for ord in 1..=8 {
                    assert_eq!(t.block("s1", ord)?, mem.block("s1", ord).unwrap());
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(
                sql.items(&Feed::session("s1")).unwrap(),
                mem.items.values().cloned().collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn object_store_refuses_corrupt_or_dir_target_preserves_staged_and_handles_concurrent_puts() {
    use wovra_protocol::{hex, sha256};
    use wovra_store::ObjectStore;

    let dir = tempfile::tempdir().unwrap();
    let store = ObjectStore::open(dir.path().join("objects")).unwrap();

    // 1. Target occupied by a directory -> `commit_staged_file` & `put` MUST fail and PRESERVE staged file!
    let payload_dir = b"payload-whose-dest-is-a-directory";
    let digest_dir = hex(&sha256(payload_dir));
    let dest_as_dir = store.path(&digest_dir);
    std::fs::create_dir_all(&dest_as_dir).unwrap();
    let staged_dir = dir.path().join("staged-for-dir.bin");
    std::fs::write(&staged_dir, payload_dir).unwrap();
    assert!(
        matches!(store.commit_staged_file(&digest_dir, &staged_dir), Err(StoreError::Corrupt(_))),
        "commit_staged_file must fail when destination is a directory"
    );
    assert!(
        staged_dir.is_file(),
        "commit_staged_file must preserve valid staged_path when destination is invalid"
    );
    assert!(
        matches!(store.put(payload_dir), Err(StoreError::Corrupt(_))),
        "put must fail when destination is a directory"
    );

    // 2. Target occupied by a corrupted file -> `commit_staged_file` & `put` MUST fail and PRESERVE staged file!
    let payload_corrupt = b"valid-payload-whose-dest-is-corrupt";
    let digest_corrupt = hex(&sha256(payload_corrupt));
    let dest_corrupt = store.path(&digest_corrupt);
    std::fs::create_dir_all(dest_corrupt.parent().unwrap()).unwrap();
    std::fs::write(&dest_corrupt, b"corrupted-bytes-on-disk").unwrap();
    let staged_corrupt = dir.path().join("staged-for-corrupt.bin");
    std::fs::write(&staged_corrupt, payload_corrupt).unwrap();
    assert!(
        matches!(store.commit_staged_file(&digest_corrupt, &staged_corrupt), Err(StoreError::Corrupt(_))),
        "commit_staged_file must refuse to reuse a corrupted existing target"
    );
    assert!(
        staged_corrupt.is_file(),
        "commit_staged_file must preserve valid staged_path when destination is corrupt"
    );
    assert!(
        matches!(store.put(payload_corrupt), Err(StoreError::Corrupt(_))),
        "put must refuse to reuse a corrupted existing target"
    );

    // 3a. Publish failure when shard dir creation is blocked -> MUST fail & preserve staged_path!
    let payload_blocked = b"payload-with-blocked-shard-dir";
    let digest_blocked = hex(&sha256(payload_blocked));
    let shard_file = store.root().join(&digest_blocked[..2]);
    std::fs::write(&shard_file, b"blocks-shard-directory-creation").unwrap();
    let staged_blocked = dir.path().join("staged-blocked.bin");
    std::fs::write(&staged_blocked, payload_blocked).unwrap();
    assert!(
        store.commit_staged_file(&digest_blocked, &staged_blocked).is_err(),
        "commit_staged_file must return error when publish cannot complete"
    );
    assert!(
        staged_blocked.is_file(),
        "commit_staged_file must preserve staged_path when publish fails without valid destination"
    );
    std::fs::remove_file(&shard_file).unwrap();

    // 3b. Direct `fs::rename` failure (non-writable destination shard dir on Unix) -> MUST fail & preserve staged_path!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let shard_dir = store.root().join(&digest_blocked[..2]);
        std::fs::create_dir_all(&shard_dir).unwrap();
        std::fs::set_permissions(&shard_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let rename_res = store.commit_staged_file(&digest_blocked, &staged_blocked);
        std::fs::set_permissions(&shard_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            rename_res.is_err(),
            "commit_staged_file must fail when fs::rename into destination shard fails"
        );
        assert!(
            staged_blocked.is_file(),
            "commit_staged_file must preserve staged_path when fs::rename fails and no valid target exists"
        );
    }

    // Once unblocked, the preserved staged file commits cleanly!
    assert_eq!(
        store.commit_staged_file(&digest_blocked, &staged_blocked).unwrap(),
        payload_blocked.len() as u64
    );
    assert!(!staged_blocked.exists());
    assert_eq!(store.get(&digest_blocked).unwrap(), payload_blocked);

    // 4. Multi-threaded concurrent `put` of identical bytes succeeds deterministically with unique temp paths.
    let shared_store = Arc::new(ObjectStore::open(dir.path().join("objects-conc")).unwrap());
    let shared_payload = Arc::new(b"concurrent-identical-object-payload-bytes".to_vec());
    let expected_digest = hex(&sha256(&shared_payload));
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let st = Arc::clone(&shared_store);
            let pl = Arc::clone(&shared_payload);
            let bar = Arc::clone(&barrier);
            std::thread::spawn(move || {
                bar.wait();
                st.put(&pl).unwrap()
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), expected_digest);
    }
    assert_eq!(shared_store.get(&expected_digest).unwrap(), *shared_payload);
}
