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
