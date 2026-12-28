//! Ordering cases that random schedules reach too rarely.

use std::collections::BTreeSet;
use wovra_core::replica::*;
use wovra_protocol::{
    FEATURE_MEMORY_SYNC_V1, sha256,
    v1::{self, event::Kind},
};

const FEED: &str = "session:s1";

fn event(seq: u64, kind: Kind) -> v1::Event {
    v1::Event { feed: FEED.into(), generation: 1, seq, cause: String::new(), kind: Some(kind) }
}
fn append(seq: u64, ord: u64, rev: u64, base: u64, text: &str) -> v1::Event {
    event(
        seq,
        Kind::BlockAppended(v1::BlockAppended {
            block_id: format!("m{ord}"),
            ord,
            rev,
            base_offset: base,
            text: text.into(),
            author: 2,
        }),
    )
}
fn block(ord: u64, rev: u64, text: &str) -> v1::Block {
    v1::Block {
        block_id: format!("m{ord}"),
        ord,
        rev,
        text: text.into(),
        sealed: false,
        deleted: false,
        author: 2,
    }
}
/// Holds block 3 only; blocks 1 and 2 are known gaps. Cursor at 10.
fn replica() -> (MemReplica, u64) {
    let mut r = MemReplica::default();
    let sub = begin_subscription(&mut r, FEED).unwrap().subscription;
    let snap = v1::Snapshot {
        feed: FEED.into(),
        generation: 1,
        subscription: sub,
        watermark: 10,
        blocks: vec![block(3, 1, "c")],
        covers_from: 3,
        covers_to: 3,
        items: vec![],
    };
    assert_eq!(apply_snapshot(&mut r, &snap).unwrap(), Applied::Advanced(10));
    (r, sub)
}
fn page(sub: u64, blocks: Vec<v1::Block>) -> v1::HistoryPage {
    v1::HistoryPage {
        feed: FEED.into(),
        generation: 1,
        subscription: sub,
        covers_from: blocks[0].ord,
        covers_to: blocks[blocks.len() - 1].ord,
        blocks,
    }
}
fn text(r: &MemReplica, ord: u64) -> Option<String> {
    r.block("s1", ord).unwrap().filter(|b| b.present && !b.deleted).map(|b| b.text)
}

#[test]
fn a_page_older_than_a_live_append_does_not_count_as_held() {
    let (mut r, sub) = replica();
    // Block 2 grows while its page is still on the way.
    apply_event(&mut r, &append(11, 2, 5, 40, "new")).unwrap();
    assert_eq!(text(&r, 2), None, "a fragment must not be shown as the block");
    apply_history(&mut r, &page(sub, vec![block(1, 1, "a"), block(2, 4, "old")])).unwrap();
    assert_eq!(text(&r, 1).as_deref(), Some("a"));
    assert_eq!(text(&r, 2), None, "outdated text accepted");
    assert_eq!(r.coverage("s1").unwrap().gaps(), [(2, 2)]);
    let again = next_backfill(&r, "s1", 40).unwrap().unwrap();
    assert_eq!((again.before_ord, again.limit), (3, 1));
    apply_history(&mut r, &page(sub, vec![block(2, 5, "old+new")])).unwrap();
    assert_eq!(text(&r, 2).as_deref(), Some("old+new"));
    assert!(r.coverage("s1").unwrap().complete());
    // A page newer than the cursor makes the pending event a no-op.
    apply_history(&mut r, &page(sub, vec![block(2, 5, "old+new")])).unwrap();
    apply_event(&mut r, &append(12, 2, 5, 40, "new")).unwrap();
    assert_eq!(text(&r, 2).as_deref(), Some("old+new"));
}

#[test]
fn pages_of_an_earlier_subscription_or_generation_are_void() {
    let (mut r, sub) = replica();
    let old = page(sub, vec![block(1, 1, "a"), block(2, 1, "b")]);
    assert_eq!(
        apply_history(&mut r, &v1::HistoryPage { generation: 2, ..old.clone() }).unwrap(),
        Applied::Ignored
    );
    begin_subscription(&mut r, FEED).unwrap();
    assert_eq!(apply_history(&mut r, &old).unwrap(), Applied::Ignored);
    assert_eq!(text(&r, 2), None);
    assert_eq!(text(&r, 3).as_deref(), Some("c"), "old view stays until the new baseline");
}

#[test]
fn gap_then_deletion_applies_in_order_and_stays_deleted() {
    // The walk-through in ADR 3.2: 81 known, 83 arrives before 82.
    let (mut r, sub) = replica();
    let gone = event(11, Kind::BlockDeleted(v1::BlockDeleted { block_id: "m3".into(), ord: 3, rev: 2 }));
    assert_eq!(apply_event(&mut r, &append(12, 4, 1, 0, "d")).unwrap(), Applied::Gap { from: 11 });
    assert_eq!(r.pos(FEED).unwrap().unwrap().seq, 10, "confirmed past a gap");
    assert_eq!(apply_event(&mut r, &gone).unwrap(), Applied::Advanced(12));
    assert_eq!((text(&r, 3), text(&r, 4).as_deref()), (None, Some("d")));
    apply_history(&mut r, &page(sub, vec![block(1, 1, "a"), block(2, 1, "b"), block(3, 1, "c")])).unwrap();
    assert_eq!(text(&r, 3), None, "deleted block came back");
    assert!(r.coverage("s1").unwrap().complete());
}

#[test]
fn a_bad_seal_discards_the_text_and_refetches() {
    let (mut r, _) = replica();
    let seal = |seq, sha: &str| {
        event(
            seq,
            Kind::BlockSealed(v1::BlockSealed {
                block_id: "m3".into(),
                ord: 3,
                rev: 2,
                total_len: 1,
                sha256: sha256(sha.as_bytes()).to_vec(),
            }),
        )
    };
    let mut good = r.clone();
    apply_event(&mut good, &seal(11, "c")).unwrap();
    assert_eq!(text(&good, 3).as_deref(), Some("c"));
    apply_event(&mut r, &seal(11, "x")).unwrap();
    assert_eq!(text(&r, 3), None);
    assert!(next_backfill(&r, "s1", 40).unwrap().is_some());
}

fn submit(task: &str) -> v1::command::Kind {
    v1::command::Kind::Submit(v1::Submit {
        task: task.into(),
        session: "s1".into(),
        text: "hi".into(),
        budget_units: 1,
        ..Default::default()
    })
}

#[test]
fn unsent_work_can_be_withdrawn_but_sent_work_needs_home() {
    let mut r = MemReplica::default();
    save_intent(&mut r, "c1", "s1", submit("t1")).unwrap();
    let follow = v1::command::Kind::FollowUp(v1::FollowUp {
        task: "t1".into(),
        expected_rev: REV_FROM_DEPENDENCY,
        text: "and".into(),
    });
    save_intent(&mut r, "c2", "s1", follow).unwrap();
    assert_eq!(cancel_submission(&mut r, "c1", "k1").unwrap(), LocalCancel::Withdrawn);
    assert!(take_sendable(&mut r, 9).unwrap().is_empty());
    assert!(pending_bubbles(&r, "s1").unwrap().is_empty());

    save_intent(&mut r, "c3", "s1", submit("t3")).unwrap();
    assert_eq!(take_sendable(&mut r, 9).unwrap().len(), 1);
    assert_eq!(cancel_submission(&mut r, "c3", "k3").unwrap(), LocalCancel::Queued);
    let ids: Vec<_> = take_sendable(&mut r, 9).unwrap().into_iter().map(|f| f.command_id).collect();
    assert_eq!(ids, ["c3", "k3"], "the cancel must not wait for the lost receipt");

    let decide = v1::command::Kind::Decide(v1::Decide::default());
    assert_eq!(save_intent(&mut r, "d1", "s1", decide), Err(SaveError::OnlineOnly));
}

/// An intent takes only the draft it was written from; a newer one survives in every order.
#[test]
fn an_intent_consumes_only_the_draft_it_came_from() {
    let mut r = MemReplica::default();
    r.set_draft("s1", Some("A")).unwrap();
    let a = r.draft_version("s1").unwrap();
    assert!(save_draft(&mut r, "s1", Some("B"), Some(a)).unwrap());
    save_intent_from_draft(&mut r, "c1", "s1", submit("t1"), Some(a)).unwrap();
    assert!(r.intents.contains_key("c1"));
    assert_eq!(r.draft("s1").unwrap().as_deref(), Some("B"));

    let b = r.draft_version("s1").unwrap();
    save_intent_from_draft(&mut r, "c2", "s1", submit("t2"), Some(b)).unwrap();
    assert_eq!((r.draft("s1").unwrap(), r.draft_version("s1").unwrap()), (None, b + 1));
    // Clearing nothing is no change, a late save of the consumed version is refused.
    r.set_draft("s1", None).unwrap();
    assert_eq!(r.draft_version("s1").unwrap(), b + 1);
    assert!(!save_draft(&mut r, "s1", Some("B"), Some(b)).unwrap());
    assert_eq!(r.draft("s1").unwrap(), None);
}

#[test]
fn a_superseded_command_is_never_queued_and_a_queued_one_not_superseded() {
    let mut r = MemReplica::default();
    assert_eq!(supersede(&mut r, "old", "s1"), Ok(None));
    assert_eq!(save_intent(&mut r, "old", "s1", submit("t1")), Err(SaveError::Superseded));
    let new = save_intent(&mut r, "new", "s1", submit("t2")).unwrap();
    assert_eq!(supersede(&mut r, "new", "s1"), Ok(Some(new.clone())));
    // Repeating the queued one stays harmless.
    assert_eq!(save_intent(&mut r, "new", "s1", submit("t2")), Ok(new));
    assert_eq!(r.intents.len(), 1);
}

fn welcome(features: &[&str]) -> v1::envelope::Body {
    v1::envelope::Body::Welcome(v1::Welcome {
        version: wovra_protocol::PROTOCOL_VERSION,
        features: features.iter().map(|f| (*f).to_owned()).collect(),
        max_frame_bytes: 1 << 20,
        home: Some(v1::HomeIdentity { home_id: "h1".into(), epoch: 1 }),
        ..Default::default()
    })
}

/// The commands sent on a new connection to a Home that offers `features`.
fn sent_on_connection(r: &mut MemReplica, features: &[&str]) -> Vec<String> {
    begin_connection(r).unwrap();
    receive(r, &welcome(features)).unwrap();
    take_sendable(r, 9).unwrap().into_iter().map(|f| f.command_id).collect()
}

#[test]
fn a_command_waits_for_a_home_that_offers_its_feature() {
    let mut r = MemReplica::default();
    let forget = v1::command::Kind::DeleteMemory(v1::DeleteMemory {
        memory_id: "m1".into(),
        scope: Some(v1::MemoryScopeRef { scope: v1::MemoryScopeProto::User as i32, ..Default::default() }),
        expected_version: 1,
    });
    save_intent(&mut r, "new", "s1", forget).unwrap();
    save_intent(&mut r, "old", "s1", submit("t1")).unwrap();
    let state = |r: &MemReplica| r.intent("new").unwrap().unwrap().state;

    // Without any handshake, and with one that does not offer the feature: other work goes out,
    // this is neither sent nor given up, however often the device connects.
    assert_eq!(take_sendable(&mut r, 9).unwrap().len(), 1);
    for _ in 0..3 {
        assert_eq!(sent_on_connection(&mut r, &["effects"]), ["old"]);
        assert_eq!(state(&r), IntentState::Saved);
    }
    assert_eq!(deliverable(&r).unwrap(), 1, "a sync need not wait for it");

    assert_eq!(sent_on_connection(&mut r, &["effects", FEATURE_MEMORY_SYNC_V1]), ["new", "old"]);
    assert_eq!(state(&r), IntentState::Sent);
    // What one connection settled on does not hold for the next.
    begin_connection(&mut r).unwrap();
    assert_eq!(r.features().unwrap(), BTreeSet::new());
    assert_eq!(sent_on_connection(&mut r, &[]), ["old"]);
    assert_eq!(state(&r), IntentState::Sent);
    assert_eq!(sent_on_connection(&mut r, &[FEATURE_MEMORY_SYNC_V1]), ["new", "old"]);
}

#[test]
fn feeds_nobody_offers_are_not_asked_for() {
    let mut r = MemReplica::default();
    let feeds = ["memory:user", "directory"].map(|f| f.parse().unwrap());
    receive(&mut r, &welcome(&["effects"])).unwrap();
    assert_eq!(sync_requests(&mut r, &feeds, 40, 200).unwrap().len(), 1);
    let mut r = MemReplica::default();
    receive(&mut r, &welcome(&[FEATURE_MEMORY_SYNC_V1])).unwrap();
    assert_eq!(sync_requests(&mut r, &feeds, 40, 200).unwrap().len(), 2);
}

const GRAPHS: &str = "graph:s1";

fn graph_event(seq: u64, kind: Kind) -> v1::Event {
    v1::Event { feed: GRAPHS.into(), generation: 1, seq, cause: String::new(), kind: Some(kind) }
}
fn graph(version: u64, rev: u64) -> Kind {
    Kind::GraphChanged(v1::GraphChanged {
        graph_id: "g1".into(),
        session: "s1".into(),
        graph_version: version,
        rev,
        status: 1,
        ..Default::default()
    })
}
fn node(rev: u64) -> Kind {
    Kind::GraphNodeChanged(v1::GraphNodeChanged {
        graph_id: "g1".into(),
        graph_version: 1,
        node_id: "n1".into(),
        rev,
        status: 1,
        ..Default::default()
    })
}
fn node_gone(rev: u64) -> Kind {
    Kind::GraphNodeDeleted(v1::GraphNodeDeleted {
        graph_id: "g1".into(),
        graph_version: 1,
        node_id: "n1".into(),
        rev,
    })
}

/// How an event reaches the replica after `first` at seq 1.
#[derive(Debug, Clone, Copy)]
enum Way {
    Live,
    Batch,
    Snapshot,
}

fn graph_baseline(r: &mut MemReplica, generation: u64, watermark: u64, kinds: Vec<Kind>) {
    let subscription = begin_subscription(r, GRAPHS).unwrap().subscription;
    let items = kinds.into_iter().map(|k| v1::Event { generation, ..graph_event(watermark, k) }).collect();
    let snap = v1::Snapshot {
        feed: GRAPHS.into(),
        generation,
        subscription,
        watermark,
        items,
        ..Default::default()
    };
    assert_eq!(apply_snapshot(r, &snap).unwrap(), Applied::Advanced(watermark));
}

fn after(first: Kind, then: Kind, way: Way) -> Kind {
    let mut r = MemReplica::default();
    graph_baseline(&mut r, 1, 1, vec![first.clone()]);
    let key = wovra_protocol::item_key(&graph_event(1, first)).unwrap();
    match way {
        Way::Live => {
            apply_event(&mut r, &graph_event(2, then)).unwrap();
        }
        Way::Batch => {
            let batch = v1::CompactedBatch {
                feed: GRAPHS.into(),
                generation: 1,
                subscription: r.pos(GRAPHS).unwrap().unwrap().subscription,
                from_seq: 2,
                to_seq: 9,
                items: vec![graph_event(9, then)],
                ..Default::default()
            };
            assert_eq!(apply_batch(&mut r, &batch).unwrap(), Applied::Advanced(9));
        }
        Way::Snapshot => graph_baseline(&mut r, 1, 9, vec![then]),
    }
    r.item(GRAPHS, &key).unwrap().unwrap().kind.unwrap()
}

#[test]
fn a_late_graph_event_never_takes_the_plan_back() {
    for way in [Way::Live, Way::Batch, Way::Snapshot] {
        for (first, then, wins) in [
            (graph(2, 1), graph(1, 9), false),
            (graph(2, 5), graph(2, 4), false),
            (graph(2, 5), graph(2, 6), true),
            (graph(2, 5), graph(3, 1), true),
            (node(5), node(4), false),
            (node(5), node(6), true),
            (node_gone(5), node(4), false),
            (node_gone(5), node(5), false),
            (node_gone(5), node(6), true),
            (node(5), node_gone(4), false),
            (node(5), node_gone(5), true),
            (node_gone(5), node_gone(4), false),
        ] {
            let kept = after(first.clone(), then.clone(), way);
            assert_eq!(kept, if wins { then.clone() } else { first.clone() }, "{way:?}: {first:?}, {then:?}");
        }
    }
}

#[test]
fn a_new_baseline_keeps_removed_nodes_removed() {
    let mut r = MemReplica::default();
    graph_baseline(&mut r, 1, 1, vec![node(4)]);
    apply_event(&mut r, &graph_event(2, node_gone(5))).unwrap();
    let key = wovra_protocol::item_key(&graph_event(1, node(1))).unwrap();
    // The baseline does not list the node any more; a late write still cannot bring it back.
    graph_baseline(&mut r, 1, 8, vec![graph(1, 3)]);
    apply_event(&mut r, &graph_event(9, node(4))).unwrap();
    assert_eq!(r.item(GRAPHS, &key).unwrap().unwrap().kind, Some(node_gone(5)));
    // A restored Home counts from its backup. That is a new generation, and it is right.
    graph_baseline(&mut r, 2, 3, vec![node(2)]);
    assert_eq!(r.item(GRAPHS, &key).unwrap().unwrap().kind, Some(node(2)));
}
