//! Ordering cases that random schedules reach too rarely.

use wovra_core::replica::*;
use wovra_protocol::{
    sha256,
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
