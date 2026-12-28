//! Replica: what one device holds locally. The rules live here once, written
//! against [`ReplicaTx`], so the SQLite store and the in-memory store cannot
//! drift apart. Every public function runs inside one caller-owned transaction.

mod coverage;
mod mem;
mod outbox;
mod session;

pub use coverage::Coverage;
pub use mem::MemReplica;
pub use outbox::*;
pub use session::*;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use wovra_protocol::{
    Feed, item_key, sha256,
    v1::{self, event::Kind},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FeedPos {
    pub generation: u64,
    /// Last contiguously applied event; the only position ever confirmed.
    pub seq: u64,
    /// Bumped for each (re)subscription so late replies can be told apart.
    pub subscription: u64,
    /// False until a snapshot has been installed for this subscription.
    pub ready: bool,
    /// Access withdrawn: nothing may be shown or requested.
    pub locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRow {
    pub session: String,
    pub block_id: String,
    pub ord: u64,
    pub rev: u64,
    pub text: String,
    pub sealed: bool,
    pub deleted: bool,
    pub author: i32,
    /// False when only the existence and revision are known, not the content.
    pub present: bool,
}

impl BlockRow {
    pub fn from_wire(session: &str, b: &v1::Block) -> Self {
        Self {
            session: session.to_owned(),
            block_id: b.block_id.clone(),
            ord: b.ord,
            rev: b.rev,
            text: b.text.clone(),
            sealed: b.sealed,
            deleted: b.deleted,
            author: b.author,
            present: true,
        }
    }
    pub fn to_wire(&self) -> v1::Block {
        v1::Block {
            block_id: self.block_id.clone(),
            ord: self.ord,
            rev: self.rev,
            text: self.text.clone(),
            sealed: self.sealed,
            deleted: self.deleted,
            author: self.author,
        }
    }
}

/// Storage operations the rules need. Implementations hold an open transaction.
pub trait ReplicaTx {
    type Error;

    fn pos(&self, feed: &str) -> Result<Option<FeedPos>, Self::Error>;
    fn set_pos(&mut self, feed: &str, pos: &FeedPos) -> Result<(), Self::Error>;
    fn positions(&self) -> Result<Vec<(String, FeedPos)>, Self::Error>;

    fn block(&self, session: &str, ord: u64) -> Result<Option<BlockRow>, Self::Error>;
    fn has_block(&self, session: &str, block_id: &str) -> Result<bool, Self::Error>;
    fn put_block(&mut self, row: &BlockRow) -> Result<(), Self::Error>;
    fn coverage(&self, session: &str) -> Result<Coverage, Self::Error>;
    fn set_coverage(&mut self, session: &str, c: &Coverage) -> Result<(), Self::Error>;

    fn item(&self, feed: &str, key: &str) -> Result<Option<v1::Event>, Self::Error>;
    fn feed_items(&self, feed: &str) -> Result<Vec<(String, v1::Event)>, Self::Error>;
    /// Keeps the event with the highest seq per key. The rules go through [`project`].
    fn put_item(&mut self, feed: &str, key: &str, event: &v1::Event) -> Result<(), Self::Error>;

    fn stash(&mut self, event: &v1::Event) -> Result<(), Self::Error>;
    fn take_stashed(&mut self, feed: &str, seq: u64) -> Result<Option<v1::Event>, Self::Error>;
    /// Drops stashed events that are applied already or from another generation.
    fn prune_stash(&mut self, feed: &str, generation: u64, applied: u64) -> Result<(), Self::Error>;

    /// Erases blocks, coverage, items and stash of a feed. Never touches intents.
    fn clear_projection(&mut self, feed: &str) -> Result<(), Self::Error>;

    fn draft(&self, session: &str) -> Result<Option<String>, Self::Error>;
    /// All sessions that currently hold a stored draft, including unsubscribed sessions.
    fn draft_sessions(&self) -> Result<Vec<String>, Self::Error>;
    /// Stores or clears the draft. Every save, and clearing one that exists, raises
    /// [`ReplicaTx::draft_version`].
    fn set_draft(&mut self, session: &str, text: Option<&str>) -> Result<(), Self::Error>;
    /// Never decreases, also not when the draft is cleared; 0 if none was ever saved.
    fn draft_version(&self, session: &str) -> Result<u64, Self::Error>;

    fn intent(&self, command_id: &str) -> Result<Option<Intent>, Self::Error>;
    /// Inserts (assigning `order` when zero) or updates by command id.
    fn put_intent(&mut self, intent: &Intent) -> Result<(), Self::Error>;
    fn delete_intent(&mut self, command_id: &str) -> Result<(), Self::Error>;
    /// Intents in the given states, in the order they were saved.
    fn intents(&self, states: &[IntentState]) -> Result<Vec<Intent>, Self::Error>;
    fn intents_of_task(&self, task: &str) -> Result<Vec<Intent>, Self::Error>;

    /// Whether [`ReplicaTx::set_superseded`] was ever called for this command.
    fn superseded(&self, command_id: &str) -> Result<bool, Self::Error>;
    /// Bars a command id from the outbox for good.
    fn set_superseded(&mut self, command_id: &str, session: &str) -> Result<(), Self::Error>;

    /// Home this replica is paired with: (home id, highest epoch seen).
    fn home(&self) -> Result<Option<(String, u64)>, Self::Error>;
    fn set_home(&mut self, home_id: &str, epoch: u64) -> Result<(), Self::Error>;

    /// Features settled on with the peer of the current connection; empty before `Welcome`.
    fn features(&self) -> Result<BTreeSet<String>, Self::Error>;
    fn set_features(&mut self, features: &BTreeSet<String>) -> Result<(), Self::Error>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// Cursor advanced to this position.
    Advanced(u64),
    Duplicate,
    /// Kept for preview; `from` is the first missing position.
    Gap {
        from: u64,
    },
    /// From a subscription, generation or feed we no longer follow.
    Ignored,
    /// The feed moved on; take a snapshot.
    NeedSnapshot,
}

fn session_of(feed: &str) -> Option<String> {
    feed.parse::<Feed>().ok().and_then(|f| f.session_id().map(str::to_owned))
}

/// Starts over with a new baseline. Replies to earlier requests become void; what
/// is already on screen stays until the snapshot replaces it atomically.
pub fn begin_subscription<T: ReplicaTx>(tx: &mut T, feed: &str) -> Result<FeedPos, T::Error> {
    let mut p = tx.pos(feed)?.unwrap_or_default();
    p.subscription += 1;
    p.ready = false;
    tx.set_pos(feed, &p)?;
    Ok(p)
}

pub fn apply_event<T: ReplicaTx>(tx: &mut T, e: &v1::Event) -> Result<Applied, T::Error> {
    let Some(mut p) = tx.pos(&e.feed)? else { return Ok(Applied::Ignored) };
    if p.locked || (p.ready && e.generation < p.generation) {
        return Ok(Applied::Ignored);
    }
    if !p.ready || e.generation > p.generation {
        return Ok(Applied::NeedSnapshot);
    }
    if e.seq <= p.seq {
        return Ok(Applied::Duplicate);
    }
    if e.seq > p.seq + 1 {
        tx.stash(e)?;
        return Ok(Applied::Gap { from: p.seq + 1 });
    }
    apply_one(tx, e)?;
    p.seq = e.seq;
    drain_stash(tx, &e.feed, &mut p)?;
    tx.set_pos(&e.feed, &p)?;
    Ok(Applied::Advanced(p.seq))
}

/// Whether `new` may take the place of `old` under the same item key. The position in the feed
/// is not enough: a late write for an old plan has a high `seq` and still says nothing new.
fn supersedes(new: &v1::Event, old: &v1::Event) -> bool {
    match (&new.kind, &old.kind) {
        (Some(Kind::GraphChanged(n)), Some(Kind::GraphChanged(o))) => {
            (n.graph_version, n.rev) >= (o.graph_version, o.rev)
        }
        // The key of a node holds the plan version, so only revisions are left to compare.
        (Some(Kind::GraphNodeChanged(n)), Some(Kind::GraphNodeChanged(o))) => n.rev >= o.rev,
        (Some(Kind::GraphNodeChanged(n)), Some(Kind::GraphNodeDeleted(o))) => n.rev > o.rev,
        (Some(Kind::GraphNodeDeleted(n)), Some(Kind::GraphNodeChanged(o))) => n.rev >= o.rev,
        (Some(Kind::GraphNodeDeleted(n)), Some(Kind::GraphNodeDeleted(o))) => n.rev >= o.rev,
        _ => true,
    }
}

/// Stores the event as the state of its item, unless a newer state is known.
fn project<T: ReplicaTx>(tx: &mut T, feed: &str, key: &str, e: &v1::Event) -> Result<(), T::Error> {
    if tx.item(feed, key)?.is_some_and(|old| !supersedes(e, &old)) {
        return Ok(());
    }
    tx.put_item(feed, key, e)
}

fn drain_stash<T: ReplicaTx>(tx: &mut T, feed: &str, p: &mut FeedPos) -> Result<(), T::Error> {
    tx.prune_stash(feed, p.generation, p.seq)?;
    while let Some(next) = tx.take_stashed(feed, p.seq + 1)? {
        apply_one(tx, &next)?;
        p.seq = next.seq;
    }
    Ok(())
}

fn apply_one<T: ReplicaTx>(tx: &mut T, e: &v1::Event) -> Result<(), T::Error> {
    if let Some(key) = item_key(e) {
        return project(tx, &e.feed, &key, e);
    }
    let Some(session) = session_of(&e.feed) else { return Ok(()) };
    let mut cov = tx.coverage(&session)?;
    let blank = |id: &str, ord, author| BlockRow {
        session: session.clone(),
        block_id: id.to_owned(),
        ord,
        rev: 0,
        text: String::new(),
        sealed: false,
        deleted: false,
        author,
        present: true,
    };
    match e.kind.as_ref() {
        Some(Kind::BlockAppended(m)) => {
            let mut row = match tx.block(&session, m.ord)? {
                Some(r) => r,
                None => BlockRow { present: m.rev == 1, ..blank(&m.block_id, m.ord, m.author) },
            };
            // A page may already include this event, or a deletion may precede it.
            if row.deleted || m.rev <= row.rev {
                return Ok(());
            }
            let continues = m.rev == row.rev + 1 && m.base_offset == row.text.len() as u64;
            if row.present && continues {
                row.text.push_str(&m.text);
            } else {
                lose_content(&mut row);
            }
            row.rev = m.rev;
            save(tx, &mut cov, &row)?;
        }
        Some(Kind::BlockSealed(m)) => {
            let mut row = match tx.block(&session, m.ord)? {
                Some(r) => r,
                None => BlockRow { present: false, ..blank(&m.block_id, m.ord, 0) },
            };
            if row.deleted || m.rev <= row.rev {
                return Ok(());
            }
            let intact = m.rev == row.rev + 1
                && row.text.len() as u64 == m.total_len
                && sha256(row.text.as_bytes())[..] == m.sha256[..];
            if row.present && !intact {
                lose_content(&mut row);
            }
            row.rev = m.rev;
            row.sealed = true;
            save(tx, &mut cov, &row)?;
        }
        Some(Kind::BlockDeleted(m)) => {
            let old = tx.block(&session, m.ord)?;
            let author = old.as_ref().map_or(0, |r| r.author);
            // A tombstone is complete knowledge only if we knew the author too.
            let row = BlockRow {
                rev: m.rev,
                sealed: true,
                deleted: true,
                present: old.is_some_and(|r| r.author != 0),
                ..blank(&m.block_id, m.ord, author)
            };
            save(tx, &mut cov, &row)?;
        }
        _ => {}
    }
    tx.set_coverage(&session, &cov)
}

/// Known to exist at this revision, but the text must be fetched again.
fn lose_content(row: &mut BlockRow) {
    row.present = false;
    row.text.clear();
}

fn save<T: ReplicaTx>(tx: &mut T, cov: &mut Coverage, row: &BlockRow) -> Result<(), T::Error> {
    tx.put_block(row)?;
    cov.note(row.ord);
    if row.present {
        cov.add(row.ord, row.ord)
    } else {
        cov.remove(row.ord)
    }
    Ok(())
}

/// Merges a final block value. Never moves a revision backwards, and never
/// brings back a deleted block. Returns whether the content is now held.
fn merge<T: ReplicaTx>(tx: &mut T, session: &str, b: &v1::Block) -> Result<bool, T::Error> {
    if let Some(old) = tx.block(session, b.ord)? {
        if old.deleted && !b.deleted {
            return Ok(old.present);
        }
        if b.rev < old.rev || (b.rev == old.rev && old.present) {
            return Ok(old.present);
        }
    }
    tx.put_block(&BlockRow::from_wire(session, b))?;
    Ok(true)
}

fn merge_all<T: ReplicaTx>(tx: &mut T, session: &str, blocks: &[v1::Block]) -> Result<(), T::Error> {
    let mut cov = tx.coverage(session)?;
    for b in blocks {
        cov.note(b.ord);
        if merge(tx, session, b)? {
            cov.add(b.ord, b.ord);
        }
    }
    tx.set_coverage(session, &cov)
}

/// Replaces the projection with a baseline. Drafts and intents are untouched.
pub fn apply_snapshot<T: ReplicaTx>(tx: &mut T, s: &v1::Snapshot) -> Result<Applied, T::Error> {
    let Some(mut p) = tx.pos(&s.feed)? else { return Ok(Applied::Ignored) };
    if p.locked || s.subscription != p.subscription || s.generation < p.generation {
        return Ok(Applied::Ignored);
    }
    if p.ready && s.generation == p.generation && s.watermark < p.seq {
        return Ok(Applied::Duplicate); // we already know more
    }
    // Stashed events newer than the baseline are still useful.
    let mut keep = vec![];
    let mut next = s.watermark + 1;
    while let Some(e) = tx.take_stashed(&s.feed, next)?.filter(|e| e.generation == s.generation) {
        keep.push(e);
        next += 1;
    }
    // Within one generation versions only grow, so a baseline cannot take them back. Items it
    // lacks are gone, except that a removed node must stay known as removed. A new generation
    // is another history, in which older numbers are right.
    let mut newer = vec![];
    if s.generation == p.generation {
        for (key, old) in tx.feed_items(&s.feed)? {
            let listed = s.items.iter().find(|e| item_key(e).as_ref() == Some(&key));
            let stays = match listed {
                Some(e) => !supersedes(e, &old),
                None => matches!(old.kind, Some(Kind::GraphNodeDeleted(_))),
            };
            if stays {
                newer.push((key, old));
            }
        }
    }
    tx.clear_projection(&s.feed)?;
    for (key, old) in &newer {
        tx.put_item(&s.feed, key, old)?;
    }
    if let Some(session) = session_of(&s.feed) {
        merge_all(tx, &session, &s.blocks)?;
    }
    for e in &s.items {
        if let Some(key) = item_key(e) {
            project(tx, &s.feed, &key, e)?;
        }
    }
    p.generation = s.generation;
    p.seq = s.watermark;
    p.ready = true;
    for e in &keep {
        apply_one(tx, e)?;
        p.seq = e.seq;
    }
    tx.set_pos(&s.feed, &p)?;
    Ok(Applied::Advanced(p.seq))
}

pub fn apply_history<T: ReplicaTx>(tx: &mut T, h: &v1::HistoryPage) -> Result<Applied, T::Error> {
    let Some(p) = tx.pos(&h.feed)? else { return Ok(Applied::Ignored) };
    let current = p.ready && !p.locked && h.subscription == p.subscription && h.generation == p.generation;
    let Some(session) = session_of(&h.feed).filter(|_| current) else {
        return Ok(Applied::Ignored);
    };
    merge_all(tx, &session, &h.blocks)?;
    Ok(Applied::Advanced(p.seq))
}

/// Skips a range of events using final values that Home vouches for.
pub fn apply_batch<T: ReplicaTx>(tx: &mut T, c: &v1::CompactedBatch) -> Result<Applied, T::Error> {
    let Some(mut p) = tx.pos(&c.feed)? else { return Ok(Applied::Ignored) };
    if !p.ready || p.locked || c.subscription != p.subscription || c.generation != p.generation {
        return Ok(Applied::Ignored);
    }
    if c.to_seq <= p.seq {
        return Ok(Applied::Duplicate);
    }
    if c.from_seq > p.seq + 1 {
        return Ok(Applied::Gap { from: p.seq + 1 });
    }
    if let Some(session) = session_of(&c.feed) {
        merge_all(tx, &session, &c.blocks)?;
    }
    for e in &c.items {
        if let Some(key) = item_key(e) {
            project(tx, &c.feed, &key, e)?;
        }
    }
    p.seq = c.to_seq;
    drain_stash(tx, &c.feed, &mut p)?;
    tx.set_pos(&c.feed, &p)?;
    Ok(Applied::Advanced(p.seq))
}

/// The next page to fetch, tail first. `before_ord` is exclusive.
pub fn next_backfill<T: ReplicaTx>(
    tx: &T,
    session: &str,
    limit: u32,
) -> Result<Option<v1::HistoryRequest>, T::Error> {
    let feed = Feed::session(session).to_string();
    let Some(p) = tx.pos(&feed)?.filter(|p| p.ready && !p.locked) else { return Ok(None) };
    Ok(tx.coverage(session)?.gaps().first().map(|&(lo, hi)| v1::HistoryRequest {
        feed,
        generation: p.generation,
        subscription: p.subscription,
        before_ord: hi + 1,
        limit: limit.min((hi - lo + 1).try_into().unwrap_or(limit)),
    }))
}

/// Home withdrew access to a feed. Hides and erases it, together with intents
/// for that session, which are no longer ours to send.
pub fn revoke_feed<T: ReplicaTx>(tx: &mut T, feed: &str) -> Result<(), T::Error> {
    let mut p = tx.pos(feed)?.unwrap_or_default();
    p.locked = true;
    p.ready = false;
    p.subscription += 1;
    tx.set_pos(feed, &p)?;
    tx.clear_projection(feed)?;
    if let Some(session) = session_of(feed) {
        tx.set_draft(&session, None)?;
        for i in tx.intents(&IntentState::ALL)? {
            if i.session == session {
                tx.delete_intent(&i.command_id)?;
            }
        }
    }
    Ok(())
}

/// Access was granted again; start from nothing.
pub fn unlock_feed<T: ReplicaTx>(tx: &mut T, feed: &str) -> Result<(), T::Error> {
    if let Some(mut p) = tx.pos(feed)?.filter(|p| p.locked) {
        p.locked = false;
        tx.set_pos(feed, &p)?;
    }
    Ok(())
}

/// The whole device was revoked.
pub fn revoke_all<T: ReplicaTx>(tx: &mut T) -> Result<(), T::Error> {
    for (feed, _) in tx.positions()? {
        revoke_feed(tx, &feed)?;
    }
    // Also wipe drafts belonging to unsubscribed sessions that had no row in `feed`.
    for session in tx.draft_sessions()? {
        tx.set_draft(&session, None)?;
    }
    for i in tx.intents(&IntentState::ALL)? {
        tx.delete_intent(&i.command_id)?;
    }
    Ok(())
}
