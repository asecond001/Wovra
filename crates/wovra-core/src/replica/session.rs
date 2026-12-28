//! Message-level entry points shared by every client shell.

use super::*;
use std::collections::BTreeSet;
use wovra_protocol::{
    DEFAULT_MAX_FRAME, feed_feature,
    v1::{ErrorCode, envelope::Body},
};

/// What the shell should do after a message was applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Nothing changed on screen.
    Idle,
    /// Reload the visible window of this feed.
    Changed { feed: String },
    /// Behind on this feed; run a sync soon.
    Behind { feed: String },
    /// An intent changed state.
    Intent { command_id: String },
    /// Access to the feed was withdrawn and its data erased.
    Locked { feed: String },
    /// The device was revoked and everything erased. Disconnect.
    DeviceRevoked,
    /// The peer is an older Home than the one we trust. Disconnect.
    OutdatedHome,
}

/// Applies one validated message from Home.
pub fn receive<T: ReplicaTx>(tx: &mut T, body: &Body) -> Result<Next, T::Error> {
    let after = |applied: Applied, feed: &str| match applied {
        Applied::Advanced(_) => Next::Changed { feed: feed.to_owned() },
        Applied::Gap { .. } => Next::Behind { feed: feed.to_owned() },
        _ => Next::Idle,
    };
    Ok(match body {
        Body::Welcome(w) => {
            let Some(h) = &w.home else { return Ok(Next::Idle) };
            if tx.home()?.is_some_and(|(_, seen)| h.epoch < seen) {
                return Ok(Next::OutdatedHome);
            }
            on_welcome(tx, h)?;
            tx.set_features(&w.features.iter().cloned().collect())?;
            Next::Idle
        }
        Body::Event(e) => match apply_event(tx, e)? {
            Applied::NeedSnapshot => {
                if tx.pos(&e.feed)?.is_some_and(|p| p.ready) {
                    begin_subscription(tx, &e.feed)?;
                }
                Next::Behind { feed: e.feed.clone() }
            }
            a => after(a, &e.feed),
        },
        Body::Snapshot(s) => after(apply_snapshot(tx, s)?, &s.feed),
        Body::HistoryPage(h) => after(apply_history(tx, h)?, &h.feed),
        Body::CompactedBatch(c) => after(apply_batch(tx, c)?, &c.feed),
        Body::Accepted(a) => {
            on_accepted(tx, a)?;
            Next::Intent { command_id: a.command_id.clone() }
        }
        Body::QueryResult(q) => {
            on_query_result(tx, q)?;
            Next::Intent { command_id: q.command_id.clone() }
        }
        Body::Error(e) => {
            let code = ErrorCode::try_from(e.code).unwrap_or_default();
            let is_feed = e.ref_id.parse::<Feed>().is_ok();
            match code {
                ErrorCode::Revoked if e.ref_id.is_empty() => {
                    revoke_all(tx)?;
                    Next::DeviceRevoked
                }
                ErrorCode::Revoked if is_feed => {
                    revoke_feed(tx, &e.ref_id)?;
                    Next::Locked { feed: e.ref_id.clone() }
                }
                ErrorCode::CursorExpired if is_feed => {
                    if tx.pos(&e.ref_id)?.is_some_and(|p| p.ready) {
                        begin_subscription(tx, &e.ref_id)?;
                    }
                    Next::Behind { feed: e.ref_id.clone() }
                }
                _ => {
                    on_error(tx, e)?;
                    Next::Intent { command_id: e.ref_id.clone() }
                }
            }
        }
        _ => Next::Idle,
    })
}

/// Forgets what the last peer offered. Call it when a connection starts: until its `Welcome`,
/// nothing that needs a feature may be sent.
pub fn begin_connection<T: ReplicaTx>(tx: &mut T) -> Result<(), T::Error> {
    if tx.features()?.is_empty() { Ok(()) } else { tx.set_features(&BTreeSet::new()) }
}

/// First message on every connection.
pub fn hello<T: ReplicaTx>(tx: &T) -> Result<Body, T::Error> {
    let cursors = tx
        .positions()?
        .into_iter()
        .filter(|(_, p)| p.ready && !p.locked)
        .map(|(f, p)| (f, v1::Cursor { generation: p.generation, seq: p.seq }))
        .collect();
    Ok(Body::Hello(v1::Hello {
        versions: vec![wovra_protocol::PROTOCOL_VERSION],
        features: wovra_protocol::CLIENT_ENABLED_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
        max_frame_bytes: DEFAULT_MAX_FRAME as u32,
        cursors,
        known_home: tx.home()?.map(|(home_id, epoch)| v1::HomeIdentity { home_id, epoch }),
    }))
}

/// Requests that bring `feeds` up to date, in the order given (put the visible
/// session first). Tail before history; safe to repeat at any time. Feeds that need a feature
/// the peer does not offer are left out.
pub fn sync_requests<T: ReplicaTx>(
    tx: &mut T,
    feeds: &[Feed],
    tail: u32,
    page: u32,
) -> Result<Vec<Body>, T::Error> {
    let mut out = vec![];
    let offered = tx.features()?;
    for feed in feeds {
        if feed_feature(feed).is_some_and(|f| !offered.contains(f)) {
            continue;
        }
        let name = feed.to_string();
        let p = match tx.pos(&name)? {
            Some(p) if p.locked => continue,
            Some(p) => p,
            None => begin_subscription(tx, &name)?,
        };
        if !p.ready {
            out.push(Body::SnapshotRequest(v1::SnapshotRequest {
                feed: name,
                subscription: p.subscription,
                tail_blocks: tail,
            }));
            continue;
        }
        out.push(Body::Subscribe(v1::Subscribe {
            feed: name,
            subscription: p.subscription,
            after: Some(v1::Cursor { generation: p.generation, seq: p.seq }),
        }));
        if let Some(session) = feed.session_id() {
            out.extend(next_backfill(tx, session, page)?.map(Body::HistoryRequest));
        }
    }
    Ok(out)
}

/// Commands to send now. While intents from a replaced Home are unresolved, only
/// queries go out.
pub fn outgoing<T: ReplicaTx>(tx: &mut T, max: usize) -> Result<Vec<Body>, T::Error> {
    let stale = stale_intents(tx)?;
    if !stale.is_empty() {
        return Ok(stale
            .into_iter()
            .take(max)
            .map(|command_id| Body::Query(v1::Query { command_id }))
            .collect());
    }
    Ok(take_sendable(tx, max)?.into_iter().map(Body::Command).collect())
}
