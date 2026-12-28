//! Read side of Home. Each request runs in one read transaction that also
//! re-reads the device record, so a page can never mix data from before a
//! revocation with permissions from after it (or the reverse).

use crate::{Result, StoreError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use std::path::Path;
use wovra_core::{
    digest::WindowDigest,
    home::{Device, FeedState, Identity, Workspace, can_read},
};
use wovra_protocol::{
    Digest32, Feed, MAX_PAGE_BLOCKS, decode_event, item_bytes,
    v1::{self, ErrorCode, envelope::Body},
};

/// Text per reply; leaves room for metadata under the 1 MiB frame cap.
const PAGE_BYTES: usize = 512 * 1024;
const MAX_EVENTS: i64 = 256;

/// Independent read-only connection, usable while the writer commits.
pub struct HomeReader {
    conn: Connection,
}

impl HomeReader {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open_with_flags(
            dir.as_ref().join("home.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(crate::SQLITE_BUSY_TIMEOUT)?;
        Ok(Self { conn })
    }
    pub fn serve(&self, who: &Identity, request: &Body) -> Result<Vec<Body>> {
        serve(&self.conn, who, request)
    }
    pub fn window_digest(&self, who: &Identity) -> Result<WindowSummary> {
        window_digest(&self.conn, who)
    }
}

fn error(code: ErrorCode, feed: &str, message: &str) -> Vec<Body> {
    vec![Body::Error(v1::Error {
        code: code as i32,
        ref_id: feed.to_owned(),
        message: message.to_owned(),
        ..Default::default()
    })]
}

fn device(tx: &Transaction<'_>, who: &Identity) -> Result<Option<Device>> {
    let ws: Option<String> =
        tx.prepare_cached("SELECT body FROM workspace")?.query_row([], |r| r.get(0)).optional()?;
    let Some(ws) = ws else { return Ok(None) };
    if serde_json::from_str::<Workspace>(&ws)?.id != who.workspace {
        return Ok(None);
    }
    let body: Option<String> = tx
        .prepare_cached("SELECT body FROM device WHERE id = ?1")?
        .query_row([&who.device], |r| r.get(0))
        .optional()?;
    Ok(body.map(|b| serde_json::from_str::<Device>(&b)).transpose()?.filter(|d| !d.revoked))
}

pub(crate) fn feed_memory_scope_isolated(tx: &Connection, feed: &Feed) -> Result<bool> {
    let (kind, scope_id) = match feed {
        Feed::MemoryUser => ("user", ""),
        Feed::MemoryProject(p) => ("project", p.as_str()),
        Feed::MemoryTask(t) => ("task", t.as_str()),
        _ => return Ok(false),
    };
    let has_table: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'isolated_memory_scope')",
        [],
        |r| r.get(0),
    )?;
    if !has_table {
        return Ok(false);
    }
    Ok(tx
        .prepare_cached("SELECT 1 FROM isolated_memory_scope WHERE scope_kind = ?1 AND scope_id = ?2")?
        .exists([kind, scope_id])?)
}

pub(crate) fn feed_state(tx: &Connection, name: &str) -> Result<FeedState> {
    let body: Option<String> = tx
        .prepare_cached("SELECT body FROM feed WHERE name = ?1")?
        .query_row([name], |r| r.get(0))
        .optional()?;
    Ok(match body {
        Some(b) => serde_json::from_str(&b)?,
        None => FeedState { generation: 1, ..Default::default() },
    })
}

pub fn serve(conn: &Connection, who: &Identity, request: &Body) -> Result<Vec<Body>> {
    let tx = conn.unchecked_transaction()?;
    let (name, subscription) = match request {
        Body::Subscribe(m) => (&m.feed, m.subscription),
        Body::SnapshotRequest(m) => (&m.feed, m.subscription),
        Body::HistoryRequest(m) => (&m.feed, m.subscription),
        _ => return Ok(error(ErrorCode::InvalidMessage, "", "not a read request")),
    };
    let Ok(feed) = name.parse::<Feed>() else {
        return Ok(error(ErrorCode::InvalidMessage, "", "unknown feed"));
    };
    let Some(device) = device(&tx, who)? else {
        return Ok(error(ErrorCode::Revoked, "", "device is not authorised"));
    };
    if !can_read(&device, &feed) {
        return Ok(error(ErrorCode::Revoked, name, "feed is not authorised"));
    }
    if feed_memory_scope_isolated(&tx, &feed)? {
        return Ok(error(
            ErrorCode::PermissionDenied,
            name,
            "memory scope is isolated pending post-restore deletion watermark verification",
        ));
    }
    let f = feed_state(&tx, name)?;
    match request {
        Body::Subscribe(m) => {
            let after = m.after.unwrap_or_default();
            if after.generation != f.generation || after.seq > f.seq {
                return Ok(error(ErrorCode::CursorExpired, name, "take a snapshot"));
            }
            if after.seq == f.seq {
                return Ok(vec![]);
            }
            let long = f.seq - after.seq > MAX_EVENTS as u64;
            if after.seq < f.trimmed || long {
                match batch(&tx, name, &feed, &f, after.seq, subscription)? {
                    Some(b) => return Ok(vec![b]),
                    None if after.seq < f.trimmed => {
                        return Ok(error(ErrorCode::CursorExpired, name, "take a snapshot"));
                    }
                    None => {}
                }
            }
            let mut st = tx.prepare_cached(
                "SELECT body FROM event WHERE feed = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
            )?;
            let mut q = st.query(params![name, after.seq as i64, MAX_EVENTS])?;
            let mut out = vec![];
            while let Some(r) = q.next()? {
                out.push(Body::Event(decode_event(r.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)?));
            }
            Ok(out)
        }
        Body::SnapshotRequest(m) => {
            let limit = (m.tail_blocks as usize).clamp(1, MAX_PAGE_BLOCKS);
            let blocks = page(&tx, &feed, u64::MAX, limit)?;
            Ok(vec![Body::Snapshot(v1::Snapshot {
                feed: name.clone(),
                generation: f.generation,
                subscription,
                watermark: f.seq,
                covers_from: blocks.first().map_or(0, |b| b.ord),
                covers_to: blocks.last().map_or(0, |b| b.ord),
                blocks,
                items: items(&tx, name, f.generation, 0)?,
            })])
        }
        Body::HistoryRequest(m) => {
            if m.generation != f.generation {
                return Ok(error(ErrorCode::CursorExpired, name, "take a snapshot"));
            }
            let blocks = page(&tx, &feed, m.before_ord, (m.limit as usize).min(MAX_PAGE_BLOCKS))?;
            Ok(vec![Body::HistoryPage(v1::HistoryPage {
                feed: name.clone(),
                generation: f.generation,
                subscription,
                covers_from: blocks.first().map_or(0, |b| b.ord),
                covers_to: blocks.last().map_or(0, |b| b.ord),
                blocks,
            })])
        }
        _ => unreachable!("matched above"),
    }
}

fn wire_block(r: &rusqlite::Row<'_>) -> rusqlite::Result<v1::Block> {
    Ok(v1::Block {
        block_id: r.get(0)?,
        ord: r.get::<_, i64>(1)? as u64,
        rev: r.get::<_, i64>(2)? as u64,
        text: r.get(3)?,
        sealed: r.get(4)?,
        deleted: r.get(5)?,
        author: r.get(6)?,
    })
}

/// Keyset page: up to `limit` blocks before `before`, returned ascending.
fn page(tx: &Connection, feed: &Feed, before: u64, limit: usize) -> Result<Vec<v1::Block>> {
    blocks(tx, feed, before, limit, PAGE_BYTES)
}

/// The last blocks of a feed, ascending; fewer if their text exceeds `max_bytes`.
pub(crate) fn tail(tx: &Connection, feed: &Feed, limit: usize, max_bytes: usize) -> Result<Vec<v1::Block>> {
    blocks(tx, feed, u64::MAX, limit, max_bytes)
}

fn blocks(
    tx: &Connection,
    feed: &Feed,
    before: u64,
    limit: usize,
    max_bytes: usize,
) -> Result<Vec<v1::Block>> {
    let Some(session) = feed.session_id() else { return Ok(vec![]) };
    let mut st = tx.prepare_cached(
        "SELECT block_id, ord, rev, text, sealed, deleted, author FROM block
         WHERE session = ?1 AND ord < ?2 ORDER BY ord DESC LIMIT ?3",
    )?;
    let before = i64::try_from(before).unwrap_or(i64::MAX);
    let mut q = st.query(params![session, before, limit as i64])?;
    let mut out: Vec<v1::Block> = vec![];
    let mut bytes = 0;
    while let Some(r) = q.next()? {
        let b = wire_block(r)?;
        bytes += b.text.len();
        if bytes > max_bytes && !out.is_empty() {
            break;
        }
        out.push(b);
    }
    out.reverse();
    Ok(out)
}

pub(crate) fn items(tx: &Connection, name: &str, generation: u64, after: u64) -> Result<Vec<v1::Event>> {
    let mut st = tx.prepare_cached("SELECT body FROM item WHERE feed = ?1 AND seq > ?2 ORDER BY seq")?;
    let mut q = st.query(params![name, after as i64])?;
    let mut out = vec![];
    while let Some(r) = q.next()? {
        let mut e = decode_event(r.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?)?;
        e.generation = generation;
        out.push(e);
    }
    Ok(out)
}

/// Final values of everything that changed after `after`. None when too large.
fn batch(
    tx: &Transaction<'_>,
    name: &str,
    feed: &Feed,
    f: &FeedState,
    after: u64,
    subscription: u64,
) -> Result<Option<Body>> {
    let mut blocks = vec![];
    if let Some(session) = feed.session_id() {
        let mut st = tx.prepare_cached(
            "SELECT block_id, ord, rev, text, sealed, deleted, author FROM block
             WHERE session = ?1 AND last_seq > ?2 ORDER BY last_seq LIMIT ?3",
        )?;
        let mut bytes = 0;
        let mut q = st.query(params![session, after as i64, MAX_PAGE_BLOCKS as i64 + 1])?;
        while let Some(r) = q.next()? {
            let b = wire_block(r)?;
            bytes += b.text.len();
            blocks.push(b);
            if blocks.len() > MAX_PAGE_BLOCKS || bytes > PAGE_BYTES {
                return Ok(None);
            }
        }
        blocks.sort_by_key(|b| b.ord);
    }
    Ok(Some(Body::CompactedBatch(v1::CompactedBatch {
        feed: name.to_owned(),
        generation: f.generation,
        subscription,
        from_seq: after + 1,
        to_seq: f.seq,
        blocks,
        items: items(tx, name, f.generation, after)?,
    })))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSummary {
    pub digest: Digest32,
    pub blocks: u64,
    pub items: u64,
}

impl From<WindowDigest> for WindowSummary {
    fn from(d: WindowDigest) -> Self {
        let (blocks, items) = (d.blocks, d.items);
        Self { digest: d.finish(), blocks, items }
    }
}

/// Digest of everything the device is authorised to see, in a fixed order.
pub fn window_digest(conn: &Connection, who: &Identity) -> Result<WindowSummary> {
    let tx = conn.unchecked_transaction()?;
    let device = device(&tx, who)?.ok_or_else(|| StoreError::Corrupt("device not authorised".into()))?;
    let mut d = WindowDigest::default();
    let mut st = tx.prepare("SELECT DISTINCT session FROM block ORDER BY session")?;
    let sessions: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    let mut st = tx.prepare(
        "SELECT block_id, ord, rev, text, sealed, deleted, author FROM block WHERE session = ?1 ORDER BY ord",
    )?;
    for s in sessions.iter().filter(|s| can_read(&device, &Feed::session(*s))) {
        let mut q = st.query([s])?;
        while let Some(r) = q.next()? {
            d.block(s, &wire_block(r)?);
        }
    }
    let mut st = tx.prepare("SELECT feed, key, body FROM item ORDER BY feed, key")?;
    let mut q = st.query([])?;
    while let Some(r) = q.next()? {
        let name: String = r.get(0)?;
        if name.parse::<Feed>().is_ok_and(|f| can_read(&device, &f)) {
            let e = decode_event(r.get_ref(2)?.as_blob().map_err(rusqlite::Error::from)?)?;
            d.item(&name, &r.get::<_, String>(1)?, &item_bytes(&e));
        }
    }
    Ok(d.into())
}
