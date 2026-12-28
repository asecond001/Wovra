//! Snapshots that are fetched in pages.
//!
//! Home writes all pages of a snapshot at once and never changes them, so what a device puts
//! together is the state at one position `H`, however long it takes. Until the snapshot ends,
//! the events after `H` stay available. The replica collects the pages out of sight and
//! exchanges the projection of that one feed only when all of them are there and check out.

use crate::{
    HomeDb, ReplicaDb, Result, StoreError,
    home::verify_run_gen,
    util::{framed_digest, random_id},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::sync::OnceLock;
use wovra_core::{
    Now,
    home::{Identity, can_read},
    replica::{Applied, ReplicaTx, apply_snapshot},
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Digest32, Feed, decode, encode, envelope, item_key,
    v1::{self, HomeMode, envelope::Body},
};

/// Content per page. Leaves room under the frame limit for what surrounds it.
const PAGE_BYTES: usize = 384 * 1024;
const PAGE_ENTRIES: usize = 256;
/// All snapshots together. Beyond this the oldest go first.
const RETAINED_BYTES: u64 = 64 << 20;
/// Blocks beyond this are left to the history requests that exist for them.
const SNAPSHOT_BYTES: usize = 32 << 20;

/// What a snapshot is bound to. Every field is covered by the digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub snapshot_id: String,
    pub home_id: String,
    pub home_epoch: u64,
    pub device_id: String,
    pub feed: String,
    pub generation: u64,
    pub subscription: u64,
    pub watermark_h: u64,
    pub policy_generation: u64,
    /// On the clock of this run of Home.
    pub expires_at_mono: u64,
    /// The same as a duration, for a device with another clock.
    pub expires_in_ms: u64,
    pub page_count: u64,
    pub total_items: u64,
    pub snapshot_sha256: Digest32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPage {
    pub snapshot_id: String,
    /// From 1.
    pub page_no: u64,
    /// The cursor that leads to this page; empty for the first.
    pub after_key: String,
    /// The cursor to the next page.
    pub last_key: String,
    pub last: bool,
    pub page_sha256: Digest32,
    /// An encoded envelope with a `Snapshot` that holds the entries of this page.
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotRefusal {
    NotAuthorised,
    HomeReadOnly,
    /// Expired, replaced, or no longer continued by the events of the feed. Start over.
    CursorExpired,
    TooLarge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageDiscard {
    Expired,
    /// Left over from a process that has ended.
    Restarted,
    /// The feed was locked, or the rights changed since the snapshot was taken.
    PermissionChanged,
    /// The feed moved to another subscription, generation or Home.
    Superseded,
    FeaturesChanged,
    /// Digests, order or identity do not fit.
    Invalid,
    DiskFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageOutcome {
    /// Ask for the page after this cursor.
    Need { snapshot_id: String, page_no: u64, after_key: String },
    /// The projection was exchanged; go on with the events after this position.
    Applied { watermark: u64 },
    /// All pages are gone. Projection, readiness and position are as before.
    Discarded(StageDiscard),
    /// Nothing is being collected under that id.
    Unknown,
}

fn page_digest(m: (&str, u64), after: &str, last: &str, body: &[u8]) -> Digest32 {
    let parts: [&[u8]; 5] = [m.0.as_bytes(), &m.1.to_be_bytes(), after.as_bytes(), last.as_bytes(), body];
    framed_digest("wovra/snapshot-page/v1", &parts)
}

impl SnapshotManifest {
    fn digest(&self, pages: &[Digest32]) -> Digest32 {
        let numbers = [
            self.home_epoch,
            self.generation,
            self.subscription,
            self.watermark_h,
            self.policy_generation,
            self.expires_at_mono,
            self.page_count,
            self.total_items,
        ]
        .map(u64::to_be_bytes)
        .concat();
        let names = [&self.snapshot_id, &self.home_id, &self.device_id, &self.feed];
        let mut parts: Vec<&[u8]> = names.iter().map(|s| s.as_bytes()).collect();
        parts.push(&numbers);
        parts.extend(pages.iter().map(|p| &p[..]));
        framed_digest("wovra/snapshot/v1", &parts)
    }
}

fn block_key(b: &v1::Block) -> String {
    format!("b/{:020}", b.ord)
}

/// Keys of the entries of a page, in order. `None` for an entry that cannot have one.
fn keys(s: &v1::Snapshot) -> Option<Vec<String>> {
    let blocks = s.blocks.iter().map(|b| Some(block_key(b)));
    blocks.chain(s.items.iter().map(|e| Some(format!("i/{}", item_key(e)?)))).collect()
}

fn digest32(r: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Digest32> {
    r.get::<_, [u8; 32]>(i)
}

// ------------------------------------------------------------------------ Home

const MANIFEST: &str =
    "SELECT snapshot_id, home_id, home_epoch, device_id, feed, generation, subscription, watermark_h,
  policy_generation, expires_at_mono, page_count, total_items, snapshot_sha256 FROM feed_snapshot";

fn manifest_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotManifest> {
    let num = |i| Ok::<_, rusqlite::Error>(r.get::<_, i64>(i)? as u64);
    Ok(SnapshotManifest {
        snapshot_id: r.get(0)?,
        home_id: r.get(1)?,
        home_epoch: num(2)?,
        device_id: r.get(3)?,
        feed: r.get(4)?,
        generation: num(5)?,
        subscription: num(6)?,
        watermark_h: num(7)?,
        policy_generation: num(8)?,
        expires_at_mono: num(9)?,
        expires_in_ms: 0,
        page_count: num(10)?,
        total_items: num(11)?,
        snapshot_sha256: digest32(r, 12)?,
    })
}

/// Up to where the events of a feed may be dropped while snapshots of it are being fetched.
pub(crate) fn compaction_limit(conn: &Connection, feed: &str, now: Now) -> Result<Option<u64>> {
    Ok(conn
        .prepare_cached(
            "SELECT min(watermark_h) FROM feed_snapshot WHERE feed = ?1 AND expires_at_mono > ?2",
        )?
        .query_row(params![feed, now.mono_ms as i64], |r| r.get::<_, Option<i64>>(0))?
        .map(|v| v as u64))
}

/// Erased content must not live on in a copy made for a snapshot.
pub(crate) fn drop_for_feed(tx: &Transaction<'_>, feed: &str) -> Result<()> {
    tx.prepare_cached("DELETE FROM feed_snapshot WHERE feed = ?1")?.execute([feed])?;
    Ok(())
}

impl HomeDb {
    /// Takes a snapshot of a feed for one device and keeps it until it expires. An earlier
    /// snapshot of the same feed for that device ends.
    pub fn open_feed_snapshot(
        &mut self,
        who: &Identity,
        feed: &Feed,
        subscription: u64,
        tail_blocks: usize,
        ttl_ms: u64,
        now: Now,
    ) -> Result<std::result::Result<SnapshotManifest, SnapshotRefusal>> {
        let Some(ws) = self.state.workspace.as_ref().filter(|w| w.id == who.workspace) else {
            return Ok(Err(SnapshotRefusal::NotAuthorised));
        };
        if !self.state.active_device(who).is_some_and(|d| can_read(d, feed)) {
            return Ok(Err(SnapshotRefusal::NotAuthorised));
        }
        if ws.mode == HomeMode::RestoredReadOnly {
            return Ok(Err(SnapshotRefusal::HomeReadOnly));
        }
        let name = feed.to_string();
        let mut m = SnapshotManifest {
            snapshot_id: random_id("fs-")?,
            home_id: ws.home_id.clone(),
            home_epoch: ws.epoch,
            device_id: who.device.clone(),
            feed: name.clone(),
            generation: 0,
            subscription,
            watermark_h: 0,
            policy_generation: ws.policy_generation,
            expires_at_mono: now.mono_ms.saturating_add(ttl_ms).min(i64::MAX as u64),
            expires_in_ms: ttl_ms,
            page_count: 0,
            total_items: 0,
            snapshot_sha256: [0; 32],
        };
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        let f = crate::serve::feed_state(&tx, &name)?;
        (m.generation, m.watermark_h) = (f.generation, f.seq);
        let blocks = crate::serve::tail(&tx, feed, tail_blocks.max(1), SNAPSHOT_BYTES)?;
        let mut items: Vec<(String, v1::Event)> = crate::serve::items(&tx, &name, f.generation, 0)?
            .into_iter()
            .filter_map(|e| Some((format!("i/{}", item_key(&e)?), e)))
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        let (from, to) = (blocks.first().map_or(0, |b| b.ord), blocks.last().map_or(0, |b| b.ord));
        m.total_items = (blocks.len() + items.len()) as u64;

        let empty = || v1::Snapshot {
            feed: name.clone(),
            generation: f.generation,
            subscription,
            watermark: f.seq,
            covers_from: from,
            covers_to: to,
            ..Default::default()
        };
        let mut chunks: Vec<v1::Snapshot> = vec![empty()];
        let mut fill = (0, 0);
        let mut room = |chunks: &mut Vec<v1::Snapshot>, size: usize| {
            if fill.0 >= PAGE_ENTRIES || (fill.0 > 0 && fill.1 + size > PAGE_BYTES) {
                chunks.push(empty());
                fill = (0, 0);
            }
            fill = (fill.0 + 1, fill.1 + size);
        };
        for b in blocks {
            room(&mut chunks, b.text.len() + b.block_id.len() + 64);
            chunks.last_mut().expect("never empty").blocks.push(b);
        }
        for (key, e) in items {
            room(&mut chunks, wovra_protocol::encode_event(&e).len() + key.len());
            chunks.last_mut().expect("never empty").items.push(e);
        }

        let mut after = String::new();
        let mut pages: Vec<(String, String, Digest32, Vec<u8>)> = vec![];
        for (i, chunk) in chunks.into_iter().enumerate() {
            let last = keys(&chunk).and_then(|k| k.last().cloned()).unwrap_or_default();
            let id = format!("{}/{}", m.snapshot_id, i + 1);
            // A single entry can exceed a frame; the wire has no way to split one.
            let Ok(body) = encode(&envelope(&who.workspace, id, Body::Snapshot(chunk))) else {
                return Ok(Err(SnapshotRefusal::TooLarge));
            };
            let digest = page_digest((&m.snapshot_id, i as u64 + 1), &after, &last, &body);
            pages.push((std::mem::replace(&mut after, last.clone()), last, digest, body));
        }
        m.page_count = pages.len() as u64;
        m.snapshot_sha256 = m.digest(&pages.iter().map(|p| p.2).collect::<Vec<_>>());
        let bytes: u64 = pages.iter().map(|p| p.3.len() as u64).sum();
        if bytes > RETAINED_BYTES {
            return Ok(Err(SnapshotRefusal::TooLarge));
        }

        tx.execute(
            "DELETE FROM feed_snapshot WHERE expires_at_mono <= ?1 OR (device_id = ?2 AND feed = ?3)",
            params![now.mono_ms as i64, m.device_id, m.feed],
        )?;
        loop {
            let held: i64 =
                tx.query_row("SELECT coalesce(sum(retained_bytes), 0) FROM feed_snapshot", [], |r| r.get(0))?;
            if held as u64 + bytes <= RETAINED_BYTES {
                break;
            }
            tx.execute(
                "DELETE FROM feed_snapshot WHERE snapshot_id =
                   (SELECT snapshot_id FROM feed_snapshot ORDER BY expires_at_mono, snapshot_id LIMIT 1)",
                [],
            )?;
        }
        tx.execute(
            "INSERT INTO feed_snapshot (snapshot_id, home_id, home_epoch, device_id, feed, generation, subscription, watermark_h,
               policy_generation, expires_at_mono, page_count, total_items, snapshot_sha256, retained_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                m.snapshot_id,
                m.home_id,
                m.home_epoch as i64,
                m.device_id,
                m.feed,
                m.generation as i64,
                m.subscription as i64,
                m.watermark_h as i64,
                m.policy_generation as i64,
                m.expires_at_mono as i64,
                m.page_count as i64,
                m.total_items as i64,
                &m.snapshot_sha256[..],
                bytes as i64
            ],
        )?;
        for (i, (after, last, digest, body)) in pages.iter().enumerate() {
            tx.execute(
                "INSERT INTO feed_snapshot_page (snapshot_id, page_no, after_key, last_key, page_sha256, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![m.snapshot_id, i as i64 + 1, after, last, &digest[..], body],
            )?;
        }
        crate::jobs::commit(tx, self.fault)?;
        Ok(Ok(m))
    }

    /// Whether a snapshot can still be used by that device: nobody else's, not expired, rights
    /// and feed as they were, and the event after its position still there.
    fn check_snapshot(
        &self,
        who: &Identity,
        snapshot_id: &str,
        now: Now,
    ) -> Result<std::result::Result<SnapshotManifest, SnapshotRefusal>> {
        let found = self
            .conn
            .prepare_cached(&format!("{MANIFEST} WHERE snapshot_id = ?1"))?
            .query_row([snapshot_id], manifest_row)
            .optional()?;
        let Some(m) = found else { return Ok(Err(SnapshotRefusal::CursorExpired)) };
        let device = self.state.active_device(who).filter(|d| d.id == m.device_id);
        let feed = m
            .feed
            .parse::<Feed>()
            .map_err(|()| StoreError::Corrupt(format!("invalid feed name in snapshot: {}", m.feed)))?;
        if !device.is_some_and(|d| can_read(d, &feed)) {
            return Ok(Err(SnapshotRefusal::NotAuthorised));
        }
        let ws = self.state.ws();
        let f = crate::serve::feed_state(&self.conn, &m.feed)?;
        let valid = now.mono_ms < m.expires_at_mono
            && (&ws.home_id, ws.epoch, ws.policy_generation)
                == (&m.home_id, m.home_epoch, m.policy_generation)
            && f.generation == m.generation
            && f.trimmed <= m.watermark_h;
        Ok(if valid { Ok(m) } else { Err(SnapshotRefusal::CursorExpired) })
    }

    /// The page after a cursor. Asking again gives the same bytes.
    pub fn feed_snapshot_page(
        &mut self,
        who: &Identity,
        snapshot_id: &str,
        after_key: &str,
        now: Now,
    ) -> Result<std::result::Result<SnapshotPage, SnapshotRefusal>> {
        let m = match self.check_snapshot(who, snapshot_id, now)? {
            Ok(m) => m,
            Err(SnapshotRefusal::CursorExpired) => {
                self.close_feed_snapshot(snapshot_id)?;
                return Ok(Err(SnapshotRefusal::CursorExpired));
            }
            Err(r) => return Ok(Err(r)),
        };
        let page = self
            .conn
            .prepare_cached(
                "SELECT page_no, after_key, last_key, page_sha256, body FROM feed_snapshot_page
                 WHERE snapshot_id = ?1 AND after_key = ?2",
            )?
            .query_row([snapshot_id, after_key], |r| {
                let page_no = r.get::<_, i64>(0)? as u64;
                Ok(SnapshotPage {
                    snapshot_id: snapshot_id.to_owned(),
                    page_no,
                    after_key: r.get(1)?,
                    last_key: r.get(2)?,
                    last: page_no == m.page_count,
                    page_sha256: digest32(r, 3)?,
                    body: r.get(4)?,
                })
            })
            .optional()?;
        Ok(page.ok_or(SnapshotRefusal::CursorExpired))
    }

    /// Ends a snapshot, normally because the device has all of it.
    pub fn close_feed_snapshot(&mut self, snapshot_id: &str) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        tx.execute("DELETE FROM feed_snapshot WHERE snapshot_id = ?1", [snapshot_id])?;
        crate::jobs::commit(tx, self.fault)
    }
}

// --------------------------------------------------------------------- replica

pub(crate) const REPLICA_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS snapshot_stage (feed TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL, home_id TEXT NOT NULL,
  home_epoch INTEGER NOT NULL, device_id TEXT NOT NULL, generation INTEGER NOT NULL, subscription INTEGER NOT NULL,
  watermark INTEGER NOT NULL, policy_generation INTEGER NOT NULL, expires_at_mono INTEGER NOT NULL, page_count INTEGER NOT NULL,
  total_items INTEGER NOT NULL, snapshot_sha256 BLOB NOT NULL, next_page INTEGER NOT NULL, next_cursor TEXT NOT NULL,
  deadline_mono INTEGER NOT NULL, boot TEXT NOT NULL, feature_digest BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS snapshot_stage_page (feed TEXT NOT NULL, page_no INTEGER NOT NULL, after_key TEXT NOT NULL,
  last_key TEXT NOT NULL, page_sha256 BLOB NOT NULL, body BLOB NOT NULL, PRIMARY KEY (feed, page_no)) WITHOUT ROWID;
";

/// Deadlines are on the clock of one process, so pages from another one are worth nothing.
fn boot() -> Result<&'static str> {
    static BOOT: OnceLock<String> = OnceLock::new();
    if BOOT.get().is_none() {
        let _ = BOOT.set(random_id("")?);
    }
    BOOT.get().map(String::as_str).ok_or_else(|| StoreError::Corrupt("no process id".into()))
}

pub(crate) fn drop_stage(tx: &Connection, feed: &str) -> Result<()> {
    tx.prepare_cached("DELETE FROM snapshot_stage_page WHERE feed = ?1")?.execute([feed])?;
    tx.prepare_cached("DELETE FROM snapshot_stage WHERE feed = ?1")?.execute([feed])?;
    Ok(())
}

struct Stage {
    manifest: SnapshotManifest,
    next_page: u64,
    next_cursor: String,
    deadline: u64,
    boot: String,
    features: Vec<u8>,
}

fn load_stage(tx: &Connection, column: &str, value: &str) -> Result<Option<Stage>> {
    Ok(tx
        .prepare_cached(&format!(
            "SELECT snapshot_id, home_id, home_epoch, device_id, feed, generation, subscription, watermark, policy_generation,
               expires_at_mono, page_count, total_items, snapshot_sha256, next_page, next_cursor, deadline_mono, boot, feature_digest
             FROM snapshot_stage WHERE {column} = ?1"
        ))?
        .query_row([value], |r| {
            Ok(Stage {
                manifest: manifest_row(r)?,
                next_page: r.get::<_, i64>(13)? as u64,
                next_cursor: r.get(14)?,
                deadline: r.get::<_, i64>(15)? as u64,
                boot: r.get(16)?,
                features: r.get(17)?,
            })
        })
        .optional()?)
}

fn feature_digest(tx: &impl ReplicaTx<Error = StoreError>) -> Result<Vec<u8>> {
    let features = tx.features()?;
    let parts: Vec<&[u8]> = features.iter().map(|f| f.as_bytes()).collect();
    Ok(framed_digest("wovra/feature-set/v1", &parts).to_vec())
}

/// Whether the feed may still be replaced by this snapshot. Asked for every page, and once more
/// in the transaction that does it.
fn still_wanted(tx: &crate::SqlTx<'_>, m: &SnapshotManifest) -> Result<Option<StageDiscard>> {
    let Some(p) = tx.pos(&m.feed)? else { return Ok(Some(StageDiscard::Superseded)) };
    if p.locked || tx.device_state()?.device_revoked {
        return Ok(Some(StageDiscard::PermissionChanged));
    }
    if let Ok(Feed::Session(session)) = m.feed.parse::<Feed>()
        && let Some(policy) = tx.session_policy(&session)?
        && (policy.locked || policy.pending_wipe_before_gen > 0 || policy.applied_gen > m.policy_generation)
    {
        return Ok(Some(StageDiscard::PermissionChanged));
    }
    let same_home = tx.home()?.is_none_or(|(id, epoch)| (id, epoch) == (m.home_id.clone(), m.home_epoch));
    if p.subscription != m.subscription || m.generation < p.generation || !same_home {
        return Ok(Some(StageDiscard::Superseded));
    }
    Ok(None)
}

impl ReplicaDb {
    /// Starts to collect a snapshot, or says where to go on if it was started already. While
    /// another one that is still good is being collected, that one goes on.
    pub fn begin_snapshot_stage(&mut self, m: &SnapshotManifest, now_mono: u64) -> Result<StageOutcome> {
        let boot = boot()?;
        let device = self.binding()?.map(|b| b.device_id);
        let feed = m.feed.clone();
        self.staged(&feed, |tx| {
            if device.is_some_and(|d| d != m.device_id) || m.page_count == 0 {
                return Ok(StageOutcome::Discarded(StageDiscard::Invalid));
            }
            if let Some(why) = still_wanted(tx, m)? {
                drop_stage(tx.raw(), &m.feed)?;
                return Ok(StageOutcome::Discarded(why));
            }
            let features = feature_digest(tx)?;
            if let Some(old) = load_stage(tx.raw(), "feed", &m.feed)? {
                let good = old.boot == boot
                    && now_mono < old.deadline
                    && old.features == features
                    && still_wanted(tx, &old.manifest)?.is_none();
                if good {
                    return Ok(StageOutcome::Need {
                        snapshot_id: old.manifest.snapshot_id,
                        page_no: old.next_page,
                        after_key: old.next_cursor,
                    });
                }
                drop_stage(tx.raw(), &m.feed)?;
            }
            tx.raw().execute(
                "INSERT INTO snapshot_stage (feed, snapshot_id, home_id, home_epoch, device_id, generation, subscription, watermark,
                   policy_generation, expires_at_mono, page_count, total_items, snapshot_sha256, next_page, next_cursor, deadline_mono,
                   boot, feature_digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, '', ?14, ?15, ?16)",
                params![
                    m.feed,
                    m.snapshot_id,
                    m.home_id,
                    m.home_epoch as i64,
                    m.device_id,
                    m.generation as i64,
                    m.subscription as i64,
                    m.watermark_h as i64,
                    m.policy_generation as i64,
                    m.expires_at_mono as i64,
                    m.page_count as i64,
                    m.total_items as i64,
                    &m.snapshot_sha256[..],
                    now_mono.saturating_add(m.expires_in_ms).min(i64::MAX as u64) as i64,
                    boot,
                    features
                ],
            )?;
            Ok(StageOutcome::Need {
                snapshot_id: m.snapshot_id.clone(),
                page_no: 1,
                after_key: String::new(),
            })
        })
    }

    /// Adds a page. With the last one the projection of this feed, and of no other, is
    /// exchanged in the same transaction. Until then nothing of it can be seen.
    pub fn stage_snapshot_page(&mut self, page: &SnapshotPage, now_mono: u64) -> Result<StageOutcome> {
        let boot = boot()?;
        let stage = self.read(|t| load_stage(t.raw(), "snapshot_id", &page.snapshot_id))?;
        let Some(feed) = stage.map(|s| s.manifest.feed) else { return Ok(StageOutcome::Unknown) };
        self.staged(&feed, |tx| {
            let Some(stage) = load_stage(tx.raw(), "snapshot_id", &page.snapshot_id)? else {
                return Ok(StageOutcome::Unknown);
            };
            let m = &stage.manifest;
            let discard = |tx: &crate::SqlTx<'_>, why| {
                drop_stage(tx.raw(), &m.feed)?;
                Ok(StageOutcome::Discarded(why))
            };
            if stage.boot != boot {
                return discard(tx, StageDiscard::Restarted);
            }
            if now_mono >= stage.deadline {
                return discard(tx, StageDiscard::Expired);
            }
            if let Some(why) = still_wanted(tx, m)? {
                return discard(tx, why);
            }
            if feature_digest(tx)? != stage.features {
                return discard(tx, StageDiscard::FeaturesChanged);
            }
            let digest =
                page_digest((&m.snapshot_id, page.page_no), &page.after_key, &page.last_key, &page.body);
            if digest != page.page_sha256 {
                return discard(tx, StageDiscard::Invalid);
            }
            let need = |page_no, after_key: &str| {
                Ok(StageOutcome::Need {
                    snapshot_id: m.snapshot_id.clone(),
                    page_no,
                    after_key: after_key.to_owned(),
                })
            };
            if page.page_no < stage.next_page {
                // Sent twice. It has to be the same page.
                let known = tx
                    .raw()
                    .prepare_cached(
                        "SELECT 1 FROM snapshot_stage_page WHERE feed = ?1 AND page_no = ?2 AND page_sha256 = ?3",
                    )?
                    .exists(params![m.feed, page.page_no as i64, &digest[..]])?;
                return if known {
                    need(stage.next_page, &stage.next_cursor)
                } else {
                    discard(tx, StageDiscard::Invalid)
                };
            }
            if page.page_no != stage.next_page
                || page.after_key != stage.next_cursor
                || page.last != (page.page_no == m.page_count)
            {
                return discard(tx, StageDiscard::Invalid);
            }
            tx.raw().execute(
                "INSERT INTO snapshot_stage_page (feed, page_no, after_key, last_key, page_sha256, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![m.feed, page.page_no as i64, page.after_key, page.last_key, &digest[..], page.body],
            )?;
            if !page.last {
                tx.raw().execute(
                    "UPDATE snapshot_stage SET next_page = next_page + 1, next_cursor = ?2 WHERE feed = ?1",
                    [&m.feed, &page.last_key],
                )?;
                return need(page.page_no + 1, &page.last_key);
            }

            let Some(snapshot) = assemble(tx.raw(), m)? else { return discard(tx, StageDiscard::Invalid) };
            let applied = apply_snapshot(tx, &snapshot)?;
            drop_stage(tx.raw(), &m.feed)?;
            Ok(match applied {
                Applied::Advanced(_) => {
                    tx.raw().execute(
                        "UPDATE feed SET feature_digest = ?2 WHERE name = ?1",
                        params![m.feed, stage.features],
                    )?;
                    StageOutcome::Applied { watermark: m.watermark_h }
                }
                _ => StageOutcome::Discarded(StageDiscard::Superseded),
            })
        })
    }

    /// Gives up on a snapshot of this feed.
    pub fn discard_snapshot_stage(&mut self, feed: &Feed) -> Result<()> {
        self.write(|tx| drop_stage(tx.raw(), &feed.to_string()))
    }

    /// Runs one step. If the disk is full, that step is undone and all pages are given up, which
    /// makes room again.
    fn staged(
        &mut self,
        feed: &str,
        f: impl FnOnce(&mut crate::SqlTx<'_>) -> Result<StageOutcome>,
    ) -> Result<StageOutcome> {
        match self.write(f) {
            Err(e) if e.is_disk_full() => {
                self.write(|tx| drop_stage(tx.raw(), feed))?;
                Ok(StageOutcome::Discarded(StageDiscard::DiskFull))
            }
            other => other,
        }
    }
}

/// Puts the pages together. `None` if anything about them is not as announced.
fn assemble(tx: &Connection, m: &SnapshotManifest) -> Result<Option<v1::Snapshot>> {
    let mut st = tx.prepare_cached(
        "SELECT page_no, after_key, last_key, page_sha256, body FROM snapshot_stage_page WHERE feed = ?1 ORDER BY page_no",
    )?;
    let mut rows = st.query([&m.feed])?;
    let (mut digests, mut whole, mut cursor) = (vec![], None::<v1::Snapshot>, String::new());
    while let Some(r) = rows.next()? {
        let (no, after, last): (i64, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        let (digest, body): (Digest32, Vec<u8>) = (digest32(r, 3)?, r.get(4)?);
        digests.push(digest);
        if no as usize != digests.len()
            || after != cursor
            || digest != page_digest((&m.snapshot_id, no as u64), &after, &last, &body)
        {
            return Ok(None);
        }
        let Ok(v1::Envelope { body: Some(Body::Snapshot(part)), .. }) = decode(&body, DEFAULT_MAX_FRAME)
        else {
            return Ok(None);
        };
        if (part.feed.as_str(), part.generation, part.subscription, part.watermark)
            != (m.feed.as_str(), m.generation, m.subscription, m.watermark_h)
        {
            return Ok(None);
        }
        // Strictly ascending over all pages: nothing twice, nothing out of place.
        let Some(keys) = keys(&part) else { return Ok(None) };
        for key in keys {
            if key <= cursor {
                return Ok(None);
            }
            cursor = key;
        }
        if cursor != last {
            return Ok(None);
        }
        match &mut whole {
            None => whole = Some(part),
            Some(w) => {
                w.blocks.extend(part.blocks);
                w.items.extend(part.items);
            }
        }
    }
    let complete = whole.as_ref().is_some_and(|w| (w.blocks.len() + w.items.len()) as u64 == m.total_items)
        && digests.len() as u64 == m.page_count
        && m.digest(&digests) == m.snapshot_sha256;
    Ok(whole.filter(|_| complete))
}
