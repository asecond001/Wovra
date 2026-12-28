//! Snapshots that are fetched in pages.
//!
//! Home writes all pages of a snapshot at once and never changes them, so what a device puts
//! together is the state at one position `H`, however long it takes. Until the snapshot ends,
//! the events after `H` stay available. The replica collects the pages out of sight and
//! exchanges the projection of that one feed only when all of them — plus any externalized
//! oversized entries — are present and verified.
//!
//! Every encoded snapshot page strictly respects `min(negotiated_max_frame, 512 KiB)`. Any
//! individual entry too large to fit inside that cap is externalized into `ObjectStore` under a
//! scoped `feed_object_grant` / `feed_object_ref` bound to `(snapshot_id, device_id, feed,
//! generation, expires_at_mono)` and must be retrieved and verified before projection swap.

use crate::{
    HomeDb, ObjectKind, ReplicaDb, Result, StoreError,
    home::{register_object, verify_run_gen},
    util::{framed_digest, random_id},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use wovra_core::{
    Now,
    home::{Identity, can_read},
    replica::{Applied, ReplicaTx, apply_snapshot},
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Digest32, Feed, decode, decode_event, encode, encode_event, envelope, hex, item_key,
    raw_bytes, sha256,
    v1::{self, HomeMode, envelope::Body},
};

/// Hard per-page encoded wire cap (512 KiB, contracts §3.9 rule 4).
pub const SNAPSHOT_MAX_PAGE_BYTES: usize = 512 * 1024;
const PAGE_ENTRIES: usize = 256;
/// All snapshots together. Beyond this the oldest go first.
const RETAINED_BYTES: u64 = 64 << 20;
/// Blocks beyond this are left to the history requests that exist for them.
const SNAPSHOT_BYTES: usize = 32 << 20;

/// Scoped external object reference for a single snapshot entry whose encoded representation
/// exceeds `min(negotiated_max_frame, 512 KiB)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotExternalItemRef {
    pub snapshot_id: String,
    pub device_id: String,
    pub feed: String,
    pub generation: u64,
    pub item_key: String,
    pub seq: u64,
    /// `"snapshot_event"` or `"snapshot_block"`.
    pub kind: String,
    pub sha256: String,
    pub byte_len: u64,
    pub expires_at_mono: u64,
}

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
    /// Oversized entries externalized into `ObjectStore` under this snapshot's scoped grant.
    pub external_refs: Vec<SnapshotExternalItemRef>,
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
    /// An encoded envelope with a `Snapshot` that holds the inline entries of this page.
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
    /// All pages received; fetch and stage these verified externalized objects before swap.
    NeedExternal { snapshot_id: String, missing: Vec<SnapshotExternalItemRef> },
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
        let ext_encoded: Vec<Vec<u8>> = self
            .external_refs
            .iter()
            .map(|r| {
                framed_digest(
                    "wovra/snapshot-ext/v1",
                    &[
                        r.kind.as_bytes(),
                        r.item_key.as_bytes(),
                        &r.seq.to_be_bytes(),
                        r.sha256.as_bytes(),
                        &r.byte_len.to_be_bytes(),
                    ],
                )
                .to_vec()
            })
            .collect();
        parts.extend(ext_encoded.iter().map(Vec::as_slice));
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

fn encode_chunk_within(
    workspace: &str,
    msg_id: &str,
    chunk: &v1::Snapshot,
    frame_cap: usize,
) -> Option<Vec<u8>> {
    let body = encode(&envelope(workspace, msg_id, Body::Snapshot(chunk.clone()))).ok()?;
    (body.len() <= frame_cap).then_some(body)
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
        external_refs: vec![],
    })
}

fn load_external_refs(conn: &Connection, m: &SnapshotManifest) -> Result<Vec<SnapshotExternalItemRef>> {
    let mut st = conn.prepare_cached(
        "SELECT r.kind, r.item_key, r.seq, r.sha256, coalesce(o.size, 0)
         FROM feed_object_ref r
         LEFT JOIN object o ON o.digest = r.sha256
         WHERE r.grant_id = ?1
         ORDER BY r.kind, r.item_key, r.seq",
    )?;
    let rows = st.query_map([&m.snapshot_id], |r| {
        Ok(SnapshotExternalItemRef {
            snapshot_id: m.snapshot_id.clone(),
            device_id: m.device_id.clone(),
            feed: m.feed.clone(),
            generation: m.generation,
            kind: r.get(0)?,
            item_key: r.get(1)?,
            seq: r.get::<_, i64>(2)? as u64,
            sha256: r.get(3)?,
            byte_len: r.get::<_, i64>(4)? as u64,
            expires_at_mono: m.expires_at_mono,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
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
    /// Takes a snapshot of a feed for one device using the default `min(DEFAULT_MAX_FRAME, 512 KiB)`
    /// page cap. If an unexpired matching snapshot already exists for `(device, feed, generation,
    /// subscription)`, reuses it without breaking earlier cursors or `H+1` retention.
    pub fn open_feed_snapshot(
        &mut self,
        who: &Identity,
        feed: &Feed,
        subscription: u64,
        tail_blocks: usize,
        ttl_ms: u64,
        now: Now,
    ) -> Result<std::result::Result<SnapshotManifest, SnapshotRefusal>> {
        self.open_feed_snapshot_with_max_frame(
            who,
            feed,
            subscription,
            tail_blocks,
            ttl_ms,
            DEFAULT_MAX_FRAME,
            now,
        )
    }

    /// Takes a snapshot of a feed for one device enforcing `encoded_page_bytes <=
    /// min(negotiated_max_frame, 512 KiB)` and externalizing any single oversized entry into a
    /// scoped `ObjectStore` reference.
    #[allow(clippy::too_many_arguments)]
    pub fn open_feed_snapshot_with_max_frame(
        &mut self,
        who: &Identity,
        feed: &Feed,
        subscription: u64,
        tail_blocks: usize,
        ttl_ms: u64,
        negotiated_max_frame: usize,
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
        let frame_cap = negotiated_max_frame.min(SNAPSHOT_MAX_PAGE_BYTES);
        if frame_cap < 1024 {
            return Ok(Err(SnapshotRefusal::TooLarge));
        }

        let name = feed.to_string();
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        verify_run_gen(&tx, self.run_gen)?;
        if crate::serve::feed_memory_scope_isolated(&tx, feed)? {
            return Ok(Err(SnapshotRefusal::NotAuthorised));
        }
        let f = crate::serve::feed_state(&tx, &name)?;

        // Drop only expired snapshots first.
        tx.execute("DELETE FROM feed_snapshot WHERE expires_at_mono <= ?1", [now.mono_ms as i64])?;

        // Reuse an unexpired matching snapshot for (device_id, feed, max_frame_bytes, generation,
        // subscription, policy_generation) ONLY when every cached page fits within `frame_cap`,
        // without invalidating any earlier cursor or H+1 retention pin!
        let existing_snap = tx
            .prepare_cached(&format!(
                "{MANIFEST} WHERE device_id = ?1 AND feed = ?2 AND max_frame_bytes = ?3"
            ))?
            .query_row(params![&who.device, &name, frame_cap as i64], manifest_row)
            .optional()?;
        if let Some(mut existing) = existing_snap {
            let max_page_bytes: i64 = tx.query_row(
                "SELECT coalesce(max(length(body)), 0) FROM feed_snapshot_page WHERE snapshot_id = ?1",
                [&existing.snapshot_id],
                |r| r.get(0),
            )?;
            let matches = existing.home_id == ws.home_id
                && existing.home_epoch == ws.epoch
                && existing.generation == f.generation
                && existing.subscription == subscription
                && existing.policy_generation == ws.policy_generation
                && f.trimmed <= existing.watermark_h
                && now.mono_ms < existing.expires_at_mono
                && (max_page_bytes as usize) <= frame_cap;
            if matches {
                existing.expires_in_ms = existing.expires_at_mono.saturating_sub(now.mono_ms);
                existing.external_refs = load_external_refs(&tx, &existing)?;
                tx.commit()?;
                return Ok(Ok(existing));
            }
        }

        let mut m = SnapshotManifest {
            snapshot_id: random_id("fs-")?,
            home_id: ws.home_id.clone(),
            home_epoch: ws.epoch,
            device_id: who.device.clone(),
            feed: name.clone(),
            generation: f.generation,
            subscription,
            watermark_h: f.seq,
            policy_generation: ws.policy_generation,
            expires_at_mono: now.mono_ms.saturating_add(ttl_ms).min(i64::MAX as u64),
            expires_in_ms: ttl_ms,
            page_count: 0,
            total_items: 0,
            snapshot_sha256: [0; 32],
            external_refs: vec![],
        };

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
        let mut external_refs: Vec<SnapshotExternalItemRef> = vec![];
        // Measure encoded page size strictly against `frame_cap` using a generous placeholder id.
        let probe_id = format!("{}/999999", m.snapshot_id);

        for b in blocks {
            let cur = chunks.last_mut().expect("never empty");
            let cur_count = cur.blocks.len() + cur.items.len();
            let mut single = empty();
            single.blocks.push(b.clone());
            let single_raw = raw_bytes(&envelope(&who.workspace, &probe_id, Body::Snapshot(single.clone())));
            if single_raw.len() > frame_cap {
                // Single block exceeds frame_cap -> externalize into ObjectStore!
                let sha = self.objects.put(&single_raw)?;
                register_object(&tx, &sha, single_raw.len() as u64, ObjectKind::SnapshotBlock)?;
                external_refs.push(SnapshotExternalItemRef {
                    snapshot_id: m.snapshot_id.clone(),
                    device_id: m.device_id.clone(),
                    feed: m.feed.clone(),
                    generation: m.generation,
                    item_key: block_key(&b),
                    seq: b.ord,
                    kind: "snapshot_block".into(),
                    sha256: sha,
                    byte_len: single_raw.len() as u64,
                    expires_at_mono: m.expires_at_mono,
                });
                continue;
            }
            if cur_count >= PAGE_ENTRIES {
                chunks.push(single);
            } else {
                cur.blocks.push(b);
                if raw_bytes(&envelope(&who.workspace, &probe_id, Body::Snapshot(cur.clone()))).len()
                    > frame_cap
                {
                    let popped = cur.blocks.pop().expect("just pushed");
                    let mut next_chunk = empty();
                    next_chunk.blocks.push(popped);
                    chunks.push(next_chunk);
                }
            }
        }

        for (key, e) in items {
            let cur = chunks.last_mut().expect("never empty");
            let cur_count = cur.blocks.len() + cur.items.len();
            let mut single = empty();
            single.items.push(e.clone());
            let single_env_len =
                raw_bytes(&envelope(&who.workspace, &probe_id, Body::Snapshot(single.clone()))).len();
            if single_env_len > frame_cap {
                // Single event exceeds frame_cap -> externalize into ObjectStore!
                let raw = encode_event(&e);
                let sha = self.objects.put(&raw)?;
                register_object(&tx, &sha, raw.len() as u64, ObjectKind::SnapshotEvent)?;
                external_refs.push(SnapshotExternalItemRef {
                    snapshot_id: m.snapshot_id.clone(),
                    device_id: m.device_id.clone(),
                    feed: m.feed.clone(),
                    generation: m.generation,
                    item_key: key,
                    seq: e.seq,
                    kind: "snapshot_event".into(),
                    sha256: sha,
                    byte_len: raw.len() as u64,
                    expires_at_mono: m.expires_at_mono,
                });
                continue;
            }
            if cur_count >= PAGE_ENTRIES {
                chunks.push(single);
            } else {
                cur.items.push(e);
                if raw_bytes(&envelope(&who.workspace, &probe_id, Body::Snapshot(cur.clone()))).len()
                    > frame_cap
                {
                    let popped = cur.items.pop().expect("just pushed");
                    let mut next_chunk = empty();
                    next_chunk.items.push(popped);
                    chunks.push(next_chunk);
                }
            }
        }

        let mut after = String::new();
        let mut pages: Vec<(String, String, Digest32, Vec<u8>)> = vec![];
        for (i, chunk) in chunks.into_iter().enumerate() {
            let last = keys(&chunk).and_then(|k| k.last().cloned()).unwrap_or_else(|| after.clone());
            let id = format!("{}/{}", m.snapshot_id, i + 1);
            let Some(body) = encode_chunk_within(&who.workspace, &id, &chunk, frame_cap) else {
                return Ok(Err(SnapshotRefusal::TooLarge));
            };
            let digest = page_digest((&m.snapshot_id, i as u64 + 1), &after, &last, &body);
            pages.push((std::mem::replace(&mut after, last.clone()), last, digest, body));
        }
        external_refs
            .sort_by(|a, b| a.kind.cmp(&b.kind).then(a.item_key.cmp(&b.item_key)).then(a.seq.cmp(&b.seq)));
        m.page_count = pages.len() as u64;
        m.external_refs = external_refs;
        m.snapshot_sha256 = m.digest(&pages.iter().map(|p| p.2).collect::<Vec<_>>());
        let bytes: u64 = pages.iter().map(|p| p.3.len() as u64).sum();
        if bytes > RETAINED_BYTES {
            return Ok(Err(SnapshotRefusal::TooLarge));
        }

        tx.execute(
            "DELETE FROM feed_snapshot WHERE device_id = ?1 AND feed = ?2 AND max_frame_bytes = ?3",
            params![m.device_id, m.feed, frame_cap as i64],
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
               policy_generation, expires_at_mono, page_count, total_items, snapshot_sha256, retained_bytes, max_frame_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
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
                bytes as i64,
                frame_cap as i64
            ],
        )?;
        for (i, (after, last, digest, body)) in pages.iter().enumerate() {
            tx.execute(
                "INSERT INTO feed_snapshot_page (snapshot_id, page_no, after_key, last_key, page_sha256, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![m.snapshot_id, i as i64 + 1, after, last, &digest[..], body],
            )?;
        }
        if !m.external_refs.is_empty() {
            tx.execute(
                "INSERT INTO feed_object_grant (grant_id, source_kind, snapshot_id, device_id, feed, generation,
                   from_seq, to_seq, projection_digest, policy_generation, home_epoch, expires_at_mono)
                 VALUES (?1, 'snapshot', ?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6, ?7, ?8)",
                params![
                    m.snapshot_id,
                    m.device_id,
                    m.feed,
                    m.generation as i64,
                    &m.snapshot_sha256[..],
                    m.policy_generation as i64,
                    m.home_epoch as i64,
                    m.expires_at_mono as i64,
                ],
            )?;
            for ext in &m.external_refs {
                tx.execute(
                    "INSERT INTO feed_object_ref (grant_id, sha256, kind, item_key, seq)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![m.snapshot_id, ext.sha256, ext.kind, ext.item_key, ext.seq as i64],
                )?;
            }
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
        let Some(mut m) = found else { return Ok(Err(SnapshotRefusal::CursorExpired)) };
        let device = self.state.active_device(who).filter(|d| d.id == m.device_id);
        let feed = m
            .feed
            .parse::<Feed>()
            .map_err(|()| StoreError::Corrupt(format!("invalid feed name in snapshot: {}", m.feed)))?;
        if !device.is_some_and(|d| can_read(d, &feed))
            || crate::serve::feed_memory_scope_isolated(&self.conn, &feed)?
        {
            return Ok(Err(SnapshotRefusal::NotAuthorised));
        }
        let ws = self.state.ws();
        let f = crate::serve::feed_state(&self.conn, &m.feed)?;
        let valid = now.mono_ms < m.expires_at_mono
            && (&ws.home_id, ws.epoch, ws.policy_generation)
                == (&m.home_id, m.home_epoch, m.policy_generation)
            && f.generation == m.generation
            && f.trimmed <= m.watermark_h;
        if !valid {
            return Ok(Err(SnapshotRefusal::CursorExpired));
        }
        m.external_refs = load_external_refs(&self.conn, &m)?;
        Ok(Ok(m))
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

    /// Fetches a verified externalized entry bound to an active `snapshot_id` via its scoped
    /// `feed_object_grant` / `feed_object_ref` (never uses review authorization).
    pub fn fetch_snapshot_external_object(
        &self,
        who: &Identity,
        snapshot_id: &str,
        object_sha256: &str,
        now: Now,
    ) -> Result<std::result::Result<Vec<u8>, SnapshotRefusal>> {
        let m = match self.check_snapshot(who, snapshot_id, now)? {
            Ok(m) => m,
            Err(r) => return Ok(Err(r)),
        };
        let granted: bool = self
            .conn
            .prepare_cached(
                "SELECT EXISTS(
                   SELECT 1 FROM feed_object_grant g
                   JOIN feed_object_ref r USING (grant_id)
                   WHERE g.grant_id = ?1 AND g.device_id = ?2 AND g.feed = ?3
                     AND g.generation = ?4 AND g.policy_generation = ?5
                     AND g.home_epoch = ?6 AND g.expires_at_mono > ?7
                     AND r.sha256 = ?8
                 )",
            )?
            .query_row(
                params![
                    m.snapshot_id,
                    who.device,
                    m.feed,
                    m.generation as i64,
                    m.policy_generation as i64,
                    m.home_epoch as i64,
                    now.mono_ms as i64,
                    object_sha256,
                ],
                |r| r.get(0),
            )?;
        if !granted {
            return Ok(Err(SnapshotRefusal::NotAuthorised));
        }
        Ok(Ok(self.objects.get(object_sha256)?))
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
CREATE TABLE IF NOT EXISTS snapshot_stage_external (feed TEXT NOT NULL, sha256 TEXT NOT NULL, kind TEXT NOT NULL,
  item_key TEXT NOT NULL, seq INTEGER NOT NULL, byte_len INTEGER NOT NULL, verified_body BLOB,
  PRIMARY KEY (feed, sha256)) WITHOUT ROWID;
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
    tx.prepare_cached("DELETE FROM snapshot_stage_external WHERE feed = ?1")?.execute([feed])?;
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

fn load_stage_external_refs(tx: &Connection, m: &SnapshotManifest) -> Result<Vec<SnapshotExternalItemRef>> {
    let mut st = tx.prepare_cached(
        "SELECT kind, item_key, seq, sha256, byte_len
         FROM snapshot_stage_external WHERE feed = ?1
         ORDER BY kind, item_key, seq",
    )?;
    let rows = st.query_map([&m.feed], |r| {
        Ok(SnapshotExternalItemRef {
            snapshot_id: m.snapshot_id.clone(),
            device_id: m.device_id.clone(),
            feed: m.feed.clone(),
            generation: m.generation,
            kind: r.get(0)?,
            item_key: r.get(1)?,
            seq: r.get::<_, i64>(2)? as u64,
            sha256: r.get(3)?,
            byte_len: r.get::<_, i64>(4)? as u64,
            expires_at_mono: m.expires_at_mono,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn missing_stage_external_refs(
    tx: &Connection,
    m: &SnapshotManifest,
) -> Result<Vec<SnapshotExternalItemRef>> {
    let mut st = tx.prepare_cached(
        "SELECT kind, item_key, seq, sha256, byte_len
         FROM snapshot_stage_external WHERE feed = ?1 AND verified_body IS NULL
         ORDER BY kind, item_key, seq",
    )?;
    let rows = st.query_map([&m.feed], |r| {
        Ok(SnapshotExternalItemRef {
            snapshot_id: m.snapshot_id.clone(),
            device_id: m.device_id.clone(),
            feed: m.feed.clone(),
            generation: m.generation,
            kind: r.get(0)?,
            item_key: r.get(1)?,
            seq: r.get::<_, i64>(2)? as u64,
            sha256: r.get(3)?,
            byte_len: r.get::<_, i64>(4)? as u64,
            expires_at_mono: m.expires_at_mono,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn load_stage(tx: &Connection, column: &str, value: &str) -> Result<Option<Stage>> {
    let row = tx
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
        .optional()?;
    let Some(mut stage) = row else { return Ok(None) };
    stage.manifest.external_refs = load_stage_external_refs(tx, &stage.manifest)?;
    Ok(Some(stage))
}

fn feature_digest(tx: &impl ReplicaTx<Error = StoreError>) -> Result<Vec<u8>> {
    let features = tx.features()?;
    let parts: Vec<&[u8]> = features.iter().map(|f| f.as_bytes()).collect();
    Ok(framed_digest("wovra/feature-set/v1", &parts).to_vec())
}

/// Whether the feed may still be replaced by this snapshot. Asked for every page, external
/// object, and once more in the transaction that swaps the projection.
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

fn try_finalize_stage(tx: &mut crate::SqlTx<'_>, stage: &Stage) -> Result<StageOutcome> {
    let m = &stage.manifest;
    let missing = missing_stage_external_refs(tx.raw(), m)?;
    if !missing.is_empty() {
        return Ok(StageOutcome::NeedExternal { snapshot_id: m.snapshot_id.clone(), missing });
    }
    let Some(snapshot) = assemble(tx.raw(), m)? else {
        drop_stage(tx.raw(), &m.feed)?;
        return Ok(StageOutcome::Discarded(StageDiscard::Invalid));
    };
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
                    if old.next_page > old.manifest.page_count {
                        let missing = missing_stage_external_refs(tx.raw(), &old.manifest)?;
                        return Ok(StageOutcome::NeedExternal {
                            snapshot_id: old.manifest.snapshot_id,
                            missing,
                        });
                    }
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
            for ext in &m.external_refs {
                if ext.snapshot_id != m.snapshot_id
                    || ext.device_id != m.device_id
                    || ext.feed != m.feed
                    || ext.generation != m.generation
                {
                    drop_stage(tx.raw(), &m.feed)?;
                    return Ok(StageOutcome::Discarded(StageDiscard::Invalid));
                }
                tx.raw().execute(
                    "INSERT INTO snapshot_stage_external (feed, sha256, kind, item_key, seq, byte_len, verified_body)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                    params![m.feed, ext.sha256, ext.kind, ext.item_key, ext.seq as i64, ext.byte_len as i64],
                )?;
            }
            Ok(StageOutcome::Need {
                snapshot_id: m.snapshot_id.clone(),
                page_no: 1,
                after_key: String::new(),
            })
        })
    }

    /// Adds a page. With the last page (and once all externalized objects are verified), the
    /// projection of this feed — and of no other — is exchanged in the same transaction.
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
            if page.body.len() > SNAPSHOT_MAX_PAGE_BYTES {
                return discard(tx, StageDiscard::Invalid);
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
                    if stage.next_page > m.page_count {
                        let missing = missing_stage_external_refs(tx.raw(), m)?;
                        Ok(StageOutcome::NeedExternal { snapshot_id: m.snapshot_id.clone(), missing })
                    } else {
                        need(stage.next_page, &stage.next_cursor)
                    }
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
            tx.raw().execute(
                "UPDATE snapshot_stage SET next_page = next_page + 1, next_cursor = ?2 WHERE feed = ?1",
                [&m.feed, &page.last_key],
            )?;
            if !page.last {
                return need(page.page_no + 1, &page.last_key);
            }
            try_finalize_stage(tx, &stage)
        })
    }

    /// Stages and verifies an externalized oversized entry for an in-progress snapshot.
    /// Verifies exact SHA-256, byte length, and decoded `item_key` / `seq` before storing; swaps
    /// the target feed's projection atomically once all pages and external objects are verified.
    pub fn stage_snapshot_external_object(
        &mut self,
        snapshot_id: &str,
        object_sha256: &str,
        bytes: &[u8],
        now_mono: u64,
    ) -> Result<StageOutcome> {
        let boot = boot()?;
        let stage = self.read(|t| load_stage(t.raw(), "snapshot_id", snapshot_id))?;
        let Some(feed) = stage.map(|s| s.manifest.feed) else { return Ok(StageOutcome::Unknown) };
        self.staged(&feed, |tx| {
            let Some(stage) = load_stage(tx.raw(), "snapshot_id", snapshot_id)? else {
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
            let expected: Option<(String, String, i64, i64)> = tx
                .raw()
                .prepare_cached(
                    "SELECT kind, item_key, seq, byte_len FROM snapshot_stage_external
                     WHERE feed = ?1 AND sha256 = ?2",
                )?
                .query_row([&m.feed, object_sha256], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .optional()?;
            let Some((kind, exp_key, exp_seq, exp_len)) = expected else {
                return discard(tx, StageDiscard::Invalid);
            };
            if bytes.len() as i64 != exp_len || hex(&sha256(bytes)) != object_sha256 {
                return discard(tx, StageDiscard::Invalid);
            }
            // Verify decoded payload matches the referenced key and seq.
            match kind.as_str() {
                "snapshot_event" => {
                    let Ok(ev) = decode_event(bytes) else {
                        return discard(tx, StageDiscard::Invalid);
                    };
                    let got_key = item_key(&ev).map(|k| format!("i/{k}"));
                    if got_key.as_deref() != Some(exp_key.as_str())
                        || ev.seq as i64 != exp_seq
                        || ev.feed != m.feed
                        || ev.generation != m.generation
                    {
                        return discard(tx, StageDiscard::Invalid);
                    }
                }
                "snapshot_block" => {
                    let Ok(v1::Envelope { body: Some(Body::Snapshot(part)), .. }) =
                        decode(bytes, bytes.len())
                    else {
                        return discard(tx, StageDiscard::Invalid);
                    };
                    if part.blocks.len() != 1
                        || block_key(&part.blocks[0]) != exp_key
                        || part.blocks[0].ord as i64 != exp_seq
                        || part.feed != m.feed
                    {
                        return discard(tx, StageDiscard::Invalid);
                    }
                }
                _ => return discard(tx, StageDiscard::Invalid),
            }
            tx.raw().execute(
                "UPDATE snapshot_stage_external SET verified_body = ?3 WHERE feed = ?1 AND sha256 = ?2",
                params![m.feed, object_sha256, bytes],
            )?;
            if stage.next_page <= m.page_count {
                return Ok(StageOutcome::Need {
                    snapshot_id: m.snapshot_id.clone(),
                    page_no: stage.next_page,
                    after_key: stage.next_cursor,
                });
            }
            try_finalize_stage(tx, &stage)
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

/// Puts the pages and verified externalized objects together. `None` if anything about them is
/// not as announced.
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
            || body.len() > SNAPSHOT_MAX_PAGE_BYTES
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
        // Strictly ascending over all inline pages: nothing twice, nothing out of place.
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

    // Merge verified externalized entries into `whole`.
    if let Some(w) = &mut whole {
        let mut ext_st = tx.prepare_cached(
            "SELECT kind, verified_body FROM snapshot_stage_external WHERE feed = ?1 ORDER BY kind, item_key, seq",
        )?;
        let mut ext_rows = ext_st.query([&m.feed])?;
        while let Some(r) = ext_rows.next()? {
            let kind: String = r.get(0)?;
            let Some(bytes): Option<Vec<u8>> = r.get(1)? else { return Ok(None) };
            match kind.as_str() {
                "snapshot_event" => {
                    let Ok(ev) = decode_event(&bytes) else { return Ok(None) };
                    w.items.push(ev);
                }
                "snapshot_block" => {
                    let Ok(v1::Envelope { body: Some(Body::Snapshot(part)), .. }) =
                        decode(&bytes, bytes.len())
                    else {
                        return Ok(None);
                    };
                    w.blocks.extend(part.blocks);
                }
                _ => return Ok(None),
            }
        }
    }

    let complete = whole.as_ref().is_some_and(|w| (w.blocks.len() + w.items.len()) as u64 == m.total_items)
        && digests.len() as u64 == m.page_count
        && m.digest(&digests) == m.snapshot_sha256;
    Ok(complete.then_some(whole).flatten())
}
