//! Consistency check and latency measurements on the fixed data set.

use crate::{
    WS,
    dataset::{self, BLOCKS, SEED, SESSION, sync},
    rng::Rng,
};
use serde::Serialize;
use std::{path::Path, time::Instant};
use wovra_core::{home::Identity, replica};
use wovra_protocol::{
    Feed, hex,
    v1::{self, command::Kind, envelope::Body},
};
use wovra_store::{Durability, HomeReader, ReplicaDb, StoreError, window_digest};

type R<T = ()> = Result<T, String>;
fn s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[derive(Debug, Serialize)]
pub struct Latency {
    pub name: String,
    pub samples: usize,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
}

fn measure(name: &str, samples: usize, mut f: impl FnMut(usize) -> R) -> R<Latency> {
    let mut us = Vec::with_capacity(samples);
    for n in 0..samples {
        let t = Instant::now();
        f(n)?;
        us.push(t.elapsed().as_nanos() as f64 / 1000.0);
    }
    us.sort_by(f64::total_cmp);
    // Nearest-rank percentiles.
    let at = |p: f64| us[((p * samples as f64).ceil() as usize).clamp(1, samples) - 1];
    Ok(Latency {
        name: name.into(),
        samples,
        p50_us: at(0.50),
        p95_us: at(0.95),
        p99_us: at(0.99),
        max_us: us[samples - 1],
    })
}

#[derive(Debug, Serialize)]
pub struct Consistency {
    pub seed: u64,
    pub blocks: u64,
    pub items: u64,
    pub home_digest: String,
    /// Tail snapshot, then history pages from the tail upwards.
    pub paged_replica_digest: String,
    /// Same, after every event had been compacted away.
    pub compacted_replica_digest: String,
    /// Sees every session, so it must differ.
    pub full_access_digest: String,
    pub build_s: f64,
    pub paged_sync_s: f64,
    pub sync_replies: u64,
    pub sync_mib: f64,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub build: &'static str,
    pub consistency: Consistency,
    pub replica_db_mib: f64,
    pub latency: Vec<Latency>,
}

pub fn consistency(dir: &Path, blocks: u64) -> R<Consistency> {
    let t = Instant::now();
    let (mut home, now) = dataset::build(&dir.join("home"), blocks)?;
    let build_s = t.elapsed().as_secs_f64();
    let who = |d: &str| Identity { workspace: WS.into(), device: d.into() };
    let feeds = [Feed::session(SESSION)];

    let t = Instant::now();
    let mut paged = ReplicaDb::open(dir.join("phone.db"), Durability::Off).map_err(s)?;
    let stats = sync(&home, &mut paged, "phone", &feeds, 200)?;
    let paged_sync_s = t.elapsed().as_secs_f64();

    home.compact_before(u64::MAX >> 1, now).map_err(s)?;
    if home.event_count().map_err(s)? != 0 {
        return Err("compaction left events behind".into());
    }
    let mut late = ReplicaDb::open(dir.join("late.db"), Durability::Off).map_err(s)?;
    sync(&home, &mut late, "phone", &feeds, 137)?;

    let ours = window_digest(home.connection(), &who("phone")).map_err(s)?;
    let full = window_digest(home.connection(), &who("desk")).map_err(s)?;
    let paged = paged.window_digest().map_err(s)?;
    let late = late.window_digest().map_err(s)?;
    for (name, got) in [("paged", paged), ("compacted", late)] {
        if got != ours {
            return Err(format!("{name} replica differs: {got:?} vs {ours:?}"));
        }
    }
    if ours.blocks != blocks || full.digest == ours.digest {
        return Err(format!("unexpected window: {ours:?}"));
    }
    Ok(Consistency {
        seed: SEED,
        blocks: ours.blocks,
        items: ours.items,
        home_digest: hex(&ours.digest),
        paged_replica_digest: hex(&paged.digest),
        compacted_replica_digest: hex(&late.digest),
        full_access_digest: hex(&full.digest),
        build_s,
        paged_sync_s,
        sync_replies: stats.round_trips,
        sync_mib: stats.bytes as f64 / 1048576.0,
    })
}

fn follow_up(n: usize) -> Kind {
    Kind::FollowUp(v1::FollowUp {
        task: "t-main".into(), expected_rev: 1, text: format!("只修改接口层 {n}")
    })
}

pub fn latency(dir: &Path, blocks: u64) -> R<Vec<Latency>> {
    let path = dir.join("phone.db");
    let mut out = vec![];
    out.push(measure("replica: open database + first tail 60", 100, |_| {
        let db = ReplicaDb::open(&path, Durability::Full).map_err(s)?;
        let p = db.page(SESSION, None, 60).map_err(s)?;
        (p.blocks.len() == 60).then_some(()).ok_or("short page".into())
    })?);
    let db = ReplicaDb::open(&path, Durability::Full).map_err(s)?;
    out.push(measure("replica: tail 60 (open connection)", 2000, |_| {
        db.page(SESSION, None, 60).map(|_| ()).map_err(s)
    })?);
    let mut rng = Rng::new(7);
    out.push(measure("replica: page of 60 at a random position", 2000, |_| {
        let before = rng.range(61, blocks);
        db.page(SESSION, Some(before), 60).map(|_| ()).map_err(s)
    })?);
    let mut before = blocks + 1;
    out.push(measure("replica: page of 60, scrolling up", (blocks / 60).min(1600) as usize, |_| {
        let p = db.page(SESSION, Some(before), 60).map_err(s)?;
        before = p.blocks.first().map_or(1, |b| b.ord);
        Ok(())
    })?);
    drop(db);

    for (label, durability, n) in [
        ("outbox commit: FULL + F_FULLFSYNC", Durability::Full, 500),
        ("outbox commit: FULL, plain fsync", Durability::FullNoBarrier, 1000),
    ] {
        let mut db = ReplicaDb::open(&path, durability).map_err(s)?;
        out.push(measure(label, n, |i| {
            // Independent tasks, so the outbox does not chain them.
            db.write::<_, StoreError>(|t| {
                let Kind::FollowUp(mut m) = follow_up(i) else { unreachable!() };
                m.task = format!("{}-{i}", n);
                replica::save_intent(t, &format!("{n}-{i}"), SESSION, Kind::FollowUp(m))
                    .map(|_| ())
                    .map_err(|e| StoreError::Corrupt(format!("{e:?}")))
            })
            .map_err(s)
        })?);
    }

    let reader = HomeReader::open(dir.join("home")).map_err(s)?;
    let who = Identity { workspace: WS.into(), device: "phone".into() };
    let feed = Feed::session(SESSION).to_string();
    let snapshot =
        Body::SnapshotRequest(v1::SnapshotRequest { feed: feed.clone(), subscription: 1, tail_blocks: 40 });
    out.push(measure("home: serve tail snapshot of 40", 2000, |_| {
        reader.serve(&who, &snapshot).map(|_| ()).map_err(s)
    })?);
    let generation = 1;
    out.push(measure("home: serve history page of 200", 1000, |_| {
        let req = Body::HistoryRequest(v1::HistoryRequest {
            feed: feed.clone(),
            generation,
            subscription: 1,
            before_ord: rng.range(201, blocks),
            limit: 200,
        });
        reader.serve(&who, &req).map(|_| ()).map_err(s)
    })?);
    Ok(out)
}

pub fn run(blocks: u64) -> R<Report> {
    let dir = tempfile::tempdir().map_err(s)?;
    let consistency = consistency(dir.path(), blocks)?;
    let latency = latency(dir.path(), blocks)?;
    let size = std::fs::metadata(dir.path().join("phone.db")).map_err(s)?.len();
    Ok(Report {
        build: if cfg!(debug_assertions) { "debug" } else { "release" },
        consistency,
        replica_db_mib: size as f64 / 1048576.0,
        latency,
    })
}

pub fn default_blocks() -> u64 {
    BLOCKS
}
