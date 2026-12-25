//! The fixed-seed 100,000-block data set, built through the real protocol path:
//! commands, leases, chunks, seals and deletions, committed one by one.

use crate::{WS, controller, rng::Rng, runner, workspace};
use std::{collections::BTreeSet, path::Path};
use wovra_core::{
    Now,
    home::{Access, Device, Identity, Input},
    replica,
};
use wovra_protocol::{
    DEFAULT_MAX_FRAME, Feed, decode, encode, envelope, freeze_command, sha256,
    v1::{self, command::Kind, envelope::Body},
};
use wovra_store::{Durability, HomeDb, ReplicaDb, StoreError};

pub const SEED: u64 = 20_261_225;
pub const BLOCKS: u64 = 100_000;
/// Extra blocks in a session the phone may not read.
pub const PRIVATE: u64 = 500;
pub const SESSION: &str = "main";

type R<T = ()> = Result<T, String>;
fn s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

struct Builder {
    db: HomeDb,
    now: Now,
    n: u64,
}

impl Builder {
    fn peer(&mut self, device: &str, body: Body) -> R<Vec<(String, Body)>> {
        self.now.mono_ms += 1;
        self.now.wall_ms += 1;
        self.n += 1;
        let frame = encode(&envelope(WS, format!("m{}", self.n), body)).map_err(s)?;
        let body = decode(&frame, DEFAULT_MAX_FRAME).map_err(s)?.body.ok_or("empty")?;
        let from = Identity { workspace: WS.into(), device: device.into() };
        let d = self.db.handle(&Input::Message { from, body }, self.now).map_err(s)?;
        if let Some((_, Body::Error(e))) = d.send.iter().find(|(_, b)| matches!(b, Body::Error(_))) {
            return Err(format!("{device}: {}", e.message));
        }
        Ok(d.send)
    }

    fn fill(&mut self, rng: &mut Rng, session: &str, task: &str, blocks: u64) -> R {
        let kind = Kind::Submit(v1::Submit {
            task: task.into(),
            session: session.into(),
            text: "开始".into(),
            budget_units: 10,
            ..Default::default()
        });
        self.peer("desk", Body::Command(freeze_command(format!("c-{task}"), kind).map_err(s)?))?;
        let sent = self.peer("linux", Body::Heartbeat(v1::Heartbeat { capabilities: vec![], slots: 4 }))?;
        let lease = sent
            .into_iter()
            .find_map(|(_, b)| if let Body::Lease(l) = b { l.r#ref } else { None })
            .ok_or("no lease")?;
        let r = Some(lease.clone());
        self.peer("linux", Body::Claimed(v1::Claimed { r#ref: r.clone(), echo: 0 }))?;
        self.peer("linux", Body::Started(v1::Started { r#ref: r.clone(), echo: 0 }))?;
        let mut chunk_no = 0;
        for b in 0..blocks - 1 {
            if b % 10_000 == 9_999 {
                self.peer("linux", Body::Renew(v1::Renew { r#ref: r.clone(), echo: 0 }))?;
            }
            let size = match rng.below(1000) {
                0..5 => 12_000,
                5..50 => rng.range(1_500, 4_000),
                _ => rng.range(10, 500),
            };
            let text = rng.text(size as usize);
            let block_id = format!("{}/b{b}", lease.attempt);
            let pieces = wovra_core::runner::split_utf8(&text, 4096);
            let (last, mut base) = (pieces.len() - 1, 0);
            for (i, p) in pieces.into_iter().enumerate() {
                chunk_no += 1;
                let seal = (i == last).then(|| v1::BlockSeal {
                    total_len: text.len() as u64,
                    sha256: sha256(text.as_bytes()).to_vec(),
                });
                self.peer(
                    "linux",
                    Body::Chunk(v1::Chunk {
                        r#ref: r.clone(),
                        chunk_no,
                        block_id: block_id.clone(),
                        base_offset: base,
                        text: p.into(),
                        seal,
                    }),
                )?;
                base += p.len() as u64;
            }
        }
        for n in 0..blocks / 1000 {
            let b = rng.below(blocks - 1);
            let id = format!("{}/b{b}", lease.attempt);
            let meta = &self.db.state().blocks[&id];
            if meta.deleted {
                continue;
            }
            let kind = Kind::DeleteBlock(v1::DeleteBlock {
                session: session.into(),
                block_id: id,
                expected_rev: meta.rev,
            });
            self.peer("desk", Body::Command(freeze_command(format!("x-{task}-{n}"), kind).map_err(s)?))?;
        }
        Ok(())
    }
}

/// Builds the data set in `dir` and returns the open Home.
pub fn build(dir: &Path, blocks: u64) -> R<(HomeDb, Now)> {
    let mut b = Builder {
        db: HomeDb::open(dir, Durability::Off).map_err(s)?,
        now: Now { mono_ms: 1_000, wall_ms: 1_790_000_000_000 },
        n: 0,
    };
    let phone = Device { access: Access::Only(BTreeSet::from([SESSION.to_owned()])), ..controller("phone") };
    let mut ws = workspace(1_000);
    ws.limits.lease_ttl_ms = 3_600_000;
    b.db.handle(
        &Input::Init { workspace: Box::new(ws), devices: vec![phone, controller("desk"), runner("linux")] },
        b.now,
    )
    .map_err(s)?;
    let mut rng = Rng::new(SEED);
    b.fill(&mut rng, SESSION, "t-main", blocks)?;
    b.fill(&mut rng, "private", "t-private", PRIVATE)?;
    Ok((b.db, b.now))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SyncStats {
    pub round_trips: u64,
    pub bytes: u64,
}

/// Brings a replica fully up to date over encoded frames.
pub fn sync(home: &HomeDb, db: &mut ReplicaDb, device: &str, feeds: &[Feed], page: u32) -> R<SyncStats> {
    let who = Identity { workspace: WS.into(), device: device.into() };
    let mut stats = SyncStats::default();
    loop {
        let reqs = db.write::<_, StoreError>(|t| replica::sync_requests(t, feeds, 40, page)).map_err(s)?;
        let mut progress = false;
        for r in reqs {
            for reply in home.serve(&who, &r).map_err(s)? {
                let frame = encode(&envelope(WS, "s", reply)).map_err(s)?;
                stats.round_trips += 1;
                stats.bytes += frame.len() as u64;
                let body = decode(&frame, DEFAULT_MAX_FRAME).map_err(s)?.body.ok_or("empty")?;
                let next = db.write::<_, StoreError>(|t| replica::receive(t, &body)).map_err(s)?;
                progress |= !matches!(next, replica::Next::Idle);
            }
        }
        if !progress {
            return Ok(stats);
        }
    }
}
