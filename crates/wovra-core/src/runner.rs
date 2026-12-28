//! Runner-side ledger. An attempt is claimed durably before anything else and is
//! launched at most once, only after Home acknowledged the claim. Past the stop
//! line the process is killed, whether or not Home can be reached.
//!
//! Host contract: persist every run in `RunnerOut::dirty`, then carry out the rest.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wovra_protocol::{
    MAX_BLOCK_BYTES, MAX_CHUNK_BYTES, sha256,
    v1::{self, EffectState, ErrorCode, LeasePhase, ProcessEvidence, WaitKind, envelope::Body},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    /// Claim recorded; nothing launched. Provable after a crash.
    Claimed,
    /// About to launch. After a crash the process must be looked up.
    Launching,
    Running,
    /// The process is gone; output, result or evidence may still be owed.
    Exited,
    /// Nothing left to say. Kept so a repeated lease is recognised.
    Done,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Finish {
    Complete { manifest: String, cost_units: u64 },
    WaitInput { checkpoint: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Piece {
    pub no: u64,
    pub block_id: String,
    pub base_offset: u64,
    pub text: String,
    /// (total length, sha256) when this piece ends the block.
    pub seal: Option<(u64, [u8; 32])>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectAsk {
    pub action_id: String,
    pub kind: String,
    pub target: String,
    pub expected_old: String,
    pub params_digest: [u8; 32],
    pub checkpoint: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub task: String,
    pub attempt: String,
    pub epoch: u64,
    pub fence: u64,
    pub session: String,
    pub checkpoint: String,
    pub stage: Stage,
    pub unacked: Vec<Piece>,
    pub last_chunk: u64,
    pub finish: Option<Finish>,
    pub effect: Option<EffectAsk>,
    pub evidence: Option<i32>,
    pub next_input: u64,
    pub inputs_read: u64,
    #[serde(skip)]
    volatile: Volatile,
}

/// Lost on restart, on purpose: the clock it refers to is gone too.
#[derive(Debug, Clone, PartialEq, Default)]
struct Volatile {
    stop_line: Option<u64>,
    started_acked: bool,
    last_sent: Option<u64>,
    last_renew: u64,
    killing: bool,
}

impl Run {
    /// Conservative local monotonic stop-line in milliseconds, if active.
    pub fn stop_line_ms(&self) -> Option<u64> {
        self.volatile.stop_line
    }

    fn lease(&self) -> Option<v1::LeaseRef> {
        Some(v1::LeaseRef {
            task: self.task.clone(),
            attempt: self.attempt.clone(),
            epoch: self.epoch,
            fence: self.fence,
        })
    }
    fn chunk(&self, p: &Piece) -> Body {
        Body::Chunk(v1::Chunk {
            r#ref: self.lease(),
            chunk_no: p.no,
            block_id: p.block_id.clone(),
            base_offset: p.base_offset,
            text: p.text.clone(),
            seal: p.seal.map(|(total_len, d)| v1::BlockSeal { total_len, sha256: d.to_vec() }),
        })
    }
    /// When the process must be gone, on this runner's monotonic clock.
    pub fn stop_line(&self) -> Option<u64> {
        self.volatile.stop_line
    }
    fn alive(&self) -> bool {
        matches!(self.stage, Stage::Launching | Stage::Running)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Probe {
    Gone,
    /// Cannot tell, e.g. the engine session cannot be inspected.
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RunnerInput {
    /// Pairing (or re-pairing after a restore) with this Home.
    TrustHome {
        home_id: String,
        epoch: u64,
    },
    Message(Body),
    Launched {
        attempt: String,
    },
    /// Complete text of one block; split into chunks here.
    Output {
        attempt: String,
        block_id: String,
        text: String,
    },
    AskEffect {
        attempt: String,
        ask: EffectAsk,
    },
    InputConsumed {
        attempt: String,
        through: u64,
    },
    /// The process ended. `finish` is None when it was killed or crashed.
    Exited {
        attempt: String,
        finish: Option<Finish>,
    },
    /// First call after the runner process itself restarted.
    Restarted {
        probes: BTreeMap<String, Probe>,
    },
    Tick,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunnerOut {
    pub dirty: BTreeSet<String>,
    pub send: Vec<Body>,
    pub launch: Vec<String>,
    pub kill: Vec<String>,
    pub inputs: Vec<(String, u64, String)>,
    pub effects: Vec<(String, EffectState, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RunnerState {
    pub device: String,
    pub home: Option<(String, u64)>,
    pub runs: BTreeMap<String, Run>,
    pub renew_every_ms: u64,
    pub resend_every_ms: u64,
}

/// Splits text at UTF-8 boundaries into pieces of at most `max` bytes.
pub fn split_utf8(text: &str, max: usize) -> Vec<&str> {
    let mut out = vec![];
    let mut rest = text;
    while rest.len() > max {
        let cut = rest.floor_char_boundary(max);
        let (a, b) = rest.split_at(cut);
        out.push(a);
        rest = b;
    }
    out.push(rest);
    out
}

impl RunnerState {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            home: None,
            runs: BTreeMap::new(),
            renew_every_ms: 10_000,
            resend_every_ms: 2_000,
        }
    }

    pub fn busy(&self) -> usize {
        self.runs.values().filter(|r| !matches!(r.stage, Stage::Exited | Stage::Done)).count()
    }

    pub fn step(&mut self, input: RunnerInput, now: u64) -> RunnerOut {
        let mut out = RunnerOut::default();
        match input {
            RunnerInput::TrustHome { home_id, epoch } => self.home = Some((home_id, epoch)),
            RunnerInput::Message(body) => self.message(body, now, &mut out),
            RunnerInput::Launched { attempt } => {
                if let Some(r) = self.runs.get_mut(&attempt).filter(|r| r.stage == Stage::Launching) {
                    r.stage = Stage::Running;
                    r.volatile.last_renew = now;
                    out.dirty.insert(attempt);
                    out.send.push(Body::Started(v1::Started { r#ref: r.lease(), echo: now }));
                }
            }
            RunnerInput::Output { attempt, block_id, text } => {
                if let Some(r) = self.runs.get_mut(&attempt).filter(|r| r.stage == Stage::Running) {
                    let blocks = split_utf8(&text, MAX_BLOCK_BYTES);
                    let many = blocks.len() > 1;
                    for (n, block) in blocks.into_iter().enumerate() {
                        let id = if many { format!("{block_id}.{n}") } else { block_id.clone() };
                        let parts = split_utf8(block, MAX_CHUNK_BYTES);
                        let last = parts.len() - 1;
                        let mut offset = 0;
                        for (i, part) in parts.into_iter().enumerate() {
                            r.last_chunk += 1;
                            let p = Piece {
                                no: r.last_chunk,
                                block_id: id.clone(),
                                base_offset: offset,
                                text: part.to_owned(),
                                seal: (i == last).then(|| (block.len() as u64, sha256(block.as_bytes()))),
                            };
                            offset += part.len() as u64;
                            out.send.push(r.chunk(&p));
                            r.unacked.push(p);
                        }
                    }
                    out.dirty.insert(attempt);
                }
            }
            RunnerInput::AskEffect { attempt, ask } => {
                if let Some(r) = self.runs.get_mut(&attempt).filter(|r| r.stage == Stage::Running) {
                    r.effect = Some(ask);
                    out.dirty.insert(attempt);
                    push_owed(r, now, &mut out);
                }
            }
            RunnerInput::InputConsumed { attempt, through } => {
                if let Some(r) = self.runs.get_mut(&attempt).filter(|r| r.stage == Stage::Running) {
                    r.inputs_read = r.inputs_read.max(through);
                    out.dirty.insert(attempt);
                    push_owed(r, now, &mut out);
                }
            }
            RunnerInput::Exited { attempt, finish } => {
                if let Some(r) = self.runs.get_mut(&attempt).filter(|r| r.alive()) {
                    r.stage = Stage::Exited;
                    r.effect = None;
                    match finish {
                        // A process told to stop has no result worth submitting.
                        Some(f) if !r.volatile.killing => r.finish = Some(f),
                        _ => r.evidence = Some(ProcessEvidence::Stopped as i32),
                    }
                    out.dirty.insert(attempt);
                    push_owed(r, now, &mut out);
                }
            }
            RunnerInput::Restarted { probes } => {
                for (id, r) in &mut self.runs {
                    r.volatile = Volatile::default();
                    let evidence = match r.stage {
                        Stage::Claimed => ProcessEvidence::NeverStarted,
                        Stage::Launching | Stage::Running => match probes.get(id) {
                            Some(Probe::Gone) => ProcessEvidence::Stopped,
                            _ => ProcessEvidence::Indeterminate,
                        },
                        Stage::Exited | Stage::Done => continue,
                    };
                    r.stage = Stage::Exited;
                    r.effect = None;
                    r.evidence = Some(evidence as i32);
                    out.dirty.insert(id.clone());
                    push_owed(r, now, &mut out);
                }
            }
            RunnerInput::Tick => {
                for r in self.runs.values_mut().filter(|r| r.stage != Stage::Done) {
                    if r.alive() && r.volatile.stop_line.is_none_or(|s| now >= s) {
                        kill(r, &mut out);
                    } else if (r.alive() || r.finish.is_some())
                        && now >= r.volatile.last_renew + self.renew_every_ms
                    {
                        // Uploading a finished result still needs the lease.
                        r.volatile.last_renew = now;
                        out.send.push(Body::Renew(v1::Renew { r#ref: r.lease(), echo: now }));
                    }
                    if r.volatile.last_sent.is_none_or(|t| now >= t + self.resend_every_ms) {
                        push_owed(r, now, &mut out);
                    }
                }
            }
        }
        out
    }

    fn message(&mut self, body: Body, now: u64, out: &mut RunnerOut) {
        match body {
            Body::Welcome(w) => {
                if let (Some(h), Some((id, epoch))) = (w.home, &mut self.home)
                    && h.home_id == *id
                {
                    *epoch = (*epoch).max(h.epoch);
                }
            }
            Body::Lease(l) => {
                let Some(r) = l.r#ref else { return };
                let Some((home, epoch)) = &mut self.home else { return };
                // Refuse any other Home, and this one if it has gone back in time.
                if l.home_id != *home || r.epoch < *epoch || l.runner != self.device {
                    return;
                }
                *epoch = r.epoch;
                if let Some(run) = self.runs.get_mut(&r.attempt) {
                    // Already claimed: say again what we know, never start again.
                    push_owed(run, now, out);
                    return;
                }
                let run = Run {
                    task: r.task,
                    attempt: r.attempt.clone(),
                    epoch: r.epoch,
                    fence: r.fence,
                    session: l.session,
                    checkpoint: l.checkpoint,
                    stage: Stage::Claimed,
                    unacked: vec![],
                    last_chunk: 0,
                    finish: None,
                    effect: None,
                    evidence: None,
                    next_input: l.first_input.max(1),
                    inputs_read: l.first_input.saturating_sub(1),
                    volatile: Volatile::default(),
                };
                out.dirty.insert(r.attempt.clone());
                push_owed(self.runs.entry(r.attempt).or_insert(run), now, out);
            }
            Body::LeaseAck(a) => {
                let Some(r) = a.r#ref.as_ref().and_then(|r| self.runs.get_mut(&r.attempt)) else {
                    return;
                };
                let line = a.echo.saturating_add(a.ttl_ms);
                if matches!(r.stage, Stage::Claimed | Stage::Launching | Stage::Running) {
                    r.volatile.stop_line = Some(r.volatile.stop_line.unwrap_or(0).max(line));
                }
                r.volatile.started_acked |= a.phase == LeasePhase::Started as i32;
                if r.stage == Stage::Claimed && now < line {
                    r.stage = Stage::Launching;
                    out.dirty.insert(r.attempt.clone());
                    out.launch.push(r.attempt.clone());
                }
            }
            Body::ChunkAck(a) => {
                if let Some(r) = self.runs.get_mut(&a.attempt)
                    && drop_acked(r, a.through)
                {
                    out.dirty.insert(a.attempt);
                    if r.unacked.is_empty() && (r.finish.is_some() || r.effect.is_some()) {
                        push_owed(r, now, out);
                    }
                }
            }
            Body::CompleteAck(a) => {
                if let Some(r) = self.runs.get_mut(&a.attempt).filter(|r| r.finish.is_some()) {
                    drop_acked(r, a.through);
                    out.dirty.insert(a.attempt);
                    if a.accepted {
                        // Home has the result, but not yet the proof that the process is gone.
                        r.finish = None;
                        r.unacked.clear();
                        r.evidence = Some(ProcessEvidence::Stopped as i32);
                        push_owed(r, now, out);
                    }
                }
            }
            Body::ReportAck(a) => {
                if let Some(r) = self.runs.get_mut(&a.attempt).filter(|r| r.stage == Stage::Exited) {
                    close(r);
                    out.dirty.insert(a.attempt);
                }
            }
            Body::StopOrder(s) => {
                if let Some(r) = s.r#ref.and_then(|r| self.runs.get_mut(&r.attempt)) {
                    abandon(r, now, out);
                }
            }
            Body::InputDelivery(i) => {
                let Some(r) = i.r#ref.as_ref().and_then(|r| self.runs.get_mut(&r.attempt)) else {
                    return;
                };
                // Home skips numbers that need no delivery; it never goes back.
                if r.stage == Stage::Running && i.input_no >= r.next_input {
                    r.next_input = i.input_no + 1;
                    out.dirty.insert(r.attempt.clone());
                    out.inputs.push((r.attempt.clone(), i.input_no, i.text));
                }
            }
            Body::EffectStatus(s) => {
                let state = EffectState::try_from(s.state).unwrap_or_default();
                let Some(r) = self.runs.values_mut().find(|r| {
                    r.stage == Stage::Running && r.effect.as_ref().is_some_and(|e| e.action_id == s.action_id)
                }) else {
                    return;
                };
                match state {
                    // Home took the lease back until someone decides.
                    EffectState::Proposed => abandon(r, now, out),
                    EffectState::Done | EffectState::Denied | EffectState::RejectedByRemote => {
                        r.effect = None;
                        out.dirty.insert(r.attempt.clone());
                        out.effects.push((r.attempt.clone(), state, s.receipt));
                    }
                    _ => {}
                }
            }
            Body::Error(e) => {
                let code = ErrorCode::try_from(e.code).unwrap_or_default();
                match code {
                    ErrorCode::StaleLease => {
                        if let Some(r) = self.runs.get_mut(&e.ref_id) {
                            abandon(r, now, out);
                        }
                    }
                    ErrorCode::NotFound => {
                        if let Some(r) = self.runs.get_mut(&e.ref_id).filter(|r| r.stage == Stage::Exited) {
                            close(r);
                            out.dirty.insert(e.ref_id);
                        }
                    }
                    ErrorCode::Revoked => {
                        self.runs.values_mut().for_each(|r| abandon(r, now, out));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn drop_acked(r: &mut Run, through: u64) -> bool {
    let before = r.unacked.len();
    r.unacked.retain(|p| p.no > through);
    r.unacked.len() != before
}

fn close(r: &mut Run) {
    r.stage = Stage::Done;
    r.unacked.clear();
    r.finish = None;
    r.evidence = None;
}

fn kill(r: &mut Run, out: &mut RunnerOut) {
    r.volatile.killing = true;
    out.kill.push(r.attempt.clone());
}

/// The lease is gone. Stop the process, then owe Home only the evidence.
fn abandon(r: &mut Run, now: u64, out: &mut RunnerOut) {
    match r.stage {
        Stage::Done => {}
        Stage::Launching | Stage::Running => kill(r, out),
        Stage::Claimed | Stage::Exited => {
            if r.evidence.is_none() {
                let proof = if r.stage == Stage::Claimed {
                    ProcessEvidence::NeverStarted
                } else {
                    ProcessEvidence::Stopped
                };
                r.evidence = Some(proof as i32);
                r.stage = Stage::Exited;
                if let Some(f @ Finish::Complete { .. }) = r.finish.take() {
                    // Too late to count, but Home keeps it as a candidate.
                    out.send.push(finish_body(r, &f));
                }
                r.unacked.clear();
                out.dirty.insert(r.attempt.clone());
                push_owed(r, now, out);
            }
        }
    }
}

/// Everything Home has not acknowledged yet. All of it is safe to repeat.
fn push_owed(r: &mut Run, now: u64, out: &mut RunnerOut) {
    r.volatile.last_sent = Some(now);
    let lease = r.lease();
    if let (Stage::Exited, Some(evidence)) = (r.stage, r.evidence) {
        out.send.push(Body::AttemptReport(v1::AttemptReport { r#ref: lease, evidence }));
        return;
    }
    match r.stage {
        Stage::Claimed => {
            out.send.push(Body::Claimed(v1::Claimed { r#ref: lease, echo: now }));
            return;
        }
        Stage::Launching | Stage::Done => return,
        Stage::Running | Stage::Exited if !r.volatile.started_acked => {
            out.send.push(Body::Started(v1::Started { r#ref: r.lease(), echo: now }));
        }
        _ => {}
    }
    // Roughly the ADR's 256 KiB unconfirmed window at 4 KiB per chunk.
    out.send.extend(r.unacked.iter().take(64).map(|p| r.chunk(p)));
    // Also with the result: what was read must not come back as unread.
    if r.inputs_read > 0 {
        out.send.push(Body::InputRead(v1::InputRead { r#ref: r.lease(), through: r.inputs_read }));
    }
    if !r.unacked.is_empty() {
        return;
    }
    if let Some(e) = &r.effect {
        out.send.push(Body::EffectRequest(v1::EffectRequest {
            r#ref: r.lease(),
            action_id: e.action_id.clone(),
            kind: e.kind.clone(),
            target: e.target.clone(),
            expected_old: e.expected_old.clone(),
            params_digest: e.params_digest.to_vec(),
            checkpoint: e.checkpoint.clone(),
            last_chunk: r.last_chunk,
        }));
    }
    if let Some(f) = &r.finish {
        out.send.push(finish_body(r, f));
    }
}

fn finish_body(r: &Run, f: &Finish) -> Body {
    match f {
        Finish::Complete { manifest, cost_units } => Body::Complete(v1::Complete {
            r#ref: r.lease(),
            last_chunk: r.last_chunk,
            manifest: manifest.clone(),
            cost_units: *cost_units,
        }),
        Finish::WaitInput { checkpoint } => Body::Wait(v1::Wait {
            r#ref: r.lease(),
            kind: WaitKind::Input as i32,
            checkpoint: checkpoint.clone(),
            last_chunk: r.last_chunk,
        }),
    }
}
