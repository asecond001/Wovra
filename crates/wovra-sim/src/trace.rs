//! Recorded Home traces. Each line is one input with its exact expected output,
//! so any implementation or later version can replay the same history.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wovra_core::{
    Now,
    home::{
        Change, Device, HomeState, Identity, Input, IsolationProof, ProbeOutcome, RemoteOutcome,
        ResolveRestored, RestoreFacts, Workspace,
    },
};
use wovra_protocol::{DEFAULT_MAX_FRAME, decode, encode, envelope, hex, unhex, v1};

use crate::WS;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TraceInput {
    Init {
        workspace: Box<Workspace>,
        devices: Vec<Device>,
    },
    /// `frame` is authoritative; `envelope` is the same message for reading.
    Peer {
        device: String,
        envelope: Box<v1::Envelope>,
        frame: String,
    },
    Tick,
    Restarted,
    Restored {
        home_id: String,
    },
    RecordIsolationProof(IsolationProof),
    ReconcileRestoredState {
        restore_instance_id: String,
        revoked: Vec<String>,
        facts: RestoreFacts,
    },
    ResolveRestoredIntent(ResolveRestored),
    ResolveRestoredEffect(ResolveRestored),
    ActivateRestoredHome {
        restore_instance_id: String,
    },
    Verified {
        task: String,
        rev: u64,
        passed: bool,
    },
    Remote {
        action_id: String,
        #[serde(default)]
        send_gen: u64,
        outcome: RemoteOutcome,
    },
    Probe {
        action_id: String,
        #[serde(default)]
        send_gen: u64,
        outcome: ProbeOutcome,
    },
    Compact {
        feed: String,
        through: u64,
    },
    /// Copy the current Home under another name.
    Backup {
        to: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Crash {
    BeforeCommit,
    AfterCommit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sent {
    /// Device id, or `*` for an event pushed to every authorised subscriber.
    pub to: String,
    pub envelope: v1::Envelope,
    pub frame: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Line {
    pub home: String,
    pub mono_ms: u64,
    pub wall_ms: u64,
    pub input: TraceInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash: Option<Crash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output: Vec<Sent>,
}

pub fn sent(n: usize, to: &str, body: v1::envelope::Body) -> Result<Sent, String> {
    let envelope = envelope(WS, format!("h{n}"), body);
    let frame = hex(&encode(&envelope).map_err(|e| e.to_string())?);
    Ok(Sent { to: to.to_owned(), envelope, frame })
}

pub fn to_input(t: &TraceInput) -> Result<Option<Input>, String> {
    Ok(Some(match t.clone() {
        TraceInput::Init { workspace, devices } => Input::Init { workspace, devices },
        TraceInput::Peer { device, envelope, frame } => {
            let bytes = unhex(&frame).ok_or("bad hex")?;
            let env = decode(&bytes, DEFAULT_MAX_FRAME).map_err(|e| e.to_string())?;
            if env != *envelope {
                return Err("frame and envelope disagree".into());
            }
            Input::Message {
                from: Identity { workspace: env.workspace.clone(), device },
                body: env.body.ok_or("empty body")?,
            }
        }
        TraceInput::Tick => Input::Tick,
        TraceInput::Restarted => Input::Restarted,
        TraceInput::Restored { home_id } => Input::Restored { home_id },
        TraceInput::RecordIsolationProof(p) => Input::RecordIsolationProof(p),
        TraceInput::ReconcileRestoredState { restore_instance_id, revoked, facts } => {
            Input::ReconcileRestoredState { restore_instance_id, revoked, facts }
        }
        TraceInput::ResolveRestoredIntent(r) => Input::ResolveRestoredIntent(r),
        TraceInput::ResolveRestoredEffect(r) => Input::ResolveRestoredEffect(r),
        TraceInput::ActivateRestoredHome { restore_instance_id } => {
            Input::ActivateRestoredHome { restore_instance_id }
        }
        TraceInput::Verified { task, rev, passed } => Input::Verified { task, rev, passed },
        TraceInput::Remote { action_id, send_gen, outcome } => Input::Remote { action_id, send_gen, outcome },
        TraceInput::Probe { action_id, send_gen, outcome } => Input::Probe { action_id, send_gen, outcome },
        TraceInput::Compact { feed, through } => {
            Input::Compact { feed: feed.parse().map_err(|()| "bad feed")?, through }
        }
        TraceInput::Backup { .. } => return Ok(None),
    }))
}

/// What Home sends for a decision: direct replies, then pushed events.
pub fn output(d: &wovra_core::home::Decision) -> Result<Vec<Sent>, String> {
    let events = d.changes.iter().filter_map(|c| match c {
        Change::Event(e) => Some(("*".to_owned(), v1::envelope::Body::Event(e.clone()))),
        _ => None,
    });
    d.send.iter().cloned().chain(events).enumerate().map(|(n, (to, body))| sent(n, &to, body)).collect()
}

/// Replays a trace on the pure state machine and compares every output.
pub fn replay(jsonl: &str) -> Result<BTreeMap<String, HomeState>, String> {
    let mut homes: BTreeMap<String, HomeState> = BTreeMap::new();
    for (n, line) in jsonl.lines().enumerate() {
        let at = |e: String| format!("line {}: {e}", n + 1);
        let line: Line = serde_json::from_str(line).map_err(|e| at(e.to_string()))?;
        if let TraceInput::Backup { to } = &line.input {
            let mut copy = homes.get(&line.home).cloned().ok_or_else(|| at("no such home".into()))?;
            copy.liveness.clear();
            homes.insert(to.clone(), copy);
            continue;
        }
        let Some(input) = to_input(&line.input).map_err(at)? else { continue };
        let home = homes.entry(line.home.clone()).or_default();
        if matches!(input, Input::Restarted) {
            home.liveness.clear();
        }
        let d = home.decide(&input, Now { mono_ms: line.mono_ms, wall_ms: line.wall_ms });
        if line.crash != Some(Crash::BeforeCommit) {
            d.changes.iter().for_each(|c| home.apply(c));
        }
        let got = if line.crash.is_some() { vec![] } else { output(&d).map_err(at)? };
        if got != line.output {
            return Err(at(format!("output differs\n expected {:#?}\n got {got:#?}", line.output)));
        }
    }
    Ok(homes)
}
