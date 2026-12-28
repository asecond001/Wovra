//! Optional parts of the protocol. Each is checked wherever it could enter: at the
//! handshake, in `Envelope.required_features`, and per command, event and feed.

use crate::{
    Feed, ProtocolError,
    v1::{Envelope, Event, command, envelope::Body, event},
};
use std::collections::BTreeSet;

pub const FEATURE_COMPACTED_BATCH: &str = "compacted-batch";
pub const FEATURE_EFFECTS: &str = "effects";
pub const FEATURE_UNIFIED_GRAPH_V1: &str = "unified_graph_v1";
pub const FEATURE_VERIFICATION_JOB_V2: &str = "verification_job_v2";
pub const FEATURE_MEMORY_SYNC_V1: &str = "memory_sync_v1";
pub const FEATURE_TASK_KIND_V1: &str = "task_kind_v1";
pub const FEATURE_INPUT_LEDGER_V1: &str = "input_ledger_v1";
pub const FEATURE_EFFECT_V2: &str = "effect_v2";
pub const FEATURE_LEAD_OUTCOME_V1: &str = "lead_outcome_v1";

/// Features whose messages this build can read and check. Anything else in
/// `required_features` is refused. This says nothing about being able to act on them: what a
/// peer announces is one of the lists below.
pub const KNOWN_FEATURES: &[&str] = &[
    FEATURE_COMPACTED_BATCH,
    FEATURE_EFFECTS,
    FEATURE_UNIFIED_GRAPH_V1,
    FEATURE_VERIFICATION_JOB_V2,
    FEATURE_MEMORY_SYNC_V1,
    FEATURE_TASK_KIND_V1,
    FEATURE_INPUT_LEDGER_V1,
    FEATURE_EFFECT_V2,
    FEATURE_LEAD_OUTCOME_V1,
];

/// What the core can offer in `Welcome` without a transport or storage adapter. A host
/// adds adapter-backed features, such as the durable ExternalRemote subset of `effect_v2`,
/// when it handles those commands itself. `task_kind_v1` stands for freezing and handing
/// out code edits with their full (kind, policy, result) triple; what a lead decides is
/// `lead_outcome_v1`, which nobody offers yet.
pub const HOME_ENABLED_FEATURES: &[&str] = &[FEATURE_COMPACTED_BATCH, FEATURE_EFFECTS, FEATURE_TASK_KIND_V1];

/// What a runner carries out today.
pub const RUNNER_ENABLED_FEATURES: &[&str] =
    &[FEATURE_COMPACTED_BATCH, FEATURE_EFFECTS, FEATURE_TASK_KIND_V1, FEATURE_EFFECT_V2];

/// What a client's replica can show and queue. Commands wait on the device until Home offers
/// their feature, so naming more than Home can do is harmless here.
pub const CLIENT_ENABLED_FEATURES: &[&str] = &[
    FEATURE_COMPACTED_BATCH,
    FEATURE_EFFECTS,
    FEATURE_UNIFIED_GRAPH_V1,
    FEATURE_MEMORY_SYNC_V1,
    FEATURE_TASK_KIND_V1,
    FEATURE_INPUT_LEDGER_V1,
    FEATURE_EFFECT_V2,
];

/// What both a peer that announced `peer` and this side, which offers `enabled`, can use.
pub fn negotiated_features(enabled: &[&str], peer: &[String]) -> BTreeSet<String> {
    peer.iter().filter(|f| enabled.contains(&f.as_str())).cloned().collect()
}

pub fn require_feature(negotiated: &BTreeSet<String>, feature: &str) -> Result<(), ProtocolError> {
    if negotiated.contains(feature) {
        Ok(())
    } else {
        Err(ProtocolError::UnsupportedFeature(feature.to_owned()))
    }
}

/// The feature a command needs; `None` for those every peer of this version knows.
pub fn command_feature(kind: &command::Kind) -> Option<&'static str> {
    use command::Kind::*;
    match kind {
        Submit(_) | FollowUp(_) | Pause(_) | Resume(_) | Cancel(_) | Decide(_) | DeleteBlock(_)
        | ResolveTask(_) | ResolveEffect(_) | RevokeDevice(_) | SetSessionAccess(_) | ConfirmIsolation(_) => {
            None
        }
        CreateGraph(_) | DecideGraphPlan(_) | CancelGraph(_) | TriggerReplan(_) => {
            Some(FEATURE_UNIFIED_GRAPH_V1)
        }
        ProposeMemory(_) | DecideMemoryProposal(_) | DeleteMemory(_) => Some(FEATURE_MEMORY_SYNC_V1),
        DecideV2(_) | ResolveGraphConflict(_) | ResolveEffectV2(_) => Some(FEATURE_EFFECT_V2),
    }
}

pub fn event_feature(kind: &event::Kind) -> Option<&'static str> {
    use event::Kind::*;
    match kind {
        BlockAppended(_) | BlockSealed(_) | BlockDeleted(_) | TaskChanged(_) | ApprovalChanged(_)
        | InputProgress(_) => None,
        GraphChanged(_) | GraphNodeChanged(_) | GraphNodeDeleted(_) => Some(FEATURE_UNIFIED_GRAPH_V1),
        MemoryChanged(_) | MemoryProposalChanged(_) => Some(FEATURE_MEMORY_SYNC_V1),
        LeadOutcome(_) => Some(FEATURE_LEAD_OUTCOME_V1),
        InputAssigned(_) | InputSettled(_) => Some(FEATURE_INPUT_LEDGER_V1),
        EffectV2Changed(_) | ApprovalV2Changed(_) => Some(FEATURE_EFFECT_V2),
    }
}

/// Every feature this body relies on, including those of a command, a feed and the events
/// nested in a snapshot or batch. A command or feed that does not decode adds nothing; the
/// checks of its content refuse it.
pub fn body_features(body: &Body) -> BTreeSet<&'static str> {
    let feed = |name: &str| name.parse::<Feed>().ok().and_then(|f| feed_feature(&f));
    let event = |e: &Event| feed(&e.feed).into_iter().chain(e.kind.as_ref().and_then(event_feature));
    match body {
        Body::EffectRequestV2(_) => BTreeSet::from([FEATURE_EFFECT_V2]),
        Body::LeadOutcomeReport(_) => BTreeSet::from([FEATURE_LEAD_OUTCOME_V1]),
        Body::Command(f) => {
            crate::thaw_command(&f.payload).ok().and_then(|k| command_feature(&k)).into_iter().collect()
        }
        Body::Subscribe(m) => feed(&m.feed).into_iter().collect(),
        Body::SnapshotRequest(m) => feed(&m.feed).into_iter().collect(),
        Body::HistoryRequest(m) => feed(&m.feed).into_iter().collect(),
        Body::HistoryPage(m) => feed(&m.feed).into_iter().collect(),
        Body::Event(e) => event(e).collect(),
        Body::Snapshot(m) => feed(&m.feed).into_iter().chain(m.items.iter().flat_map(event)).collect(),
        Body::CompactedBatch(m) => [FEATURE_COMPACTED_BATCH]
            .into_iter()
            .chain(feed(&m.feed))
            .chain(m.items.iter().flat_map(event))
            .collect(),
        _ => BTreeSet::new(),
    }
}

pub fn feed_feature(feed: &Feed) -> Option<&'static str> {
    match feed {
        Feed::Directory | Feed::Approvals | Feed::Session(_) => None,
        Feed::Graph(_) => Some(FEATURE_UNIFIED_GRAPH_V1),
        Feed::ApprovalsSession(_) => Some(FEATURE_EFFECT_V2),
        Feed::MemoryUser | Feed::MemoryProject(_) | Feed::MemoryTask(_) => Some(FEATURE_MEMORY_SYNC_V1),
    }
}

/// Refuses a message that relies on anything this connection's handshake did not settle on,
/// whether the envelope says so or only its content does.
pub fn check_negotiated(negotiated: &BTreeSet<String>, envelope: &Envelope) -> Result<(), ProtocolError> {
    let declared = envelope.required_features.iter().map(String::as_str);
    let needed = envelope.body.as_ref().map(body_features).unwrap_or_default();
    declared.chain(needed).try_for_each(|f| require_feature(negotiated, f))
}
