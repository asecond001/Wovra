//! Optional parts of the protocol. Each is checked wherever it could enter: at the
//! handshake, in `Envelope.required_features`, and per command, event and feed.

use crate::{
    Feed, ProtocolError,
    v1::{command, envelope::Body, event},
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

/// Features this build understands. Anything else in `required_features` is refused.
pub const FEATURES: &[&str] = &[
    FEATURE_COMPACTED_BATCH,
    FEATURE_EFFECTS,
    FEATURE_UNIFIED_GRAPH_V1,
    FEATURE_VERIFICATION_JOB_V2,
    FEATURE_MEMORY_SYNC_V1,
    FEATURE_TASK_KIND_V1,
    FEATURE_INPUT_LEDGER_V1,
    FEATURE_EFFECT_V2,
];

/// What both this build and a peer that announced `peer` understand.
pub fn negotiated_features(peer: &[String]) -> BTreeSet<String> {
    peer.iter().filter(|f| FEATURES.contains(&f.as_str())).cloned().collect()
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
        LeadOutcome(_) => Some(FEATURE_TASK_KIND_V1),
        InputAssigned(_) | InputSettled(_) => Some(FEATURE_INPUT_LEDGER_V1),
        EffectV2Changed(_) | ApprovalV2Changed(_) => Some(FEATURE_EFFECT_V2),
    }
}

/// The feature an envelope with this body must list in `required_features`.
pub fn body_feature(body: &Body) -> Option<&'static str> {
    match body {
        Body::EffectRequestV2(_) => Some(FEATURE_EFFECT_V2),
        Body::LeadOutcomeReport(_) => Some(FEATURE_TASK_KIND_V1),
        Body::Event(e) => e.kind.as_ref().and_then(event_feature),
        _ => None,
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

/// Refuses a message from a peer that uses something the handshake did not settle on.
/// Commands and feeds that do not decode are left to the checks that follow.
pub fn check_negotiated(negotiated: &BTreeSet<String>, body: &Body) -> Result<(), ProtocolError> {
    let feed = |name: &str| name.parse::<Feed>().ok().and_then(|f| feed_feature(&f));
    let needed = match body {
        Body::Command(f) => crate::thaw_command(&f.payload).ok().and_then(|k| command_feature(&k)),
        Body::Subscribe(m) => feed(&m.feed),
        Body::SnapshotRequest(m) => feed(&m.feed),
        Body::HistoryRequest(m) => feed(&m.feed),
        other => body_feature(other),
    };
    needed.map_or(Ok(()), |f| require_feature(negotiated, f))
}
