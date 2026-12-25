use crate::{
    Feed, MAX_BLOCK_BYTES, MAX_CHUNK_BYTES, MAX_PAGE_BLOCKS,
    v1::{self, command::Kind, envelope::Body, event},
};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("frame of {len} bytes exceeds {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u32),
    #[error("unsupported required feature {0:?}")]
    UnsupportedFeature(String),
    #[error("command payload has unknown fields or a non-canonical encoding")]
    NotCanonical,
    #[error("missing field {0}")]
    Missing(&'static str),
    #[error("invalid field {0}: {1}")]
    Invalid(&'static str, &'static str),
}

impl From<prost::DecodeError> for ProtocolError {
    fn from(e: prost::DecodeError) -> Self {
        ProtocolError::Malformed(e.to_string())
    }
}

type R = Result<(), ProtocolError>;

const MAX_ID: usize = 200;
/// Ids that get embedded in derived ids.
const MAX_SHORT_ID: usize = 64;

fn id_within(name: &'static str, s: &str, max: usize) -> R {
    if s.is_empty() {
        return Err(ProtocolError::Missing(name));
    }
    if s.len() > max {
        return Err(ProtocolError::Invalid(name, "too long"));
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/#".contains(&b)) {
        return Err(ProtocolError::Invalid(name, "unexpected character"));
    }
    Ok(())
}
fn id(name: &'static str, s: &str) -> R {
    id_within(name, s, MAX_ID)
}
fn short_id(name: &'static str, s: &str) -> R {
    id_within(name, s, MAX_SHORT_ID)
}
fn opt_id(name: &'static str, s: &str) -> R {
    if s.is_empty() { Ok(()) } else { id(name, s) }
}
fn positive(name: &'static str, v: u64) -> R {
    if v == 0 { Err(ProtocolError::Missing(name)) } else { Ok(()) }
}
fn at_most(name: &'static str, len: usize, max: usize) -> R {
    if len > max { Err(ProtocolError::Invalid(name, "too large")) } else { Ok(()) }
}
fn digest(name: &'static str, d: &[u8]) -> R {
    if d.len() == 32 { Ok(()) } else { Err(ProtocolError::Invalid(name, "expected 32 bytes")) }
}
/// Known, and not the zero "unspecified" value.
fn known<E: TryFrom<i32>>(name: &'static str, v: i32) -> R {
    if v == 0 {
        return Err(ProtocolError::Missing(name));
    }
    E::try_from(v).map(|_| ()).map_err(|_| ProtocolError::Invalid(name, "unknown value"))
}
fn feed(s: &str) -> R {
    id("feed", s)?;
    s.parse::<Feed>().map(|_| ()).map_err(|()| ProtocolError::Invalid("feed", "unknown feed"))
}
fn lease(r: &Option<v1::LeaseRef>) -> R {
    let r = r.as_ref().ok_or(ProtocolError::Missing("ref"))?;
    id("ref.task", &r.task)?;
    id("ref.attempt", &r.attempt)?;
    positive("ref.epoch", r.epoch)?;
    positive("ref.fence", r.fence)
}

pub fn validate_command(cmd: &v1::Command) -> R {
    match cmd.kind.as_ref().ok_or(ProtocolError::Missing("command.kind"))? {
        Kind::Submit(m) => {
            short_id("task", &m.task)?;
            short_id("session", &m.session)?;
            at_most("text", m.text.len(), MAX_BLOCK_BYTES)?;
            if m.text.is_empty() && m.input.is_empty() {
                return Err(ProtocolError::Missing("text or input"));
            }
            opt_id("input", &m.input)?;
            opt_id("base", &m.base)?;
            at_most("needs", m.needs.len(), 32)?;
            m.needs.iter().try_for_each(|n| short_id("needs", n))?;
            if !m.pinned_runner.is_empty() {
                short_id("pinned_runner", &m.pinned_runner)?;
            }
            positive("budget_units", m.budget_units)
        }
        Kind::FollowUp(m) => {
            short_id("task", &m.task)?;
            positive("expected_rev", m.expected_rev)?;
            if m.text.is_empty() {
                return Err(ProtocolError::Missing("text"));
            }
            at_most("text", m.text.len(), MAX_BLOCK_BYTES)
        }
        Kind::Pause(v1::Pause { task, expected_rev }) | Kind::Resume(v1::Resume { task, expected_rev }) => {
            short_id("task", task)?;
            positive("expected_rev", *expected_rev)
        }
        Kind::Cancel(m) => {
            short_id("task", &m.task)?;
            if m.submit_command.is_empty() {
                positive("expected_rev", m.expected_rev)
            } else {
                short_id("submit_command", &m.submit_command)
            }
        }
        Kind::Decide(m) => {
            id("approval", &m.approval)?;
            id("action_id", &m.action_id)?;
            digest("params_digest", &m.params_digest)?;
            positive("policy_generation", m.policy_generation)?;
            known::<v1::Verdict>("verdict", m.verdict)
        }
        Kind::DeleteBlock(m) => {
            short_id("session", &m.session)?;
            id("block_id", &m.block_id)?;
            positive("expected_rev", m.expected_rev)
        }
        Kind::ResolveTask(m) => {
            short_id("task", &m.task)?;
            positive("expected_rev", m.expected_rev)?;
            known::<v1::Resolution>("resolution", m.resolution)
        }
        Kind::ResolveEffect(m) => {
            id("action_id", &m.action_id)?;
            if m.happened && m.receipt.is_empty() {
                return Err(ProtocolError::Missing("receipt"));
            }
            at_most("receipt", m.receipt.len(), 4096)
        }
        Kind::RevokeDevice(m) => short_id("device", &m.device),
        Kind::SetSessionAccess(m) => {
            short_id("device", &m.device)?;
            if m.all_sessions && !m.sessions.is_empty() {
                return Err(ProtocolError::Invalid("sessions", "conflicts with all_sessions"));
            }
            at_most("sessions", m.sessions.len(), 4096)?;
            m.sessions.iter().try_for_each(|s| short_id("sessions", s))
        }
        Kind::ConfirmIsolation(m) => {
            if m.evidence.trim().is_empty() {
                return Err(ProtocolError::Missing("evidence"));
            }
            at_most("evidence", m.evidence.len(), 4096)
        }
    }
}

fn blocks(list: &[v1::Block], from: u64, to: u64) -> R {
    at_most("blocks", list.len(), MAX_PAGE_BLOCKS)?;
    let mut prev = 0;
    for b in list {
        block(b)?;
        if b.ord <= prev {
            return Err(ProtocolError::Invalid("blocks", "not ascending by ord"));
        }
        if b.ord < from || b.ord > to {
            return Err(ProtocolError::Invalid("blocks", "outside declared coverage"));
        }
        prev = b.ord;
    }
    if from > to || (from == 0) != (to == 0) {
        return Err(ProtocolError::Invalid("covers", "inconsistent range"));
    }
    // Coverage is a claim that every ord in the range is present.
    if from > 0 && to - from + 1 != list.len() as u64 {
        return Err(ProtocolError::Invalid("covers", "range has unreported gaps"));
    }
    Ok(())
}

fn block(b: &v1::Block) -> R {
    id("block_id", &b.block_id)?;
    positive("ord", b.ord)?;
    positive("rev", b.rev)?;
    at_most("text", b.text.len(), MAX_BLOCK_BYTES)?;
    known::<v1::Author>("author", b.author)?;
    if b.deleted && !b.text.is_empty() {
        return Err(ProtocolError::Invalid("text", "present on a deleted block"));
    }
    Ok(())
}

fn items(list: &[v1::Event], feed: &str, generation: u64) -> R {
    for e in list {
        validate_event(e)?;
        if e.feed != feed || e.generation != generation {
            return Err(ProtocolError::Invalid("items", "belongs to another feed"));
        }
        if matches!(
            e.kind,
            Some(event::Kind::BlockAppended(_) | event::Kind::BlockSealed(_) | event::Kind::BlockDeleted(_))
        ) {
            return Err(ProtocolError::Invalid("items", "block events are not items"));
        }
    }
    Ok(())
}

pub fn validate_event(e: &v1::Event) -> R {
    feed(&e.feed)?;
    positive("generation", e.generation)?;
    positive("seq", e.seq)?;
    opt_id("cause", &e.cause)?;
    match e.kind.as_ref().ok_or(ProtocolError::Missing("event.kind"))? {
        event::Kind::BlockAppended(m) => {
            id("block_id", &m.block_id)?;
            positive("ord", m.ord)?;
            positive("rev", m.rev)?;
            known::<v1::Author>("author", m.author)?;
            let end = m.base_offset.saturating_add(m.text.len() as u64);
            at_most("text", end.try_into().unwrap_or(usize::MAX), MAX_BLOCK_BYTES)
        }
        event::Kind::BlockSealed(m) => {
            id("block_id", &m.block_id)?;
            positive("ord", m.ord)?;
            positive("rev", m.rev)?;
            digest("sha256", &m.sha256)
        }
        event::Kind::BlockDeleted(m) => {
            id("block_id", &m.block_id)?;
            positive("ord", m.ord)?;
            positive("rev", m.rev)
        }
        event::Kind::TaskChanged(m) => {
            short_id("task", &m.task)?;
            positive("rev", m.rev)?;
            short_id("session", &m.session)?;
            known::<v1::TaskState>("state", m.state)
        }
        event::Kind::ApprovalChanged(m) => {
            id("approval", &m.approval)?;
            id("action_id", &m.action_id)?;
            short_id("task", &m.task)?;
            digest("params_digest", &m.params_digest)?;
            positive("policy_generation", m.policy_generation)?;
            known::<v1::ApprovalState>("state", m.state)
        }
        event::Kind::InputProgress(m) => {
            short_id("task", &m.task)?;
            positive("input_no", m.input_no)
        }
    }
}

fn home(h: &Option<v1::HomeIdentity>, required: bool) -> R {
    match h {
        Some(h) => {
            short_id("home_id", &h.home_id)?;
            positive("home.epoch", h.epoch)
        }
        None if required => Err(ProtocolError::Missing("home")),
        None => Ok(()),
    }
}

fn accepted(m: &v1::Accepted) -> R {
    short_id("command_id", &m.command_id)?;
    if m.task.is_empty() {
        return Ok(()); // administrative command
    }
    short_id("task", &m.task)?;
    positive("rev", m.rev)?;
    known::<v1::TaskState>("state", m.state)?;
    opt_id("block_id", &m.block_id)
}

pub fn validate_envelope(env: &v1::Envelope) -> R {
    short_id("workspace", &env.workspace)?;
    id("message_id", &env.message_id)?;
    opt_id("trace_id", &env.trace_id)?;
    match env.body.as_ref().ok_or(ProtocolError::Missing("body"))? {
        Body::Hello(m) => {
            if m.versions.is_empty() {
                return Err(ProtocolError::Missing("versions"));
            }
            for (f, c) in &m.cursors {
                feed(f)?;
                positive("cursor.generation", c.generation)?;
            }
            home(&m.known_home, false)
        }
        Body::Welcome(m) => {
            positive("version", m.version.into())?;
            known::<v1::HomeMode>("mode", m.mode)?;
            home(&m.home, true)
        }
        Body::Error(m) => {
            opt_id("ref_id", &m.ref_id)?;
            known::<v1::ErrorCode>("code", m.code)
        }
        Body::Command(m) => {
            short_id("command_id", &m.command_id)?;
            if m.payload.is_empty() {
                return Err(ProtocolError::Missing("payload"));
            }
            Ok(())
        }
        Body::Query(m) => short_id("command_id", &m.command_id),
        Body::Subscribe(m) => {
            feed(&m.feed)?;
            positive("subscription", m.subscription)?;
            positive("after.generation", m.after.as_ref().ok_or(ProtocolError::Missing("after"))?.generation)
        }
        Body::SnapshotRequest(m) => {
            feed(&m.feed)?;
            positive("subscription", m.subscription)?;
            at_most("tail_blocks", m.tail_blocks as usize, MAX_PAGE_BLOCKS)
        }
        Body::HistoryRequest(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            positive("before_ord", m.before_ord)?;
            positive("limit", m.limit.into())?;
            at_most("limit", m.limit as usize, MAX_PAGE_BLOCKS)
        }
        Body::Accepted(m) => accepted(m),
        Body::QueryResult(m) => {
            short_id("command_id", &m.command_id)?;
            match m.outcome.as_ref().ok_or(ProtocolError::Missing("outcome"))? {
                v1::query_result::Outcome::Accepted(a) => accepted(a),
                v1::query_result::Outcome::Rejected(e) => known::<v1::ErrorCode>("code", e.code),
                v1::query_result::Outcome::Unknown(true) => Ok(()),
                v1::query_result::Outcome::Unknown(false) => {
                    Err(ProtocolError::Invalid("unknown", "must be true"))
                }
            }
        }
        Body::Event(m) => validate_event(m),
        Body::Snapshot(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            blocks(&m.blocks, m.covers_from, m.covers_to)?;
            items(&m.items, &m.feed, m.generation)
        }
        Body::HistoryPage(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            blocks(&m.blocks, m.covers_from, m.covers_to)
        }
        Body::CompactedBatch(m) => {
            feed(&m.feed)?;
            positive("generation", m.generation)?;
            positive("subscription", m.subscription)?;
            positive("from_seq", m.from_seq)?;
            if m.to_seq < m.from_seq {
                return Err(ProtocolError::Invalid("to_seq", "before from_seq"));
            }
            m.blocks.iter().try_for_each(block)?;
            items(&m.items, &m.feed, m.generation)
        }
        Body::Heartbeat(m) => {
            at_most("capabilities", m.capabilities.len(), 256)?;
            m.capabilities.iter().try_for_each(|c| short_id("capabilities", c))
        }
        Body::Claimed(v1::Claimed { r#ref, .. })
        | Body::Started(v1::Started { r#ref, .. })
        | Body::Renew(v1::Renew { r#ref, .. })
        | Body::StopOrder(v1::StopOrder { r#ref }) => lease(r#ref),
        Body::Chunk(m) => {
            lease(&m.r#ref)?;
            positive("chunk_no", m.chunk_no)?;
            id("block_id", &m.block_id)?;
            at_most("text", m.text.len(), MAX_CHUNK_BYTES)?;
            if m.text.is_empty() && m.seal.is_none() {
                return Err(ProtocolError::Missing("text or seal"));
            }
            if let Some(s) = &m.seal {
                digest("seal.sha256", &s.sha256)?;
            }
            Ok(())
        }
        Body::Wait(m) => {
            lease(&m.r#ref)?;
            known::<v1::WaitKind>("kind", m.kind)
        }
        Body::EffectRequest(m) => {
            lease(&m.r#ref)?;
            id("action_id", &m.action_id)?;
            short_id("kind", &m.kind)?;
            if m.target.is_empty() {
                return Err(ProtocolError::Missing("target"));
            }
            at_most("target", m.target.len(), 1024)?;
            digest("params_digest", &m.params_digest)
        }
        Body::Complete(m) => {
            lease(&m.r#ref)?;
            id("manifest", &m.manifest)
        }
        Body::AttemptReport(m) => {
            lease(&m.r#ref)?;
            known::<v1::ProcessEvidence>("evidence", m.evidence)
        }
        Body::InputRead(m) => {
            lease(&m.r#ref)?;
            positive("through", m.through)
        }
        Body::Lease(m) => {
            lease(&m.r#ref)?;
            short_id("home_id", &m.home_id)?;
            short_id("runner", &m.runner)?;
            positive("ttl_ms", m.ttl_ms)
        }
        Body::LeaseAck(m) => {
            lease(&m.r#ref)?;
            positive("ttl_ms", m.ttl_ms)?;
            known::<v1::LeasePhase>("phase", m.phase)
        }
        Body::ChunkAck(m) => id("attempt", &m.attempt),
        Body::CompleteAck(m) => id("attempt", &m.attempt),
        Body::ReportAck(m) => id("attempt", &m.attempt),
        Body::EffectStatus(m) => {
            id("action_id", &m.action_id)?;
            known::<v1::EffectState>("state", m.state)
        }
        Body::InputDelivery(m) => {
            lease(&m.r#ref)?;
            positive("input_no", m.input_no)
        }
    }
}
