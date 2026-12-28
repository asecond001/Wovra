use crate::{
    DEFAULT_MAX_FRAME, KNOWN_FEATURES, MAX_LEAD_OUTCOME_BYTES, PROTOCOL_VERSION, body_features,
    v1::{self, Envelope, envelope::Body},
    validate::{ProtocolError, validate_command, validate_envelope, validate_lead_outcome},
};
use prost::Message;
use sha2::{Digest, Sha256};

pub type Digest32 = [u8; 32];

pub fn sha256(bytes: &[u8]) -> Digest32 {
    Sha256::digest(bytes).into()
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Encodes an envelope after checking it, so invalid messages never leave a peer.
pub fn encode(env: &Envelope) -> Result<Vec<u8>, ProtocolError> {
    validate_envelope(env)?;
    let bytes = env.encode_to_vec();
    if bytes.len() > DEFAULT_MAX_FRAME {
        return Err(ProtocolError::FrameTooLarge { len: bytes.len(), max: DEFAULT_MAX_FRAME });
    }
    Ok(bytes)
}

/// Decodes and strictly validates one envelope.
pub fn decode(bytes: &[u8], max_frame: usize) -> Result<Envelope, ProtocolError> {
    if bytes.len() > max_frame {
        return Err(ProtocolError::FrameTooLarge { len: bytes.len(), max: max_frame });
    }
    let env = Envelope::decode(bytes)?;
    if env.protocol_version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(env.protocol_version));
    }
    if let Some(f) = env.required_features.iter().find(|f| !KNOWN_FEATURES.contains(&f.as_str())) {
        return Err(ProtocolError::UnsupportedFeature(f.clone()));
    }
    validate_envelope(&env)?;
    Ok(env)
}

/// Wraps a body, listing the feature it needs so that a peer without it refuses the message.
pub fn envelope(workspace: &str, message_id: impl Into<String>, body: Body) -> Envelope {
    Envelope {
        protocol_version: PROTOCOL_VERSION,
        workspace: workspace.to_owned(),
        message_id: message_id.into(),
        trace_id: String::new(),
        required_features: body_features(&body).into_iter().map(str::to_owned).collect(),
        body: Some(body),
    }
}

/// Freezes a command into the bytes that are retried and digested.
pub fn freeze_command(
    command_id: impl Into<String>,
    kind: v1::command::Kind,
) -> Result<v1::CommandFrame, ProtocolError> {
    let cmd = v1::Command { kind: Some(kind) };
    validate_command(&cmd)?;
    Ok(v1::CommandFrame { command_id: command_id.into(), payload: cmd.encode_to_vec() })
}

/// Decodes a command payload. Unknown fields and non-canonical encodings are
/// refused: an ignored field could be a constraint the sender relied on.
pub fn thaw_command(payload: &[u8]) -> Result<v1::command::Kind, ProtocolError> {
    let cmd = v1::Command::decode(payload)?;
    if cmd.encoded_len() != payload.len() || cmd.encode_to_vec() != payload {
        return Err(ProtocolError::NotCanonical);
    }
    validate_command(&cmd)?;
    cmd.kind.ok_or(ProtocolError::Missing("command.kind"))
}

/// Freezes a lead's outcome into the bytes of a [`v1::LeadOutcomeReport`].
pub fn freeze_lead_outcome(outcome: &v1::LeadOutcome) -> Result<Vec<u8>, ProtocolError> {
    validate_lead_outcome(outcome)?;
    Ok(outcome.encode_to_vec())
}

/// Decodes a lead's outcome as strictly as [`thaw_command`] does a command.
pub fn thaw_lead_outcome(payload: &[u8]) -> Result<v1::LeadOutcome, ProtocolError> {
    if payload.len() > MAX_LEAD_OUTCOME_BYTES {
        return Err(ProtocolError::Invalid("lead_outcome", "too large"));
    }
    let outcome = v1::LeadOutcome::decode(payload)?;
    if outcome.encoded_len() != payload.len() || outcome.encode_to_vec() != payload {
        return Err(ProtocolError::NotCanonical);
    }
    validate_lead_outcome(&outcome)?;
    Ok(outcome)
}

/// Appends a varint length-delimited frame, for files and byte streams.
pub fn write_frame(env: &Envelope, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
    let bytes = encode(env)?;
    prost::encoding::encode_varint(bytes.len() as u64, out);
    out.extend_from_slice(&bytes);
    Ok(())
}

/// Incremental reader for length-delimited frames. The declared length is checked
/// before buffering the body, so a hostile prefix cannot reserve memory.
#[derive(Default)]
pub struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn next(&mut self, max_frame: usize) -> Result<Option<Envelope>, ProtocolError> {
        let mut len = 0u64;
        let mut used = 0;
        loop {
            let Some(&b) = self.buf.get(used) else { return Ok(None) };
            if used == 5 {
                return Err(ProtocolError::Malformed("frame length".into()));
            }
            len |= u64::from(b & 0x7f) << (7 * used);
            used += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        let len = len as usize;
        if len > max_frame {
            return Err(ProtocolError::FrameTooLarge { len, max: max_frame });
        }
        if self.buf.len() < used + len {
            return Ok(None);
        }
        let env = decode(&self.buf[used..used + len], max_frame);
        self.buf.drain(..used + len);
        env.map(Some)
    }

    /// Bytes of an incomplete trailing frame.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

/// Unchecked encoding, for digests of partial messages.
pub fn raw_bytes(env: &Envelope) -> Vec<u8> {
    env.encode_to_vec()
}

/// Encoded event kind without its feed position; the stored form of feed items.
pub fn item_bytes(event: &v1::Event) -> Vec<u8> {
    v1::Event { kind: event.kind.clone(), ..Default::default() }.encode_to_vec()
}

pub fn encode_event(event: &v1::Event) -> Vec<u8> {
    event.encode_to_vec()
}
pub fn decode_event(bytes: &[u8]) -> Result<v1::Event, ProtocolError> {
    Ok(v1::Event::decode(bytes)?)
}

/// Identity of a non-block event within its feed: newer events replace older ones.
pub fn item_key(event: &v1::Event) -> Option<String> {
    use v1::event::Kind;
    match event.kind.as_ref()? {
        Kind::TaskChanged(t) => Some(format!("task/{}", t.task)),
        Kind::ApprovalChanged(a) => Some(format!("approval/{}", a.approval)),
        Kind::InputProgress(i) => Some(format!("input/{}/{:08}", i.task, i.input_no)),
        Kind::GraphChanged(g) => Some(format!("graph:{}", g.graph_id)),
        // The plan version is part of the key: a late event of an old version can neither
        // overwrite a node of the current one nor bring back one that was removed.
        Kind::GraphNodeChanged(n) => Some(node_key(&n.graph_id, n.graph_version, &n.node_id)),
        Kind::GraphNodeDeleted(n) => Some(node_key(&n.graph_id, n.graph_version, &n.node_id)),
        Kind::MemoryChanged(m) => Some(format!("mem:{}", m.memory_id)),
        Kind::MemoryProposalChanged(m) => Some(format!("mprop:{}", m.proposal_id)),
        Kind::LeadOutcome(o) => {
            let b = o.binding.as_ref()?;
            Some(format!("lead:{}:{}", b.r#ref.as_ref()?.task, b.turn_id))
        }
        // One item per input: its settlement replaces its assignment.
        Kind::InputAssigned(i) => Some(input_key(&i.task, i.input_no)),
        Kind::InputSettled(i) => Some(input_key(&i.task, i.input_no)),
        Kind::ApprovalV2Changed(a) => Some(format!("appr:{}", a.approval)),
        Kind::EffectV2Changed(e) => Some(format!("eff:{}", e.action_id)),
        Kind::BlockAppended(_) | Kind::BlockSealed(_) | Kind::BlockDeleted(_) => None,
    }
}

fn node_key(graph: &str, version: u64, node: &str) -> String {
    format!("gnode:{graph}:v{version}:{node}")
}

/// Padded like the key of `InputProgress`, so that keys sort by input number.
fn input_key(task: &str, input_no: u64) -> String {
    format!("input:{task}:{input_no:08}")
}
