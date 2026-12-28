//! Zero-key blind relay wire framing (ADR-002 §3.2).
//!
//! All frames are transported as binary WebSocket messages with an explicit version byte.
//! Stream data frames (`DATA`) carry opaque ciphertext bytes only — the relay never inspects,
//! decrypts, or assumes WebSocket message boundaries align with inner TLS records.
//!
//! Control frames (`OPEN`, `ACK`, `WINDOW`, `FIN`, `RST`, `CONTROL`) are strictly prioritized
//! over `DATA` in the multiplexer writer so backpressure never starves flow control or revocation.

use crate::{
    auth::{HomeRegistrationProof, IssuedTicketRecord, TicketPurpose},
    error::{RelayError, Result},
};
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Current binary wire protocol version.
pub const RELAY_WIRE_VERSION: u8 = 1;

/// Maximum serialized size of a JSON control frame (64 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// Maximum number of chunks permitted in a single multi-chunk `RevocationSync`.
pub const MAX_REVOCATION_SYNC_CHUNKS: u32 = 128;

/// Maximum total entries (revoked + active tickets) permitted in a single `RevocationSync`.
pub const MAX_REVOCATION_SYNC_ENTRIES: usize = 65_536;

/// Target serialized chunk size when splitting large `RevocationSync` snapshots (40 KiB,
/// comfortably under `MAX_CONTROL_FRAME_BYTES`).
pub const REVOCATION_SYNC_CHUNK_TARGET_BYTES: usize = 40 * 1024;

/// Maximum metadata payload length on `OPEN` frames.
pub const MAX_OPEN_META_BYTES: usize = 1024;

/// Maximum reason length on `RST` frames.
pub const MAX_RST_REASON_BYTES: usize = 256;

const KIND_OPEN: u8 = 0x01;
const KIND_ACK: u8 = 0x02;
const KIND_DATA: u8 = 0x03;
const KIND_WINDOW: u8 = 0x04;
const KIND_FIN: u8 = 0x05;
const KIND_RST: u8 = 0x06;
const KIND_CONTROL: u8 = 0x10;

/// Structured reset / rejection reason codes for `RST` and auth rejection frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum ResetCode {
    Normal = 0,
    ProtocolError = 1,
    /// Hard rejection during DO hibernation recovery or before Home completes
    /// Ed25519 re-registration + authoritative `RevocationSync`.
    RelayRecovering = 2,
    TicketRevoked = 3,
    TicketInvalid = 4,
    TicketScopeViolation = 5,
    StaleStreamGen = 6,
    FlowControlError = 7,
    StreamLimitExceeded = 8,
    MemoryLimitExceeded = 9,
    StallTimeout = 10,
    IdleTimeout = 11,
    PeerDisconnected = 12,
    HomeOffline = 13,
    RateLimited = 14,
    StopLineAbort = 15,
    Truncated = 16,
}

impl ResetCode {
    pub fn from_u16(raw: u16) -> Self {
        match raw {
            0 => Self::Normal,
            1 => Self::ProtocolError,
            2 => Self::RelayRecovering,
            3 => Self::TicketRevoked,
            4 => Self::TicketInvalid,
            5 => Self::TicketScopeViolation,
            6 => Self::StaleStreamGen,
            7 => Self::FlowControlError,
            8 => Self::StreamLimitExceeded,
            9 => Self::MemoryLimitExceeded,
            10 => Self::StallTimeout,
            11 => Self::IdleTimeout,
            12 => Self::PeerDisconnected,
            13 => Self::HomeOffline,
            14 => Self::RateLimited,
            15 => Self::StopLineAbort,
            16 => Self::Truncated,
            _ => Self::ProtocolError,
        }
    }

    pub fn canonical_reason(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::ProtocolError => "PROTOCOL_ERROR",
            Self::RelayRecovering => "RELAY_RECOVERING",
            Self::TicketRevoked => "TICKET_REVOKED",
            Self::TicketInvalid => "TICKET_INVALID",
            Self::TicketScopeViolation => "TICKET_SCOPE_VIOLATION",
            Self::StaleStreamGen => "STALE_STREAM_GEN",
            Self::FlowControlError => "FLOW_CONTROL_ERROR",
            Self::StreamLimitExceeded => "STREAM_LIMIT_EXCEEDED",
            Self::MemoryLimitExceeded => "MEMORY_LIMIT_EXCEEDED",
            Self::StallTimeout => "STALL_TIMEOUT",
            Self::IdleTimeout => "IDLE_TIMEOUT",
            Self::PeerDisconnected => "PEER_DISCONNECTED",
            Self::HomeOffline => "HOME_OFFLINE",
            Self::RateLimited => "RATE_LIMITED",
            Self::StopLineAbort => "STOP_LINE_ABORT",
            Self::Truncated => "TRUNCATED",
        }
    }
}

/// Optional non-secret metadata attached to an `OPEN` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenMeta {
    pub purpose: TicketPurpose,
    /// Set by Relay -> Home to identify the authenticated ticket_id (never the raw secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_id: Option<String>,
    /// Route generation active when stream was opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_gen: Option<u64>,
}

/// Control plane messages carried in `Frame::Control`.
///
/// Uses `#[serde(deny_unknown_fields)]` so unknown fields are rejected fail-closed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ControlMessage {
    /// Relay -> Home: fresh random challenge nonce to prevent registration replay.
    RegisterHomeChallenge {
        challenge_nonce: String,
        server_time_ms: u64,
    },
    /// Home -> Relay: Ed25519-signed registration proof.
    RegisterHome {
        proof: HomeRegistrationProof,
    },
    /// Relay -> Home: registration accepted; Home must push `RevocationSync` before
    /// the relay transitions to `Active` and accepts client `OPEN` frames.
    RegisterHomeAck {
        home_route_id: String,
        route_gen: u64,
        requires_revocation_sync: bool,
    },
    /// Home -> Relay: authoritative revocation list & active ticket hash snapshot.
    RevocationSync {
        home_route_id: String,
        route_gen: u64,
        sync_seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_overlap: Option<(u64, u64)>,
        revoked_ticket_ids: Vec<String>,
        active_tickets: Vec<IssuedTicketRecord>,
    },
    /// Home -> Relay: one chunk of a bounded multi-chunk atomic revocation snapshot.
    /// Relay stages chunks and atomically switches to `Active` ONLY when all chunks of
    /// `(sync_seq, snapshot_digest)` arrive and verify.
    RevocationSyncChunk {
        home_route_id: String,
        route_gen: u64,
        sync_seq: u64,
        chunk_index: u32,
        total_chunks: u32,
        snapshot_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_overlap: Option<(u64, u64)>,
        revoked_ticket_ids: Vec<String>,
        active_tickets: Vec<IssuedTicketRecord>,
    },
    /// Relay -> Home: revocation sync applied; relay is now Active.
    RevocationSyncAck {
        sync_seq: u64,
        active: bool,
    },
    /// Home -> Relay: register a newly issued ticket hash (never plaintext secret).
    IssueTicket {
        ticket: IssuedTicketRecord,
    },
    /// Relay -> Home: ticket hash registered.
    IssueTicketAck {
        ticket_id: String,
    },
    /// Home -> Relay: single-device revocation. Terminates ONLY this ticket's active streams.
    RevokeTicket {
        ticket_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Relay -> Home: revocation acknowledged with count of terminated streams.
    RevokeTicketAck {
        ticket_id: String,
        terminated_streams: u32,
    },
    /// Home -> Relay: planned route_gen rotation with bounded overlap window.
    RotateRouteGen {
        new_route_gen: u64,
        overlap_window_ms: u64,
    },
    /// Relay -> Home: durable ack of planned rotation with overlap deadline.
    RotateRouteGenAck {
        active_route_gen: u64,
        previous_route_gen: Option<u64>,
        overlap_until_ms: u64,
        durable_ack_id: String,
    },
    /// Client -> Relay: first-frame ticket authentication (alternative to `X-Wovra-Route-Ticket`
    /// header; tickets are NEVER passed in URL query strings).
    ClientAuth {
        home_route_id: String,
        ticket: String,
        purpose: TicketPurpose,
    },
    /// Relay -> Client: authentication accepted.
    ClientAuthAck {
        ticket_id: String,
        route_gen: u64,
        purpose: TicketPurpose,
    },
    /// Relay -> Client: authentication or recovery gate rejection.
    ClientAuthReject {
        code: ResetCode,
        reason: String,
    },
    /// Control-plane error reply.
    ControlError {
        code: ResetCode,
        reason: String,
    },
    /// Keepalive ping/pong on the control lane.
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
}

impl fmt::Debug for ControlMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientAuth { home_route_id, ticket, purpose } => f
                .debug_struct("ClientAuth")
                .field("home_route_id", home_route_id)
                .field("ticket", &crate::auth::redact_ticket_for_log(ticket))
                .field("purpose", purpose)
                .finish(),
            Self::RegisterHomeChallenge { challenge_nonce, server_time_ms } => f
                .debug_struct("RegisterHomeChallenge")
                .field("challenge_nonce", challenge_nonce)
                .field("server_time_ms", server_time_ms)
                .finish(),
            Self::RegisterHome { proof } => f.debug_struct("RegisterHome").field("proof", proof).finish(),
            Self::RegisterHomeAck { home_route_id, route_gen, requires_revocation_sync } => f
                .debug_struct("RegisterHomeAck")
                .field("home_route_id", home_route_id)
                .field("route_gen", route_gen)
                .field("requires_revocation_sync", requires_revocation_sync)
                .finish(),
            Self::RevocationSync {
                home_route_id,
                route_gen,
                sync_seq,
                active_overlap,
                revoked_ticket_ids,
                active_tickets,
            } => f
                .debug_struct("RevocationSync")
                .field("home_route_id", home_route_id)
                .field("route_gen", route_gen)
                .field("sync_seq", sync_seq)
                .field("active_overlap", active_overlap)
                .field("revoked_count", &revoked_ticket_ids.len())
                .field("active_count", &active_tickets.len())
                .finish(),
            Self::RevocationSyncChunk {
                home_route_id,
                route_gen,
                sync_seq,
                chunk_index,
                total_chunks,
                snapshot_digest,
                active_overlap,
                revoked_ticket_ids,
                active_tickets,
            } => f
                .debug_struct("RevocationSyncChunk")
                .field("home_route_id", home_route_id)
                .field("route_gen", route_gen)
                .field("sync_seq", sync_seq)
                .field("chunk_index", chunk_index)
                .field("total_chunks", total_chunks)
                .field("snapshot_digest", snapshot_digest)
                .field("active_overlap", active_overlap)
                .field("revoked_count", &revoked_ticket_ids.len())
                .field("active_count", &active_tickets.len())
                .finish(),
            Self::RevocationSyncAck { sync_seq, active } => f
                .debug_struct("RevocationSyncAck")
                .field("sync_seq", sync_seq)
                .field("active", active)
                .finish(),
            Self::IssueTicket { ticket } => f
                .debug_struct("IssueTicket")
                .field("ticket_id", &ticket.ticket_id)
                .field("purpose", &ticket.purpose)
                .finish(),
            Self::IssueTicketAck { ticket_id } => {
                f.debug_struct("IssueTicketAck").field("ticket_id", ticket_id).finish()
            }
            Self::RevokeTicket { ticket_id, reason } => {
                f.debug_struct("RevokeTicket").field("ticket_id", ticket_id).field("reason", reason).finish()
            }
            Self::RevokeTicketAck { ticket_id, terminated_streams } => f
                .debug_struct("RevokeTicketAck")
                .field("ticket_id", ticket_id)
                .field("terminated_streams", terminated_streams)
                .finish(),
            Self::RotateRouteGen { new_route_gen, overlap_window_ms } => f
                .debug_struct("RotateRouteGen")
                .field("new_route_gen", new_route_gen)
                .field("overlap_window_ms", overlap_window_ms)
                .finish(),
            Self::RotateRouteGenAck {
                active_route_gen,
                previous_route_gen,
                overlap_until_ms,
                durable_ack_id,
            } => f
                .debug_struct("RotateRouteGenAck")
                .field("active_route_gen", active_route_gen)
                .field("previous_route_gen", previous_route_gen)
                .field("overlap_until_ms", overlap_until_ms)
                .field("durable_ack_id", durable_ack_id)
                .finish(),
            Self::ClientAuthAck { ticket_id, route_gen, purpose } => f
                .debug_struct("ClientAuthAck")
                .field("ticket_id", ticket_id)
                .field("route_gen", route_gen)
                .field("purpose", purpose)
                .finish(),
            Self::ClientAuthReject { code, reason } => {
                f.debug_struct("ClientAuthReject").field("code", code).field("reason", reason).finish()
            }
            Self::ControlError { code, reason } => {
                f.debug_struct("ControlError").field("code", code).field("reason", reason).finish()
            }
            Self::Ping { nonce } => f.debug_struct("Ping").field("nonce", nonce).finish(),
            Self::Pong { nonce } => f.debug_struct("Pong").field("nonce", nonce).finish(),
        }
    }
}

/// Top-level wire frame carried inside each WebSocket binary message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Open { stream_id: u32, stream_gen: u64, initial_window: u32, meta: OpenMeta },
    Ack { stream_id: u32, stream_gen: u64, initial_window: u32 },
    Data { stream_id: u32, stream_gen: u64, payload: Bytes },
    Window { stream_id: u32, stream_gen: u64, credit_delta: u32 },
    Fin { stream_id: u32, stream_gen: u64 },
    Rst { stream_id: u32, stream_gen: u64, code: ResetCode, reason: String },
    Control(ControlMessage),
}

impl Frame {
    /// Returns `true` for control frames that take strict priority over `DATA`.
    pub fn is_control(&self) -> bool {
        !matches!(self, Self::Data { .. })
    }

    /// Encode this frame into a binary WebSocket payload.
    pub fn encode(&self, max_data_slice: usize) -> Result<Bytes> {
        let mut buf = BytesMut::new();
        buf.put_u8(RELAY_WIRE_VERSION);
        match self {
            Self::Open { stream_id, stream_gen, initial_window, meta } => {
                let meta_bytes = serde_json::to_vec(meta)
                    .map_err(|e| RelayError::Protocol(format!("encode open meta: {e}")))?;
                if meta_bytes.len() > MAX_OPEN_META_BYTES {
                    return Err(RelayError::FrameTooLarge {
                        size: meta_bytes.len(),
                        max: MAX_OPEN_META_BYTES,
                    });
                }
                buf.put_u8(KIND_OPEN);
                buf.put_u32(*stream_id);
                buf.put_u64(*stream_gen);
                buf.put_u32(*initial_window);
                buf.put_u16(meta_bytes.len() as u16);
                buf.put_slice(&meta_bytes);
            }
            Self::Ack { stream_id, stream_gen, initial_window } => {
                buf.put_u8(KIND_ACK);
                buf.put_u32(*stream_id);
                buf.put_u64(*stream_gen);
                buf.put_u32(*initial_window);
            }
            Self::Data { stream_id, stream_gen, payload } => {
                if payload.len() > max_data_slice {
                    return Err(RelayError::FrameTooLarge { size: payload.len(), max: max_data_slice });
                }
                buf.reserve(1 + 4 + 8 + payload.len());
                buf.put_u8(KIND_DATA);
                buf.put_u32(*stream_id);
                buf.put_u64(*stream_gen);
                buf.put_slice(payload);
            }
            Self::Window { stream_id, stream_gen, credit_delta } => {
                if *credit_delta == 0 {
                    return Err(RelayError::FlowControlViolation(
                        "WINDOW credit_delta must be non-zero".into(),
                    ));
                }
                buf.put_u8(KIND_WINDOW);
                buf.put_u32(*stream_id);
                buf.put_u64(*stream_gen);
                buf.put_u32(*credit_delta);
            }
            Self::Fin { stream_id, stream_gen } => {
                buf.put_u8(KIND_FIN);
                buf.put_u32(*stream_id);
                buf.put_u64(*stream_gen);
            }
            Self::Rst { stream_id, stream_gen, code, reason } => {
                let reason_bytes = reason.as_bytes();
                let clamped = &reason_bytes[..reason_bytes.len().min(MAX_RST_REASON_BYTES)];
                buf.put_u8(KIND_RST);
                buf.put_u32(*stream_id);
                buf.put_u64(*stream_gen);
                buf.put_u16(*code as u16);
                buf.put_u16(clamped.len() as u16);
                buf.put_slice(clamped);
            }
            Self::Control(msg) => {
                let json = serde_json::to_vec(msg)
                    .map_err(|e| RelayError::Protocol(format!("encode control: {e}")))?;
                if json.len() > MAX_CONTROL_FRAME_BYTES {
                    return Err(RelayError::FrameTooLarge { size: json.len(), max: MAX_CONTROL_FRAME_BYTES });
                }
                buf.put_u8(KIND_CONTROL);
                buf.put_slice(&json);
            }
        }
        Ok(buf.freeze())
    }

    /// Decode a binary WebSocket payload into a `Frame`, enforcing strict size bounds.
    pub fn decode(raw: Bytes, max_data_slice: usize) -> Result<Self> {
        if raw.len() < 2 {
            return Err(RelayError::Protocol("frame truncated (< 2 bytes)".into()));
        }
        let version = raw[0];
        if version != RELAY_WIRE_VERSION {
            return Err(RelayError::Protocol(format!("unsupported relay wire version {version}")));
        }
        let kind = raw[1];
        match kind {
            KIND_OPEN => {
                if raw.len() < 20 {
                    return Err(RelayError::Protocol("OPEN frame truncated".into()));
                }
                let stream_id = read_u32(&raw[2..6]);
                let stream_gen = read_u64(&raw[6..14]);
                let initial_window = read_u32(&raw[14..18]);
                let meta_len = read_u16(&raw[18..20]) as usize;
                if meta_len > MAX_OPEN_META_BYTES {
                    return Err(RelayError::FrameTooLarge { size: meta_len, max: MAX_OPEN_META_BYTES });
                }
                if raw.len() != 20 + meta_len {
                    return Err(RelayError::Protocol("OPEN frame length mismatch with metadata".into()));
                }
                let meta: OpenMeta = serde_json::from_slice(&raw[20..])
                    .map_err(|e| RelayError::Protocol(format!("invalid OPEN meta: {e}")))?;
                Ok(Self::Open { stream_id, stream_gen, initial_window, meta })
            }
            KIND_ACK => {
                if raw.len() != 18 {
                    return Err(RelayError::Protocol("ACK frame invalid length".into()));
                }
                Ok(Self::Ack {
                    stream_id: read_u32(&raw[2..6]),
                    stream_gen: read_u64(&raw[6..14]),
                    initial_window: read_u32(&raw[14..18]),
                })
            }
            KIND_DATA => {
                if raw.len() < 14 {
                    return Err(RelayError::Protocol("DATA frame truncated".into()));
                }
                let payload_len = raw.len() - 14;
                if payload_len > max_data_slice {
                    return Err(RelayError::FrameTooLarge { size: payload_len, max: max_data_slice });
                }
                Ok(Self::Data {
                    stream_id: read_u32(&raw[2..6]),
                    stream_gen: read_u64(&raw[6..14]),
                    payload: raw.slice(14..),
                })
            }
            KIND_WINDOW => {
                if raw.len() != 18 {
                    return Err(RelayError::Protocol("WINDOW frame invalid length".into()));
                }
                let credit_delta = read_u32(&raw[14..18]);
                if credit_delta == 0 {
                    return Err(RelayError::FlowControlViolation(
                        "WINDOW credit_delta must be non-zero".into(),
                    ));
                }
                Ok(Self::Window {
                    stream_id: read_u32(&raw[2..6]),
                    stream_gen: read_u64(&raw[6..14]),
                    credit_delta,
                })
            }
            KIND_FIN => {
                if raw.len() != 14 {
                    return Err(RelayError::Protocol("FIN frame invalid length".into()));
                }
                Ok(Self::Fin { stream_id: read_u32(&raw[2..6]), stream_gen: read_u64(&raw[6..14]) })
            }
            KIND_RST => {
                if raw.len() < 18 {
                    return Err(RelayError::Protocol("RST frame truncated".into()));
                }
                let stream_id = read_u32(&raw[2..6]);
                let stream_gen = read_u64(&raw[6..14]);
                let code = ResetCode::from_u16(read_u16(&raw[14..16]));
                let reason_len = read_u16(&raw[16..18]) as usize;
                if reason_len > MAX_RST_REASON_BYTES {
                    return Err(RelayError::FrameTooLarge { size: reason_len, max: MAX_RST_REASON_BYTES });
                }
                if raw.len() != 18 + reason_len {
                    return Err(RelayError::Protocol("RST frame length mismatch with reason".into()));
                }
                let reason = String::from_utf8(raw[18..].to_vec())
                    .map_err(|_| RelayError::Protocol("RST reason is not valid UTF-8".into()))?;
                Ok(Self::Rst { stream_id, stream_gen, code, reason })
            }
            KIND_CONTROL => {
                let body = &raw[2..];
                if body.len() > MAX_CONTROL_FRAME_BYTES {
                    return Err(RelayError::FrameTooLarge { size: body.len(), max: MAX_CONTROL_FRAME_BYTES });
                }
                let msg: ControlMessage = serde_json::from_slice(body)
                    .map_err(|e| RelayError::Protocol(format!("invalid CONTROL frame: {e}")))?;
                Ok(Self::Control(msg))
            }
            other => Err(RelayError::Protocol(format!("unknown relay frame kind 0x{other:02x}"))),
        }
    }
}

fn read_u16(s: &[u8]) -> u16 {
    u16::from_be_bytes([s[0], s[1]])
}

fn read_u32(s: &[u8]) -> u32 {
    u32::from_be_bytes([s[0], s[1], s[2], s[3]])
}

fn read_u64(s: &[u8]) -> u64 {
    u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_stream_frames() {
        let frames = vec![
            Frame::Open {
                stream_id: 7,
                stream_gen: 42,
                initial_window: 65536,
                meta: OpenMeta {
                    purpose: TicketPurpose::DeviceStream,
                    ticket_id: Some("dev-1".into()),
                    route_gen: Some(3),
                },
            },
            Frame::Ack { stream_id: 7, stream_gen: 42, initial_window: 65536 },
            Frame::Data {
                stream_id: 7,
                stream_gen: 42,
                payload: Bytes::from_static(b"opaque-tls-ciphertext"),
            },
            Frame::Window { stream_id: 7, stream_gen: 42, credit_delta: 4096 },
            Frame::Fin { stream_id: 7, stream_gen: 42 },
            Frame::Rst {
                stream_id: 7,
                stream_gen: 42,
                code: ResetCode::RelayRecovering,
                reason: "RELAY_RECOVERING".into(),
            },
        ];

        for frame in frames {
            let encoded = frame.encode(65536).expect("encode");
            let decoded = Frame::decode(encoded, 65536).expect("decode");
            assert_eq!(frame, decoded);
        }
    }

    #[test]
    fn zero_window_credit_rejected() {
        let f = Frame::Window { stream_id: 1, stream_gen: 1, credit_delta: 0 };
        assert!(matches!(f.encode(1024), Err(RelayError::FlowControlViolation(_))));
    }

    #[test]
    fn client_auth_debug_redacts_ticket() {
        let raw_secret = "wvr_dev_super_secret_ticket_999999999";
        let msg = ControlMessage::ClientAuth {
            home_route_id: "home-1".into(),
            ticket: raw_secret.into(),
            purpose: TicketPurpose::DeviceStream,
        };
        let dbg = format!("{msg:?}");
        assert!(!dbg.contains(raw_secret));
        assert!(!dbg.contains("super_secret"));
        assert!(dbg.contains("ticket#"));
    }
}
