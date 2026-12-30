//! Wovra wire protocol v1: generated messages, strict validation and framing.
//!
//! `decode` is the only way untrusted bytes should enter the system. It enforces
//! the frame cap, the protocol version, required features and per-message rules.

pub mod codec;
pub mod feature;
pub mod feed;
pub mod validate;

#[allow(clippy::all)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/wovra.v1.rs"));
    include!(concat!(env!("OUT_DIR"), "/wovra.v1.serde.rs"));
}

/// Serialized `FileDescriptorSet` for generating other language bindings.
pub const DESCRIPTOR_SET: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wovra.fds"));

pub use codec::*;
pub use feature::*;
pub use feed::Feed;
pub use validate::{ProtocolError, is_home_id, validate_relative_path};

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_MAX_FRAME: usize = 1024 * 1024;
/// Upper bound for one display block; longer content is split or stored as an object.
pub const MAX_BLOCK_BYTES: usize = 16 * 1024;
pub const MAX_CHUNK_BYTES: usize = 4 * 1024;
pub const MAX_PAGE_BLOCKS: usize = 200;
/// Upper bound for one encoded [`v1::LeadOutcome`].
pub const MAX_LEAD_OUTCOME_BYTES: usize = 256 * 1024;
pub const MAX_GRAPH_NODES: usize = 32;
/// Ceilings no plan can raise.
pub const MAX_GRAPH_DEPTH: u32 = 8;
pub const MAX_GRAPH_CONCURRENCY: u32 = 8;
pub const MAX_MEMORY_BYTES: usize = 8 * 1024;
