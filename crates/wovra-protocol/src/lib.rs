//! Wovra wire protocol v1: generated messages, strict validation and framing.
//!
//! `decode` is the only way untrusted bytes should enter the system. It enforces
//! the frame cap, the protocol version, required features and per-message rules.

pub mod codec;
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
pub use feed::Feed;
pub use validate::ProtocolError;

pub const PROTOCOL_VERSION: u32 = 1;
/// Features this build understands. Anything else in `required_features` is refused.
pub const FEATURES: &[&str] = &["compacted-batch", "effects"];
pub const DEFAULT_MAX_FRAME: usize = 1024 * 1024;
/// Upper bound for one display block; longer content is split or stored as an object.
pub const MAX_BLOCK_BYTES: usize = 16 * 1024;
pub const MAX_CHUNK_BYTES: usize = 4 * 1024;
pub const MAX_PAGE_BLOCKS: usize = 200;
