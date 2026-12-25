use sha2::{Digest, Sha256};
use wovra_protocol::{Digest32, v1};

/// Order-sensitive digest of an authorised window. Home and Replica feed it the
/// same logical rows, so equal digests mean equal content.
#[derive(Default)]
pub struct WindowDigest {
    hasher: Sha256,
    pub blocks: u64,
    pub items: u64,
}

impl WindowDigest {
    fn field(&mut self, bytes: &[u8]) {
        self.hasher.update((bytes.len() as u64).to_le_bytes());
        self.hasher.update(bytes);
    }

    pub fn block(&mut self, session: &str, b: &v1::Block) {
        self.blocks += 1;
        self.field(b"block");
        self.field(session.as_bytes());
        self.field(b.block_id.as_bytes());
        for n in [b.ord, b.rev, b.sealed.into(), b.deleted.into(), b.author as u64] {
            self.hasher.update(n.to_le_bytes());
        }
        self.field(b.text.as_bytes());
    }

    /// `body` is the encoded event kind; feed position is excluded on purpose.
    pub fn item(&mut self, feed: &str, key: &str, body: &[u8]) {
        self.items += 1;
        self.field(b"item");
        self.field(feed.as_bytes());
        self.field(key.as_bytes());
        self.field(body);
    }

    pub fn finish(self) -> Digest32 {
        self.hasher.finalize().into()
    }
}
