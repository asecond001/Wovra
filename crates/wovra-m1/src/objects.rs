//! Reads Git objects back and compares their content with their names.
//!
//! Git trusts the name of a loose object file: `cat-file` prints what is in it, whatever the
//! hash of that is, and `cat-file -e` does not even look. Whoever is about to delete the only
//! other copy needs to know more. [`Batch`] therefore takes what `git cat-file --batch`
//! prints and hashes it again; Git is only used to decompress.

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Commit,
    Tree,
    Blob,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
        }
    }
}

/// An object some other one refers to, and as what.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Object {
    pub oid: String,
    /// `None` accepts any kind and does not look for further references.
    pub kind: Option<Kind>,
}

impl Object {
    pub fn new(oid: impl Into<String>, kind: Kind) -> Self {
        Self { oid: oid.into(), kind: Some(kind) }
    }
}

/// SHA-1 as in FIPS 180-4. It has to detect damage here, not a deliberate collision.
struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0],
            block: [0; 64],
            len: 0,
        }
    }

    fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let at = (self.len % 64) as usize;
            let n = bytes.len().min(64 - at);
            self.block[at..at + n].copy_from_slice(&bytes[..n]);
            self.len += n as u64;
            bytes = &bytes[n..];
            if at + n == 64 {
                self.compress();
            }
        }
    }

    fn compress(&mut self) {
        let mut w = [0u32; 80];
        for (word, bytes) in w.iter_mut().zip(self.block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..20 => (b & c | !b & d, 0x5A82_7999),
                20..40 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..60 => (b & c | b & d | c & d, 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*word);
            (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let bits = self.len * 8;
        self.update(&[0x80]);
        while self.len % 64 != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        self.state.iter().flat_map(|s| s.to_be_bytes()).collect()
    }
}

enum Hash {
    Sha1(Sha1),
    Sha256(Sha256),
}

impl Hash {
    /// The kind of hash that `oid` is, primed with Git's object header.
    fn of(oid: &str, header: &str) -> Self {
        let mut hash = if oid.len() == 64 { Self::Sha256(Sha256::new()) } else { Self::Sha1(Sha1::new()) };
        hash.update(header.as_bytes());
        hash.update(&[0]);
        hash
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(h) => h.update(bytes),
            Self::Sha256(h) => h.update(bytes),
        }
    }

    fn hex(self) -> String {
        match self {
            Self::Sha1(h) => hex(&h.finish()),
            Self::Sha256(h) => hex(&h.finalize()),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

enum State {
    /// Collecting `<oid> <kind> <size>\n`.
    Header(Vec<u8>),
    Body {
        kind: &'static str,
        left: u64,
        hash: Hash,
        /// Content of commits and trees, whose references are needed.
        kept: Option<Vec<u8>>,
    },
    /// The newline behind the content.
    Gap,
}

/// Checks the output of `git cat-file --batch` for `wanted`, piece by piece, so that a large
/// file never has to be in memory.
pub(crate) struct Batch<'a> {
    wanted: std::slice::Iter<'a, Object>,
    now: Option<&'a Object>,
    state: State,
    found: Vec<(&'a str, Vec<Object>)>,
    problem: Option<String>,
}

impl<'a> Batch<'a> {
    pub fn new(wanted: &'a [Object]) -> Self {
        let mut wanted = wanted.iter();
        let now = wanted.next();
        Self { wanted, now, state: State::Header(vec![]), found: vec![], problem: None }
    }

    pub fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() && self.problem.is_none() {
            let Some(object) = self.now else {
                self.problem = Some("git printed more than it was asked for".into());
                return;
            };
            match self.step(object, bytes) {
                Ok(used) => bytes = &bytes[used..],
                Err(what) => self.problem = Some(format!("object {} {what}", object.oid)),
            }
        }
    }

    fn step(&mut self, object: &'a Object, bytes: &[u8]) -> Result<usize, String> {
        match &mut self.state {
            State::Header(line) => {
                let end = bytes.iter().position(|b| *b == b'\n');
                line.extend_from_slice(&bytes[..end.unwrap_or(bytes.len())]);
                if line.len() > 200 {
                    return Err("has no readable header".into());
                }
                let Some(end) = end else { return Ok(bytes.len()) };
                let line = String::from_utf8_lossy(line).into_owned();
                let fields: Vec<&str> = line.split(' ').collect();
                let [oid, name, size] = fields[..] else { return Err("is missing or unreadable".into()) };
                let kind = [Kind::Commit, Kind::Tree, Kind::Blob].into_iter().find(|k| k.name() == name);
                let (Some(kind), Ok(left)) = (kind, size.parse::<u64>()) else {
                    return Err("has no readable header".into());
                };
                if oid != object.oid || object.kind.is_some_and(|k| k != kind) {
                    return Err(format!("is not what is referred to, but {}", crate::util::clip(&line, 100)));
                }
                let kept = matches!(object.kind, Some(Kind::Commit | Kind::Tree)).then(Vec::new);
                let hash = Hash::of(&object.oid, &format!("{name} {left}"));
                self.state = State::Body { kind: kind.name(), left, hash, kept };
                self.end_body(object)?;
                Ok(end + 1)
            }
            State::Body { left, hash, kept, .. } => {
                let n = (*left).min(bytes.len() as u64) as usize;
                hash.update(&bytes[..n]);
                if let Some(kept) = kept {
                    kept.extend_from_slice(&bytes[..n]);
                }
                *left -= n as u64;
                self.end_body(object)?;
                Ok(n)
            }
            State::Gap => {
                self.now = self.wanted.next();
                self.state = State::Header(vec![]);
                if bytes[0] == b'\n' { Ok(1) } else { Err("is longer than its header says".into()) }
            }
        }
    }

    /// Compares the hash once all content has arrived.
    fn end_body(&mut self, object: &'a Object) -> Result<(), String> {
        if !matches!(self.state, State::Body { left: 0, .. }) {
            return Ok(());
        }
        let State::Body { kind, hash, kept, .. } = std::mem::replace(&mut self.state, State::Gap) else {
            return Ok(());
        };
        if hash.hex() != object.oid {
            return Err("is damaged: its content does not match its name".into());
        }
        let links = match kept {
            Some(body) if kind == "commit" => commit_links(&body),
            Some(body) => tree_links(&body, object.oid.len() / 2),
            None => Some(vec![]),
        };
        self.found.push((&object.oid, links.ok_or("cannot be interpreted")?));
        Ok(())
    }

    /// Every object with what it refers to, if all of them arrived and were intact.
    pub fn finish(self) -> Result<Vec<(&'a str, Vec<Object>)>, String> {
        match (self.problem, self.now) {
            (Some(what), _) => Err(what),
            (None, Some(object)) => Err(format!("object {} cannot be read completely", object.oid)),
            (None, None) => Ok(self.found),
        }
    }
}

/// The tree and the parents of a commit.
fn commit_links(body: &[u8]) -> Option<Vec<Object>> {
    let mut out = Vec::new();
    for line in body.split(|b| *b == b'\n') {
        let (name, oid) = std::str::from_utf8(line).ok()?.split_once(' ')?;
        let kind = match (name, out.is_empty()) {
            ("tree", true) => Kind::Tree,
            ("parent", false) => Kind::Commit,
            _ if out.is_empty() => return None,
            _ => break,
        };
        out.push(Object::new(oid, kind));
    }
    Some(out)
}

/// Everything in a tree except submodules, whose commits belong to other repositories.
fn tree_links(mut body: &[u8], oid_len: usize) -> Option<Vec<Object>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let end = body.iter().position(|b| *b == 0)?;
        let mode = body[..end].split(|b| *b == b' ').next()?;
        let oid = hex(body.get(end + 1..end + 1 + oid_len)?);
        match mode {
            b"40000" | b"040000" => out.push(Object::new(oid, Kind::Tree)),
            b"160000" => {}
            _ => out.push(Object::new(oid, Kind::Blob)),
        }
        body = &body[end + 1 + oid_len..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha1(bytes: &[u8]) -> String {
        let mut h = Sha1::new();
        // In uneven pieces, as they arrive from a pipe.
        bytes.chunks(61).for_each(|c| h.update(c));
        hex(&h.finish())
    }

    #[test]
    fn sha1_matches_the_published_vectors() {
        assert_eq!(sha1(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        let two_blocks = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(sha1(two_blocks), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
        assert_eq!(sha1(&vec![b'a'; 1_000_000]), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    }

    const HELLO: &str = "ce013625030ba8dba906f756967f9e9ca394464a";

    fn check(kind: Option<Kind>, output: &[u8]) -> Result<Vec<Object>, String> {
        let wanted = [Object { oid: HELLO.into(), kind }];
        let mut results = [1, 7, 4096].map(|size| {
            let mut batch = Batch::new(&wanted);
            output.chunks(size).for_each(|c| batch.feed(c));
            batch.finish().map(|mut found| found.remove(0).1)
        });
        assert!(results[0] == results[1] && results[1] == results[2], "{results:?}");
        std::mem::replace(&mut results[0], Ok(vec![]))
    }

    #[test]
    fn only_intact_objects_pass() {
        let print =
            |kind: &str, size: usize, body: &str| format!("{HELLO} {kind} {size}\n{body}\n").into_bytes();
        for kind in [None, Some(Kind::Blob)] {
            assert_eq!(check(kind, &print("blob", 6, "hello\n")), Ok(vec![]));
        }
        for (kind, output, reason) in [
            (Kind::Blob, print("blob", 6, "hellO\n"), "damaged"),
            (Kind::Blob, print("blob", 0, ""), "damaged"),
            (Kind::Blob, print("blob", 5, "hello\n"), "damaged"),
            (Kind::Tree, print("blob", 6, "hello\n"), "not what is referred to"),
            (Kind::Blob, format!("{HELLO} missing\n").into_bytes(), "missing"),
            (Kind::Blob, format!("{HELLO} blob 6\nhel").into_bytes(), "completely"),
            (Kind::Blob, vec![], "completely"),
            (Kind::Blob, print("blob", 6, "hello\n").repeat(2), "more than"),
        ] {
            let error = check(Some(kind), &output).unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn references_are_found_and_submodules_left_out() {
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let commit = format!("tree {a}\nparent {b}\nauthor A <a> 1 +0000\n\nparent {a}\n");
        let links = commit_links(commit.as_bytes()).unwrap();
        assert_eq!(links, [Object::new(&a, Kind::Tree), Object::new(&b, Kind::Commit)]);
        assert_eq!(commit_links(b"parent x\n"), None);
        let mut tree = Vec::new();
        for (mode, byte) in
            [("100644 a b", 0xaa), ("40000 dir", 0xbb), ("160000 sub", 0xcc), ("120000 link", 0xaa)]
        {
            tree.extend_from_slice(mode.as_bytes());
            tree.push(0);
            tree.extend([byte; 20]);
        }
        let links = tree_links(&tree, 20).unwrap();
        assert_eq!(
            links,
            [Object::new(&a, Kind::Blob), Object::new(&b, Kind::Tree), Object::new(&a, Kind::Blob)]
        );
        assert_eq!(tree_links(&tree[..tree.len() - 1], 20), None);
    }
}
