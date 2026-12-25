/// SplitMix64. Written out so that seeds mean the same thing forever, regardless
/// of dependency versions.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform enough for simulation; `n` must be positive.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    pub fn index(&mut self, len: usize) -> usize {
        self.below(len as u64) as usize
    }

    /// Mixed-width text of roughly `bytes` bytes.
    pub fn text(&mut self, bytes: usize) -> String {
        const WORDS: [&str; 16] = [
            "接口层",
            "测试通过",
            "只修改",
            "同步",
            "回执",
            "租约",
            "重试",
            "合并冲突",
            "fn ",
            "let ",
            "cargo test",
            "diff --git ",
            "OK\n",
            "→",
            "🙂",
            " ",
        ];
        let mut s = String::with_capacity(bytes + 16);
        while s.len() < bytes {
            s.push_str(WORDS[self.index(WORDS.len())]);
        }
        s
    }
}
