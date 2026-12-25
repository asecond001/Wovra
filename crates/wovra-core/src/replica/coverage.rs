use serde::{Deserialize, Serialize};

/// Which `ord` positions of a session are held locally. Disjoint, sorted,
/// inclusive ranges. Gaps are explicit and never shown as "no content".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    ranges: Vec<(u64, u64)>,
    /// Highest ord known to exist, held or not.
    pub max_ord: u64,
}

impl Coverage {
    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    pub fn note(&mut self, ord: u64) {
        self.max_ord = self.max_ord.max(ord);
    }

    pub fn add(&mut self, from: u64, to: u64) {
        if from == 0 || from > to {
            return;
        }
        self.note(to);
        let (mut lo, mut hi) = (from, to);
        // Swallow every range that overlaps or touches [lo, hi].
        let start = self.ranges.partition_point(|r| r.1 + 1 < lo);
        let mut end = start;
        while let Some(r) = self.ranges.get(end).filter(|r| r.0 <= hi + 1) {
            lo = lo.min(r.0);
            hi = hi.max(r.1);
            end += 1;
        }
        self.ranges.splice(start..end, [(lo, hi)]);
    }

    pub fn remove(&mut self, ord: u64) {
        let i = self.ranges.partition_point(|r| r.1 < ord);
        if let Some(&(lo, hi)) = self.ranges.get(i).filter(|r| r.0 <= ord) {
            let parts = [(lo, ord.wrapping_sub(1)), (ord + 1, hi)];
            self.ranges.splice(i..=i, parts.into_iter().filter(|(a, b)| a <= b && *b != u64::MAX));
        }
    }

    pub fn contains(&self, ord: u64) -> bool {
        let i = self.ranges.partition_point(|r| r.1 < ord);
        self.ranges.get(i).is_some_and(|r| r.0 <= ord)
    }

    /// Missing ranges, newest first: the tail is what a reader sees.
    pub fn gaps(&self) -> Vec<(u64, u64)> {
        let mut out = vec![];
        let mut hi = self.max_ord;
        for &(a, b) in self.ranges.iter().rev() {
            if b < hi {
                out.push((b + 1, hi));
            }
            hi = a - 1;
        }
        if hi > 0 {
            out.push((1, hi));
        }
        out
    }

    pub fn complete(&self) -> bool {
        self.max_ord == 0 || self.ranges == [(1, self.max_ord)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn matches_a_plain_set() {
        let mut c = Coverage::default();
        let mut set = BTreeSet::new();
        let mut x = 12345u64;
        for _ in 0..5000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let a = 1 + (x >> 33) % 60;
            let b = a + (x >> 50) % 6;
            if (x >> 20).is_multiple_of(3) {
                c.remove(a);
                set.remove(&a);
            } else {
                c.add(a, b);
                set.extend(a..=b);
            }
            let held: BTreeSet<u64> = c.ranges().iter().flat_map(|&(a, b)| a..=b).collect();
            assert_eq!(held, set);
            assert!(c.ranges().windows(2).all(|w| w[0].1 + 1 < w[1].0), "ranges stay merged");
            let missing: BTreeSet<u64> = c.gaps().iter().flat_map(|&(a, b)| a..=b).collect();
            let expect: BTreeSet<u64> = (1..=c.max_ord).filter(|o| !set.contains(o)).collect();
            assert_eq!(missing, expect);
        }
    }
}
