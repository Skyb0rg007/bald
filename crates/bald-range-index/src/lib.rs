//! Bounded overlap queries that preserve the caller's operation order.
#![forbid(unsafe_code)]
use std::ops::Range;
#[derive(Clone, Copy)]
struct Entry {
    start: usize,
    end: usize,
    id: usize,
    maximum: usize,
}
pub struct Index {
    entries: Vec<Entry>,
    #[cfg(test)]
    visited: std::cell::Cell<usize>,
}
impl Index {
    pub fn new(ranges: impl IntoIterator<Item = (Range<usize>, usize)>) -> Self {
        let mut entries: Vec<_> = ranges
            .into_iter()
            .filter(|(range, _)| !range.is_empty())
            .map(|(range, id)| Entry {
                start: range.start,
                end: range.end,
                id,
                maximum: 0,
            })
            .collect();
        entries.sort_unstable_by_key(|e| (e.start, e.id));
        let mut index = Self {
            entries,
            #[cfg(test)]
            visited: std::cell::Cell::new(0),
        };
        index.build(0, index.entries.len());
        index
    }
    fn build(&mut self, low: usize, high: usize) -> usize {
        if low == high {
            return 0;
        }
        if high - low == 1 {
            let end = self.entries[low].end;
            self.entries[low].maximum = end;
            return end;
        }
        let middle = low + (high - low) / 2;
        let left = self.build(low, middle);
        let right = self.build(middle + 1, high);
        let maximum = left.max(right).max(self.entries[middle].end);
        self.entries[middle].maximum = maximum;
        maximum
    }
    pub fn overlapping(&self, range: Range<usize>) -> Vec<usize> {
        let mut hits = Vec::new();
        #[cfg(test)]
        self.visited.set(0);
        if !range.is_empty() {
            self.find(0, self.entries.len(), &range, &mut hits);
        }
        hits.sort_unstable();
        hits.dedup();
        hits
    }
    fn find(&self, low: usize, high: usize, range: &Range<usize>, hits: &mut Vec<usize>) {
        if low == high {
            return;
        }
        let middle = low + (high - low) / 2;
        let entry = self.entries[middle];
        #[cfg(test)]
        self.visited.set(self.visited.get() + 1);
        if entry.maximum <= range.start {
            return;
        }
        self.find(low, middle, range, hits);
        if entry.start < range.end {
            if entry.end > range.start {
                hits.push(entry.id);
            }
            self.find(middle + 1, high, range, hits);
        }
    }
}
/// Allocation-free linear traversal for callers with only a few queries.
pub enum Matches {
    All(Range<usize>),
    Selected(std::vec::IntoIter<usize>),
}
impl Iterator for Matches {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        match self {
            Self::All(v) => v.next(),
            Self::Selected(v) => v.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Index;
    #[test]
    fn an_enclosing_write_does_not_make_point_reads_scan_prior_writes() {
        let ranges = std::iter::once((0..usize::MAX, 0))
            .chain((0..16384).map(|i| (i * 8..i * 8 + 4, i + 1)));
        let index = Index::new(ranges);
        for i in [0, 1, 8191, 16383] {
            assert_eq!(index.overlapping(i * 8..i * 8 + 1), vec![0, i + 1]);
            assert!(
                index.visited.get() < 96,
                "visited {} nodes",
                index.visited.get()
            );
        }
        assert_eq!(index.overlapping(usize::MAX - 1..usize::MAX), vec![0]);
    }
    #[test]
    fn arbitrary_overlaps_keep_execution_order_and_half_open_bounds() {
        let ranges: Vec<_> = (0..1024)
            .map(|id| {
                let start = (id * 811) % 3000;
                (start..start + (id * 97) % 700, id)
            })
            .collect();
        let index = Index::new(ranges.clone());
        for start in (0..4000).step_by(17) {
            for length in [0, 1, 4, 61, 5000] {
                let range = start..start + length;
                let expected: Vec<_> = ranges
                    .iter()
                    .filter(|(r, _)| {
                        !r.is_empty()
                            && !range.is_empty()
                            && r.start < range.end
                            && range.start < r.end
                    })
                    .map(|(_, id)| *id)
                    .collect();
                assert_eq!(index.overlapping(range), expected);
            }
        }
        assert!(
            Index::new([(0..0, 0), (0..4, 1), (4..8, 2)])
                .overlapping(8..9)
                .is_empty()
        );
        assert_eq!(
            Index::new([(0..4, 3), (2..9, 3), (1..7, 1)]).overlapping(2..3),
            vec![1, 3]
        );
    }
}
