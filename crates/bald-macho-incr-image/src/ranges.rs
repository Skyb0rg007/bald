//! Address ranges a patch frees, for the many "is this address in one"
//! questions every table it rewrites asks.

/// Sorted, merged half-open ranges.
pub struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    pub fn new(ranges: &[(u64, u64)]) -> Self {
        let mut sorted: Vec<(u64, u64)> = ranges.iter().copied().filter(|(from, to)| from < to).collect();
        sorted.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(sorted.len());
        for (from, to) in sorted {
            match merged.last_mut() {
                Some(last) if from <= last.1 => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        Self(merged)
    }

    /// The portions of `[from, to)` not covered by these ranges.
    pub fn gaps(&self, from: u64, to: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let index = self.0.partition_point(|&(_, end)| end <= from);
        let mut cursor = from;
        self.0[index..]
            .iter()
            .copied()
            .take_while(move |&(start, _)| start < to)
            .chain(std::iter::once((to, to)))
            .filter_map(move |(start, end)| {
                let gap = (cursor, start.min(to));
                cursor = cursor.max(end).min(to);
                (gap.0 < gap.1).then_some(gap)
            })
    }

    pub fn contains(&self, address: u64) -> bool {
        let index = self.0.partition_point(|&(from, _)| from <= address);
        index > 0 && address < self.0[index - 1].1
    }

    /// `contains`, for addresses asked in ascending order: one pass.
    pub fn ascending(&self) -> impl FnMut(u64) -> bool + '_ {
        let mut index = 0;
        move |address| {
            while self.0.get(index).is_some_and(|&(_, end)| end <= address) {
                index += 1;
            }
            self.0.get(index).is_some_and(|&(from, _)| from <= address)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_preserve_boundaries_and_subtract_overlapping_writes() {
        let ranges = Ranges::new(&[(20, 30), (25, 40), (5, 10), (50, 60)]);
        assert_eq!(ranges.gaps(0, 70).collect::<Vec<_>>(), [(0, 5), (10, 20), (40, 50), (60, 70)]);
        assert_eq!(ranges.gaps(7, 55).collect::<Vec<_>>(), [(10, 20), (40, 50)]);
        assert_eq!(ranges.gaps(30, 40).count(), 0);
        assert_eq!(ranges.gaps(40, 50).collect::<Vec<_>>(), [(40, 50)]);
        assert_eq!(ranges.gaps(40, 40).count(), 0);
        assert_eq!(Ranges::new(&[]).gaps(1, 9).collect::<Vec<_>>(), [(1, 9)]);
    }

    #[test]
    fn ascending_queries_match_contains() {
        let ranges = Ranges::new(&[(10, 20), (15, 30), (40, 41), (5, 5), (50, 60)]);
        let mut ascending = ranges.ascending();
        for address in [0, 5, 9, 10, 10, 19, 29, 30, 39, 40, 41, 55, 60, 99] {
            assert_eq!(ascending(address), ranges.contains(address), "{address}");
        }
    }

    #[test]
    fn finds_addresses_in_merged_ranges() {
        let ranges = Ranges::new(&[(10, 20), (15, 30), (40, 41), (5, 5)]);
        assert!(!ranges.contains(9) && ranges.contains(10) && ranges.contains(29));
        assert!(!ranges.contains(30) && ranges.contains(40) && !ranges.contains(41));
        assert!(!ranges.contains(5));
    }
}
