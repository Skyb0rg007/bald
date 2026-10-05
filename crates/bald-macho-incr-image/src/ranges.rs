//! Address ranges a patch frees, for the many "is this address in one"
//! questions every table it rewrites asks.

/// Sorted, merged half-open ranges.
pub struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    pub fn new(ranges: &[(u64, u64)]) -> Self {
        let mut sorted: Vec<(u64, u64)> = ranges
            .iter()
            .copied()
            .filter(|(from, to)| from < to)
            .collect();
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

    pub fn contains(&self, address: u64) -> bool {
        let index = self.0.partition_point(|&(from, _)| from <= address);
        index > 0 && address < self.0[index - 1].1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_addresses_in_merged_ranges() {
        let ranges = Ranges::new(&[(10, 20), (15, 30), (40, 41), (5, 5)]);
        assert!(!ranges.contains(9) && ranges.contains(10) && ranges.contains(29));
        assert!(!ranges.contains(30) && ranges.contains(40) && !ranges.contains(41));
        assert!(!ranges.contains(5));
    }
}
