//! Which allocated output section an address lies in, for thunk planning:
//! a call into its own, unshared section has a known final distance.

use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};

/// Count allocated sections containing an address with two binary searches.
/// Debug outputs can contain many thousands of sections; rescanning all of
/// them for each branch makes thunk planning quadratic in the input size.
pub struct AllocatedRanges {
    starts: Vec<u64>,
    ends: Vec<u64>,
    /// Output sections overlapping no other allocated section, where every
    /// contained address is trivially unique.
    isolated: Vec<bool>,
}

impl AllocatedRanges {
    pub fn new(outsecs: &[OutputSection]) -> Self {
        let mut ends = Vec::new();
        let mut ranges = Vec::new();
        for (index, section) in outsecs.iter().enumerate() {
            let end = section.addr.saturating_add(section.size);
            if section.flags & SHF_ALLOC != 0 && section.addr < end {
                ends.push(end);
                ranges.push((section.addr, end, index));
            }
        }
        // The range sort already orders starts; avoid sorting them again.
        ranges.sort_unstable();
        let starts = ranges.iter().map(|&(start, _, _)| start).collect();
        ends.sort_unstable();
        Self {
            starts,
            ends,
            isolated: isolated(&ranges, outsecs.len()),
        }
    }

    fn unique(&self, target: u64) -> bool {
        let begun = self.starts.partition_point(|&start| start <= target);
        let ended = self.ends.partition_point(|&end| end <= target);
        begun - ended == 1
    }

    /// Overlapping script sections must still be treated as cross-section
    /// calls because their relative movement is not known.
    pub fn local_target_offset(
        &self,
        output: OutputSectionId,
        source: &OutputSection,
        target: u64,
    ) -> Option<u64> {
        (source.flags & SHF_ALLOC != 0
            && target >= source.addr
            && target < source.addr.saturating_add(source.size)
            && (self.isolated[output.index()] || self.unique(target)))
        .then(|| target - source.addr)
    }
}

/// For nonempty (start, end, index) ranges, whether each index overlaps no
/// other range.
fn isolated(ranges: &[(u64, u64, usize)], len: usize) -> Vec<bool> {
    let mut isolated = vec![false; len];
    let mut reach = 0u64;
    for (at, &(start, end, index)) in ranges.iter().enumerate() {
        let next = ranges.get(at + 1).map_or(u64::MAX, |&(next, _, _)| next);
        isolated[index] = start >= reach && next >= end;
        reach = reach.max(end);
    }
    isolated
}

#[cfg(test)]
mod tests {
    use super::{AllocatedRanges, isolated};

    #[test]
    fn isolation_matches_pairwise_overlap() {
        let ranges = [
            (0, 10),
            (10, 20),
            (12, 15),
            (30, 40),
            (35, 36),
            (50, 60),
            (50, 60),
        ];
        let indexed: Vec<_> = ranges
            .iter()
            .enumerate()
            .map(|(index, &(start, end))| (start, end, index))
            .collect();
        let actual = isolated(&indexed, ranges.len());
        for (index, &(start, end)) in ranges.iter().enumerate() {
            let overlaps = ranges
                .iter()
                .enumerate()
                .any(|(other, &(s, e))| other != index && s < end && start < e);
            assert_eq!(actual[index], !overlaps, "range {index}");
        }
    }

    #[test]
    fn range_index_preserves_half_open_overlap_semantics() {
        let ranges = [(0, 10), (10, 20), (12, 15), (12, 15), (30, u64::MAX)];
        let mut index = AllocatedRanges {
            starts: ranges.iter().map(|&(start, _)| start).collect(),
            ends: ranges.iter().map(|&(_, end)| end).collect(),
            isolated: Vec::new(),
        };
        index.starts.sort_unstable();
        index.ends.sort_unstable();
        for target in (0..40).chain([u64::MAX - 1, u64::MAX]) {
            let count = ranges
                .iter()
                .filter(|&&(start, end)| start <= target && target < end)
                .count();
            assert_eq!(index.unique(target), count == 1, "address {target}");
        }
    }
}
