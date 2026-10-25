//! SHF_MERGE and section-binning strategy selection.

#[derive(Clone, Copy)]
pub struct MergePolicy {
    large_shards_min_bytes: u64,
    parallel_bin_min_sections: usize,
    reserve_outputs_min_names: usize,
    whole_dedup_min_sections: usize,
    whole_dedup_max_bytes: u64,
    long_compare_min_fragments: usize,
    compact_radix_min_fragments: usize,
    cardinality_min_fragments: usize,
    discovered_write_min_fragments: usize,
    discovered_write_chunk_fragments: usize,
    second_hash_min_archive_bytes: u64,
    second_hash_min_merge_bytes: u64,
    sketch_min_archive_bytes: u64,
}

pub const PRODUCTION: MergePolicy = MergePolicy {
    large_shards_min_bytes: 8 << 20,
    parallel_bin_min_sections: 8_192,
    reserve_outputs_min_names: 256,
    whole_dedup_min_sections: 2_048,
    whole_dedup_max_bytes: 1 << 20,
    long_compare_min_fragments: 65_536,
    compact_radix_min_fragments: 8 << 20,
    cardinality_min_fragments: 32 << 20,
    discovered_write_min_fragments: 2_048,
    discovered_write_chunk_fragments: 512,
    second_hash_min_archive_bytes: 32 << 20,
    second_hash_min_merge_bytes: 8 << 20,
    sketch_min_archive_bytes: 1 << 30,
};

impl MergePolicy {
    /// Reserve section tables only when one live file already proves a
    /// wide ordinary output-name set. Scripts can repeat a name by rank.
    #[inline]
    pub fn reserve_outputs(self, maximum_file_names: usize) -> bool {
        maximum_file_names >= self.reserve_outputs_min_names
    }

    /// Whether merge scans record a second fragment hash, which only the
    /// byte-free dedup (`long_compare`) uses. Decided before scanning, from
    /// the archive bytes an archive-parse pipeline will scan, or else from
    /// the merge input bytes. A wrong guess costs speed, never correctness.
    #[inline]
    pub fn second_hash_for_archives(self, archive_bytes: u64) -> bool {
        archive_bytes >= self.second_hash_min_archive_bytes
    }

    /// Cardinality estimation pays only for giant tables. Medium debug links
    /// record second hashes without updating an unused sketch per fragment.
    #[inline]
    pub fn sketch_archives(self, archive_bytes: u64) -> bool {
        archive_bytes >= self.sketch_min_archive_bytes
    }

    #[inline]
    pub fn second_hash_for_merge(self, merge_bytes: u64) -> bool {
        merge_bytes >= self.second_hash_min_merge_bytes
    }

    #[inline]
    pub fn large_shards(self, bytes: u64) -> bool {
        bytes >= self.large_shards_min_bytes
    }

    #[inline]
    pub fn parallel_bin(self, sections: usize) -> bool {
        sections >= self.parallel_bin_min_sections
    }

    #[inline]
    pub fn whole_dedup(self, sections: usize, bytes: u64) -> bool {
        sections >= self.whole_dedup_min_sections && bytes <= self.whole_dedup_max_bytes
    }

    #[inline]
    pub fn whole_dedup_candidate(self, sections: usize) -> bool {
        sections >= self.whole_dedup_min_sections
    }

    #[inline]
    pub fn long_compare(self, representative_fragments: usize, unique_heavy: bool) -> bool {
        representative_fragments >= self.long_compare_min_fragments && !unique_heavy
    }

    /// Compress maps only when their memory traffic outweighs the extra lookup.
    #[inline]
    pub fn compact_radix(self, fragments: usize) -> bool {
        fragments >= self.compact_radix_min_fragments
    }

    /// Estimation pays for its extra hash scan only at very large table sizes.
    /// Smaller duplicate-heavy links retain sparse tables for cheaper probes.
    #[inline]
    pub fn estimate_cardinality(self, fragments: usize) -> bool {
        fragments >= self.cardinality_min_fragments
    }

    #[inline]
    pub fn discovered_write_chunk(self, fragments: usize) -> Option<usize> {
        (fragments >= self.discovered_write_min_fragments)
            .then_some(self.discovered_write_chunk_fragments)
    }

    #[inline]
    pub fn direct_fragment_search(self, fragments: usize) -> bool {
        fragments <= 16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_boundaries_are_stable() {
        assert!(!PRODUCTION.parallel_bin(8_191));
        assert!(PRODUCTION.parallel_bin(8_192));
        assert!(!PRODUCTION.large_shards((8 << 20) - 1));
        assert!(PRODUCTION.large_shards(8 << 20));
        assert!(PRODUCTION.whole_dedup(2_048, 1 << 20));
        assert!(!PRODUCTION.whole_dedup(2_047, 1 << 20));
        assert!(!PRODUCTION.whole_dedup(2_048, (1 << 20) + 1));
        assert_eq!(PRODUCTION.discovered_write_chunk(2_047), None);
        assert_eq!(PRODUCTION.discovered_write_chunk(2_048), Some(512));
    }
}
