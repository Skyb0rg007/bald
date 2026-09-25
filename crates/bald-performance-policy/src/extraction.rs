//! Archive extraction representation and sharding routes.

#[derive(Clone, Copy)]
pub struct ExtractionPolicy {
    lazy_shard_min_definitions: usize,
    direct_raw_min_members: usize,
    parsed_spawn_min_extracted_bytes: usize,
    parsed_spawn_min_member_bytes: usize,
    eager_resolution_min_symbols: usize,
    parallel_seed_min_entries: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveParseRoute {
    Serial,
    Parallel,
    ParallelCoarse,
}

pub const PRODUCTION: ExtractionPolicy = ExtractionPolicy {
    lazy_shard_min_definitions: 1 << 14,
    direct_raw_min_members: 8_192,
    parsed_spawn_min_extracted_bytes: 8 << 20,
    parsed_spawn_min_member_bytes: 4 << 10,
    // Resolving every lazy member's symbols up front repays itself only when
    // the table is large enough that the drain's own probes dominate
    // (Chrome); below it, members resolve when the drain first scans them,
    // and the many never extracted (most of a libc.a) cost nothing.
    eager_resolution_min_symbols: 1 << 16,
    // The per-file parallel seed merge builds and concatenates per-file
    // vectors; below this many seeds the single serial pass is less work.
    parallel_seed_min_entries: 1 << 16,
};

impl ExtractionPolicy {
    #[inline]
    fn tiny_archive_members(
        self,
        thin: bool,
        members: usize,
        archive_bytes: usize,
        workers: impl FnOnce() -> usize,
    ) -> bool {
        !thin && members != 0 && workers() > 32 && archive_bytes / members <= 2 << 10
    }

    #[inline]
    pub fn archive_parse(
        self,
        thin: bool,
        members: usize,
        archive_bytes: usize,
        workers: impl FnOnce() -> usize,
    ) -> ArchiveParseRoute {
        if members < if thin { 8 } else { 64 } {
            ArchiveParseRoute::Serial
        } else if self.tiny_archive_members(thin, members, archive_bytes, workers) {
            ArchiveParseRoute::ParallelCoarse
        } else {
            ArchiveParseRoute::Parallel
        }
    }

    #[inline]
    pub fn archive_expansion_min_len(
        self,
        thin: bool,
        members: usize,
        archive_bytes: usize,
        workers: impl FnOnce() -> usize,
    ) -> usize {
        if self.tiny_archive_members(thin, members, archive_bytes, workers) {
            256
        } else if !thin && members != 0 && archive_bytes / members >= 256 << 10 {
            1
        } else {
            32
        }
    }

    #[inline]
    pub fn lazy_shards(self, definitions: usize, wide_shards: usize) -> usize {
        if definitions >= self.lazy_shard_min_definitions {
            wide_shards
        } else {
            1
        }
    }

    #[inline]
    pub fn direct_raw_members(self, members: usize, has_lto: bool) -> bool {
        members >= self.direct_raw_min_members && !has_lto
    }

    #[inline]
    pub fn eager_member_resolution(self, lazy_symbols: usize) -> bool {
        lazy_symbols >= self.eager_resolution_min_symbols
    }

    #[inline]
    pub fn parallel_seed_merge(self, seeds: usize) -> bool {
        seeds >= self.parallel_seed_min_entries
    }

    #[inline]
    pub fn spawn_parsed_member(self, extracted_bytes: usize, member_bytes: usize) -> bool {
        extracted_bytes >= self.parsed_spawn_min_extracted_bytes
            && member_bytes >= self.parsed_spawn_min_member_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extraction_routes_preserve_boundaries() {
        assert_eq!(PRODUCTION.lazy_shards((1 << 14) - 1, 8), 1);
        assert_eq!(PRODUCTION.lazy_shards(1 << 14, 8), 8);
        assert!(!PRODUCTION.direct_raw_members(8_191, false));
        assert!(PRODUCTION.direct_raw_members(8_192, false));
        assert!(!PRODUCTION.direct_raw_members(8_192, true));
        assert!(!PRODUCTION.spawn_parsed_member((8 << 20) - 1, 4 << 10));
        assert!(!PRODUCTION.spawn_parsed_member(8 << 20, (4 << 10) - 1));
        assert!(PRODUCTION.spawn_parsed_member(8 << 20, 4 << 10));
        assert!(!PRODUCTION.eager_member_resolution((1 << 16) - 1));
        assert!(PRODUCTION.eager_member_resolution(1 << 16));
        assert!(!PRODUCTION.parallel_seed_merge((1 << 16) - 1));
        assert!(PRODUCTION.parallel_seed_merge(1 << 16));
        assert_eq!(
            PRODUCTION.archive_parse(false, 63, 0, || 64),
            ArchiveParseRoute::Serial
        );
        assert_eq!(
            PRODUCTION.archive_parse(true, 8, 0, || 64),
            ArchiveParseRoute::Parallel
        );
    }
}
