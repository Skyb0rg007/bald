//! Archive extraction representation and sharding routes.

#[derive(Clone, Copy)]
pub struct ExtractionPolicy {
    lazy_shard_min_definitions: usize,
    direct_raw_min_members: usize,
    parsed_spawn_min_extracted_bytes: usize,
    parsed_spawn_min_member_bytes: usize,
    eager_resolution_min_symbols: usize,
    parallel_seed_min_entries: usize,
    parallel_dso_seed_min_names: usize,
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
    parallel_dso_seed_min_names: 1 << 14,
};

impl ExtractionPolicy {
    /// Ordered extraction saves replay work when archives supply most inputs.
    /// Eager-heavy links retain the speculative path's lower setup cost.
    #[inline]
    pub fn ordered_gnu(self, lazy_inputs: usize, inputs: usize) -> bool {
        lazy_inputs > inputs / 2
    }

    /// On compact homogeneous physical-core hosts, discard known-invalid
    /// speculation instead of competing with its mandatory ordered replay.
    /// Wider, SMT and hybrid hosts retain the existing parsing warm-up: its
    /// overlap needs separate cross-host qualification before cancellation.
    #[inline]
    pub fn restart_on_conflict(
        self,
        cpus: usize,
        siblings: usize,
        performance: Option<usize>,
    ) -> bool {
        (1..=16).contains(&cpus) && siblings == 1 && performance.is_none()
    }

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

    /// A complete query scan is worthwhile only for namespaces dominated by
    /// archive definitions: otherwise eager symbols pay for mostly unused work.
    #[inline]
    pub fn prune_lazy_definitions(self, definitions: usize, scanned_symbols: usize) -> bool {
        definitions >= scanned_symbols.div_ceil(2)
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
    pub fn parallel_dso_seeds(self, names: usize, workers: usize) -> bool {
        workers > 1 && names >= self.parallel_dso_seed_min_names
    }

    #[inline]
    pub fn parallel_seed_merge(self, seeds: usize) -> bool {
        seeds >= self.parallel_seed_min_entries
    }

    #[inline]
    pub fn spawn_parsed_member(self, archive_bytes: usize, member_bytes: usize) -> bool {
        archive_bytes >= self.parsed_spawn_min_extracted_bytes
            && member_bytes >= self.parsed_spawn_min_member_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_gnu_order_preserves_eager_heavy_routes() {
        for (lazy, total, ordered) in [
            (2_815, 2_883, true),
            (17_294, 17_303, true),
            (861, 3_443, false),
            (0, 0, false),
            (1, 2, false),
            (2, 3, true),
        ] {
            assert_eq!(PRODUCTION.ordered_gnu(lazy, total), ordered);
        }
    }

    #[test]
    fn early_restart_preserves_wide_smt_and_hybrid_parsing() {
        for cpus in [1, 2, 4, 6, 8, 10, 12, 16] {
            assert!(PRODUCTION.restart_on_conflict(cpus, 1, None));
            assert!(!PRODUCTION.restart_on_conflict(cpus, 2, None));
            assert!(!PRODUCTION.restart_on_conflict(cpus, 1, Some(cpus)));
        }
        for cpus in [0, 17, 24, 32, 48, 64, 96] {
            assert!(!PRODUCTION.restart_on_conflict(cpus, 1, None));
        }
    }

    #[test]
    fn extraction_routes_preserve_boundaries() {
        assert!(PRODUCTION.prune_lazy_definitions(500, 1000));
        assert!(!PRODUCTION.prune_lazy_definitions(499, 1000));
        assert!(!PRODUCTION.prune_lazy_definitions(500, 1001));
        assert!(!PRODUCTION.parallel_dso_seeds(16_383, 16));
        assert!(!PRODUCTION.parallel_dso_seeds(16_384, 1));
        assert!(PRODUCTION.parallel_dso_seeds(16_384, 16));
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
