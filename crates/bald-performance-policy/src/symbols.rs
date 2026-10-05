//! Global- and dynamic-symbol representation and parallelism routes.

#[derive(Clone, Copy)]
pub struct SymbolPolicy {
    large_table_min_symbols: usize,
    fast_global_records_min_symbols: usize,
    bulk_copy_assignment_min_copies: usize,
    name_sketch_min_occurrences: usize,
}

pub const PRODUCTION: SymbolPolicy = SymbolPolicy {
    large_table_min_symbols: 4_096,
    fast_global_records_min_symbols: 262_144,
    bulk_copy_assignment_min_copies: 4_096,
    name_sketch_min_occurrences: 1 << 20,
};

impl SymbolPolicy {
    /// Estimate each resolution shard's distinct names while sorting the
    /// occurrences. Big debug links repeat a name in 3-5 objects, so tables
    /// sized from occurrence counts were 1.5-2.6x too large; small links keep
    /// the fixed ratio and skip the per-symbol sketch update.
    #[inline]
    pub fn sketch_shard_names(self, occurrences: usize) -> bool {
        occurrences >= self.name_sketch_min_occurrences
    }

    #[inline]
    pub fn parallel_export_scan(self, globals: usize) -> bool {
        globals >= self.large_table_min_symbols
    }

    #[inline]
    pub fn parallel_export_filter(self, exports: usize) -> bool {
        exports >= self.large_table_min_symbols
    }

    #[inline]
    pub fn cache_dynsym_hashes(self, copies: usize, exports: usize) -> bool {
        copies + exports >= self.large_table_min_symbols
    }

    #[inline]
    pub fn dense_global_set(self, members: usize) -> bool {
        members >= self.large_table_min_symbols
    }

    /// Avoid one linear COPY-table search per imported symbol on large links.
    /// The measured crossover has a comfortable margin at 4,096 copies.
    #[inline]
    pub fn bulk_copy_assignment(self, copies: usize) -> bool {
        copies >= self.bulk_copy_assignment_min_copies
    }

    #[inline]
    pub fn fast_global_records(self, globals: usize) -> bool {
        globals >= self.fast_global_records_min_symbols
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_table_crossovers_are_stable() {
        assert!(!PRODUCTION.parallel_export_scan(4_095));
        assert!(PRODUCTION.parallel_export_scan(4_096));
        assert!(!PRODUCTION.dense_global_set(4_095));
        assert!(PRODUCTION.dense_global_set(4_096));
        assert!(!PRODUCTION.bulk_copy_assignment(4_095));
        assert!(PRODUCTION.bulk_copy_assignment(4_096));
        assert!(!PRODUCTION.fast_global_records(262_143));
        assert!(PRODUCTION.fast_global_records(262_144));
    }
}
