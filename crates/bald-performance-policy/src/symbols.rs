//! Global- and dynamic-symbol representation and parallelism routes.

#[derive(Clone, Copy)]
pub struct SymbolPolicy {
    large_table_min_symbols: usize,
    fast_global_records_min_symbols: usize,
}

pub const PRODUCTION: SymbolPolicy = SymbolPolicy {
    large_table_min_symbols: 4_096,
    fast_global_records_min_symbols: 262_144,
};

impl SymbolPolicy {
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
        assert!(!PRODUCTION.fast_global_records(262_143));
        assert!(PRODUCTION.fast_global_records(262_144));
    }
}
