//! Fast-relink inspection and persistence routing.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectionRoute {
    Serial,
    Parallel,
    BulkRename,
}

#[derive(Clone, Copy)]
pub struct FastRelinkPolicy {
    max_rehash_bytes: u64,
    max_foreign_rehash_bytes: u64,
    max_patch_files: usize,
    max_foreign_patch_files: usize,
    patch_sample_files: usize,
    parallel_patch_files: usize,
    parallel_min_manifest_files: usize,
    stable_read_files: usize,
    mapped_commit_files: usize,
    defer_pool_below_inputs: usize,
}

pub const PRODUCTION: FastRelinkPolicy = FastRelinkPolicy {
    max_rehash_bytes: 64 << 20,
    // A Rust edit rewrites its crate's whole rlib, tens of megabytes, and a
    // backend patching its own output then hashes its members once more.
    max_foreign_rehash_bytes: 1 << 30,
    max_patch_files: 128,
    // A backend patching its own output weighs the change by its size
    // itself; Rust's per-codegen-unit objects make many small files.
    max_foreign_patch_files: 4096,
    patch_sample_files: 8,
    parallel_patch_files: 32,
    parallel_min_manifest_files: 64,
    stable_read_files: 64,
    mapped_commit_files: 64,
    defer_pool_below_inputs: 48,
};

impl FastRelinkPolicy {
    #[inline]
    pub fn max_rehash_bytes(self) -> u64 {
        self.max_rehash_bytes
    }

    /// The rehash ceiling for a backend that patches its own output.
    #[inline]
    pub fn max_foreign_rehash_bytes(self) -> u64 {
        self.max_foreign_rehash_bytes
    }

    #[inline]
    pub fn inspection_route(
        self,
        positional_rename: bool,
        manifest_files: usize,
        candidates: usize,
    ) -> InspectionRoute {
        if positional_rename && candidates > self.max_patch_files {
            InspectionRoute::BulkRename
        } else if manifest_files >= self.parallel_min_manifest_files
            && (self.parallel_patch_files..=self.max_patch_files).contains(&candidates)
        {
            InspectionRoute::Parallel
        } else {
            InspectionRoute::Serial
        }
    }

    #[inline]
    pub fn can_patch(self, candidates: usize, patched: usize) -> bool {
        self.can_patch_within(self.max_patch_files, candidates, patched)
    }

    /// [`Self::can_patch`] with at most `max` patched files.
    #[inline]
    pub fn can_patch_within(self, max: usize, candidates: usize, patched: usize) -> bool {
        patched < max && (candidates <= max || patched < self.patch_sample_files)
    }

    /// The most changed files a backend that patches its own output takes.
    #[inline]
    pub fn max_foreign_patch_files(self) -> usize {
        self.max_foreign_patch_files
    }

    #[inline]
    pub fn stable_reads(self, candidates: usize) -> bool {
        candidates >= self.stable_read_files
    }

    #[inline]
    pub fn patch_count_supported(self, changed: usize) -> bool {
        changed <= self.max_patch_files
    }

    /// The most changed files an ELF patch takes.
    #[inline]
    pub fn patch_count_limit(self) -> usize {
        self.max_patch_files
    }

    #[inline]
    pub fn mapped_commit(self, files: usize) -> bool {
        files >= self.mapped_commit_files
    }

    #[inline]
    pub fn parallel_stat_sweep(self, files: usize) -> bool {
        files >= self.parallel_min_manifest_files
    }

    #[inline]
    pub fn defer_pool_before_check(self, inputs: usize) -> bool {
        inputs < self.defer_pool_below_inputs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspection_routes_preserve_crossovers() {
        assert_eq!(
            PRODUCTION.inspection_route(false, 64, 31),
            InspectionRoute::Serial
        );
        assert_eq!(
            PRODUCTION.inspection_route(false, 64, 32),
            InspectionRoute::Parallel
        );
        assert_eq!(
            PRODUCTION.inspection_route(true, 64, 129),
            InspectionRoute::BulkRename
        );
        assert!(PRODUCTION.defer_pool_before_check(47));
        assert!(!PRODUCTION.defer_pool_before_check(48));
        assert!(!PRODUCTION.mapped_commit(63));
        assert!(PRODUCTION.mapped_commit(64));
        assert!(!PRODUCTION.parallel_stat_sweep(63));
        assert!(PRODUCTION.parallel_stat_sweep(64));
    }
}
