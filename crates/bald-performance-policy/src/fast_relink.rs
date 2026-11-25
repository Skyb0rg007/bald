//! Fast-relink inspection and persistence routing.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectionRoute {
    Serial,
    Parallel,
    BulkRename,
}

#[derive(Clone, Copy)]
pub enum PatchBackend {
    Elf,
    Foreign,
}

#[derive(Clone, Copy)]
pub struct FastRelinkPolicy {
    max_rehash_bytes: u64,
    max_foreign_rehash_bytes: u64,
    max_replace_rehash_bytes: u64,
    max_patch_files: usize,
    max_foreign_patch_files: usize,
    patch_sample_files: usize,
    parallel_patch_files: usize,
    max_foreign_parallel_files: usize,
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
    // An edit deep in a Rust crate graph rewrites every dependent rlib:
    // 2.7 GB for a 1,200-crate debug build, of which 40 members differ.
    // Hashing them all takes 180 ms and the patch 0.95 s, against 1.8 s for
    // the full link, which reads every input whatever changed.
    max_replace_rehash_bytes: 16 << 30,
    // Many small objects can patch profitably without preparing them again.
    // The independent 64 MiB inspection ceiling still bounds changed bytes.
    max_patch_files: 1024,
    // A backend patching its own output weighs the change by its size
    // itself; Rust's per-codegen-unit objects make many small files.
    max_foreign_patch_files: 4096,
    patch_sample_files: 8,
    parallel_patch_files: 32,
    max_foreign_parallel_files: 128,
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
    /// The rehash ceiling for the ELF re-placing patch.
    #[inline]
    pub fn max_replace_rehash_bytes(self) -> u64 {
        self.max_replace_rehash_bytes
    }

    /// The changed objects an ELF re-placing patch lays out sooner than a
    /// full link writes an image of `image` bytes. Under 1 MiB either takes
    /// too little to tell apart.
    ///
    /// A patch of a C++ debug build's objects took 6 to 12 ms for each MiB
    /// of them, and a link in full, written over its last output, 0.25 ms
    /// for each MiB of image: a forty-eighth of the image is patched
    /// sooner (edits of mold a twenty-seventh of its image took a patch
    /// and a link the same 240 ms; ones a seventeenth, half as long again).
    /// `rustc`'s objects are code and symbols in thousands of sections,
    /// 20 ms a MiB to patch, and its link in full writes over the copy
    /// kept of the output at 0.3 ms a MiB: a sixty-fourth. But under 5 MiB
    /// what a patch of them costs is its objects' (`replace_sooner_objects`)
    /// more than their bytes: x86-64 ripgrep's edits that rustc spread over
    /// 12 to 63 codegen units, 3.8 to 4 MiB of a 66 MiB image, re-placed in
    /// 28 to 54 ms where the link in full takes 60 to 70, and RISC-V
    /// ripgrep's 4.06 MiB std API edit in 93 ms where it takes 120. Its
    /// closure edit, some 6 MiB, took 186 ms against 118.
    #[inline]
    pub fn replace_sooner_bytes(self, image: u64, rustc: bool) -> u64 {
        (image / if rustc { 64 } else { 48 }).max(if rustc { 5 << 20 } else { 1 << 20 })
    }

    /// The changed objects a re-placing patch lays out sooner than a full
    /// link writes an image of `image` bytes, however small they are: each
    /// costs a patch some 5 ms to find, read and place, and a full link
    /// writes 12 MiB of image in that. ruff's 196 MiB image links in
    /// 125 ms: its edits of 16 to 20 objects took a patch 140 to 160 ms,
    /// and ones of 160 to 190, half a second. Under 64 objects the patch
    /// is tried whatever the image, and over 2,048 never. `rustc`'s cost
    /// more each, and its link in full less: 42 of mold's took a patch of
    /// its 3.2 GiB image 640 ms where the link in full takes 950, and 133
    /// (which had 63 unchanged ones laid out again) 1.5 s. An object for
    /// each 40 MiB of image.
    #[inline]
    pub fn replace_sooner_objects(self, image: u64, rustc: bool) -> usize {
        ((image >> 20) / if rustc { 40 } else { 12 }).clamp(64, 2048) as usize
    }

    #[inline]
    pub fn inspection_route(
        self,
        positional_rename: bool,
        manifest_files: usize,
        candidates: usize,
        backend: PatchBackend,
    ) -> InspectionRoute {
        let parallel_limit = match backend {
            PatchBackend::Elf => self.max_patch_files,
            PatchBackend::Foreign => self.max_foreign_parallel_files,
        };
        if positional_rename && candidates > parallel_limit {
            InspectionRoute::BulkRename
        } else if manifest_files >= self.parallel_min_manifest_files
            && (self.parallel_patch_files..=parallel_limit).contains(&candidates)
        {
            InspectionRoute::Parallel
        } else {
            InspectionRoute::Serial
        }
    }

    /// Whether a patch that has taken `patched` of `candidates` changed files
    /// may take another, up to `max`. Past `max` candidates it looks at only
    /// the first `patch_sample_files`.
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

    /// mold's Rust build, a 3 GiB image: its 43 MiB edits are patched in
    /// 0.9 s and its 63 MiB one links in full in 1.1 s, where a patch took
    /// 1.4. Its C++ build, 1 GiB: 21 MiB of objects is its limit.
    #[test]
    fn rustcs_objects_are_patched_up_to_less_of_the_image() {
        const MIB: u64 = 1 << 20;
        let rust = PRODUCTION.replace_sooner_bytes(3065 * MIB, true);
        assert!((43 * MIB..63 * MIB).contains(&rust), "{rust}");
        assert_eq!(PRODUCTION.replace_sooner_bytes(1008 * MIB, false), 21 * MIB);
        assert_eq!(PRODUCTION.replace_sooner_bytes(MIB, true), 5 * MIB);
        assert_eq!(PRODUCTION.replace_sooner_bytes(MIB, false), MIB);
        // ruff, mold's Rust build, and a program past every limit.
        assert_eq!(PRODUCTION.replace_sooner_objects(196 * MIB, false), 64);
        assert_eq!(PRODUCTION.replace_sooner_objects(3065 * MIB, false), 255);
        assert_eq!(PRODUCTION.replace_sooner_objects(3065 * MIB, true), 76);
        assert_eq!(PRODUCTION.replace_sooner_objects(1 << 40, false), 2048);
    }

    #[test]
    fn inspection_routes_preserve_crossovers() {
        assert_eq!(PRODUCTION.inspection_route(false, 64, 31, PatchBackend::Elf), InspectionRoute::Serial);
        assert_eq!(PRODUCTION.inspection_route(false, 64, 32, PatchBackend::Elf), InspectionRoute::Parallel);
        assert_eq!(PRODUCTION.inspection_route(true, 64, 129, PatchBackend::Elf), InspectionRoute::Parallel);
        assert_eq!(PRODUCTION.inspection_route(false, 1024, 1024, PatchBackend::Elf), InspectionRoute::Parallel);
        assert_eq!(PRODUCTION.inspection_route(true, 1025, 1025, PatchBackend::Elf), InspectionRoute::BulkRename);
        assert_eq!(PRODUCTION.inspection_route(false, 1025, 1025, PatchBackend::Elf), InspectionRoute::Serial);
        assert_eq!(PRODUCTION.inspection_route(false, 128, 128, PatchBackend::Foreign), InspectionRoute::Parallel);
        assert_eq!(PRODUCTION.inspection_route(false, 129, 129, PatchBackend::Foreign), InspectionRoute::Serial);
        assert_eq!(PRODUCTION.inspection_route(true, 129, 129, PatchBackend::Foreign), InspectionRoute::BulkRename);
        assert!(PRODUCTION.defer_pool_before_check(47));
        assert!(!PRODUCTION.defer_pool_before_check(48));
        assert!(!PRODUCTION.mapped_commit(63));
        assert!(PRODUCTION.mapped_commit(64));
        assert!(!PRODUCTION.parallel_stat_sweep(63));
        assert!(PRODUCTION.parallel_stat_sweep(64));
    }
}
