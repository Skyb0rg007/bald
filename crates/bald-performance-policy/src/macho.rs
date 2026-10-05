//! Mach-O input-analysis routes.

#[derive(Clone, Copy)]
pub struct MachoPolicy {
    definition_filter_min_stub_bytes: usize,
    lazy_archive_min_members: usize,
    incremental_patch_max_permille: u64,
    incremental_patch_always_bytes: u64,
}

pub const PRODUCTION: MachoPolicy = MachoPolicy {
    definition_filter_min_stub_bytes: 512 << 10,
    lazy_archive_min_members: 64,
    // Calibrated on rust-analyzer (debug, 644 MB of objects): a patch costs
    // ~45 ms plus ~2.9 ms per changed MB, a full link ~240 ms, so they meet
    // near a tenth. A full link also restores the reserves a large patch
    // drains, so patches stop a little short of that.
    incremental_patch_max_permille: 80,
    // Below this a patch is quick whatever share of the image it is: a
    // small link's fixed costs are small too.
    incremental_patch_always_bytes: 16 << 20,
};

impl MachoPolicy {
    /// Small archives do not amortize the extra symbol-summary pass and
    /// selected-member scheduling. Keep their existing eager parser.
    #[inline]
    pub fn lazy_archive_symbols(self, members: usize) -> bool {
        members >= self.lazy_archive_min_members
    }

    /// Whether an incremental patch of `changed` object bytes, out of the
    /// `total` the image was linked from, beats linking it in full. A large
    /// edit also drains the image's reserves, which a full link restores.
    #[inline]
    pub fn incremental_patch_pays(self, changed: u64, total: u64) -> bool {
        total == 0
            || changed <= self.incremental_patch_always_bytes
            || changed.saturating_mul(1000)
                <= total.saturating_mul(self.incremental_patch_max_permille)
    }

    #[inline]
    pub fn filter_stub_definitions(self, stub_bytes: usize) -> bool {
        stub_bytes >= self.definition_filter_min_stub_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::PRODUCTION;

    #[test]
    fn incremental_patches_stop_short_of_a_tenth_of_the_objects() {
        let total = 644 << 20;
        // A few codegen units, as most edits change.
        assert!(PRODUCTION.incremental_patch_pays(600 << 10, total));
        assert!(PRODUCTION.incremental_patch_pays(total * 8 / 100, total));
        // rust-analyzer's 231-unit edit: a full link is no slower.
        assert!(!PRODUCTION.incremental_patch_pays(64_718_112, 643_644_504));
        // A small link patches even when one object is much of it.
        assert!(PRODUCTION.incremental_patch_pays(40 << 10, 100 << 10));
        // A state from before the total was recorded never refuses.
        assert!(PRODUCTION.incremental_patch_pays(u64::MAX, 0));
    }
}
