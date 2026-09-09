//! Mach-O input-analysis routes.

#[derive(Clone, Copy)]
pub struct MachoPolicy {
    definition_filter_min_stub_bytes: usize,
    lazy_archive_min_members: usize,
}

pub const PRODUCTION: MachoPolicy = MachoPolicy {
    definition_filter_min_stub_bytes: 512 << 10,
    lazy_archive_min_members: 64,
};

impl MachoPolicy {
    /// Small archives do not amortize the extra symbol-summary pass and
    /// selected-member scheduling. Keep their existing eager parser.
    #[inline]
    pub fn lazy_archive_symbols(self, members: usize) -> bool {
        members >= self.lazy_archive_min_members
    }

    #[inline]
    pub fn filter_stub_definitions(self, stub_bytes: usize) -> bool {
        stub_bytes >= self.definition_filter_min_stub_bytes
    }
}
