//! Mach-O input-analysis routes.

#[derive(Clone, Copy)]
pub struct MachoPolicy {
    definition_filter_min_stub_bytes: usize,
}

pub const PRODUCTION: MachoPolicy = MachoPolicy {
    definition_filter_min_stub_bytes: 512 << 10,
};

impl MachoPolicy {
    #[inline]
    pub fn filter_stub_definitions(self, stub_bytes: usize) -> bool {
        stub_bytes >= self.definition_filter_min_stub_bytes
    }
}
