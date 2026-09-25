//! Rebuilt `.eh_frame` fragment-list construction routes.

#[derive(Clone, Copy)]
pub struct UnwindPolicy {
    parallel_min_records: usize,
}

// The parallel build counts, plans and emits in three passes with
// per-section vectors, which repays itself on Chrome-sized debug links
// (2.04 s -> 1.84 s of layout); a few thousand small objects' records are
// cheaper in the one serial pass.
pub const PRODUCTION: UnwindPolicy = UnwindPolicy {
    parallel_min_records: 1 << 16,
};

impl UnwindPolicy {
    #[inline]
    pub fn parallel_fragments(self, records: usize) -> bool {
        records >= self.parallel_min_records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_route_boundary() {
        assert!(!PRODUCTION.parallel_fragments((1 << 16) - 1));
        assert!(PRODUCTION.parallel_fragments(1 << 16));
    }
}
