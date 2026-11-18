//! Post-LTO materialization routing.

#[derive(Clone, Copy)]
pub struct LtoPolicy {
    parallel_generated_objects: usize,
}

pub const PRODUCTION: LtoPolicy = LtoPolicy { parallel_generated_objects: 4 };

impl LtoPolicy {
    #[inline]
    pub fn parse_generated_in_parallel(self, objects: usize) -> bool {
        objects >= self.parallel_generated_objects
    }
}
