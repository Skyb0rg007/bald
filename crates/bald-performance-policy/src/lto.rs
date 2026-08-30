//! Post-LTO materialization routing.

#[derive(Clone, Copy)]
pub struct LtoPolicy {
    parallel_generated_objects: usize,
}

pub const PRODUCTION: LtoPolicy = LtoPolicy {
    parallel_generated_objects: 4,
};

impl LtoPolicy {
    #[inline]
    pub fn parse_generated_in_parallel(self, objects: usize) -> bool {
        objects >= self.parallel_generated_objects
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_object_crossover_is_stable() {
        assert!(!PRODUCTION.parse_generated_in_parallel(3));
        assert!(PRODUCTION.parse_generated_in_parallel(4));
    }
}
