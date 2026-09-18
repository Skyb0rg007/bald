//! Pure, allocation-free GCC LTO routing policy.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Workload {
    pub cpus: usize,
    pub claimed_units: usize,
    pub claimed_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct RoutingPolicy {
    large_bytes: usize,
    heavy_bytes: usize,
    heavy_units: usize,
    maximum_heavy_workers: usize,
    cache_pressure_section_bytes: usize,
    cache_pressure_sections: usize,
}

pub const PRODUCTION: RoutingPolicy = RoutingPolicy {
    large_bytes: 16 * 1024 * 1024,
    heavy_bytes: 128 * 1024 * 1024,
    heavy_units: 128,
    maximum_heavy_workers: 48,
    cache_pressure_section_bytes: 384 * 1024,
    cache_pressure_sections: 2,
};

impl RoutingPolicy {
    #[inline]
    pub fn worker_limit(self, workload: Workload) -> Option<usize> {
        self.heavy_ltrans(workload)
            .then_some(self.maximum_heavy_workers)
    }

    #[inline]
    pub fn uses_large_allocations(self, claimed_bytes: usize) -> bool {
        claimed_bytes >= self.large_bytes
    }

    #[inline]
    pub fn heavy_volume(self, claimed_units: usize, claimed_bytes: usize) -> bool {
        claimed_units >= self.heavy_units && claimed_bytes >= self.heavy_bytes
    }

    #[inline]
    pub fn heavy_ltrans(self, workload: Workload) -> bool {
        workload.cpus > self.maximum_heavy_workers
            && self.heavy_volume(workload.claimed_units, workload.claimed_bytes)
    }

    #[inline]
    pub fn cache_pressure_section(self, bytes: usize) -> bool {
        bytes >= self.cache_pressure_section_bytes
    }

    #[inline]
    pub fn enough_cache_pressure_sections(self, sections: usize) -> bool {
        sections >= self.cache_pressure_sections
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workload(cpus: usize, claimed_units: usize, claimed_bytes: usize) -> Workload {
        Workload {
            cpus,
            claimed_units,
            claimed_bytes,
        }
    }

    #[test]
    fn heavy_worker_limit_has_three_independent_edges() {
        assert_eq!(
            PRODUCTION.worker_limit(workload(49, 128, 128 << 20)),
            Some(48)
        );
        for shape in [
            workload(48, 128, 128 << 20),
            workload(49, 127, 128 << 20),
            workload(49, 128, (128 << 20) - 1),
        ] {
            assert_eq!(PRODUCTION.worker_limit(shape), None);
        }
    }

    #[test]
    fn allocation_and_cache_pressure_boundaries_are_exact() {
        assert!(!PRODUCTION.uses_large_allocations((16 << 20) - 1));
        assert!(PRODUCTION.uses_large_allocations(16 << 20));
        assert!(!PRODUCTION.cache_pressure_section((384 << 10) - 1));
        assert!(PRODUCTION.cache_pressure_section(384 << 10));
        assert!(!PRODUCTION.enough_cache_pressure_sections(1));
        assert!(PRODUCTION.enough_cache_pressure_sections(2));
    }
}
