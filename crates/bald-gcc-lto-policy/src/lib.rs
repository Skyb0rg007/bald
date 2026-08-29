//! Pure, allocation-free GCC LTO routing policy.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Workload {
    pub cpus: usize,
    pub claimed_units: usize,
    pub claimed_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartitionRoute {
    pub minimum_partition: usize,
    pub worker_limit: Option<usize>,
}

#[derive(Clone, Copy)]
pub struct RoutingPolicy {
    minimum_cpus: usize,
    minimum_units: usize,
    minimum_bytes: usize,
    large_bytes: usize,
    few_units: usize,
    middle_units: usize,
    heavy_bytes: usize,
    heavy_units: usize,
    maximum_heavy_workers: usize,
    cache_pressure_section_bytes: usize,
    cache_pressure_sections: usize,
}

pub const PRODUCTION: RoutingPolicy = RoutingPolicy {
    minimum_cpus: 32,
    minimum_units: 8,
    minimum_bytes: 256 * 1024,
    large_bytes: 16 * 1024 * 1024,
    few_units: 16,
    middle_units: 96,
    heavy_bytes: 128 * 1024 * 1024,
    heavy_units: 128,
    maximum_heavy_workers: 48,
    cache_pressure_section_bytes: 384 * 1024,
    cache_pressure_sections: 2,
};

impl RoutingPolicy {
    #[inline]
    pub fn partition_route(self, workload: Workload) -> Option<PartitionRoute> {
        if workload.cpus < self.minimum_cpus
            || workload.claimed_units < self.minimum_units
            || workload.claimed_bytes < self.minimum_bytes
        {
            return None;
        }
        let minimum_partition = if workload.claimed_bytes >= self.large_bytes {
            if workload.claimed_units <= self.few_units {
                6_000
            } else if workload.claimed_units <= self.middle_units {
                4_000
            } else {
                2_000
            }
        } else {
            2_000
        };
        Some(PartitionRoute {
            minimum_partition,
            worker_limit: self
                .heavy_ltrans(workload)
                .then_some(self.maximum_heavy_workers),
        })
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
    fn admission_boundaries_are_exact() {
        assert_eq!(PRODUCTION.partition_route(workload(31, 8, 256 << 10)), None);
        assert_eq!(PRODUCTION.partition_route(workload(32, 7, 256 << 10)), None);
        assert_eq!(
            PRODUCTION.partition_route(workload(32, 8, (256 << 10) - 1)),
            None
        );
        assert_eq!(
            PRODUCTION.partition_route(workload(32, 8, 256 << 10)),
            Some(PartitionRoute {
                minimum_partition: 2_000,
                worker_limit: None,
            })
        );
    }

    #[test]
    fn partition_grain_tracks_ir_shape() {
        for (units, bytes, expected) in [
            (16, 16 << 20, 6_000),
            (17, 16 << 20, 4_000),
            (96, 16 << 20, 4_000),
            (97, 16 << 20, 2_000),
            (16, (16 << 20) - 1, 2_000),
        ] {
            assert_eq!(
                PRODUCTION
                    .partition_route(workload(96, units, bytes))
                    .unwrap()
                    .minimum_partition,
                expected
            );
        }
    }

    #[test]
    fn heavy_worker_limit_has_three_independent_edges() {
        assert_eq!(
            PRODUCTION
                .partition_route(workload(49, 128, 128 << 20))
                .unwrap()
                .worker_limit,
            Some(48)
        );
        for shape in [
            workload(48, 128, 128 << 20),
            workload(49, 127, 128 << 20),
            workload(49, 128, (128 << 20) - 1),
        ] {
            assert_eq!(
                PRODUCTION.partition_route(shape).unwrap().worker_limit,
                None
            );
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
