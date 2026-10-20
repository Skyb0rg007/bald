//! Resource routing for bounded reused-output comparison.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
// Saturating bounds also fit the 32-bit test model. Preparation keeps its
// existing prefix cap; canonical comparison uses bounded scratch.
const MAX_IMAGE: usize = 8usize.saturating_mul(1 << 30);
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
const MAX_COMPACT_IMAGE: usize = 16usize.saturating_mul(1 << 30);

pub fn enabled(len: usize, reused: bool) -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if !reused
            || !(128 << 20..MAX_COMPACT_IMAGE).contains(&len)
            || rayon::current_thread_index().is_none()
        {
            return false;
        }
        // Completed canonical units compare readable content before stores.
        let workers = rayon::current_num_threads();
        if !matches!(workers, 8 | 16) || (workers != 8 && len >= MAX_IMAGE) {
            return false;
        }
        let inherited = bald_pool_topology::inherited_cpus().map_or_else(
            || bald_pool_topology::affinity_topology().map(|(n, _)| n),
            |cpus| Some(cpus.len()),
        );
        if !matches!(inherited, Some(8 | 32)) {
            return false;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        class(
            len,
            reused,
            workers,
            (
                topology.logical_cpus(),
                topology.logical_per_core(),
                topology.performance_cores(),
            ),
            inherited,
            (workers == 8)
                .then(bald_pool_topology::cache::shared_last_level_bytes)
                .flatten(),
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (len, reused);
        false
    }
}
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn class(
    len: usize,
    reused: bool,
    workers: usize,
    topology: (usize, usize, Option<usize>),
    inherited: Option<usize>,
    cache: Option<usize>,
) -> bool {
    let compact = workers == 8
        && topology == (8, 1, None)
        && inherited == Some(8)
        && cache.is_some_and(|n| (16 << 20..=32 << 20).contains(&n));
    // Preparation and writing both use sixteen workers on the full SMT mask.
    let smt = workers == 16 && topology == (32, 2, None) && inherited == Some(32);
    let limit = if compact {
        MAX_COMPACT_IMAGE
    } else {
        MAX_IMAGE
    };
    reused && (128 << 20..limit).contains(&len) && (compact || smt)
}
#[cfg(test)]
mod tests {
    #[test]
    fn smt_comparison_requires_the_full_matching_resource_class() {
        let class = super::class;
        for len in [128 << 20, 555 << 20, super::MAX_IMAGE - 1] {
            assert!(class(len, true, 16, (32, 2, None), Some(32), None));
        }
        for (workers, topology, inherited) in [
            (8, (32, 2, None), Some(32)),
            (32, (32, 2, None), Some(32)),
            (16, (16, 1, None), Some(32)),
            (16, (32, 1, None), Some(32)),
            (16, (32, 2, Some(16)), Some(32)),
            (16, (32, 2, None), Some(16)),
            (16, (32, 2, None), None),
        ] {
            assert!(!class(555 << 20, true, workers, topology, inherited, None));
        }
        assert!(!class(127 << 20, true, 16, (32, 2, None), Some(32), None));
        assert!(!class(
            super::MAX_IMAGE,
            true,
            16,
            (32, 2, None),
            Some(32),
            None
        ));
        assert!(!class(555 << 20, false, 16, (32, 2, None), Some(32), None));
    }

    #[test]
    fn other_resource_classes_keep_the_ordinary_writer() {
        let class = super::class;
        assert!(class(
            128 << 20,
            true,
            8,
            (8, 1, None),
            Some(8),
            Some(16 << 20)
        ));
        assert!(!class(
            128 << 20,
            true,
            4,
            (8, 1, None),
            Some(8),
            Some(16 << 20)
        ));
        assert!(!class(
            128 << 20,
            true,
            6,
            (8, 1, None),
            Some(8),
            Some(16 << 20)
        ));
        for cache in [1 << 20, 8 << 20, (16 << 20) - 1, (32 << 20) + 1] {
            assert!(!class(
                128 << 20,
                true,
                8,
                (8, 1, None),
                Some(8),
                Some(cache)
            ));
        }
        assert!(class(
            128 << 20,
            true,
            8,
            (8, 1, None),
            Some(8),
            Some(32 << 20)
        ));
        for len in [257 << 20, 524 << 20, (1 << 30) - 1] {
            assert!(class(len, true, 8, (8, 1, None), Some(8), Some(16 << 20)));
            assert!(!class(len, true, 4, (8, 1, None), Some(8), Some(16 << 20)));
        }
        for (len, reused, workers, topology, inherited, cache) in [
            (127 << 20, true, 8, (8, 1, None), Some(8), Some(16 << 20)),
            (
                super::MAX_COMPACT_IMAGE,
                true,
                8,
                (8, 1, None),
                Some(8),
                Some(16 << 20),
            ),
            (257 << 20, true, 4, (8, 1, None), Some(8), Some(16 << 20)),
            (128 << 20, false, 8, (8, 1, None), Some(8), Some(16 << 20)),
            (128 << 20, true, 4, (4, 1, None), Some(4), Some(16 << 20)),
            (128 << 20, true, 2, (8, 1, None), Some(8), Some(16 << 20)),
            (128 << 20, true, 16, (16, 1, None), Some(16), Some(16 << 20)),
            (128 << 20, true, 8, (8, 2, None), Some(8), Some(16 << 20)),
            (128 << 20, true, 8, (8, 1, Some(8)), Some(8), Some(16 << 20)),
            (128 << 20, true, 8, (8, 1, None), Some(16), Some(16 << 20)),
            (128 << 20, true, 8, (8, 1, None), None, Some(16 << 20)),
            (128 << 20, true, 8, (8, 1, None), Some(8), None),
            (128 << 20, true, 8, (8, 1, None), Some(8), Some(64 << 20)),
        ] {
            assert!(!class(len, reused, workers, topology, inherited, cache));
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn large_images_use_the_existing_bounded_writer() {
        for len in [1 << 30, 2 << 30, 5 << 30, (8 << 30) - 1] {
            assert!(super::class(
                len,
                true,
                8,
                (8, 1, None),
                Some(8),
                Some(16 << 20)
            ));
        }
    }
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn giant_extension_requires_compact_resources_and_reused_output() {
        for len in [8 << 30, 10 << 30, 12 << 30, super::MAX_COMPACT_IMAGE - 1] {
            for cache in [16 << 20, 32 << 20] {
                assert!(super::class(
                    len,
                    true,
                    8,
                    (8, 1, None),
                    Some(8),
                    Some(cache)
                ));
            }
            assert!(!super::class(
                len,
                false,
                8,
                (8, 1, None),
                Some(8),
                Some(16 << 20)
            ));
            for (workers, topology, inherited, cache) in [
                (4, (8, 1, None), Some(8), Some(16 << 20)),
                (16, (32, 2, None), Some(32), None),
                (8, (16, 2, None), Some(8), Some(16 << 20)),
                (8, (8, 1, None), Some(8), None),
                (8, (8, 1, None), Some(16), Some(16 << 20)),
                (8, (8, 1, None), Some(8), Some(64 << 20)),
            ] {
                assert!(!super::class(
                    len, true, workers, topology, inherited, cache
                ));
            }
        }
        assert!(!super::class(
            super::MAX_COMPACT_IMAGE,
            true,
            8,
            (8, 1, None),
            Some(8),
            Some(16 << 20)
        ));
        assert!(!super::class(
            super::MAX_IMAGE,
            true,
            16,
            (32, 2, None),
            Some(32),
            None
        ));
    }
}
