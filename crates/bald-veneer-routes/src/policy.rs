//! Preserve existing host policies; specialize only a cache-heavy compact pool.

pub(super) fn preferred<P: AsRef<[(u64, u64)]> + Sync>(parts: &[P]) -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let len: usize = parts.iter().map(|part| part.as_ref().len()).sum();
        let workers = rayon::current_num_threads();
        if len < super::PARALLEL_MIN || !(1..=16).contains(&workers) {
            return false;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        let available = topology.logical_cpus();
        let inherited = bald_pool_topology::inherited_cpus().map_or(available, <[usize]>::len);
        if !full_compact(
            workers,
            available,
            inherited,
            topology.logical_per_core(),
            topology.performance_cores().is_some() || bald_pool_topology::linux_hybrid_host(),
        ) {
            // Elsewhere (SMT or several cache domains), only maps no cache
            // can hold: on Chrome debug arm64 (6.8M calls, a 96 MiB L3 on
            // a two-domain SMT host) ranked rows wrote 48 ms faster, and
            // with a quarter of the calls they were even.
            return len.checked_mul(16).is_none_or(bald_pool_topology::cache::exceeds_every_last_level);
        }
        bald_pool_topology::cache::shared_last_level_bytes().is_some_and(|cache| large_payload(len, cache))
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = parts;
        false
    }
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn full_compact(workers: usize, available: usize, inherited: usize, siblings: usize, hybrid: bool) -> bool {
    available > 0
        && available <= inherited
        && (1..=16).contains(&inherited)
        && workers >= available
        && siblings == 1
        && !hybrid
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn large_payload(pairs: usize, cache: usize) -> bool {
    // The original maps reserve at least the key/value payload (16 bytes
    // per supplied pair). At four cache capacities it cannot remain mostly
    // resident. Smaller tables keep their cheaper existing construction.
    pairs.checked_mul(16).zip(cache.checked_mul(4)).is_some_and(|(payload, limit)| cache != 0 && payload >= limit)
}

#[cfg(test)]
mod tests {
    use super::{full_compact, large_payload};

    #[test]
    fn wide_smt_hybrid_and_narrow_pools_keep_the_existing_route() {
        for cpus in [1, 4, 8, 16] {
            assert!(full_compact(cpus, cpus, cpus, 1, false));
            assert!(!full_compact(cpus - 1, cpus, cpus, 1, false));
            assert!(!full_compact(cpus, cpus, cpus, 2, false));
            assert!(!full_compact(cpus, cpus, cpus, 1, true));
        }
        assert!(!full_compact(8, 8, 64, 1, false));
        assert!(!full_compact(32, 32, 32, 1, false));
        assert!(!full_compact(0, 0, 0, 1, false));
    }

    #[test]
    fn only_payloads_exceeding_the_cache_budget_change_representation() {
        let cache = 16 << 20;
        let boundary = cache * 4 / 16;
        assert!(!large_payload(boundary - 1, cache));
        assert!(large_payload(boundary, cache));
        assert!(!large_payload(boundary, cache * 8));
        assert!(!large_payload(boundary, 0));
        assert!(!large_payload(usize::MAX, cache));
    }
}
