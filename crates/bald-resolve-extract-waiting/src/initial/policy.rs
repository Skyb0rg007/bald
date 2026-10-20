pub(super) fn selected(rows: usize, domain: usize) -> bool {
    if !(16_384..=1 << 20).contains(&rows) || domain == 0 || domain > 1 << 20 || domain > rows * 4 {
        return false;
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        if rayon::current_thread_index().is_none() || rayon::current_num_threads() != 8 {
            return false;
        }
        let topology = bald_pool_topology::TopologySnapshot::current();
        if (
            topology.logical_cpus(),
            topology.logical_per_core(),
            topology.performance_cores(),
        ) != (8, 1, None)
        {
            return false;
        }
        let inherited = bald_pool_topology::inherited_cpus().map_or_else(
            || bald_pool_topology::affinity_topology().map(|(n, _)| n),
            |cpus| Some(cpus.len()),
        );
        inherited == Some(8)
            && bald_pool_topology::cache::shared_last_level_bytes()
                .is_some_and(|bytes| (16 << 20..=32 << 20).contains(&bytes))
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        false
    }
}
