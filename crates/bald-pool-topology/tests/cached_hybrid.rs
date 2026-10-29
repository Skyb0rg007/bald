use bald_pool_topology::{TopologySnapshot, cached_linux_hybrid_host, linux_hybrid_host};

#[test]
fn cached_host_query_never_initializes_discovery() {
    #[cfg(target_os = "linux")]
    {
        assert_eq!(cached_linux_hybrid_host(), None);
        assert_eq!(cached_linux_hybrid_host(), None);
    }
    let _snapshot = TopologySnapshot::current();
    #[cfg(target_os = "linux")]
    assert_eq!(
        cached_linux_hybrid_host(),
        Some(std::path::Path::new("/sys/devices/cpu_atom/cpus").exists())
    );
    let discovered = linux_hybrid_host();
    assert_eq!(cached_linux_hybrid_host(), Some(discovered));
    assert_eq!(cached_linux_hybrid_host(), Some(discovered));
}
