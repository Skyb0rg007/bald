use bald_execution::Scope;
use bald_input_storage::{CompactArenaSeed, LinkStorage};
use bald_pool::{StartupWait, build_seeded};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

struct Released(Arc<AtomicBool>);
impl Drop for Released {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn retained_seeded_pools_release_their_storage_and_never_register_the_host() {
    let released = Arc::new(AtomicBool::new(false));
    let caller = rayon::current_thread_index();
    {
        let _scope = Scope::enter(NonZeroUsize::new(2)).unwrap();
        let storage = LinkStorage::new();
        storage.retain(Released(released.clone()));
        let seed = CompactArenaSeed::reserve(storage.clone(), 2).unwrap();
        let pool = build_seeded(
            rayon::ThreadPoolBuilder::new().num_threads(2),
            Some(seed),
            true,
            StartupWait::Backoff,
        )
        .unwrap();
        let pool = storage.retain(pool);
        pool.broadcast(|_| assert!(bald_execution::embedded()));
        assert_eq!(rayon::current_thread_index(), caller);
    }
    assert!(released.load(Ordering::SeqCst));
    assert_eq!(rayon::current_thread_index(), caller);
}

#[test]
fn automatic_sizing_remains_automatic_inside_a_call_limit() {
    let _scope = Scope::enter(NonZeroUsize::new(2)).unwrap();
    let environment = bald_env::WorkerConfig::default();
    assert!(bald_pool::allows_automatic_route(environment, None));
    let builder = bald_pool::sized_builder(environment, None, 2, Some(4096), true, false);
    assert!((1..=2).contains(&builder.get_num_threads()));
    let explicit = bald_pool::sized_builder(environment, Some(32), 2, Some(4096), true, false);
    assert_eq!(explicit.get_num_threads(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn automatic_routes_and_output_placement_preserve_host_affinity() {
    use bald_pool_topology::TopologySnapshot;
    fn affinity() -> libc::cpu_set_t {
        let mut mask = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&mask), &mut mask) },
            0
        );
        mask
    }
    std::thread::spawn(|| {
        let before = affinity();
        {
            let _scope = Scope::enter(NonZeroUsize::new(2)).unwrap();
            TopologySnapshot::place_on_performance_cores();
            TopologySnapshot::prefer_distinct_physical_cores(16);
            TopologySnapshot::prefer_distinct_physical_cores_for_output(16);
            TopologySnapshot::welcome_efficiency_cores();
            TopologySnapshot::enter_output_placement();
            let pool = bald_pool::build(bald_env::WorkerConfig::default(), None).unwrap();
            pool.broadcast(|_| assert!(bald_execution::embedded()));
        }
        let after = affinity();
        for cpu in 0..libc::CPU_SETSIZE as usize {
            assert_eq!(unsafe { libc::CPU_ISSET(cpu, &before) }, unsafe {
                libc::CPU_ISSET(cpu, &after)
            });
        }
    })
    .join()
    .unwrap();
}
