use bald_env::WorkerConfig;
use bald_pool::{sized_builder, threads};
use bald_pool_policy::MAX_THREADS;

#[cfg(target_os = "linux")]
#[test]
fn explicit_one_worker_stays_explicit_on_a_single_cpu() {
    // Affinity is thread-local on Linux. A disposable thread isolates this
    // controlled one-CPU host view from the parallel test runner.
    std::thread::spawn(|| {
        // SAFETY: cpu_set_t is an integer bitset with a valid zero mask.
        let mut allowed: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: allowed points to a writable cpu_set_t of the supplied size.
        assert_eq!(unsafe { libc::sched_getaffinity(0, std::mem::size_of_val(&allowed), &mut allowed) }, 0);
        let cpu = (0..libc::CPU_SETSIZE as usize)
            // SAFETY: every candidate index is within cpu_set_t's bitset.
            .find(|&cpu| unsafe { libc::CPU_ISSET(cpu, &allowed) })
            .expect("the test thread has an allowed CPU");
        // SAFETY: allowed is a valid initialized bitset and cpu is in range.
        unsafe {
            libc::CPU_ZERO(&mut allowed);
            libc::CPU_SET(cpu, &mut allowed);
        }
        // SAFETY: pid 0 changes only this disposable thread's affinity.
        assert_eq!(unsafe { libc::sched_setaffinity(0, std::mem::size_of_val(&allowed), &allowed) }, 0);
        assert_eq!(std::thread::available_parallelism().unwrap().get(), 1);
        let (environment, requested) = bald_pool::resolve_request(WorkerConfig::default(), Some(1));
        assert_eq!(requested, Some(1));
        assert!(!bald_pool::allows_automatic_route(environment, requested));
        assert_eq!(threads(environment, requested), 1);
        assert_eq!(bald_pool::resolve_request(WorkerConfig::default(), Some(usize::MAX)).1, None);
    })
    .join()
    .unwrap();
}

#[test]
fn huge_embedding_requests_are_bounded_before_any_pool_allocation() {
    let config = WorkerConfig::default();
    assert_eq!(threads(config, Some(usize::MAX)), MAX_THREADS);
    assert_eq!(threads(config, Some(8)), 8);
    let builder = sized_builder(config, Some(usize::MAX), 1, Some(1), false, false);
    assert_eq!(builder.get_num_threads(), MAX_THREADS);
}

#[test]
fn staged_expansion_preserves_the_initial_pool_bound() {
    for requested in [MAX_THREADS, MAX_THREADS + 1, usize::MAX] {
        for inputs in [64, 301, 715, 2000] {
            let route = bald_pool::explicit_wide_route(WorkerConfig::default(), Some(requested), inputs, Some(5 << 20))
                .unwrap();
            assert!(route.bootstrap_workers <= MAX_THREADS);
            assert!(route.post_workers <= MAX_THREADS, "{inputs}: {route:?}");
        }
    }
}

#[test]
fn environment_requests_obey_the_same_bound_and_explicit_precedence() {
    // Isolate process environment from the parallel test runner.
    if std::env::var_os("BALD_TEST_WORKER_CHILD").is_some() {
        // As `--threads` does, the variable refuses a count past the bound
        // rather than capping it.
        if std::env::var("BALD_THREADS").unwrap() != MAX_THREADS.to_string() {
            assert!(bald_env::check().is_err());
            return;
        }
        let environment = bald_env::workers();
        assert!(environment.configured());
        assert_eq!(threads(environment, None), MAX_THREADS);
        assert_eq!(threads(environment, Some(2)), 2);
        assert!(bald_pool::explicit_wide_route(environment, Some(2), 2000, Some(5 << 20)).is_none());
        let route = bald_pool::explicit_wide_route(environment, None, 2000, Some(5 << 20)).unwrap();
        assert_eq!(route.post_workers, MAX_THREADS);
        return;
    }
    for requested in [MAX_THREADS, MAX_THREADS + 1, usize::MAX] {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "environment_requests_obey_the_same_bound_and_explicit_precedence"])
            .env("BALD_TEST_WORKER_CHILD", "1")
            .env("BALD_THREADS", requested.to_string())
            .output()
            .unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stdout));
    }
}

#[test]
fn automatic_cli_requests_do_not_fall_back_to_the_environment() {
    if std::env::var_os("BALD_TEST_AUTOMATIC_WORKER_CHILD").is_some() {
        bald_env::check().unwrap();
        let configured = bald_env::workers();
        assert_eq!(configured.threads(), Some(1));
        let (environment, requested) = bald_pool::resolve_request(configured, Some(usize::MAX));
        assert!(bald_pool::allows_automatic_route(environment, requested));
        assert_eq!(threads(environment, requested), threads(WorkerConfig::default(), None));
        let (environment, requested) = bald_pool::resolve_request(configured, None);
        assert_eq!(threads(environment, requested), 1);
        let (environment, requested) = bald_pool::resolve_request(configured, Some(2));
        let baseline = bald_pool::resolve_request(WorkerConfig::default(), Some(2));
        assert_eq!(threads(environment, requested), threads(baseline.0, baseline.1));
        return;
    }
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "automatic_cli_requests_do_not_fall_back_to_the_environment"])
        .env("BALD_TEST_AUTOMATIC_WORKER_CHILD", "1")
        .env("BALD_THREADS", "1")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn embedding_capacity_survives_small_pool_transitions_and_nested_work() {
    let _scope = bald_execution::Scope::enter(std::num::NonZeroUsize::new(2)).unwrap();
    for requested in [0, 1, 2, MAX_THREADS, MAX_THREADS + 1, usize::MAX] {
        let expected = requested.clamp(1, 2);
        let pool = bald_pool::build(WorkerConfig::default(), Some(requested)).unwrap();
        assert_eq!(pool.current_num_threads(), expected);
        let actual = pool.install(|| {
            let nested = bald_pool::build(WorkerConfig::default(), Some(usize::MAX)).unwrap();
            let total = nested.install(|| {
                use rayon::prelude::*;
                (0..100usize).into_par_iter().sum::<usize>()
            });
            assert_eq!(nested.current_num_threads(), 2);
            total
        });
        assert_eq!(actual, 4950);
    }
}
