use bald_env::WorkerConfig;
use bald_pool::{sized_builder, threads};
use bald_pool_policy::MAX_THREADS;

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
            let route = bald_pool::explicit_wide_route(
                WorkerConfig::default(),
                Some(requested),
                inputs,
                Some(5 << 20),
            )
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
        let environment = bald_env::workers();
        assert!(environment.configured());
        assert_eq!(threads(environment, None), MAX_THREADS);
        assert_eq!(threads(environment, Some(2)), 2);
        assert!(
            bald_pool::explicit_wide_route(environment, Some(2), 2000, Some(5 << 20)).is_none()
        );
        let route = bald_pool::explicit_wide_route(environment, None, 2000, Some(5 << 20)).unwrap();
        assert_eq!(route.post_workers, MAX_THREADS);
        return;
    }
    for requested in [MAX_THREADS, MAX_THREADS + 1, usize::MAX] {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "environment_requests_obey_the_same_bound_and_explicit_precedence",
            ])
            .env("BALD_TEST_WORKER_CHILD", "1")
            .env("RAYON_NUM_THREADS", requested.to_string())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
    }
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
