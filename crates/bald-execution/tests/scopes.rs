use bald_execution::{Scope, build, embedded, install, limit, maximum};
use rayon::prelude::*;
use std::num::NonZeroUsize;
use std::sync::{Arc, Barrier};

#[test]
fn workers_inherit_their_call_budget_and_nested_pools_restore_the_host() {
    let host = rayon::ThreadPoolBuilder::new()
        .num_threads(3)
        .build()
        .unwrap();
    host.install(|| {
        let before = rayon::current_thread_index();
        {
            let _scope = Scope::enter(NonZeroUsize::new(2)).unwrap();
            install(|| {
                assert!(embedded());
                let pool = build(rayon::ThreadPoolBuilder::new().num_threads(16)).unwrap();
                assert_eq!(pool.current_num_threads(), 2);
                pool.install(|| {
                    (0..100).into_par_iter().for_each(|_| {
                        assert_eq!(limit(99), 2);
                        assert_eq!(rayon::current_num_threads(), 2);
                    })
                });
            })
            .unwrap();
        }
        assert!(!embedded());
        assert_eq!(rayon::current_thread_index(), before);
        assert_eq!(rayon::current_num_threads(), 3);
    });
}

#[test]
fn concurrent_scopes_have_independent_limits() {
    let ready = Arc::new(Barrier::new(2));
    std::thread::scope(|threads| {
        for count in [1, 4] {
            let ready = ready.clone();
            threads.spawn(move || {
                let _scope = Scope::enter(NonZeroUsize::new(count)).unwrap();
                ready.wait();
                let pool = build(rayon::ThreadPoolBuilder::new().num_threads(12)).unwrap();
                pool.broadcast(|_| assert_eq!(maximum().unwrap().get(), count));
                assert_eq!(pool.current_num_threads(), count);
            });
        }
    });
    assert!(!embedded());
}

#[test]
fn unwinding_restores_the_callers_policy() {
    let result = std::panic::catch_unwind(|| {
        let _scope = Scope::enter(NonZeroUsize::new(2)).unwrap();
        install(|| panic!("failed link")).unwrap();
    });
    assert!(result.is_err());
    assert!(!embedded());
}

#[test]
fn sidecar_jobs_keep_the_callers_budget_and_report_unjoined_panics() {
    let _scope = Scope::enter(NonZeroUsize::new(2)).unwrap();
    install(|| {
        bald_execution::threads::scope(|threads| {
            let job = threads.spawn(|| {
                assert!(embedded());
                assert_eq!(maximum().unwrap().get(), 2);
                assert!(rayon::current_num_threads() <= 2);
                17
            });
            assert_eq!(job.join().unwrap(), 17);
        });
        assert!(
            std::panic::catch_unwind(|| {
                bald_execution::threads::scope(|threads| {
                    threads.spawn(|| panic!("sidecar failed"));
                });
            })
            .is_err()
        );
    })
    .unwrap();
}

#[test]
fn generations_distinguish_calls_and_restore_nested_scopes() {
    assert_eq!(bald_execution::generation(), None);
    let outer = Scope::enter(None).unwrap();
    let first = bald_execution::generation().unwrap();
    let inner = Scope::enter(None).unwrap();
    assert_ne!(bald_execution::generation(), Some(first));
    drop(inner);
    assert_eq!(bald_execution::generation(), Some(first));
    drop(outer);
    let next = Scope::enter(None).unwrap();
    assert_ne!(bald_execution::generation(), Some(first));
    drop(next);
    assert_eq!(bald_execution::generation(), None);
}
