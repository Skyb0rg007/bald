/// Test that one can emulate join with `scope`:
fn pseudo_join<F, G>(f: F, g: G)
where
    F: FnOnce() + Send,
    G: FnOnce() + Send,
{
    rayon_core::scope(|s| {
        s.spawn(|_| g());
        f();
    });
}

fn quick_sort<T: PartialOrd + Send>(v: &mut [T]) {
    if v.len() <= 1 {
        return;
    }

    let mid = partition(v);
    let (lo, hi) = v.split_at_mut(mid);
    pseudo_join(|| quick_sort(lo), || quick_sort(hi));
}

fn partition<T: PartialOrd + Send>(v: &mut [T]) -> usize {
    let pivot = v.len() - 1;
    let mut i = 0;
    for j in 0..pivot {
        if v[j] <= v[pivot] {
            v.swap(i, j);
            i += 1;
        }
    }
    v.swap(i, pivot);
    i
}

fn is_sorted<T: Send + Ord>(v: &[T]) -> bool {
    (1..v.len()).all(|i| v[i - 1] <= v[i])
}

#[test]
fn scope_join() {
    let mut v: Vec<i32> = (0..256).rev().collect();
    quick_sort(&mut v);
    assert!(is_sorted(&v));
}

#[test]
fn wide_empty_queues_preserve_nested_jobs_and_wakeups() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for short in [false, true] {
        let pool = rayon_core::ThreadPoolBuilder::new()
            .num_threads(33)
            .short_idle_search(short)
            .skip_empty_stealers(true)
            .build()
            .unwrap();
        assert_eq!(pool.current_num_threads(), 33);
        let completed = AtomicUsize::new(0);
        for _ in 0..4 {
            pool.scope(|scope| {
                for _ in 0..128 {
                    let completed = &completed;
                    scope.spawn(move |nested| {
                        nested.spawn(move |_| {
                            completed.fetch_add(1, Ordering::Relaxed);
                        });
                        completed.fetch_add(1, Ordering::Relaxed);
                    });
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(completed.load(Ordering::Relaxed), 4 * 128 * 2);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.scope(|scope| scope.spawn(|_| panic!("expected scoped panic")));
        }))
        .is_err());
        assert_eq!(pool.install(|| 7), 7);
    }
}

#[test]
fn empty_search_receives_broadcasts_and_drains_new_local_jobs() {
    for width in [4, 48] {
        for short in [false, true] {
            let pool = rayon_core::ThreadPoolBuilder::new()
                .num_threads(width)
                .skip_empty_stealers(true)
                .short_idle_search(short)
                .build()
                .unwrap();
            for _ in 0..4 {
                // Exercise both sleeping workers and workers returning from
                // a broadcast which published nested local work.
                std::thread::sleep(std::time::Duration::from_millis(2));
                let mut indices = pool.broadcast(|context| {
                    assert_eq!(rayon_core::join(|| 13, || 19), (13, 19));
                    context.index()
                });
                indices.sort_unstable();
                assert_eq!(indices, (0..width).collect::<Vec<_>>());
                assert_eq!(pool.install(|| rayon_core::join(|| 3, || 5)), (3, 5));
                let (send, receive) = std::sync::mpsc::channel();
                for value in 0..width * 2 {
                    let send = send.clone();
                    pool.spawn(move || send.send(value).unwrap());
                }
                let mut values: Vec<_> = (0..width * 2)
                    .map(|_| {
                        receive
                            .recv_timeout(std::time::Duration::from_secs(5))
                            .unwrap()
                    })
                    .collect();
                values.sort_unstable();
                assert_eq!(values, (0..width * 2).collect::<Vec<_>>());
            }
        }
    }
}
