use std::sync::atomic::{AtomicUsize, Ordering};
/// Map `items` on scoped threads, largest first. The teardown child hashes
/// every input byte twice; on one thread that took seconds on debug links.
/// Capped so the child leaves room for a link that starts while it runs.
pub(super) fn parallel_map<T: Sync, R: Send>(
    threads: usize,
    items: &[T],
    weight: impl Fn(&T) -> usize,
    map: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let threads = threads.min(items.len());
    if threads <= 1 {
        return items.iter().map(map).collect();
    }
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_unstable_by_key(|&index| std::cmp::Reverse(weight(&items[index])));
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut done = Vec::new();
        while let Some(&index) = order.get(next.fetch_add(1, Ordering::Relaxed)) {
            done.push((index, map(&items[index])));
        }
        done
    };
    let mut slots: Vec<Option<R>> = std::iter::repeat_with(|| None).take(items.len()).collect();
    bald_execution::threads::scope(|scope| {
        let helpers: Vec<_> = (1..threads).map(|_| scope.spawn(worker)).collect();
        let own = worker();
        for (index, value) in helpers
            .into_iter()
            .flat_map(|helper| {
                helper
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .chain(own)
        {
            slots[index] = Some(value);
        }
    });
    slots
        .into_iter()
        .map(|slot| slot.expect("every index is claimed once"))
        .collect()
}
