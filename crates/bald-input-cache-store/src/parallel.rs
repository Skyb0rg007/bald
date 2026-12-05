use std::sync::atomic::{AtomicUsize, Ordering};

/// The work worth a thread of its own: hashing or copying this much takes
/// a few hundred microseconds, against tens to start and join a thread.
const BYTES_PER_THREAD: usize = 4 << 20;

/// Map `items` on scoped threads, largest first. The teardown child hashes
/// every input byte twice; on one thread that took seconds on debug links.
/// Capped so the child leaves room for a link that starts while it runs,
/// and by the bytes to do: a helper per [`BYTES_PER_THREAD`] of `weight`.
/// A small link's cache took four rounds of fifteen fresh threads for
/// under a millisecond of hashing and copying each, and in a parallel build
/// the exits of those threads contend on one kernel lock with every other
/// link's (Firedancer's 497 links at -j96 took 1.4 s instead of 0.75 s).
pub(super) fn parallel_map<T: Sync, R: Send>(
    threads: usize,
    items: &[T],
    weight: impl Fn(&T) -> usize,
    map: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let bytes = items.iter().fold(0usize, |bytes, item| bytes.saturating_add(weight(item)));
    let threads = threads.min(items.len()).min(bytes / BYTES_PER_THREAD + 1);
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
            .flat_map(|helper| helper.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
            .chain(own)
        {
            slots[index] = Some(value);
        }
    });
    slots.into_iter().map(|slot| slot.expect("every index is claimed once")).collect()
}
