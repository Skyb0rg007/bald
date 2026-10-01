//! Opt-in arena byte accounting for `--stats`, `--time-trace` and route
//! records.
//!
//! Every arena allocation adds to this counter, so a single shared atomic
//! made those allocations contend on one cache line: with 32 workers,
//! relocation parsing on a Chrome link took about five times its ordinary
//! cycles whenever stats were requested. Each thread instead adds to its own
//! padded shard, and the rare reader sums them.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

const SHARDS: usize = 64;

#[repr(align(128))]
#[derive(Default)]
struct Shard(AtomicUsize);

pub struct ArenaCounter {
    shards: [Shard; SHARDS],
}

impl Default for ArenaCounter {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Shard::default()),
        }
    }
}

thread_local! {
    static SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
}

#[cold]
fn assign_shard() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let shard = NEXT.fetch_add(1, Ordering::Relaxed) % SHARDS;
    SHARD.with(|slot| slot.set(shard));
    shard
}

impl ArenaCounter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count `bytes` on this thread's shard. Up to `SHARDS` threads never
    /// share a line.
    #[inline]
    pub fn add(&self, bytes: usize) {
        let mut shard = SHARD.with(Cell::get);
        if shard == usize::MAX {
            shard = assign_shard();
        }
        self.shards[shard].0.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Bytes counted so far by every thread.
    pub fn total(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.0.load(Ordering::Relaxed))
            .fold(0, usize::wrapping_add)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn totals_every_thread() {
        let counter = Arc::new(ArenaCounter::new());
        let threads: Vec<_> = (0..100)
            .map(|i| {
                let counter = Arc::clone(&counter);
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        counter.add(i);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(counter.total(), (0..100).sum::<usize>() * 1000);
    }
}
