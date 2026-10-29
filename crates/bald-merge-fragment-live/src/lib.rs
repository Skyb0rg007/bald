//! Packed atomic liveness for merge-fragment occurrences.

use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(test)]
mod tests;

/// One liveness bit per fragment occurrence of every merge input whose
/// output name can lose fragments, packed into one table: a fraction of the
/// memory, and of the initialization, of a flag vector per input.
pub struct FragLive {
    base: Vec<usize>,
    words: Vec<AtomicU64>,
    fragments: usize,
}

impl FragLive {
    pub fn new(counts: impl Iterator<Item = (usize, bool)>) -> Self {
        let mut base = Vec::new();
        let mut whole = Vec::new();
        let mut total = 0usize;
        for (count, all_live) in counts {
            base.push(total);
            if all_live {
                whole.push((total, count));
            }
            total += count;
        }
        let words: Vec<AtomicU64> = (0..total.div_ceil(64)).map(|_| AtomicU64::new(0)).collect();
        let mut live = Self {
            base,
            words,
            fragments: total,
        };
        if !whole.is_empty() {
            live.initialize_whole(&whole);
        }
        live
    }

    #[inline(never)]
    fn initialize_whole(&mut self, whole: &[(usize, usize)]) {
        // Ranges arrive in input order. Combine partial-word updates in a
        // register so many short sections sharing a word need one store.
        let (mut at, mut pending) = (0usize, 0u64);
        for &(start, count) in whole {
            if count == 0 {
                continue;
            }
            let end = start + count - 1;
            let first = start / 64;
            let last = end / 64;
            let low = u64::MAX << (start % 64);
            let high = u64::MAX >> (63 - end % 64);
            if first != at {
                if pending != 0 {
                    *self.words[at].get_mut() = pending;
                }
                at = first;
                pending = 0;
            }
            if first == last {
                pending |= low & high;
            } else {
                *self.words[first].get_mut() = pending | low;
                self.words[first + 1..last].fill_with(|| AtomicU64::new(u64::MAX));
                at = last;
                pending = high;
            }
        }
        if pending != 0 {
            *self.words[at].get_mut() = pending;
        }
    }

    /// Every represented occurrence is live; unused final-word bits do not count.
    /// Call after marking workers have joined, like individual `get` reads.
    pub fn all_live(&self) -> bool {
        let full = self.fragments / 64;
        if !self.words[..full]
            .iter()
            .all(|word| word.load(Ordering::Relaxed) == u64::MAX)
        {
            return false;
        }
        let tail = self.fragments % 64;
        tail == 0 || {
            let mask = (1u64 << tail) - 1;
            self.words[full].load(Ordering::Relaxed) & mask == mask
        }
    }

    #[inline]
    fn set(&self, bit: usize) {
        self.words[bit / 64].fetch_or(1 << (bit % 64), Ordering::Relaxed);
    }

    #[inline]
    pub fn mark(&self, si: usize, fragment: usize) {
        self.set(self.base[si] + fragment);
    }

    #[inline]
    pub fn get(&self, si: usize, fragment: usize) -> bool {
        let bit = self.base[si] + fragment;
        self.words[bit / 64].load(Ordering::Relaxed) & (1 << (bit % 64)) != 0
    }
}
