//! Parallel sorting of items whose order follows a numeric position.
//!
//! `par_sort_unstable` partitions the whole slice on one thread before it
//! splits, which leaves a million-item sort mostly serial. When each item has
//! a position that its order is consistent with (an address, a file offset),
//! distributing the items into position ranges is parallel throughout, and
//! the small ranges then sort independently.
use rayon::prelude::*;
use std::mem::MaybeUninit;

/// Below this, rayon's own sort is faster than distributing.
const DIRECT: usize = 1 << 18;

/// Sort `items` ascending. `position` must be monotonic in the order:
/// `a < b` implies `position(a) <= position(b)`.
pub fn sort_by_position<T: Ord + Copy + Send + Sync>(
    items: &mut Vec<T>,
    position: impl Fn(&T) -> u64 + Sync,
) {
    let n = items.len();
    if n < DIRECT || rayon::current_num_threads() == 1 {
        items.par_sort_unstable();
        return;
    }
    let sorted = distribute(
        items,
        &position,
        |range| range.sort_unstable(),
        |range| range.par_sort_unstable(),
    );
    *items = sorted;
}

/// Sort `items` ascending by `key`, whose values order them completely.
pub fn sort_slice_by_key<T: Copy + Send + Sync>(items: &mut [T], key: impl Fn(&T) -> u64 + Sync) {
    if items.len() < DIRECT || rayon::current_num_threads() == 1 {
        items.par_sort_unstable_by_key(&key);
        return;
    }
    let sorted = distribute(
        items,
        &key,
        |range| range.sort_unstable_by_key(&key),
        |range| range.par_sort_unstable_by_key(&key),
    );
    let chunk = items.len().div_ceil(rayon::current_num_threads() * 4);
    items
        .par_chunks_mut(chunk)
        .zip(sorted.par_chunks(chunk))
        .for_each(|(items, sorted)| items.copy_from_slice(sorted));
}

/// `items` distributed into position ranges, each then sorted by `sort`,
/// or by `large_sort` if it is much larger than the rest.
fn distribute<T: Copy + Send + Sync>(
    items: &[T],
    position: &(impl Fn(&T) -> u64 + Sync),
    sort: impl Fn(&mut [T]) + Sync,
    large_sort: impl Fn(&mut [T]) + Sync,
) -> Vec<T> {
    let n = items.len();
    // About a thousand items per bucket, split at sampled positions: a few
    // outlying positions would otherwise put nearly every item in one
    // bucket of an even split (Chrome debug's .eh_frame_hdr table).
    let buckets = (n >> 10).next_power_of_two();
    let mut sample: Vec<u64> = (0..buckets * 8)
        .map(|index| position(&items[index * n / (buckets * 8)]))
        .collect();
    sample.sort_unstable();
    let splitters: Vec<u64> = (1..buckets).map(|bucket| sample[bucket * 8]).collect();
    let bucket = |item: &T| {
        let at = position(item);
        splitters.partition_point(|&splitter| splitter <= at)
    };
    let chunk = n.div_ceil(rayon::current_num_threads() * 4);
    let mut counts: Vec<Vec<usize>> = items
        .par_chunks(chunk)
        .map(|chunk| {
            let mut counts = vec![0; buckets];
            for item in chunk {
                counts[bucket(item)] += 1;
            }
            counts
        })
        .collect();
    // Turn counts into each chunk's first destination in every bucket.
    let mut starts = Vec::with_capacity(buckets + 1);
    let mut at = 0;
    for b in 0..buckets {
        starts.push(at);
        for counts in &mut counts {
            let count = counts[b];
            counts[b] = at;
            at += count;
        }
    }
    starts.push(n);
    let mut sorted: Vec<MaybeUninit<T>> = Vec::with_capacity(n);
    // SAFETY: MaybeUninit needs no initialization; the scatter below writes
    // every index exactly once before `sorted` is read.
    unsafe { sorted.set_len(n) };
    let destination = sorted.as_mut_ptr() as usize;
    items
        .par_chunks(chunk)
        .zip(counts.par_iter_mut())
        .for_each(|(chunk, next)| {
            for item in chunk {
                let slot = &mut next[bucket(item)];
                // SAFETY: the prefix sums give each chunk a disjoint run of
                // indices in every bucket, all below `n`.
                unsafe {
                    (destination as *mut MaybeUninit<T>)
                        .add(*slot)
                        .write(MaybeUninit::new(*item))
                };
                *slot += 1;
            }
        });
    let mut sorted = std::mem::ManuallyDrop::new(sorted);
    // SAFETY: every index of `sorted` was written once above, and
    // MaybeUninit<T> has T's layout.
    let mut sorted =
        unsafe { Vec::from_raw_parts(sorted.as_mut_ptr().cast::<T>(), n, sorted.capacity()) };
    let mut ranges = Vec::with_capacity(buckets);
    let mut rest = sorted.as_mut_slice();
    for b in 0..buckets {
        let (range, tail) = rest.split_at_mut(starts[b + 1] - starts[b]);
        ranges.push(range);
        rest = tail;
    }
    // A bucket of many equal positions can still be large: sort those with
    // rayon's own parallel sort instead.
    let large = 8 * n / buckets;
    ranges.into_par_iter().for_each(|range| {
        if range.len() > large {
            large_sort(range);
        } else {
            sort(range);
        }
    });
    sorted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_a_plain_sort() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for (n, range) in [
            (10, 100),
            (400_000, 1 << 40),
            (300_000, 50),
            (500_000, 1),
            (400_000, 0),
        ] {
            // Range 0: clustered positions with a few far outliers.
            let mut items: Vec<(u64, u64)> = (0..n)
                .map(|i| match range {
                    0 if i % 1000 == 0 => (u64::MAX - next() % 1000, next()),
                    0 => (next() % 100_000, next()),
                    _ => (next() % range, next()),
                })
                .collect();
            let mut expected = items.clone();
            expected.sort_unstable();
            sort_by_position(&mut items, |&(at, _)| at);
            assert_eq!(items, expected);
            let mut keyed: Vec<(u64, u64)> = expected.iter().rev().map(|&(_, b)| (b, b)).collect();
            sort_slice_by_key(&mut keyed, |&(key, _)| key);
            assert!(keyed.windows(2).all(|pair| pair[0].0 <= pair[1].0));
        }
    }
}
