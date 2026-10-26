//! Saturating counters conservatively retain repeated fingerprints.
use rayon::prelude::*;

const SHARDS: usize = 256;

struct Counters {
    words: Vec<u64>,
    mask: usize,
}

impl Counters {
    fn new(observations: usize) -> Option<Self> {
        let buckets = observations
            .checked_mul(8)?
            .checked_next_power_of_two()?
            .max(32);
        Some(Self {
            words: vec![0; buckets.checked_mul(2)? / 32],
            mask: buckets - 1,
        })
    }

    fn increment(&mut self, index: usize) {
        let word = &mut self.words[index / 32];
        let shift = (index % 32) * 2;
        let seen = (*word >> shift) & 1;
        *word |= (1 | (seen << 1)) << shift;
    }

    fn insert(&mut self, hash: u64) {
        self.increment(hash as usize & self.mask);
        self.increment(((hash >> 32) as usize & self.mask) + self.mask + 1);
    }

    fn repeated(&self, hash: u64) -> bool {
        [
            hash as usize & self.mask,
            ((hash >> 32) as usize & self.mask) + self.mask + 1,
        ]
        .into_iter()
        .all(|index| self.words[index / 32] & (2 << ((index % 32) * 2)) != 0)
    }
}

pub(super) fn repeated(hashes: &[u64]) -> Vec<bool> {
    let batches: Vec<_> = hashes
        .par_chunks(16_384)
        .map(|chunk| {
            let mut shards: [Vec<u64>; SHARDS] = std::array::from_fn(|_| Vec::new());
            for &hash in chunk {
                if hash != 0 {
                    shards[(hash >> 56) as usize].push(hash);
                }
            }
            shards
        })
        .collect();
    let counts: Vec<_> = (0..SHARDS)
        .into_par_iter()
        .map(|shard| {
            let capacity = batches.iter().map(|batch| batch[shard].len()).sum();
            let mut counts = Counters::new(capacity)?;
            for batch in &batches {
                for &hash in &batch[shard] {
                    counts.insert(hash);
                }
            }
            Some(counts)
        })
        .collect();
    hashes
        .par_iter()
        .map(|&hash| {
            // Counter collisions can only keep extra candidates. Full record
            // equality and refinement, never this filter, decide whether to fold.
            hash == 0
                || counts[(hash >> 56) as usize]
                    .as_ref()
                    .is_none_or(|counts| counts.repeated(hash))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Counters, repeated};

    #[test]
    fn saturated_collisions_never_remove_a_true_repeat() {
        let mut hashes: Vec<_> = (1u64..40_000)
            .map(|i| i.wrapping_mul(0x9e3779b97f4a7c15))
            .collect();
        let duplicates = hashes.iter().step_by(19).copied().collect::<Vec<_>>();
        hashes.extend_from_slice(&duplicates);
        let keep = repeated(&hashes);
        for (offset, &hash) in duplicates.iter().enumerate() {
            assert!(keep[offset * 19]);
            assert!(keep[hashes.len() - duplicates.len() + offset]);
            assert_eq!(hashes[offset * 19], hash);
        }
        let mut counters = Counters::new(1).unwrap();
        counters.insert(1);
        counters.insert(1 + (32u64 << 32) + 32);
        assert!(counters.repeated(1)); // distinct fingerprints may survive
        assert!(Counters::new(usize::MAX).is_none());
    }
}
