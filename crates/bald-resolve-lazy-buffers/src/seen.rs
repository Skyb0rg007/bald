//! Definitions seen during one archive visit, indexed by bounded name keys.

use rustc_hash::FxHashSet;

pub struct DefinitionSet(Mode);
enum Mode {
    Sparse(FxHashSet<usize>),
    Dense {
        words: Vec<u64>,
        touched: Vec<usize>,
    },
}

impl DefinitionSet {
    /// `bound` is the exclusive upper bound of the table's immutable keys.
    /// Keep small/unpartitioned and exceptionally large tables on the old
    /// sparse representation. The dense bitmap occupies at most eight MiB.
    pub fn new(bound: usize, partitioned: bool) -> Self {
        Self(if partitioned && (16_384..=1 << 26).contains(&bound) {
            Mode::Dense {
                words: vec![0; bound.div_ceil(64)],
                touched: Vec::new(),
            }
        } else {
            Mode::Sparse(FxHashSet::default())
        })
    }

    #[inline]
    pub fn contains(&self, key: usize) -> bool {
        match &self.0 {
            Mode::Sparse(set) => set.contains(&key),
            Mode::Dense { words, .. } => words
                .get(key / 64)
                .is_some_and(|word| word & (1 << (key % 64)) != 0),
        }
    }

    /// Keys come from the same table that supplied `new`'s bound.
    #[inline]
    pub fn insert(&mut self, key: usize) -> bool {
        match &mut self.0 {
            Mode::Sparse(set) => set.insert(key),
            Mode::Dense { words, touched } => {
                let index = key / 64;
                let word = &mut words[index];
                let bit = 1 << (key % 64);
                if *word & bit != 0 {
                    return false;
                }
                if *word == 0 {
                    touched.push(index);
                }
                *word |= bit;
                true
            }
        }
    }

    /// Reset only modified bitmap words; a large archive does not make every
    /// later small visit clear the complete namespace. Sparse mode keeps the
    /// old fresh-set behavior rather than retaining a large hash allocation.
    pub fn clear(&mut self) {
        match &mut self.0 {
            Mode::Sparse(set) => *set = FxHashSet::default(),
            Mode::Dense { words, touched } => {
                for index in touched.drain(..) {
                    words[index] = 0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DefinitionSet, Mode};
    use std::collections::HashSet;

    #[test]
    fn repeated_visits_and_boundary_keys_match_a_full_key_hash_set() {
        for partitioned in [false, true] {
            let bound = 16_385;
            let mut actual = DefinitionSet::new(bound, partitioned);
            let mut expected = HashSet::new();
            let mut state = 0x3f52_2817_9cdau64;
            for step in 0..100_000 {
                if step % 113 == 0 {
                    actual.clear();
                    expected.clear();
                }
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let key = match step % 7 {
                    0 => 0,
                    1 => 63,
                    2 => 64,
                    3 => 65,
                    4 => bound - 1,
                    _ => state as usize % bound,
                };
                assert_eq!(actual.contains(key), expected.contains(&key));
                assert_eq!(actual.insert(key), expected.insert(key));
                assert!(actual.contains(key));
                assert_eq!(
                    actual.contains((key + 1) % bound),
                    expected.contains(&((key + 1) % bound))
                );
            }
            actual.clear();
            assert!((0..bound).all(|key| !actual.contains(key)));
        }
    }

    #[test]
    fn dirty_words_are_unique_and_reused_across_empty_and_dense_visits() {
        let mut set = DefinitionSet::new(16_385, true);
        for key in [0, 63, 64, 65, 64, 16_384] {
            set.insert(key);
        }
        let Mode::Dense { touched, .. } = &set.0 else {
            panic!("dense route expected")
        };
        assert_eq!(touched, &[0, 1, 256]);
        set.clear();
        set.clear();
        assert!(!set.contains(16_384));
        set.insert(63);
        set.clear();
        assert!(!set.contains(63));
    }

    #[test]
    fn small_unpartitioned_and_large_domains_retain_sparse_full_width_keys() {
        for (bound, partitioned) in [
            (0, true),
            (16_383, true),
            (16_384, false),
            ((1 << 26) + 1, true),
        ] {
            let mut set = DefinitionSet::new(bound, partitioned);
            assert!(matches!(set.0, Mode::Sparse(_)));
            for key in [0, usize::MAX, usize::MAX - 1] {
                assert!(set.insert(key));
                assert!(set.contains(key));
            }
            set.clear();
            assert!(!set.contains(usize::MAX));
        }
    }
}
