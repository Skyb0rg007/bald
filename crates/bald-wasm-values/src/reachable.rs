//! Large static links need final membership, not discovery order. Materialize
//! their coordinates once after GC instead of growing a second list per mark.

use bald_wasm_binary::Ref;
use bald_ragged_table::{RaggedSet, RaggedTable};

pub enum Reachable {
    Ordered(RaggedSet),
    Dense {
        marks: RaggedTable<bool>,
        count: usize,
    },
    Bits {
        rows: Vec<(usize, usize)>,
        words: Vec<u64>,
        count: usize,
    },
}
impl Reachable {
    /// Consume complete worker bitmaps after the graph scope has joined. Each
    /// row records its first word and valid bit count; padding remains zero.
    pub fn from_bits(rows: Vec<(usize, usize)>, words: Vec<u64>) -> Self {
        debug_assert!(
            rows.iter()
                .all(|&(base, len)| base + len.div_ceil(64) <= words.len())
        );
        let count = words.iter().map(|word| word.count_ones() as usize).sum();
        Self::Bits { rows, words, count }
    }
    pub fn new(lengths: impl IntoIterator<Item = usize>, dense: bool) -> Self {
        if dense {
            Self::Dense {
                marks: RaggedTable::filled(lengths, false),
                count: 0,
            }
        } else {
            Self::Ordered(RaggedSet::new(lengths))
        }
    }
    #[inline]
    pub fn insert(&mut self, position: Ref) -> bool {
        match self {
            Self::Ordered(set) => set.insert(position),
            Self::Dense { marks, count } => {
                if !marks.mark(position.0, position.1) {
                    return false;
                }
                *count += 1;
                true
            }
            Self::Bits { rows, words, count } => {
                let (base, len) = rows[position.0];
                assert!(position.1 < len);
                let word = &mut words[base + position.1 / 64];
                let bit = 1u64 << (position.1 % 64);
                if *word & bit != 0 {
                    return false;
                }
                *word |= bit;
                *count += 1;
                true
            }
        }
    }
    #[inline]
    pub fn contains(&self, &(row, column): &Ref) -> bool {
        match self {
            Self::Ordered(set) => set.contains(&(row, column)),
            Self::Dense { marks, .. } => marks
                .get(row)
                .and_then(|row| row.get(column))
                .copied()
                .unwrap_or(false),
            Self::Bits { rows, words, .. } => rows.get(row).is_some_and(|&(base, len)| {
                column < len && words[base + column / 64] & (1u64 << (column % 64)) != 0
            }),
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = Ref> {
        let ordered = match self {
            Self::Ordered(set) => Some(set),
            _ => None,
        };
        let dense = match self {
            Self::Dense { marks, count } if *count != 0 => Some(marks),
            _ => None,
        };
        let bits = match self {
            Self::Bits { rows, words, .. } => Some((rows.as_slice(), words.as_slice())),
            _ => None,
        };
        ordered
            .into_iter()
            .flat_map(|set| set.iter().copied())
            .chain(dense.into_iter().flat_map(|marks| {
                marks.iter().enumerate().flat_map(|(row, marks)| {
                    marks
                        .iter()
                        .enumerate()
                        .filter_map(move |(column, &marked)| marked.then_some((row, column)))
                })
            }))
            .chain(
                bits.into_iter()
                    .flat_map(|(rows, words)| bit_positions(rows, words)),
            )
    }
    pub fn into_positions(self) -> Vec<Ref> {
        match self {
            Self::Ordered(set) => set.into_positions(),
            Self::Dense { marks, count } => Self::materialize(marks, count),
            Self::Bits { rows, words, count } => Self::materialize_bits(rows, words, count),
        }
    }
    pub fn into_sorted_positions(self) -> Vec<Ref> {
        match self {
            Self::Ordered(set) => set.into_sorted_positions(),
            Self::Dense { marks, count } => Self::materialize(marks, count),
            Self::Bits { rows, words, count } => Self::materialize_bits(rows, words, count),
        }
    }
    fn materialize(marks: RaggedTable<bool>, count: usize) -> Vec<Ref> {
        let mut positions = Vec::with_capacity(count);
        for (row, marks) in marks.iter().enumerate() {
            positions.extend(
                marks
                    .iter()
                    .enumerate()
                    .filter_map(|(column, &marked)| marked.then_some((row, column))),
            );
        }
        debug_assert_eq!(positions.len(), count);
        positions
    }
    fn materialize_bits(rows: Vec<(usize, usize)>, words: Vec<u64>, count: usize) -> Vec<Ref> {
        let mut positions = Vec::with_capacity(count);
        for (row, &(base, len)) in rows.iter().enumerate() {
            for (index, &word) in words[base..base + len.div_ceil(64)].iter().enumerate() {
                if word == 0 {
                    continue;
                }
                let start = index * 64;
                let width = (len - start).min(64);
                if word == u64::MAX >> (64 - width) {
                    // Full words supply an exact-length run. Extend reserves
                    // once and writes coordinates without a per-bit search.
                    positions.extend((start..start + width).map(|column| (row, column)));
                } else {
                    let mut pending = word;
                    while pending != 0 {
                        positions.push((row, start + pending.trailing_zeros() as usize));
                        pending &= pending - 1;
                    }
                }
            }
        }
        debug_assert_eq!(positions.len(), count);
        positions
    }
}

fn bit_positions<'a>(
    rows: &'a [(usize, usize)],
    words: &'a [u64],
) -> impl Iterator<Item = Ref> + 'a {
    rows.iter()
        .enumerate()
        .flat_map(move |(row, &(base, len))| {
            words[base..base + len.div_ceil(64)]
                .iter()
                .enumerate()
                .flat_map(move |(index, &word)| {
                    let mut pending = word;
                    std::iter::from_fn(move || {
                        if pending == 0 {
                            return None;
                        }
                        let column = index * 64 + pending.trailing_zeros() as usize;
                        pending &= pending - 1;
                        Some((row, column))
                    })
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn dense_membership_preserves_coordinates_and_final_order() {
        let keys = [
            (0, 0),
            (0, 1),
            (0, 2),
            (2, 0),
            (2, 1),
            (2, 2),
            (3, 0),
            (3, 1),
        ];
        for mask in 0..256 {
            for dense in [false, true] {
                for lengths in [[3, 0, 3, 2], [1024, 0, 1024, 2]] {
                    let mut actual = Reachable::new(lengths, dense);
                    let mut expected = BTreeSet::new();
                    for _ in 0..2 {
                        for (index, &key) in keys.iter().enumerate().rev() {
                            if mask & (1 << index) != 0 {
                                assert_eq!(actual.insert(key), expected.insert(key));
                            }
                        }
                    }
                    for &key in &keys {
                        assert_eq!(actual.contains(&key), expected.contains(&key));
                    }
                    for key in [(1, 0), (4, 0), (0, usize::MAX)] {
                        assert!(!actual.contains(&key));
                    }
                    assert_eq!(actual.iter().collect::<BTreeSet<_>>(), expected);
                    assert_eq!(
                        actual.into_sorted_positions(),
                        expected.into_iter().collect::<Vec<_>>()
                    );
                }
            }
        }
    }

    #[test]
    fn completed_bitmaps_preserve_padding_empty_rows_and_later_insertions() {
        let rows = vec![(0, 0), (0, 65), (2, 0), (2, 129)];
        let mut words = vec![0; 5];
        words[0] = u64::MAX;
        words[1] = 1;
        words[2] = 1;
        words[4] = 1;
        let mut bits = Reachable::from_bits(rows, words);
        let mut expected: BTreeSet<_> = (0..65)
            .map(|column| (1, column))
            .chain([(3, 0), (3, 128)])
            .collect();
        for key in [(1, 63), (3, 64), (1, 1), (3, 127), (3, 128)] {
            assert_eq!(bits.insert(key), expected.insert(key));
        }
        for (row, len) in [0, 65, 0, 129].into_iter().enumerate() {
            for column in 0..len + 2 {
                assert_eq!(
                    bits.contains(&(row, column)),
                    expected.contains(&(row, column))
                );
            }
        }
        assert!(!bits.contains(&(usize::MAX, usize::MAX)));
        assert_eq!(bits.iter().collect::<BTreeSet<_>>(), expected);
        assert_eq!(
            bits.into_sorted_positions(),
            expected.into_iter().collect::<Vec<_>>()
        );
    }
}
