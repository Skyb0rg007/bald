//! Flat storage for tables whose rows have different lengths.

use std::ops::{Index, IndexMut};

pub mod dense;

/// A rectangular-in-ownership, ragged-in-shape table.
///
/// All entries share one allocation. `starts` preserves each row's natural
/// length, while indexing remains `table[row][column]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaggedTable<T> {
    starts: Box<[usize]>,
    entries: Vec<T>,
}

impl<T> RaggedTable<T> {
    /// Transform entries without rebuilding the row layout.
    pub fn map<U>(self, transform: impl FnMut(T) -> U) -> RaggedTable<U> {
        RaggedTable {
            starts: self.starts,
            entries: self.entries.into_iter().map(transform).collect(),
        }
    }

    pub fn from_fn(
        lengths: impl IntoIterator<Item = usize>,
        mut create: impl FnMut(usize, usize) -> T,
    ) -> Self {
        // Collect the prefix offsets directly, without retaining another
        // allocation of lengths. Consume all lengths before creating entries.
        let lengths = lengths.into_iter();
        let mut starts = Vec::with_capacity(lengths.size_hint().0.saturating_add(1));
        let mut total = 0;
        for length in lengths {
            starts.push(total);
            total += length;
        }
        starts.push(total);
        let mut entries = Vec::with_capacity(total);
        for (row, range) in starts.windows(2).enumerate() {
            entries.extend((0..range[1] - range[0]).map(|column| create(row, column)));
        }
        Self {
            starts: starts.into_boxed_slice(),
            entries,
        }
    }

    #[inline]
    pub fn row_count(&self) -> usize {
        self.starts.len().saturating_sub(1)
    }

    #[inline]
    pub fn get(&self, row: usize) -> Option<&[T]> {
        (row < self.row_count()).then(|| self.row(row))
    }

    #[inline]
    pub fn get_mut(&mut self, row: usize) -> Option<&mut [T]> {
        (row < self.row_count()).then(|| self.row_mut(row))
    }

    #[inline]
    fn row(&self, row: usize) -> &[T] {
        &self.entries[self.starts[row]..self.starts[row + 1]]
    }

    #[inline]
    fn row_mut(&mut self, row: usize) -> &mut [T] {
        let range = self.starts[row]..self.starts[row + 1];
        &mut self.entries[range]
    }

    #[inline]
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &[T]> {
        (0..self.row_count()).map(|row| self.row(row))
    }

    #[inline]
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut [T]> {
        self.starts
            .windows(2)
            .map(|range| range[1] - range[0])
            .scan(self.entries.as_mut_slice(), |remaining, length| {
                let slice = std::mem::take(remaining);
                let (row, rest) = slice.split_at_mut(length);
                *remaining = rest;
                Some(row)
            })
    }
}

impl RaggedTable<bool> {
    /// Mark a valid position, returning true only on its first visit.
    #[inline]
    pub fn mark(&mut self, row: usize, column: usize) -> bool {
        !std::mem::replace(&mut self[row][column], true)
    }
}

/// A set of valid table positions, with dense membership and insertion-order
/// iteration. The row lengths must remain fixed while the set is in use.
///
/// Use `RaggedTable<bool>` directly when recording marked positions is unneeded.
pub struct RaggedSet {
    marks: RaggedTable<bool>,
    positions: Vec<(usize, usize)>,
}

impl RaggedSet {
    pub fn new(lengths: impl IntoIterator<Item = usize>) -> Self {
        Self {
            marks: RaggedTable::filled(lengths, false),
            positions: Vec::new(),
        }
    }

    /// Insert a valid position, returning true only on its first visit.
    #[inline]
    pub fn insert(&mut self, position: (usize, usize)) -> bool {
        if !self.marks.mark(position.0, position.1) {
            return false;
        }
        self.positions.push(position);
        true
    }

    #[inline]
    pub fn contains(&self, &(row, column): &(usize, usize)) -> bool {
        self.marks
            .get(row)
            .and_then(|row| row.get(column))
            .copied()
            .unwrap_or(false)
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (usize, usize)> {
        self.positions.iter()
    }

    pub fn into_positions(self) -> Vec<(usize, usize)> {
        self.positions
    }

    /// Return row/column order without comparison-sorting dense membership.
    /// Sparse results still sort their short position list: scanning every
    /// possible slot would make mostly-dead inputs pay for discarded items.
    pub fn into_sorted_positions(mut self) -> Vec<(usize, usize)> {
        let count = self.positions.len();
        let sort_work = count.saturating_mul(count.checked_ilog2().unwrap_or(0) as usize);
        if sort_work <= self.marks.entries.len() {
            self.positions.sort_unstable();
        } else {
            // Reuse the insertion list's allocation; the mark count is exact.
            self.positions.clear();
            for (row, marks) in self.marks.iter().enumerate() {
                self.positions.extend(
                    marks
                        .iter()
                        .enumerate()
                        .filter_map(|(column, &marked)| marked.then_some((row, column))),
                );
            }
        }
        self.positions
    }
}

impl<T: Clone> RaggedTable<T> {
    pub fn filled(lengths: impl IntoIterator<Item = usize>, value: T) -> Self {
        Self::from_fn(lengths, |_, _| value.clone())
    }
}

impl<T> Index<usize> for RaggedTable<T> {
    type Output = [T];

    #[inline]
    fn index(&self, row: usize) -> &Self::Output {
        self.row(row)
    }
}

impl<T> IndexMut<usize> for RaggedTable<T> {
    #[inline]
    fn index_mut(&mut self, row: usize) -> &mut Self::Output {
        self.row_mut(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_preserves_empty_rows_and_coordinates() {
        let table = RaggedTable::from_fn([2, 0, 1], |row, column| row * 10 + column);
        let mapped = table.map(|entry| entry.to_string());
        assert_eq!(mapped.row_count(), 3);
        assert_eq!(&mapped[0], &["0", "1"]);
        assert!(mapped[1].is_empty());
        assert_eq!(&mapped[2], &["20"]);
    }

    #[test]
    fn dense_reachability_matches_hash_set() {
        use std::collections::HashSet;

        // Empty rows, cycles, repeated roots, converging edges, and unreachable
        // nodes exercise the mark-once contract used by linker GC worklists.
        let edges = RaggedTable::from_fn([3, 0, 4, 2], |row, column| match (row, column) {
            (0, 0) => vec![(2, 0), (2, 1), (2, 0)],
            (2, 0) => vec![(0, 0), (2, 2)],
            (2, 1) => vec![(2, 2)],
            (3, 1) => vec![(3, 1)],
            _ => vec![],
        });
        let mut dense = RaggedSet::new(edges.iter().map(|row| row.len()));
        let mut reference = HashSet::new();
        let roots = vec![(0, 0), (3, 1), (0, 0)];
        let mut work = roots.clone();
        let mut order = Vec::new();
        while let Some(position) = work.pop() {
            if reference.insert(position) {
                order.push(position);
                work.extend(&edges[position.0][position.1]);
            }
        }
        let mut work = roots;
        while let Some(position) = work.pop() {
            if dense.insert(position) {
                work.extend(&edges[position.0][position.1]);
            }
        }
        for (row, entries) in edges.iter().enumerate() {
            for column in 0..entries.len() {
                assert_eq!(
                    dense.contains(&(row, column)),
                    reference.contains(&(row, column))
                );
            }
        }
        assert!(!dense.contains(&(1, 0)));
        assert!(!dense.contains(&(4, 0)));
        assert_eq!(dense.iter().copied().collect::<Vec<_>>(), order);
        assert_eq!(dense.into_positions(), order);
    }

    #[test]
    fn sorted_positions_match_ordered_set_for_dense_and_sparse_membership() {
        use std::collections::BTreeSet;
        let positions = [
            (1, 0),
            (1, 1),
            (1, 2),
            (3, 0),
            (3, 1),
            (3, 2),
            (3, 3),
            (3, 4),
        ];
        for mask in 0..256 {
            // Padding the rows forces the same memberships onto the sparse
            // route, while the compact layout exercises both paths.
            for lengths in [[0, 3, 0, 5], [0, 1024, 0, 1024]] {
                let mut set = super::RaggedSet::new(lengths);
                let mut expected = BTreeSet::new();
                for (bit, &position) in positions.iter().enumerate().rev() {
                    if mask & (1 << bit) != 0 {
                        assert!(set.insert(position));
                        assert!(!set.insert(position));
                        expected.insert(position);
                    }
                }
                assert_eq!(
                    set.into_sorted_positions(),
                    expected.into_iter().collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn preserves_ragged_shape_in_one_allocation() {
        let mut table = RaggedTable::from_fn([2, 0, 3], |row, column| row * 10 + column);
        assert_eq!(table.row_count(), 3);
        assert_eq!(&table[0], &[0, 1]);
        assert!(table[1].is_empty());
        assert_eq!(&table[2], &[20, 21, 22]);
        table[2][1] = 99;
        assert_eq!(
            table.iter().collect::<Vec<_>>(),
            vec![&[0, 1][..], &[][..], &[20, 99, 22][..]]
        );
    }

    #[test]
    fn mutable_iteration_keeps_rows_disjoint() {
        let mut table = RaggedTable::filled([2, 1], false);
        for row in table.iter_mut() {
            row.fill(true);
        }
        assert_eq!(table, RaggedTable::filled([2, 1], true));
    }
}
