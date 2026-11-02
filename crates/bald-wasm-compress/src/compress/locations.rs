//! Store the common unchanged code layout in one word per input function.
use super::Location;

use bald_ragged_table::RaggedTable;
use bald_wasm_binary::Ref;

pub enum Locations {
    Simple(RaggedTable<u32>),
    Adjusted(RaggedTable<Option<Location>>),
}
pub struct View<'a> {
    pub start: u32,
    removed: &'a [(usize, i64)],
}
impl View<'_> {
    /// Relocation values wrap below zero; byte coordinates remain checked.
    pub fn relocation_address(&self, addend: i64) -> anyhow::Result<u64> {
        if addend < 0 { Ok(u64::from(self.start).wrapping_add_signed(addend)) } else { self.address(addend) }
    }
    pub fn address(&self, addend: i64) -> anyhow::Result<u64> {
        super::address(self.start, self.removed, addend)
    }
}
impl Locations {
    pub fn shift(&mut self, delta: u32) -> anyhow::Result<()> {
        if delta == 0 {
            return Ok(());
        }
        match self {
            Self::Simple(starts) => {
                for row in starts.iter_mut() {
                    for start in row.iter_mut().filter(|start| **start != 0) {
                        *start = start.checked_add(delta).ok_or_else(|| anyhow::anyhow!("code section overflow"))?;
                    }
                }
            }
            Self::Adjusted(entries) => {
                for row in entries.iter_mut() {
                    for entry in row.iter_mut().flatten() {
                        entry.start =
                            entry.start.checked_add(delta).ok_or_else(|| anyhow::anyhow!("code section overflow"))?;
                    }
                }
            }
        }
        Ok(())
    }
    pub fn new(lengths: impl IntoIterator<Item = usize>) -> Self {
        Self::Simple(RaggedTable::filled(lengths, 0))
    }
    /// Lend the dense starts for an object known not to rewrite segment IDs.
    /// A prior adjusted body keeps the general representation authoritative.
    pub fn unchanged_row(&mut self, object: usize) -> Option<&mut [u32]> {
        match self {
            Self::Simple(starts) => starts.get_mut(object),
            Self::Adjusted(_) => None,
        }
    }
    pub fn insert(&mut self, r: Ref, location: Location) {
        // Native function starts follow both a count and a body-size prefix,
        // so zero is normally free. Retain the complete domain, including
        // zero, and all compression/index-growth adjustments by promoting.
        if (location.start == 0 || !location.removed.is_empty())
            && let Self::Simple(starts) = self
        {
            let starts = std::mem::replace(starts, RaggedTable::filled([], 0));
            *self =
                Self::Adjusted(starts.map(|start| (start != 0).then(|| Location { start, removed: Box::default() })));
        }
        match self {
            Self::Simple(starts) => starts[r.0][r.1] = location.start,
            Self::Adjusted(entries) => entries[r.0][r.1] = Some(location),
        }
    }
    #[inline]
    pub fn get(&self, r: Ref) -> Option<View<'_>> {
        match self {
            Self::Simple(starts) => {
                let start = *starts.get(r.0)?.get(r.1)?;
                (start != 0).then_some(View { start, removed: &[] })
            }
            Self::Adjusted(entries) => {
                let location = entries.get(r.0)?.get(r.1)?.as_ref()?;
                Some(View { start: location.start, removed: &location.removed })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    #[test]
    fn unchanged_rows_preserve_holes_and_promote_with_adjustments() {
        let mut locations = Locations::new([0, 3, 1]);
        assert!(locations.unchanged_row(0).unwrap().is_empty());
        locations.unchanged_row(1).unwrap()[2] = 19;
        assert!(locations.get((1, 0)).is_none());
        assert_eq!(locations.get((1, 2)).unwrap().start, 19);
        locations.insert((2, 0), Location { start: 23, removed: vec![(3, -1)].into() });
        assert!(locations.unchanged_row(1).is_none());
        assert_eq!(locations.get((1, 2)).unwrap().address(4).unwrap(), 23);
        assert_eq!(locations.get((2, 0)).unwrap().address(4).unwrap(), 28);
    }

    #[test]
    fn compact_locations_keep_holes_full_starts_and_adjusted_replacements() {
        for zero_first in [false, true] {
            let mut actual = Locations::new([0, 7, 1]);
            let mut expected = BTreeMap::new();
            let inputs = [
                ((1, 3), if zero_first { 0 } else { 11 }, vec![]),
                ((2, 0), u32::MAX, vec![]),
                ((1, 1), 37, vec![]),
                ((1, 6), 89, vec![(5, -2), (10, 1)]),
                ((1, 3), 0, vec![]),
                ((1, 1), u32::MAX, vec![(3, 2), (12, 4)]),
                ((1, 6), 1, vec![]),
            ];
            for (key, start, removed) in inputs {
                actual.insert(key, Location { start, removed: removed.clone().into_boxed_slice() });
                expected.insert(key, (start, removed));
                for row in 0..4 {
                    for column in 0..9 {
                        let key = (row, column);
                        let actual = actual.get(key);
                        let expected = expected.get(&key);
                        assert_eq!(actual.is_some(), expected.is_some());
                        if let (Some(actual), Some((start, removed))) = (actual, expected) {
                            assert_eq!(actual.start, *start);
                            assert_eq!(actual.removed, removed);
                            let old = Location { start: *start, removed: removed.clone().into_boxed_slice() };
                            for addend in [i64::MIN, -1, 0, 2, 3, 4, 5, 9, 10, 12, i64::MAX] {
                                assert_eq!(
                                    actual.address(addend).map_err(|e| e.to_string()),
                                    old.address(addend).map_err(|e| e.to_string())
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
