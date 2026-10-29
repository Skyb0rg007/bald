//! Dense optional values keyed by stable input object/item coordinates.

use bald_ragged_table::RaggedTable;
use bald_ragged_table::dense::DenseRange;
use bald_wasm_binary::Ref;
use std::cell::Cell;
use std::ops::Index;

pub struct SymbolValues {
    entries: RaggedTable<u64>,
    // Most values fit below MAX. Allocate presence flags only when MAX is
    // itself a value, preserving all 64 bits without tagging every ordinary
    // slot with another full word.
    maximum: Option<Box<RaggedTable<bool>>>,
}
impl SymbolValues {
    /// Reserve through the last reachable item in each row. Empty and retired
    /// objects retain their coordinates without allocating value slots.
    pub fn for_sorted_keys(rows: usize, mut keys: &[Ref]) -> Self {
        debug_assert!(keys.is_sorted());
        debug_assert!(keys.last().is_none_or(|r| r.0 < rows));
        let lengths = (0..rows).map(|row| {
            let end = keys.partition_point(|r| r.0 == row);
            let length = if end == 0 { 0 } else { keys[end - 1].1 + 1 };
            keys = &keys[end..];
            length
        });
        Self {
            entries: RaggedTable::filled(lengths, u64::MAX),
            maximum: None,
        }
    }
    #[inline]
    pub fn insert(&mut self, (object, item): Ref, value: u64) -> Option<u64> {
        let old = std::mem::replace(&mut self.entries[object][item], value);
        let present = old != u64::MAX
            || self
                .maximum
                .as_mut()
                .is_some_and(|marks| std::mem::replace(&mut marks[object][item], false));
        if value == u64::MAX {
            let marks = self.maximum.get_or_insert_with(|| {
                Box::new(RaggedTable::filled(
                    self.entries.iter().map(|row| row.len()),
                    false,
                ))
            });
            marks[object][item] = true;
        }
        present.then_some(old)
    }
    #[inline]
    pub fn get(&self, &(object, item): &Ref) -> Option<&u64> {
        let value = self.entries.get(object)?.get(item)?;
        (*value != u64::MAX
            || self
                .maximum
                .as_ref()
                .is_some_and(|marks| marks[object][item]))
        .then_some(value)
    }
}
impl Index<&Ref> for SymbolValues {
    type Output = u64;
    #[inline]
    fn index(&self, key: &Ref) -> &u64 {
        self.get(key).expect("missing indexed value")
    }
}

/// Function indices are often dense. Bound direct slots by actual membership;
/// sparse or very wide indices keep the hash table's bounded allocation.
pub enum TableIndices<'a> {
    Dense(DenseRange<u64>),
    Sparse(hashbrown::HashMap<u64, u64>),
    Symbols(Box<Self>, hashbrown::HashMap<&'a str, u64>),
}
impl<'a> TableIndices<'a> {
    pub fn new(functions: &[u64], table_base: u64) -> Self {
        let first = functions.iter().copied().min().unwrap_or(0);
        let last = functions.iter().copied().max().unwrap_or(0);
        if let Some(mut entries) =
            DenseRange::with_bounds(first, last, functions.len().saturating_mul(2))
        {
            for (index, &function) in functions.iter().enumerate() {
                entries.insert(function, table_base + index as u64);
            }
            Self::Dense(entries)
        } else {
            Self::Sparse(
                functions
                    .iter()
                    .enumerate()
                    .map(|(index, &function)| (function, table_base + index as u64))
                    .collect(),
            )
        }
    }
    /// Distinct undefined symbols may share one import, but not a table slot.
    pub fn with_symbols(self, symbols: hashbrown::HashMap<&'a str, u64>) -> Self {
        if symbols.is_empty() {
            self
        } else {
            Self::Symbols(Box::new(self), symbols)
        }
    }
    pub fn for_symbol(&self, symbol: Option<&str>, function: u64) -> Option<&u64> {
        if let Self::Symbols(functions, symbols) = self {
            symbol
                .and_then(|r| symbols.get(r))
                .or_else(|| functions.get(function))
        } else {
            self.get(function)
        }
    }
    pub fn get(&self, function: u64) -> Option<&u64> {
        match self {
            Self::Dense(entries) => entries.get(function),
            Self::Sparse(entries) => entries.get(&function),
            Self::Symbols(functions, _) => functions.get(function),
        }
    }
}
impl Index<&u64> for TableIndices<'_> {
    type Output = u64;
    fn index(&self, function: &u64) -> &u64 {
        self.get(*function).expect("missing function table index")
    }
}

pub struct IndexedValues<T> {
    entries: RaggedTable<Option<T>>,
}
impl<T> IndexedValues<T> {
    pub fn new(lengths: impl IntoIterator<Item = usize>) -> Self {
        Self {
            entries: RaggedTable::from_fn(lengths, |_, _| None),
        }
    }
    pub fn from_entries(
        lengths: impl IntoIterator<Item = usize>,
        entries: impl IntoIterator<Item = (Ref, T)>,
    ) -> Self {
        let mut result = Self::new(lengths);
        for (key, value) in entries {
            result.insert(key, value);
        }
        result
    }
    #[inline]
    pub fn insert(&mut self, (object, item): Ref, value: T) -> Option<T> {
        self.entries[object][item].replace(value)
    }
    #[inline]
    pub fn get(&self, &(object, item): &Ref) -> Option<&T> {
        self.entries.get(object)?.get(item)?.as_ref()
    }
    #[inline]
    pub fn contains_key(&self, key: &Ref) -> bool {
        self.get(key).is_some()
    }
}
impl<T> Index<&Ref> for IndexedValues<T> {
    type Output = T;
    #[inline]
    fn index(&self, item: &Ref) -> &T {
        self.get(item).expect("missing indexed value")
    }
}

/// Per-link memoization after symbol selection has stopped changing. Narrow
/// coordinates are selected from the complete, immutable input shape.
pub enum ResolutionCache {
    Narrow(RaggedTable<Cell<u64>>),
    Wide(RaggedTable<Cell<Ref>>),
}
trait ResolutionValue: Copy + Send {
    const EMPTY: Self;
    fn encode(value: Ref) -> Self;
    fn decode(self) -> Option<Ref>;
}
impl ResolutionValue for u64 {
    const EMPTY: Self = u64::MAX;
    #[inline]
    fn encode((object, symbol): Ref) -> Self {
        // The cache is used only for references into the shape checked by new.
        debug_assert!(object < u32::MAX as usize && symbol < u32::MAX as usize);
        ((object as u64) << 32) | symbol as u64
    }
    #[inline]
    fn decode(self) -> Option<Ref> {
        (self != Self::EMPTY).then_some(((self >> 32) as usize, (self as u32) as usize))
    }
}
impl ResolutionValue for Ref {
    const EMPTY: Self = (usize::MAX, usize::MAX);
    #[inline]
    fn encode(value: Ref) -> Self {
        value
    }
    #[inline]
    fn decode(self) -> Option<Ref> {
        (self.0 != usize::MAX).then_some(self)
    }
}
fn compact_resolution_shape(rows: usize, longest: usize) -> bool {
    rows <= u32::MAX as usize && longest <= u32::MAX as usize
}
fn prefill_resolution<T: ResolutionValue>(
    entries: &mut RaggedTable<Cell<T>>,
    pool: &rayon::ThreadPool,
    compute: impl Fn(Ref) -> Ref + Sync,
) -> Vec<Ref> {
    use rayon::prelude::*;
    const SYMBOLS_PER_JOB: usize = 8192;
    let jobs: Vec<_> = entries
        .iter_mut()
        .enumerate()
        .flat_map(|(object, row)| {
            row.chunks_mut(SYMBOLS_PER_JOB)
                .enumerate()
                .map(move |(chunk, entries)| (object, chunk * SYMBOLS_PER_JOB, entries))
        })
        .collect();
    let aliases: Vec<Vec<Ref>> = pool.install(|| {
        jobs.into_par_iter()
            .map(|(object, start, entries)| {
                let mut aliases = Vec::new();
                for (offset, entry) in entries.iter_mut().enumerate() {
                    let r = (object, start + offset);
                    if resolve_entry(entry, || compute(r)) != r {
                        aliases.push(r);
                    }
                }
                aliases
            })
            .collect()
    });
    // Indexed collection retains object/symbol order for later diagnostics.
    aliases.into_iter().flatten().collect()
}

#[inline]
fn resolve_entry<T: ResolutionValue>(entry: &Cell<T>, compute: impl FnOnce() -> Ref) -> Ref {
    if let Some(value) = entry.get().decode() {
        return value;
    }
    let value = compute();
    entry.set(T::encode(value));
    value
}
impl ResolutionCache {
    /// Resolve independent symbol ranges once before the serial graph walk.
    /// Mutable ranges are disjoint; readers retain the same memoized policy.
    pub fn prefill(
        &mut self,
        pool: &rayon::ThreadPool,
        compute: impl Fn(Ref) -> Ref + Sync,
    ) -> Vec<Ref> {
        match self {
            Self::Narrow(entries) => prefill_resolution(entries, pool, compute),
            Self::Wide(entries) => prefill_resolution(entries, pool, compute),
        }
    }
    pub fn set(&self, r: Ref, value: Ref) {
        match self {
            Self::Narrow(entries) => entries[r.0][r.1].set(u64::encode(value)),
            Self::Wide(entries) => entries[r.0][r.1].set(value),
        }
    }
    /// Freeze and thaw reuse the same entry allocation within each representation.
    pub fn freeze(self) -> FrozenResolution {
        match self {
            Self::Narrow(entries) => FrozenResolution::Narrow(entries.map(Cell::into_inner)),
            Self::Wide(entries) => FrozenResolution::Wide(entries.map(Cell::into_inner)),
        }
    }
    pub fn new(lengths: impl IntoIterator<Item = usize>) -> Self {
        let lengths: Vec<_> = lengths.into_iter().collect();
        if compact_resolution_shape(lengths.len(), lengths.iter().copied().max().unwrap_or(0)) {
            Self::Narrow(RaggedTable::from_fn(lengths, |_, _| Cell::new(u64::EMPTY)))
        } else {
            Self::Wide(RaggedTable::from_fn(lengths, |_, _| Cell::new(Ref::EMPTY)))
        }
    }
    #[inline]
    pub fn resolve(&self, r: Ref, compute: impl FnOnce() -> Ref) -> Ref {
        match self {
            Self::Narrow(entries) => resolve_entry(&entries[r.0][r.1], compute),
            Self::Wide(entries) => resolve_entry(&entries[r.0][r.1], compute),
        }
    }
}
pub enum FrozenResolution {
    Narrow(RaggedTable<u64>),
    Wide(RaggedTable<Ref>),
}
impl FrozenResolution {
    pub fn thaw(self) -> ResolutionCache {
        match self {
            Self::Narrow(entries) => ResolutionCache::Narrow(entries.map(Cell::new)),
            Self::Wide(entries) => ResolutionCache::Wide(entries.map(Cell::new)),
        }
    }
    #[inline]
    pub fn resolve(&self, r: Ref, compute: impl FnOnce() -> Ref) -> Ref {
        let value = match self {
            Self::Narrow(entries) => entries[r.0][r.1].decode(),
            Self::Wide(entries) => entries[r.0][r.1].decode(),
        };
        value.unwrap_or_else(compute)
    }
}

#[cfg(test)]
mod tests {
    use super::SymbolValues;

    #[test]
    fn compact_symbol_values_match_map_through_maximum_replacement() {
        let mut actual = SymbolValues::for_sorted_keys(3, &[(0, 3), (2, 2)]);
        let mut expected = std::collections::HashMap::new();
        for i in 0..256 {
            let key = if i % 3 == 0 { (2, i % 3) } else { (0, i % 4) };
            let value = [0, u64::MAX, 42, u64::MAX - 1][i / 4 % 4];
            assert_eq!(actual.insert(key, value), expected.insert(key, value));
            for key in [
                (0, 0),
                (0, 1),
                (0, 2),
                (0, 3),
                (1, 0),
                (2, 0),
                (2, 1),
                (2, 2),
                (3, 0),
            ] {
                assert_eq!(actual.get(&key), expected.get(&key));
                assert_eq!(actual.get(&key).is_some(), expected.contains_key(&key));
            }
        }
    }

    #[test]
    fn function_table_indices_preserve_holes_and_wide_bases() {
        for functions in [
            vec![],
            vec![0],
            vec![0, 1, 3, 4],
            vec![4, 8],
            vec![0, u64::MAX],
            vec![u64::MAX - 1, u64::MAX],
            // Slots follow first references, not function order.
            vec![1, 5, 0, 3],
            vec![u64::MAX, 0],
        ] {
            for base in [0, 1, u64::MAX - functions.len() as u64] {
                let indices = super::TableIndices::new(&functions, base);
                for (index, &function) in functions.iter().enumerate() {
                    assert_eq!(indices.get(function), Some(&(base + index as u64)));
                }
                for missing in [0, 2, 5, 9, u64::MAX] {
                    if !functions.contains(&missing) {
                        assert_eq!(indices.get(missing), None);
                    }
                }
            }
        }
    }

    #[test]
    fn packed_resolution_matches_wide_storage_and_shape_bounds() {
        use super::{ResolutionCache, ResolutionValue, compact_resolution_shape};
        use bald_ragged_table::RaggedTable;
        use std::cell::Cell;
        let max = u32::MAX as usize;
        assert!(compact_resolution_shape(max, max));
        if let Some(wide) = max.checked_add(1) {
            assert!(!compact_resolution_shape(wide, 0));
            assert!(!compact_resolution_shape(0, wide));
        }
        for r in [(0, 0), (0, max - 1), (max - 1, 0), (max - 1, max - 1)] {
            assert_eq!(u64::encode(r).decode(), Some(r));
        }
        assert_eq!(u64::EMPTY.decode(), None);
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            for wide in [false, true] {
                let lengths = [0, 9001, 3, 0, 17];
                let mut cache = if wide {
                    ResolutionCache::Wide(RaggedTable::from_fn(lengths, |_, _| {
                        Cell::new(super::Ref::EMPTY)
                    }))
                } else {
                    ResolutionCache::new(lengths)
                };
                cache.set((2, 1), (1, 9000));
                assert_eq!(cache.resolve((1, 8192), || (4, 16)), (4, 16));
                let frozen = cache.freeze();
                assert_eq!(frozen.resolve((1, 8192), || panic!("cached")), (4, 16));
                assert_eq!(frozen.resolve((1, 0), || (1, 1)), (1, 1));
                cache = frozen.thaw();
                // Frozen misses do not modify shared memoization.
                assert_eq!(cache.resolve((1, 0), || (1, 2)), (1, 2));
                cache.prefill(&pool, |r| {
                    assert!(![(1, 0), (1, 8192), (2, 1)].contains(&r));
                    r
                });
                cache.set((2, 1), (2, 1));
                let frozen = cache.freeze();
                for (row, len) in lengths.into_iter().enumerate() {
                    for column in 0..len {
                        let r = (row, column);
                        let expected = match r {
                            (1, 0) => (1, 2),
                            (1, 8192) => (4, 16),
                            _ => r,
                        };
                        assert_eq!(frozen.resolve(r, || panic!("missing")), expected);
                    }
                }
            }
        }
        // Exercise wide values without requiring a huge input allocation.
        let cache = ResolutionCache::Wide(RaggedTable::from_fn([1], |_, _| {
            Cell::new(super::Ref::EMPTY)
        }));
        let wide = (usize::MAX - 1, usize::MAX);
        cache.set((0, 0), wide);
        assert_eq!(cache.freeze().resolve((0, 0), || panic!("cached")), wide);
    }

    #[test]
    fn frozen_resolution_keeps_cached_and_unvisited_entries() {
        let cache = super::ResolutionCache::new([2, 0, 1]);
        assert_eq!(cache.resolve((0, 1), || (2, 0)), (2, 0));
        let frozen = cache.freeze();
        assert_eq!(frozen.resolve((0, 1), || panic!("cached")), (2, 0));
        assert_eq!(frozen.resolve((2, 0), || (0, 1)), (0, 1));
        assert_eq!(frozen.resolve((2, 0), || (2, 0)), (2, 0));
        fn assert_sync<T: Sync>(_: &T) {}
        assert_sync(&frozen);
    }

    #[test]
    fn parallel_resolution_ranges_and_local_stub_replacement() {
        let lengths = [0, 17_003, 1, 0, 9_001];
        let expected = |(object, item): super::Ref| (object, item / 2);
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let mut cache = super::ResolutionCache::new(lengths);
            cache.set((2, 0), (2, 0));
            cache.prefill(&pool, |r| {
                assert_ne!(r, (2, 0), "selected definitions need no lookup");
                expected(r)
            });
            for (object, length) in lengths.into_iter().enumerate() {
                for item in 0..length {
                    assert_eq!(
                        cache.resolve((object, item), || panic!("not filled")),
                        expected((object, item))
                    );
                }
            }
            // Signature recovery turns a declaration into its own local trap.
            cache.set((1, 16_999), (1, 16_999));
            let frozen = cache.freeze();
            assert_eq!(
                frozen.resolve((1, 16_999), || panic!("not filled")),
                (1, 16_999)
            );
            assert_eq!(
                frozen.resolve((4, 9_000), || panic!("not filled")),
                (4, 4_500)
            );
        }
    }

    #[test]
    fn reachable_rows_preserve_coordinates_and_full_values() {
        let mut values = SymbolValues::for_sorted_keys(5, &[(1, 2), (1, 2), (3, 1), (3, 7)]);
        assert_eq!(
            values.entries.iter().map(<[_]>::len).collect::<Vec<_>>(),
            [0, 3, 0, 8, 0]
        );
        assert_eq!(values.insert((3, 7), u64::MAX), None);
        assert_eq!(values.insert((1, 2), 0), None);
        assert_eq!(values.get(&(3, 7)), Some(&u64::MAX));
        assert_eq!(values.get(&(1, 2)), Some(&0));
        assert_eq!(values.get(&(2, 0)), None);
        assert_eq!(values.get(&(3, 8)), None);
        assert_eq!(values.insert((3, 7), 42), Some(u64::MAX));
    }
}

#[cfg(test)]
mod alias_prefill_tests {
    use super::*;
    #[test]
    fn parallel_aliases_match_ordered_scan_with_seeded_and_wide_entries() {
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            for wide in [false, true] {
                let lengths = [0, 17000, 9];
                let mut cache = if wide {
                    ResolutionCache::Wide(RaggedTable::from_fn(lengths, |_, _| {
                        Cell::new(Ref::EMPTY)
                    }))
                } else {
                    ResolutionCache::new(lengths)
                };
                cache.set((1, 3), (2, 4));
                let compute = |r: Ref| {
                    if r.0 == 1 && r.1.is_multiple_of(997) {
                        (2, r.1 % 9)
                    } else {
                        r
                    }
                };
                let actual = cache.prefill(&pool, |r| {
                    assert_ne!(r, (1, 3));
                    compute(r)
                });
                let expected: Vec<_> = lengths
                    .into_iter()
                    .enumerate()
                    .flat_map(|(oi, len)| (0..len).map(move |si| (oi, si)))
                    .filter(|&r| r == (1, 3) || compute(r) != r)
                    .collect();
                assert_eq!(actual, expected, "wide={wide}, threads={threads}");
                assert_eq!(cache.prefill(&pool, |_| panic!("already filled")), expected);
                for (oi, len) in lengths.into_iter().enumerate() {
                    for si in 0..len {
                        let r = (oi, si);
                        assert_eq!(
                            cache.resolve(r, || panic!("filled")),
                            if r == (1, 3) { (2, 4) } else { compute(r) }
                        );
                    }
                }
            }
        }
    }
}
