//! Mergeable string offsets remain in input coordinates until relocation. This
//! keeps ordinary data layout and symbol resolution independent of deduplication.
use crate::{Options, object::Object};
use anyhow::{Context, Result, ensure};
use bald_binary_read::nul_strings::NulStrings;
use bald_input_archive::display_name as member;
use bald_name_table::NameEntry;
use hashbrown::HashMap;
use hashbrown::HashTable;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;

enum PieceIndex {
    Dense(crate::values::IndexedValues<NonZeroUsize>),
    Sparse(HashMap<(usize, usize), usize>),
}
impl PieceIndex {
    fn new(groups: &Groups<'_>) -> Self {
        let count: usize = groups.values().map(Vec::len).sum();
        // Bound indexing storage even for mostly-dead objects and sparse
        // custom section numbers. Ordinary links need at most a few KiB.
        let budget = count.saturating_mul(4).max(1024);
        let rows = groups
            .values()
            .flatten()
            .map(|((oi, _), _)| oi + 1)
            .max()
            .unwrap_or(0);
        if rows > budget {
            return Self::Sparse(HashMap::new());
        }
        let mut lengths = vec![0; rows];
        for &((oi, di), _) in groups.values().flatten() {
            lengths[oi] = lengths[oi].max(di + 1);
        }
        if lengths
            .iter()
            .try_fold(rows, |sum, &length| sum.checked_add(length))
            .is_none_or(|slots| slots > budget)
        {
            return Self::Sparse(HashMap::new());
        }
        Self::Dense(crate::values::IndexedValues::new(lengths))
    }
    fn insert(&mut self, key: (usize, usize), index: usize) {
        match self {
            Self::Dense(values) => {
                values.insert(key, NonZeroUsize::new(index + 1).unwrap());
            }
            Self::Sparse(values) => {
                values.insert(key, index);
            }
        }
    }
    #[inline]
    fn get(&self, key: (usize, usize)) -> Option<usize> {
        match self {
            Self::Dense(values) => values.get(&key).map(|index| index.get() - 1),
            Self::Sparse(values) => values.get(&key).copied(),
        }
    }
}

// Borrow input bytes for deduplication; shared interning checks byte equality
// even on hash collisions and preserves the hash when growing the table.
struct Entry {
    id: usize,
    hash: u64,
}
impl NameEntry<Vec<&[u8]>> for Entry {
    type Id = usize;
    fn name<'a>(&'a self, storage: &'a Vec<&[u8]>) -> &'a [u8] {
        storage[self.id]
    }
    fn hash(&self, _: &Vec<&[u8]>) -> u64 {
        self.hash
    }
    fn id(&self) -> usize {
        self.id
    }
}

pub struct Pool {
    pub name: String,
    pub bytes: Vec<u8>,
    pub base: Option<u64>,
}
struct Pieces {
    pool: usize,
    offsets: Vec<(u64, u64)>,
    size: u64,
}
type Groups<'a> = BTreeMap<&'a str, Vec<((usize, usize), &'a [u8])>>;

pub struct Strings {
    pub pools: Vec<Pool>,
    index: PieceIndex,
    pieces: Vec<Pieces>,
}
impl Strings {
    pub fn new(opts: &Options, objects: &[Object], data: &[(usize, usize)]) -> Result<Self> {
        let mut groups = Groups::new();
        if opts.optimize == 0 {
            return Self::merge(groups);
        }
        for &(oi, di) in data {
            let d = &objects[oi].data[di];
            if objects[oi].data_strings[di]
                && d.alignment() == 0
                && !d.tls
                && d.relocs.is_empty()
                && !d.bytes.is_empty()
            {
                ensure!(
                    d.bytes.last() == Some(&0),
                    "unterminated mergeable string in {}",
                    member(&objects[oi].name)
                );
                let name = crate::segments::name(
                    objects[oi].data_names[di],
                    false,
                    opts.merge_data_segments,
                );
                groups.entry(name).or_default().push(((oi, di), d.bytes));
            }
        }
        Self::merge(groups)
    }
    pub fn custom(opts: &Options, objects: &[Object], active: &[bool]) -> Result<Self> {
        let mut groups = Groups::new();
        if opts.optimize != 0 {
            for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                for custom in &object.custom {
                    if !custom.chunk.discarded
                        && opts.keep_custom(&custom.name)
                        && matches!(
                            custom.name.as_str(),
                            ".debug_str" | ".debug_str.dwo" | ".debug_line_str"
                        )
                        && !custom.chunk.bytes.is_empty()
                    {
                        ensure!(
                            custom.chunk.relocs.is_empty(),
                            "relocation in mergeable debug strings in {}",
                            member(&object.name)
                        );
                        ensure!(
                            custom.chunk.bytes.last() == Some(&0),
                            "unterminated debug string in {}",
                            member(&object.name)
                        );
                        groups
                            .entry(custom.name.as_str())
                            .or_default()
                            .push(((oi, custom.section), custom.chunk.bytes));
                    }
                }
            }
        }
        let mut result = Self::merge(groups)?;
        for pool in &mut result.pools {
            pool.base = Some(0);
        }
        Ok(result)
    }
    fn merge(groups: Groups<'_>) -> Result<Self> {
        let mut result = Self {
            pools: vec![],
            index: PieceIndex::new(&groups),
            pieces: Vec::new(),
        };
        for (name, inputs) in groups {
            let inputs = inputs
                .into_iter()
                .map(|(key, bytes)| {
                    Ok((
                        key,
                        NulStrings::new(bytes).context("invalid mergeable string range")?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut table = HashTable::new();
            let mut unique = Vec::new();
            let mut mapped = Vec::new();
            for (key, input) in inputs {
                let mut start = 0;
                let mut pieces = Vec::new();
                for string in input.strings_with(bald_input_name::find_nul) {
                    let hash = bald_name_table::hash_bytes(string);
                    let id = bald_name_table::intern(
                        &mut table,
                        &mut unique,
                        hash,
                        string,
                        |values, bytes, id| {
                            values.push(bytes);
                            Some(Entry { id, hash })
                        },
                    )
                    .expect("string IDs fit the allocated table");
                    pieces.push((start, id));
                    start += string.len() as u64;
                }
                mapped.push((key, input.bytes().len() as u64, pieces));
            }
            // Store reverse keys together: one allocation per pool rather
            // than per distinct string. Sorting borrows slices from the arena.
            let mut reversed =
                Vec::<u8>::with_capacity(unique.iter().map(|bytes| bytes.len()).sum());
            for bytes in &unique {
                reversed.extend(bytes.iter().rev());
            }
            let mut remaining = reversed.as_slice();
            let mut order: Vec<_> = unique
                .iter()
                .enumerate()
                .map(|(id, bytes)| {
                    let (key, rest) = remaining.split_at(bytes.len());
                    remaining = rest;
                    (key, id)
                })
                .collect();
            order.sort_unstable_by(|a, b| b.0.cmp(a.0));
            let order: Vec<_> = order.into_iter().map(|(_, id)| id).collect();
            drop(reversed);
            let mut bytes = Vec::new();
            let mut offsets = vec![0; unique.len()];
            let mut previous: Option<(usize, u64)> = None;
            for id in order {
                let string = unique[id];
                let offset = if let Some((owner, base)) = previous
                    && unique[owner].ends_with(string)
                {
                    base + (unique[owner].len() - string.len()) as u64
                } else {
                    let offset = bytes.len() as u64;
                    bytes.extend_from_slice(string);
                    previous = Some((id, offset));
                    offset
                };
                offsets[id] = offset;
            }
            let pool = result.pools.len();
            for (key, size, pieces) in mapped {
                result.index.insert(key, result.pieces.len());
                result.pieces.push(Pieces {
                    pool,
                    offsets: pieces
                        .into_iter()
                        .map(|(start, id)| (start, offsets[id]))
                        .collect(),
                    size,
                });
            }
            result.pools.push(Pool {
                name: name.into(),
                bytes,
                base: None,
            });
        }
        Ok(result)
    }
    pub fn pool(&self, key: (usize, usize)) -> Option<usize> {
        self.index.get(key).map(|index| self.pieces[index].pool)
    }
    pub fn address(&self, key: (usize, usize), offset: u64) -> Option<u64> {
        let Pieces {
            pool,
            offsets: pieces,
            size,
        } = &self.pieces[self.index.get(key)?];
        if offset > *size {
            return None;
        }
        let index = pieces
            .partition_point(|(start, _)| *start <= offset)
            .checked_sub(1)?;
        let (start, target) = pieces[index];
        Some(self.pools[*pool].base? + target + (offset - start))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn sparse_coordinates_preserve_dense_string_addresses_and_holes() {
        let inputs: [&[u8]; 3] = [b"prefixsuffix\0suffix\0", b"suffix\0", b"other\0"];
        let keys = [(0, 0), (3, 4), (0, 2)];
        let make = |row_shift, column_shift| {
            let mut groups = Groups::new();
            for (i, (&key, &bytes)) in keys.iter().zip(&inputs).enumerate() {
                groups
                    .entry(if i == 2 { "b" } else { "a" })
                    .or_default()
                    .push(((key.0 + row_shift, key.1 + column_shift), bytes));
            }
            Strings::merge(groups).unwrap()
        };
        let mut dense = make(0, 0);
        assert!(matches!(dense.index, PieceIndex::Dense(_)));
        assert_eq!(dense.pool((0, 0)), Some(0));
        assert_eq!(dense.address((0, 0), 0), None); // Layout has not assigned a base.
        for (i, pool) in dense.pools.iter_mut().enumerate() {
            pool.base = Some(4096 + i as u64 * 1024);
        }
        for (rows, columns) in [(0, 0), (1_000_000, 0), (0, 1_000_000)] {
            let mut other = make(rows, columns);
            assert_eq!(
                matches!(other.index, PieceIndex::Sparse(_)),
                rows != 0 || columns != 0
            );
            for (i, pool) in other.pools.iter_mut().enumerate() {
                assert_eq!(pool.bytes, dense.pools[i].bytes);
                pool.base = dense.pools[i].base;
            }
            for (&key, input) in keys.iter().zip(inputs) {
                let shifted = (key.0 + rows, key.1 + columns);
                assert_eq!(other.pool(shifted), dense.pool(key));
                for offset in 0..=input.len() as u64 + 1 {
                    assert_eq!(other.address(shifted, offset), dense.address(key, offset));
                }
            }
            for (row, column) in [(0, 1), (1, 0), (3, 5), (4, 0)] {
                assert_eq!(other.pool((row + rows, column + columns)), None);
                assert_eq!(other.address((row + rows, column + columns), 0), None);
            }
        }
        let empty = Strings::merge(Groups::new()).unwrap();
        assert_eq!(empty.pool((0, 0)), None);
        assert_eq!(empty.address((0, 0), 0), None);
    }

    #[test]
    fn borrowed_interning_preserves_pool_bytes_and_every_input_offset() {
        for seed in 0..32usize {
            let inputs: Vec<Vec<u8>> = (0..4)
                .map(|unit| {
                    let mut bytes = Vec::new();
                    for i in 0..24 {
                        let choice = (i * 7 + unit * 3 + seed) % 9;
                        if choice != 0 {
                            if choice.is_multiple_of(2) {
                                bytes.extend_from_slice(b"prefix");
                            }
                            bytes.extend_from_slice(&[0xff, b'a' + (choice % 3) as u8]);
                            bytes.extend_from_slice(b"suffix");
                        }
                        bytes.push(0);
                    }
                    bytes
                })
                .collect();
            // Reference model: sort reversed keys directly, independently of
            // the shared interner and its encounter-order IDs.
            let unique: BTreeSet<Vec<u8>> = inputs
                .iter()
                .flat_map(|input| input.split_inclusive(|&b| b == 0))
                .map(|s| s.iter().rev().copied().collect())
                .collect();
            let mut expected: Vec<u8> = Vec::new();
            let mut offsets = HashMap::new();
            let mut previous: Option<(Vec<u8>, u64)> = None;
            for key in unique.into_iter().rev() {
                let offset = if let Some((owner, base)) = &previous
                    && owner.starts_with(&key)
                {
                    base + (owner.len() - key.len()) as u64
                } else {
                    let base = expected.len() as u64;
                    expected.extend(key.iter().rev());
                    previous = Some((key.clone(), base));
                    base
                };
                offsets.insert(key, offset);
            }
            let group = inputs
                .iter()
                .enumerate()
                .map(|(i, input)| ((0, i), input.as_slice()))
                .collect();
            let mut pool = Strings::merge(BTreeMap::from([("data", group)])).unwrap();
            assert_eq!(pool.pools[0].bytes, expected, "seed {seed}");
            pool.pools[0].base = Some(4096);
            for (i, input) in inputs.iter().enumerate() {
                let mut start = 0;
                let mut end = 0;
                for string in input.split_inclusive(|&b| b == 0) {
                    let key: Vec<_> = string.iter().rev().copied().collect();
                    let base = 4096 + offsets[&key];
                    for delta in 0..string.len() {
                        assert_eq!(
                            pool.address((0, i), start + delta as u64),
                            Some(base + delta as u64)
                        );
                    }
                    end = base + string.len() as u64;
                    start += string.len() as u64;
                }
                assert_eq!(pool.address((0, i), start), Some(end));
                assert_eq!(pool.address((0, i), start + 1), None);
            }
        }
    }
}
