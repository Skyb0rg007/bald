//! Group GDB pubnames by symbol without serializing all name hashing.

pub mod table;
pub mod units;
use anyhow::{Result, bail};
use bald_output_gdb_cu_vector::CuVector;
use bald_parallel_write::{in_ordinal_order, prefetch_read};
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;
use units::Units;

/// One relocated GNU pubnames/pubtypes entry.
#[derive(Clone, Copy)]
pub struct Pub<'a> {
    pub name: &'a [u8],
    pub flags: u8,
    pub unit_offset: u64,
}

const SHARDS: usize = 256;

type Symbol<'a> = (usize, &'a [u8], CuVector);

/// One occurrence with its name hash, CU-vector value, and position among
/// its batch's occurrences.
#[derive(Clone, Copy)]
struct Entry<'a> {
    name: &'a [u8],
    hash: u32,
    value: u32,
    local: u32,
    /// The partition its full hash selects (set when batching).
    shard: u8,
}

/// Only the name and its first ordinal survive local grouping. Values have
/// their own contiguous buffer and the shard is implicit in its range.
#[derive(Clone, Copy)]
struct GroupedEntry<'a> {
    name: &'a [u8],
    hash: u32,
    local: u32,
}

impl<'a> From<Entry<'a>> for GroupedEntry<'a> {
    fn from(entry: Entry<'a>) -> Self {
        Self {
            name: entry.name,
            hash: entry.hash,
            local: entry.local,
        }
    }
}

/// The low half feeds shard-local tables; `shard_of` takes the top byte.
fn name_hash(name: &[u8]) -> u64 {
    let mut hash = FxHasher::default();
    hash.write(name);
    hash.finish()
}

fn table_hash(hash: u32) -> u64 {
    // hashbrown indexes by low bits and fingerprints the top seven.
    (u64::from(hash) << 32) | u64::from(hash)
}

/// Resolve and hash the occurrences of `range`, calling `emit` in encounter
/// order and returning their count. Stale unit references are skipped,
/// exactly as in the serialized table.
fn entries<'a, U: Units<'a> + ?Sized>(
    units: &U,
    range: std::ops::Range<usize>,
    cus: &FxHashMap<u64, u32>,
    types: &FxHashMap<u64, u32>,
    mut emit: impl FnMut(u64, Entry<'a>),
) -> Result<u32> {
    let mut cached: Option<(u64, Option<u32>)> = None;
    let mut local = 0u32;
    let mut failed = false;
    for unit in range {
        units.read(unit, |entry| {
            let cu = match cached {
                Some((unit_offset, cu)) if unit_offset == entry.unit_offset => cu,
                _ => {
                    let cu = cus
                        .get(&entry.unit_offset)
                        .or_else(|| types.get(&entry.unit_offset))
                        .copied();
                    cached = Some((entry.unit_offset, cu));
                    cu
                }
            };
            let Some(cu) = cu else {
                return;
            };
            failed |= cu > 0x00ff_ffff;
            let hash = name_hash(entry.name);
            emit(
                hash,
                Entry {
                    name: entry.name,
                    hash: hash as u32,
                    value: (u32::from(entry.flags) << 24) | (cu & 0x00ff_ffff),
                    local,
                    shard: 0,
                },
            );
            local += 1;
        })?;
        if failed {
            bail!(".gdb_index unit index exceeds its 24-bit symbol-table field");
        }
    }
    Ok(local)
}

/// Distinct names in first-occurrence order, each with its values.
/// `expected` estimates the distinct names; tables grow past it as needed.
struct Grouper<'a> {
    symbols: Vec<Symbol<'a>>,
    by_name: HashTable<(u32, u32)>,
}

impl<'a> Grouper<'a> {
    fn new(expected: usize) -> Self {
        Self {
            symbols: Vec::with_capacity(expected),
            by_name: HashTable::with_capacity(expected),
        }
    }

    #[inline(always)]
    fn add(&mut self, base: usize, entry: GroupedEntry<'a>, values: &[u32]) {
        let symbols = &mut self.symbols;
        let slot = match self.by_name.entry(
            table_hash(entry.hash),
            |&(hash, slot)| hash == entry.hash && symbols[slot as usize].1 == entry.name,
            |&(hash, _)| table_hash(hash),
        ) {
            hashbrown::hash_table::Entry::Occupied(occupied) => occupied.get().1 as usize,
            hashbrown::hash_table::Entry::Vacant(vacant) => {
                let slot = symbols.len();
                symbols.push((base + entry.local as usize, entry.name, CuVector::default()));
                vacant.insert((entry.hash, slot as u32));
                slot
            }
        };
        for &value in values {
            symbols[slot].2.push(value);
        }
    }
}

/// A batch's occurrences grouped by name: one entry per distinct name, at
/// its first occurrence, with that name's values in occurrence order. The
/// shard tables then compare each name once per batch, against strings
/// still in cache (Chrome's 36M occurrences are 10M per-batch names).
struct Batch<'a> {
    entries: Vec<GroupedEntry<'a>>,
    starts: Vec<u32>,
    values: Vec<u32>,
    shards: [usize; SHARDS + 1],
}

impl<'a> Batch<'a> {
    fn empty() -> Self {
        Self {
            entries: Vec::new(),
            starts: Vec::new(),
            values: Vec::new(),
            shards: [0; SHARDS + 1],
        }
    }

    fn refill(&mut self, occurrences: Vec<Entry<'a>>) {
        let mut table: HashTable<u32> = HashTable::with_capacity(occurrences.len() / 2);
        let mut entries: Vec<Entry<'a>> = Vec::with_capacity(occurrences.len() / 2);
        let mut ids: Vec<u32> = occurrences
            .iter()
            .map(|entry| {
                *table
                    .entry(
                        table_hash(entry.hash),
                        |&id| {
                            let first = &entries[id as usize];
                            first.hash == entry.hash && first.name == entry.name
                        },
                        |&id| table_hash(entries[id as usize].hash),
                    )
                    .or_insert_with(|| {
                        entries.push(*entry);
                        entries.len() as u32 - 1
                    })
                    .get()
            })
            .collect();
        // Keep each shard's entries and value runs contiguous. The merge
        // otherwise gathers one entry in every 256, reloading cache lines
        // and traversing a separate index vector for every batch.
        let mut shards = [0usize; SHARDS + 1];
        for entry in &entries {
            shards[entry.shard as usize + 1] += 1;
        }
        for i in 0..SHARDS {
            shards[i + 1] += shards[i];
        }
        let mut next = shards;
        let empty = GroupedEntry {
            name: &[],
            hash: 0,
            local: 0,
        };
        let mut ordered = std::mem::take(&mut self.entries);
        ordered.resize(entries.len(), empty);
        let mut positions = vec![0u32; entries.len()];
        for (old, entry) in entries.into_iter().enumerate() {
            let at = next[entry.shard as usize];
            next[entry.shard as usize] += 1;
            positions[old] = at as u32;
            ordered[at] = entry.into();
        }
        let entries = ordered;
        for id in &mut ids {
            *id = positions[*id as usize];
        }
        // Counting sort of the values by name, stable in occurrence order.
        let mut starts = std::mem::take(&mut self.starts);
        starts.clear();
        starts.resize(entries.len() + 1, 0);
        for &id in &ids {
            starts[id as usize + 1] += 1;
        }
        for i in 0..entries.len() {
            starts[i + 1] += starts[i];
        }
        let mut values = std::mem::take(&mut self.values);
        place_values(&ids, &occurrences, &mut starts, &mut values);
        self.entries = entries;
        self.starts = starts;
        self.values = values;
        self.shards = shards;
    }

    fn trim(&mut self, limit: usize) {
        if self.entries.capacity() > limit
            || self.values.capacity() > limit
            || self.starts.capacity() > limit + 1
        {
            *self = Self::empty();
        }
    }

    fn values(&self, index: usize) -> &[u32] {
        &self.values[self.starts[index] as usize..self.starts[index + 1] as usize]
    }
}

// Keep cursor storage choices out of the hash/grouping loop's code generation.
#[inline(never)]
fn place_values(ids: &[u32], occurrences: &[Entry<'_>], starts: &mut [u32], values: &mut Vec<u32>) {
    let mut next = (starts.len() <= 65536).then(|| starts.to_vec());
    values.resize(ids.len(), 0);
    let reused = next.is_none();
    let cursors = next.as_deref_mut().unwrap_or(&mut *starts);
    for (&id, entry) in ids.iter().zip(occurrences) {
        let at = cursors[id as usize] as usize;
        cursors[id as usize] += 1;
        values[at] = entry.value;
    }
    if reused {
        starts.copy_within(..starts.len() - 1, 1);
        starts[0] = 0;
    }
}

/// Group every unit's occurrences by name. Both first-name order and each
/// name's original CU order are preserved, so parallel grouping produces the
/// same open-addressed table and pool bytes as a serial walk.
pub fn collect<'a, U: Units<'a> + ?Sized>(
    units: &U,
    cus: &FxHashMap<u64, u32>,
    types: &FxHashMap<u64, u32>,
) -> Result<Vec<(&'a [u8], CuVector)>> {
    const MIN_CHUNK: usize = 16384;
    const MAX_CHUNK: usize = 65536;
    // Distinct names are a fraction of each batch's names (Chrome debug:
    // 2.2M of 10M).
    const EXPECTED_SHARE: usize = 4;
    let count = units.count();
    let weight: usize = (0..count).map(|unit| units.weight(unit)).sum();
    if weight < 32768 {
        let mut grouper = Grouper::new(weight);
        entries(units, 0..count, cus, types, |_, entry| {
            grouper.add(0, entry.into(), &[entry.value]);
        })?;
        return Ok(grouper
            .symbols
            .into_iter()
            .map(|(_, n, v)| (n, v))
            .collect());
    }
    let wave = rayon::current_num_threads().saturating_mul(8).max(8);
    // Larger local tables collapse more duplicates on large links, but must
    // leave enough batches for the workers on smaller inputs.
    let chunk = (weight / wave).clamp(MIN_CHUNK, MAX_CHUNK);
    // Contiguous unit runs of roughly equal occurrence counts.
    let mut batches = Vec::new();
    let (mut start, mut size) = (0, 0);
    for unit in 0..count {
        size += units.weight(unit);
        if size >= chunk || unit + 1 == count {
            batches.push((start..unit + 1, size));
            start = unit + 1;
            size = 0;
        }
    }
    // Keep only a few batches per worker alive. Materializing every batch
    // retained hundreds of MiB and evicted the names before the shard pass.
    // Waves preserve batch order and the global first-occurrence ordinals.
    let mut groupers: Vec<_> = (0..SHARDS)
        .map(|_| Grouper::new(weight / SHARDS / (EXPECTED_SHARE * 4)))
        .collect();
    // Retain the payload buffers across waves. Dropping and reallocating
    // them stranded medium buffers in worker-local allocator lists and
    // repeatedly zeroed pages that the next batch immediately overwrote.
    let mut buckets: Vec<_> = (0..wave).map(|_| (Batch::empty(), 0usize)).collect();
    let mut total = 0usize;
    for ranges in batches.chunks(wave) {
        let active = &mut buckets[..ranges.len()];
        active.par_iter_mut().zip(ranges.par_iter()).try_for_each(
            |((batch, seen), (range, weight))| -> Result<()> {
                // Sized from the weight estimate: growing these tables copied
                // them repeatedly (1% of a libmergedlo debug link).
                let mut occurrences = Vec::with_capacity(*weight + *weight / 4);
                let count = entries(units, range.clone(), cus, types, |hash, mut entry| {
                    // Keep partition bits apart from the table's hash bits.
                    entry.shard = ((hash >> 56) as usize % SHARDS) as u8;
                    occurrences.push(entry);
                })?;
                batch.refill(occurrences);
                *seen = count as usize;
                Ok(())
            },
        )?;
        let mut bases = Vec::with_capacity(active.len());
        for (_, count) in active.iter() {
            bases.push(total);
            total += count;
        }
        groupers
            .par_iter_mut()
            .enumerate()
            .for_each(|(shard, grouper)| {
                for ((batch, _), &base) in active.iter().zip(&bases) {
                    let end = batch.shards[shard + 1];
                    for index in batch.shards[shard]..end {
                        if index + 8 < end {
                            prefetch_read(batch.entries[index + 8].name);
                        }
                        grouper.add(base, batch.entries[index], batch.values(index));
                    }
                }
            });
        // An oversized DWARF unit must not enlarge a slot's retained
        // buffers for every later wave. Normal batches fit this bound even
        // when short names make the byte-based occurrence estimate low.
        active
            .par_iter_mut()
            .for_each(|(batch, _)| batch.trim(8 * chunk));
    }
    buckets.into_par_iter().for_each(drop);
    let grouped = groupers
        .into_iter()
        .map(|grouper| grouper.symbols)
        .collect();
    // Both first-name order and each name's CU order survive the shards.
    // SAFETY: each name's ordinal is its first occurrence's index below
    // `total`, and a name is grouped in exactly one shard.
    Ok(unsafe {
        in_ordinal_order(
            grouped,
            total,
            |symbol| symbol.0,
            |(_, name, values)| (name, values),
        )
    })
}

#[cfg(test)]
mod tests;
