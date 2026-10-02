//! Group GDB pubnames by symbol without serializing all name hashing.

pub mod cu_vector;
pub mod table;
pub mod units;
use anyhow::{Result, bail};
use cu_vector::CuVector;
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;
use units::Units;

/// One relocated GNU pubnames/pubtypes entry.
#[derive(Clone, Copy)]
pub struct Pub<'a> {
    name: &'a [u8],
    flags: u8,
    unit_offset: u64,
}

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

/// `expected` estimates the distinct names; tables grow past it as needed.
fn group<'a, 'e>(
    entries: impl Iterator<Item = (usize, &'e Entry<'a>, &'e [u32])>,
    expected: usize,
) -> Vec<Symbol<'a>>
where
    'a: 'e,
{
    let mut symbols: Vec<Symbol<'a>> = Vec::with_capacity(expected);
    let mut by_name: HashTable<(u32, u32)> = HashTable::with_capacity(expected);
    for (base, entry, values) in entries {
        let slot = match by_name.entry(
            table_hash(entry.hash),
            |&(_, slot)| symbols[slot as usize].1 == entry.name,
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
    symbols
}

/// A batch's occurrences grouped by name: one entry per distinct name, at
/// its first occurrence, with that name's values in occurrence order. The
/// shard tables then compare each name once per batch, against strings
/// still in cache (Chrome's 36M occurrences are 10M per-batch names).
struct Batch<'a> {
    entries: Vec<Entry<'a>>,
    starts: Vec<u32>,
    values: Vec<u32>,
}

impl<'a> Batch<'a> {
    fn of(occurrences: Vec<Entry<'a>>) -> Self {
        let mut table: HashTable<u32> = HashTable::with_capacity(occurrences.len() / 2);
        let mut entries: Vec<Entry<'a>> = Vec::new();
        let ids: Vec<u32> = occurrences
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
        // Counting sort of the values by name, stable in occurrence order.
        let mut starts = vec![0u32; entries.len() + 1];
        for &id in &ids {
            starts[id as usize + 1] += 1;
        }
        for i in 0..entries.len() {
            starts[i + 1] += starts[i];
        }
        let mut next = starts.clone();
        let mut values = vec![0u32; ids.len()];
        for (&id, entry) in ids.iter().zip(&occurrences) {
            values[next[id as usize] as usize] = entry.value;
            next[id as usize] += 1;
        }
        Self {
            entries,
            starts,
            values,
        }
    }

    fn values(&self, index: usize) -> &[u32] {
        &self.values[self.starts[index] as usize..self.starts[index + 1] as usize]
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
    const SHARDS: usize = 256;
    const CHUNK: usize = 16384;
    // Distinct names are a fraction of each batch's names (Chrome debug:
    // 2.2M of 10M).
    const EXPECTED_SHARE: usize = 4;
    let count = units.count();
    let weight: usize = (0..count).map(|unit| units.weight(unit)).sum();
    if weight < 2 * CHUNK {
        let mut all = Vec::new();
        entries(units, 0..count, cus, types, |_, entry| all.push(entry))?;
        let values: Vec<u32> = all.iter().map(|entry| entry.value).collect();
        return Ok(group(
            all.iter()
                .zip(values.chunks(1))
                .map(|(entry, value)| (0, entry, value)),
            all.len(),
        )
        .into_iter()
        .map(|(_, name, values)| (name, values))
        .collect());
    }
    // Contiguous unit runs of roughly equal occurrence counts.
    let mut batches = Vec::new();
    let (mut start, mut size) = (0, 0);
    for unit in 0..count {
        size += units.weight(unit);
        if size >= CHUNK || unit + 1 == count {
            batches.push(start..unit + 1);
            start = unit + 1;
            size = 0;
        }
    }
    let buckets = batches
        .into_par_iter()
        .map(|range| {
            let mut occurrences = Vec::new();
            let count = entries(units, range, cus, types, |hash, mut entry| {
                // Keep partition bits apart from the table's hash bits.
                entry.shard = ((hash >> 56) as usize % SHARDS) as u8;
                occurrences.push(entry);
            })?;
            let batch = Batch::of(occurrences);
            let mut buckets: [Vec<u32>; SHARDS] = std::array::from_fn(|_| Vec::new());
            for (index, entry) in batch.entries.iter().enumerate() {
                buckets[entry.shard as usize].push(index as u32);
            }
            Ok(((batch, buckets), count as usize))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut bases = Vec::with_capacity(buckets.len());
    let mut total = 0usize;
    for (_, count) in &buckets {
        bases.push(total);
        total += count;
    }
    // Each shard sees its entries in batch order, hence in ordinal order.
    let grouped: Vec<Vec<Symbol<'a>>> = (0..SHARDS)
        .into_par_iter()
        .map(|shard| {
            let size: usize = buckets.iter().map(|batch| batch.0.1[shard].len()).sum();
            group(
                buckets
                    .iter()
                    .zip(&bases)
                    .flat_map(|(((batch, ids), _), &base)| {
                        ids[shard].iter().map(move |&index| {
                            let index = index as usize;
                            (base, &batch.entries[index], batch.values(index))
                        })
                    }),
                size / EXPECTED_SHARE,
            )
        })
        .collect();
    drop(buckets);
    Ok(in_first_occurrence_order(grouped, total))
}

/// Merge shard results into first-occurrence order without sorting: a bit
/// per occurrence marks each symbol's first ordinal, and word popcount
/// prefixes give every symbol its rank.
fn in_first_occurrence_order<'a>(
    grouped: Vec<Vec<Symbol<'a>>>,
    total: usize,
) -> Vec<(&'a [u8], CuVector)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    let words: Vec<AtomicU64> = (0..total.div_ceil(64))
        .into_par_iter()
        .map(|_| AtomicU64::new(0))
        .collect();
    grouped.par_iter().for_each(|shard| {
        for &(ordinal, _, _) in shard {
            words[ordinal / 64].fetch_or(1 << (ordinal % 64), Ordering::Relaxed);
        }
    });
    let words: Vec<u64> = words.into_par_iter().map(AtomicU64::into_inner).collect();
    const BLOCK: usize = 4096;
    let block_counts: Vec<usize> = words
        .par_chunks(BLOCK)
        .map(|block| block.iter().map(|word| word.count_ones() as usize).sum())
        .collect();
    let mut starts = Vec::with_capacity(words.len());
    let mut rank = 0usize;
    for (block, &count) in words.chunks(BLOCK).zip(&block_counts) {
        let mut at = rank;
        for word in block {
            starts.push(at);
            at += word.count_ones() as usize;
        }
        rank += count;
    }
    let count = rank;
    let mut out: Vec<(&'a [u8], CuVector)> = Vec::with_capacity(count);
    let slots = bald_parallel_write::SharedInit::new(&mut out.spare_capacity_mut()[..count]);
    grouped.into_par_iter().for_each(|shard| {
        for (ordinal, name, values) in shard {
            let below = words[ordinal / 64] & ((1u64 << (ordinal % 64)) - 1);
            let rank = starts[ordinal / 64] + below.count_ones() as usize;
            // SAFETY: ordinals are unique across shards, so every rank is a
            // distinct slot below `count`, written exactly once.
            unsafe { slots.write(rank, (name, values)) };
        }
    });
    // SAFETY: every one of the `count` marked ordinals wrote its slot.
    unsafe { out.set_len(count) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serial<'a>(
        units: &[Vec<Pub<'a>>],
        cus: &FxHashMap<u64, u32>,
        types: &FxHashMap<u64, u32>,
    ) -> Vec<(&'a [u8], CuVector)> {
        let mut all = Vec::new();
        entries(units, 0..units.len(), cus, types, |_, entry| {
            all.push(entry)
        })
        .unwrap();
        group(
            all.iter()
                .map(|entry| (0, entry, std::slice::from_ref(&entry.value))),
            all.len(),
        )
        .into_iter()
        .map(|(_, name, values)| (name, values))
        .collect()
    }

    #[test]
    fn colliding_hashes_still_compare_complete_names() {
        let pubs: Vec<_> = [b"one".as_slice(), b"two", b"one"]
            .into_iter()
            .map(|name| Pub {
                name,
                flags: 0x10,
                unit_offset: 0,
            })
            .collect();
        let all: Vec<_> = pubs
            .iter()
            .enumerate()
            .map(|(ordinal, entry)| Entry {
                local: ordinal as u32,
                hash: 0,
                name: entry.name,
                value: 0x1000_0007,
                shard: 0,
            })
            .collect();
        let symbols = group(
            all.iter()
                .map(|entry| (0, entry, std::slice::from_ref(&entry.value))),
            0,
        );
        assert_eq!(symbols.len(), 2);
        assert_eq!(symbols[0].1, b"one");
        assert_eq!(symbols[1].1, b"two");
        assert_eq!(symbols[0].2.as_slice(), &[0x1000_0007]);
    }

    #[test]
    fn parallel_grouping_preserves_names_units_flags_and_stale_entries() {
        let names: Vec<Vec<u8>> = (0..257u32).map(|i| i.to_le_bytes().to_vec()).collect();
        // Uneven units, including empty ones, spanning several batches.
        let mut units: Vec<Vec<Pub<'_>>> = Vec::new();
        let mut next = 0usize;
        for unit in 0..400usize {
            let len = (unit * 37) % 211;
            units.push(
                (next..next + len)
                    .map(|i| Pub {
                        name: &names[(i * 53) % names.len()],
                        unit_offset: (i % 101) as u64,
                        flags: (i % 4) as u8,
                    })
                    .collect(),
            );
            next += len;
        }
        assert!(next > 2 * 16384);
        let cus = (0..60).map(|i| (i, i as u32)).collect();
        let types = (50..90).map(|i| (i, i as u32 + 200)).collect();
        let expected = serial(&units, &cus, &types);
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            assert_eq!(
                pool.install(|| collect(units.as_slice(), &cus, &types))
                    .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn oversized_unit_index_is_rejected() {
        let units = vec![vec![Pub {
            name: b"x",
            flags: 0,
            unit_offset: 3,
        }]];
        let cus = [(3, 0x0100_0000)].into_iter().collect();
        assert!(collect(units.as_slice(), &cus, &FxHashMap::default()).is_err());
    }
}
