//! Group GDB pubnames by symbol without serializing all name hashing.

pub mod cu_vector;
pub mod table;
use anyhow::{Result, bail};
use cu_vector::CuVector;
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;

/// One relocated GNU pubnames/pubtypes entry.
pub struct Pub<'a> {
    pub name: &'a [u8],
    pub flags: u8,
    pub unit_offset: u64,
}

type Symbol<'a> = (usize, &'a [u8], CuVector);

/// One occurrence with its precomputed name hash and CU-vector value.
struct Entry<'a> {
    ordinal: usize,
    hash: u64,
    name: &'a [u8],
    value: u32,
}

fn name_hash(name: &[u8]) -> u64 {
    let mut hash = FxHasher::default();
    hash.write(name);
    hash.finish()
}

/// Resolve and hash the occurrences of `units[range]`, whose first entry has
/// ordinal `base`, calling `emit` in encounter order. Stale unit references
/// are skipped, exactly as in the serialized table.
fn entries<'a>(
    units: &'a [Vec<Pub<'a>>],
    mut base: usize,
    cus: &FxHashMap<u64, u32>,
    types: &FxHashMap<u64, u32>,
    mut emit: impl FnMut(Entry<'a>),
) -> Result<()> {
    let mut cached: Option<(u64, Option<u32>)> = None;
    for unit in units {
        for (offset, entry) in unit.iter().enumerate() {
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
                continue;
            };
            if cu > 0x00ff_ffff {
                bail!(".gdb_index unit index exceeds its 24-bit symbol-table field");
            }
            emit(Entry {
                ordinal: base + offset,
                hash: name_hash(entry.name),
                name: entry.name,
                value: (u32::from(entry.flags) << 24) | cu,
            });
        }
        base += unit.len();
    }
    Ok(())
}

/// `capacity` bounds the distinct names. Reserving it up front keeps large
/// shards from repeatedly growing allocations outside Bald's magazines,
/// which extends allocator heaps under the process-wide mmap lock.
fn group<'a, 'e>(entries: impl Iterator<Item = &'e Entry<'a>>, capacity: usize) -> Vec<Symbol<'a>>
where
    'a: 'e,
{
    let mut symbols: Vec<Symbol<'a>> = Vec::with_capacity(capacity);
    let mut by_name: HashTable<(u64, usize)> = HashTable::with_capacity(capacity);
    for entry in entries {
        let slot = match by_name.entry(
            entry.hash,
            |&(_, slot)| symbols[slot].1 == entry.name,
            |&(hash, _)| hash,
        ) {
            hashbrown::hash_table::Entry::Occupied(occupied) => occupied.get().1,
            hashbrown::hash_table::Entry::Vacant(vacant) => {
                let slot = symbols.len();
                symbols.push((entry.ordinal, entry.name, CuVector::default()));
                vacant.insert((entry.hash, slot));
                slot
            }
        };
        symbols[slot].2.push(entry.value);
    }
    symbols
}

/// Group every unit's occurrences by name. Both first-name order and each
/// name's original CU order are preserved, so parallel grouping produces the
/// same open-addressed table and pool bytes as a serial walk.
pub fn collect<'a>(
    units: &'a [Vec<Pub<'a>>],
    cus: &FxHashMap<u64, u32>,
    types: &FxHashMap<u64, u32>,
) -> Result<Vec<(&'a [u8], CuVector)>> {
    const SHARDS: usize = 64;
    const CHUNK: usize = 16384;
    let total: usize = units.iter().map(Vec::len).sum();
    if total < 2 * CHUNK {
        let mut all = Vec::with_capacity(total);
        entries(units, 0, cus, types, |entry| all.push(entry))?;
        return Ok(group(all.iter(), all.len())
            .into_iter()
            .map(|(_, name, values)| (name, values))
            .collect());
    }
    // Contiguous unit runs of roughly equal occurrence counts.
    let mut batches = Vec::new();
    let (mut start, mut base, mut size) = (0, 0, 0);
    for (index, unit) in units.iter().enumerate() {
        size += unit.len();
        if size >= CHUNK || index + 1 == units.len() {
            batches.push((start..index + 1, base));
            start = index + 1;
            base += size;
            size = 0;
        }
    }
    let buckets = batches
        .into_par_iter()
        .map(|(range, base)| {
            let mut buckets: [Vec<Entry<'_>>; SHARDS] = std::array::from_fn(|_| Vec::new());
            entries(&units[range], base, cus, types, |entry| {
                // Keep partition bits separate from hashbrown's low-bit
                // bucket index and high-seven-bit control fingerprint.
                buckets[(entry.hash >> 32) as usize % SHARDS].push(entry);
            })?;
            Ok(buckets)
        })
        .collect::<Result<Vec<_>>>()?;
    // Each shard sees its entries in batch order, hence in ordinal order.
    let grouped: Vec<Vec<Symbol<'a>>> = (0..SHARDS)
        .into_par_iter()
        .map(|shard| {
            let capacity = buckets.iter().map(|batch| batch[shard].len()).sum();
            group(
                buckets.iter().flat_map(|batch| batch[shard].iter()),
                capacity,
            )
        })
        .collect();
    drop(buckets);
    let mut symbols = concat(grouped);
    symbols.par_sort_unstable_by_key(|entry| entry.0);
    Ok(symbols
        .into_par_iter()
        .map(|(_, name, values)| (name, values))
        .collect())
}

/// Move the shard vectors into one vector without a serial copy.
fn concat<T: Send>(parts: Vec<Vec<T>>) -> Vec<T> {
    let total = parts.iter().map(Vec::len).sum();
    let mut out: Vec<T> = Vec::with_capacity(total);
    let mut rest = &mut out.spare_capacity_mut()[..total];
    let mut slots = Vec::with_capacity(parts.len());
    for part in &parts {
        let (head, tail) = rest.split_at_mut(part.len());
        slots.push(head);
        rest = tail;
    }
    slots.into_par_iter().zip(parts).for_each(|(slot, part)| {
        for (slot, value) in slot.iter_mut().zip(part) {
            slot.write(value);
        }
    });
    // SAFETY: the disjoint slots cover exactly `total` elements, and each
    // slot received one value from the part of the same length.
    unsafe { out.set_len(total) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serial<'a>(
        units: &'a [Vec<Pub<'a>>],
        cus: &FxHashMap<u64, u32>,
        types: &FxHashMap<u64, u32>,
    ) -> Vec<(&'a [u8], CuVector)> {
        let mut all = Vec::new();
        entries(units, 0, cus, types, |entry| all.push(entry)).unwrap();
        group(all.iter(), all.len())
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
                ordinal,
                hash: 0,
                name: entry.name,
                value: 0x1000_0007,
            })
            .collect();
        let symbols = group(all.iter(), 0);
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
                pool.install(|| collect(&units, &cus, &types)).unwrap(),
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
        assert!(collect(&units, &cus, &FxHashMap::default()).is_err());
    }
}
