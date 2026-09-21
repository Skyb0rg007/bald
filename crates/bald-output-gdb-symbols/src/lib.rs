//! Group GDB pubnames by symbol without serializing all name hashing.

pub mod cu_vector;
use anyhow::{Result, bail};
use cu_vector::CuVector;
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

fn group<'a>(
    entries: impl Iterator<Item = (usize, &'a Pub<'a>)>,
    units: &FxHashMap<u64, u32>,
    types: &FxHashMap<u64, u32>,
) -> Result<Vec<Symbol<'a>>> {
    let mut symbols: Vec<Symbol<'a>> = Vec::new();
    let mut by_name = FxHashMap::default();
    for (ordinal, entry) in entries {
        let Some(&cu) = units
            .get(&entry.unit_offset)
            .or_else(|| types.get(&entry.unit_offset))
        else {
            continue;
        };
        if cu > 0x00ff_ffff {
            bail!(".gdb_index unit index exceeds its 24-bit symbol-table field");
        }
        let slot = *by_name.entry(entry.name).or_insert_with(|| {
            symbols.push((ordinal, entry.name, CuVector::default()));
            symbols.len() - 1
        });
        symbols[slot].2.push((u32::from(entry.flags) << 24) | cu);
    }
    Ok(symbols)
}

/// Preserve both first-name order and each name's original CU order, so
/// parallel grouping produces the same open-addressed table and pool bytes.
pub fn collect<'a>(
    pubs: &'a [Pub<'a>],
    units: &FxHashMap<u64, u32>,
    types: &FxHashMap<u64, u32>,
) -> Result<Vec<(&'a [u8], CuVector)>> {
    const SHARDS: usize = 64;
    const CHUNK: usize = 4096;
    let mut symbols = if pubs.len() < 8192 {
        group(pubs.iter().enumerate(), units, types)?
    } else {
        let batches: Vec<_> = pubs
            .par_chunks(CHUNK)
            .enumerate()
            .map(|(chunk, entries)| {
                let mut buckets: [Vec<(usize, &Pub<'_>)>; SHARDS] =
                    std::array::from_fn(|_| Vec::new());
                for (offset, entry) in entries.iter().enumerate() {
                    let mut hash = FxHasher::default();
                    hash.write(entry.name);
                    buckets[hash.finish() as usize % SHARDS].push((chunk * CHUNK + offset, entry));
                }
                buckets
            })
            .collect();
        let mut shards: [Vec<(usize, &Pub<'_>)>; SHARDS] = std::array::from_fn(|_| Vec::new());
        for batch in batches {
            for (shard, entries) in shards.iter_mut().zip(batch) {
                shard.extend(entries);
            }
        }
        let grouped: Vec<Vec<Symbol<'a>>> = shards
            .into_par_iter()
            .map(|entries| group(entries.into_iter(), units, types))
            .collect::<Result<_>>()?;
        grouped.into_iter().flatten().collect()
    };
    symbols.par_sort_unstable_by_key(|entry| entry.0);
    Ok(symbols
        .into_iter()
        .map(|(_, name, values)| (name, values))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_grouping_preserves_names_units_flags_and_stale_entries() {
        let names: Vec<Vec<u8>> = (0..257u32).map(|i| i.to_le_bytes().to_vec()).collect();
        let pubs: Vec<_> = (0..20000)
            .map(|i| Pub {
                name: &names[(i * 53) % names.len()],
                unit_offset: (i % 101) as u64,
                flags: (i % 4) as u8,
            })
            .collect();
        let units = (0..60).map(|i| (i, i as u32)).collect();
        let types = (50..90).map(|i| (i, i as u32 + 200)).collect();
        let expected: Vec<_> = group(pubs.iter().enumerate(), &units, &types)
            .unwrap()
            .into_iter()
            .map(|(_, name, values)| (name, values))
            .collect();
        for threads in [1, 4] {
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            assert_eq!(
                pool.install(|| collect(&pubs, &units, &types)).unwrap(),
                expected
            );
        }
    }
}
