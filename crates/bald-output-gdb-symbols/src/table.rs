//! Parallel planning and serialization of the `.gdb_index` symbol table and
//! constant pool. Only open-addressed slot placement stays serial, because
//! its collision chains depend on first-occurrence insertion order.

use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_output_gdb_cu_vector::CuVector;
use bald_output_gdb_hash::symbol_hash;
use hashbrown::HashTable;
use rayon::prelude::*;
use rustc_hash::FxHasher;
use std::hash::Hasher;
use std::sync::atomic::{AtomicU32, Ordering};

const CHUNK: usize = 1 << 14;
const SHARDS: usize = 64;

/// Slot table and pool offsets for symbols in first-occurrence order.
pub struct Plan {
    /// Symbol index plus one, or zero for an empty slot.
    slots: Vec<u32>,
    /// Exclusive prefix sums of CU-vector bytes, including the total.
    vector_starts: Vec<u32>,
    /// The pool offset of each symbol's (possibly shared) CU vector.
    vector_offsets: Vec<u32>,
    /// Exclusive prefix sums of name bytes, relative to the name area.
    name_starts: Vec<u32>,
    canonical: Vec<u32>,
}

impl Plan {
    pub fn table_size(&self) -> usize {
        self.slots.len()
    }

    pub fn pool_size(&self) -> usize {
        self.vector_starts.last().copied().unwrap_or(0) as usize
            + self.name_starts.last().copied().unwrap_or(0) as usize
    }
}

/// Size the table as lld does, so both produce the same slots for the same
/// symbols, deduplicate each CU vector, and assign every pool offset.
pub fn plan(symbols: &mut [(&[u8], CuVector)]) -> Result<Plan> {
    let count = u32::try_from(symbols.len())
        .map_err(|e| int_context(e, ".gdb_index has too many symbols"))?;
    let table_size = table_size(symbols.len())?;
    let mask = u32::try_from(table_size - 1)
        .map_err(|e| int_context(e, ".gdb_index hash table exceeds u32 slots"))?;
    let hashes: Vec<u32> = symbols
        .par_iter()
        .map(|(name, _)| symbol_hash(name))
        .collect();
    // Slot placement is serial and needs only the name hashes, so the CU
    // vectors are deduplicated beside it rather than before it. Names
    // occurring in most units cluster, so short runs let idle workers take
    // the long vectors (libmergedlo debug: 9 -> 3 ms).
    let (slots, (canonical, (vector_starts, name_starts))) = rayon::join(
        || place(&hashes, table_size, mask),
        || {
            let vector_hashes: Vec<u64> = symbols
                .par_iter_mut()
                .with_max_len(64)
                .map_init(rustc_hash::FxHashSet::default, |seen, (_, vector)| {
                    vector.dedup(seen);
                    vector_hash(vector.as_slice())
                })
                .collect();
            let symbols = &*symbols;
            let canonical = canonical_vectors(symbols, &vector_hashes, count);
            let starts = rayon::join(
                || {
                    prefix_sums(symbols.len(), |i| {
                        if canonical[i] as usize == i {
                            4 * (symbols[i].1.len() as u64 + 1)
                        } else {
                            0
                        }
                    })
                },
                || prefix_sums(symbols.len(), |i| symbols[i].0.len() as u64 + 1),
            );
            (canonical, starts)
        },
    );
    let (vector_starts, name_starts) = (vector_starts?, name_starts?);
    let vector_total = u64::from(vector_starts.last().copied().unwrap_or(0));
    let name_total = u64::from(name_starts.last().copied().unwrap_or(0));
    u32::try_from(vector_total + name_total)
        .map_err(|e| int_context(e, ".gdb_index constant pool exceeds u32"))?;
    let vector_offsets = canonical
        .par_iter()
        .map(|&first| vector_starts[first as usize])
        .collect();
    Ok(Plan {
        slots,
        vector_starts,
        vector_offsets,
        name_starts,
        canonical,
    })
}

/// The slot count lld gives `count` symbols: the power of two above
/// `count * 4 / 3` (`NextPowerOf2`, strictly greater), and at least 1024.
pub fn table_size(count: usize) -> Result<usize> {
    let load = count
        .checked_mul(4)
        .context(".gdb_index symbol-table load factor overflows usize")?
        / 3;
    load.checked_add(1)
        .and_then(usize::checked_next_power_of_two)
        .map(|size| size.max(1024))
        .context(".gdb_index hash-table size overflows usize")
}

fn place(hashes: &[u32], table_size: usize, mask: u32) -> Vec<u32> {
    let mut slots = vec![0u32; table_size];
    #[cfg(target_arch = "x86_64")]
    const AHEAD: usize = 16;
    for (i, &hash) in hashes.iter().enumerate() {
        #[cfg(target_arch = "x86_64")]
        if let Some(&ahead) = hashes.get(i + AHEAD) {
            // SAFETY: the masked index is within `slots`; prefetch never
            // dereferences the pointer architecturally.
            unsafe {
                use std::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
                _mm_prefetch::<_MM_HINT_T0>(
                    slots.as_ptr().add((ahead & mask) as usize).cast::<i8>(),
                );
            }
        }
        let mut index = hash & mask;
        let step = (hash.wrapping_mul(17) & mask) | 1;
        while slots[index as usize] != 0 {
            index = index.wrapping_add(step) & mask;
        }
        slots[index as usize] = i as u32 + 1;
    }
    slots
}

fn vector_hash(values: &[u32]) -> u64 {
    let mut hash = FxHasher::default();
    for &value in values {
        hash.write_u32(value);
    }
    hash.write_usize(values.len());
    hash.finish()
}

/// For each symbol, the first symbol with an identical CU vector, given each
/// vector's `vector_hash`.
fn canonical_vectors(symbols: &[(&[u8], CuVector)], hashes: &[u64], count: u32) -> Vec<u32> {
    if rayon::current_num_threads() == 1 || symbols.len() < CHUNK {
        // A serial lookup avoids shard buckets and atomic result storage when
        // there is no parallel work to distribute (or only one small batch).
        let mut firsts: HashTable<(u64, u32)> = HashTable::with_capacity(symbols.len());
        return hashes
            .iter()
            .enumerate()
            .map(|(i, &hash)| {
                firsts
                    .entry(
                        hash,
                        |&(_, first)| symbols[first as usize].1 == symbols[i].1,
                        |&(hash, _)| hash,
                    )
                    .or_insert((hash, i as u32))
                    .get()
                    .1
            })
            .collect();
    }
    let buckets: Vec<[Vec<(u64, u32)>; SHARDS]> = hashes
        .par_chunks(CHUNK)
        .enumerate()
        .map(|(chunk, hashes)| {
            let mut buckets: [Vec<(u64, u32)>; SHARDS] = std::array::from_fn(|_| Vec::new());
            for (offset, &hash) in hashes.iter().enumerate() {
                let i = chunk * CHUNK + offset;
                buckets[(hash >> 32) as usize % SHARDS].push((hash, i as u32));
            }
            buckets
        })
        .collect();
    let canonical: Vec<AtomicU32> = (0..count).into_par_iter().map(AtomicU32::new).collect();
    (0..SHARDS).into_par_iter().for_each(|shard| {
        let capacity = buckets.iter().map(|batch| batch[shard].len()).sum();
        let mut firsts: HashTable<(u64, u32)> = HashTable::with_capacity(capacity);
        for &(hash, i) in buckets.iter().flat_map(|batch| batch[shard].iter()) {
            let values = symbols[i as usize].1.as_slice();
            let first = *firsts
                .entry(
                    hash,
                    |&(_, first)| symbols[first as usize].1.as_slice() == values,
                    |&(hash, _)| hash,
                )
                .or_insert((hash, i))
                .get();
            if first.1 != i {
                canonical[i as usize].store(first.1, Ordering::Relaxed);
            }
        }
    });
    canonical
        .into_par_iter()
        .map(AtomicU32::into_inner)
        .collect()
}

/// Exclusive prefix sums of `size(i)` for `0..len`, followed by the total.
fn prefix_sums(len: usize, size: impl Fn(usize) -> u64 + Sync) -> Result<Vec<u32>> {
    let chunk_totals: Vec<u64> = (0..len)
        .into_par_iter()
        .step_by(CHUNK)
        .map(|start| (start..(start + CHUNK).min(len)).map(&size).sum())
        .collect();
    let mut chunk_starts = Vec::with_capacity(chunk_totals.len());
    let mut total = 0u64;
    for chunk in chunk_totals {
        chunk_starts.push(total);
        total += chunk;
    }
    u32::try_from(total).map_err(|e| int_context(e, ".gdb_index constant pool exceeds u32"))?;
    let mut starts = vec![0u32; len + 1];
    starts[len] = total as u32;
    starts[..len]
        .par_chunks_mut(CHUNK)
        .zip(chunk_starts)
        .enumerate()
        .for_each(|(chunk, (out, mut at))| {
            for (offset, slot) in out.iter_mut().enumerate() {
                *slot = at as u32;
                at += size(chunk * CHUNK + offset);
            }
        });
    Ok(starts)
}

/// Serialize the slot table into `table` and the constant pool into `pool`,
/// both exactly sized by the plan, overwriting every byte.
pub fn write(plan: &Plan, symbols: &[(&[u8], CuVector)], table: &mut [u8], pool: &mut [u8]) {
    let Plan {
        slots,
        vector_starts,
        vector_offsets,
        name_starts,
        canonical,
    } = plan;
    let vector_total = *vector_starts.last().unwrap_or(&0) as usize;
    let name_offset = |i: usize| (vector_total + name_starts[i] as usize) as u32;
    table
        .par_chunks_mut(8 * CHUNK)
        .zip(slots.par_chunks(CHUNK))
        .for_each(|(out, slots)| {
            for (entry, &slot) in out.as_chunks_mut::<8>().0.iter_mut().zip(slots) {
                if let Some(i) = (slot as usize).checked_sub(1) {
                    entry[..4].copy_from_slice(&name_offset(i).to_le_bytes());
                    entry[4..].copy_from_slice(&vector_offsets[i].to_le_bytes());
                } else {
                    *entry = [0; 8];
                }
            }
        });
    let (vectors, names) = pool.split_at_mut(vector_total);
    rayon::join(
        || {
            ranges(symbols.len(), vector_starts, vectors)
                .into_par_iter()
                .for_each(|(range, mut out)| {
                    for i in range {
                        if canonical[i] as usize != i {
                            continue;
                        }
                        let values = symbols[i].1.as_slice();
                        let (entry, rest) = out.split_at_mut(4 * (values.len() + 1));
                        entry[..4].copy_from_slice(&(values.len() as u32).to_le_bytes());
                        for (field, value) in
                            entry[4..].as_chunks_mut::<4>().0.iter_mut().zip(values)
                        {
                            field.copy_from_slice(&value.to_le_bytes());
                        }
                        out = rest;
                    }
                })
        },
        || {
            ranges(symbols.len(), name_starts, names)
                .into_par_iter()
                .for_each(|(range, mut out)| {
                    for i in range {
                        let name = symbols[i].0;
                        let (entry, rest) = out.split_at_mut(name.len() + 1);
                        entry[..name.len()].copy_from_slice(name);
                        entry[name.len()] = 0;
                        out = rest;
                    }
                })
        },
    );
}

/// Split `area` into the byte ranges owned by consecutive symbol chunks.
fn ranges<'a>(
    count: usize,
    starts: &[u32],
    mut area: &'a mut [u8],
) -> Vec<(std::ops::Range<usize>, &'a mut [u8])> {
    let mut parts = Vec::new();
    for start in (0..count).step_by(CHUNK) {
        let end = (start + CHUNK).min(count);
        let len = (starts[end] - starts[start]) as usize;
        let (part, rest) = std::mem::take(&mut area).split_at_mut(len);
        parts.push((start..end, part));
        area = rest;
    }
    parts
}

#[cfg(test)]
mod pool_boundary_tests {
    use super::{CHUNK, prefix_sums};
    #[test]
    fn narrow_pool_offsets_accept_the_limit_and_refuse_its_neighbor() {
        let max = u64::from(u32::MAX);
        let offsets = prefix_sums(2, |i| [max - 1, 1][i]).unwrap();
        assert_eq!(offsets, [0, u32::MAX - 1, u32::MAX]);
        assert!(prefix_sums(2, |_| u64::from(u32::MAX)).is_err());
    }
    #[test]
    fn pool_offset_narrowing_checks_the_sum_across_parallel_chunks() {
        let sizes = |i| u64::from(i == 0 || i == CHUNK) * u64::from(u32::MAX);
        assert!(prefix_sums(CHUNK + 1, sizes).is_err());
        let offsets = prefix_sums(CHUNK + 1, |i| match i {
            0 => u64::from(u32::MAX) - 1,
            CHUNK => 1,
            _ => 0,
        })
        .unwrap();
        assert_eq!(offsets[CHUNK], u32::MAX - 1);
        assert_eq!(offsets[CHUNK + 1], u32::MAX);
    }
}
