//! Exact initial partition with input-ordered representative verification.
use bald_parallel_write::SharedMut;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

/// Partition by exact equivalence, retaining each class's earliest member.
/// Hashes must be stable and equal for equivalent nodes. Every proposed
/// nonrepresentative is verified; hashes never establish equality.
pub fn partition(
    n: usize,
    hash: impl Fn(usize) -> u64 + Sync,
    equal: impl Fn(usize, usize) -> bool + Sync,
) -> (Vec<u32>, usize) {
    assert!(u32::try_from(n).is_ok(), "partition node count exceeds u32");
    if n < 16_384 || rayon::current_num_threads() == 1 {
        return bald_icf_partition::partition(n, hash, equal);
    }
    const SHARDS: usize = 256;
    let batch = n.div_ceil(rayon::current_num_threads() * 4).max(1024);
    let batches: Vec<_> = (0..n)
        .into_par_iter()
        .step_by(batch)
        .map(|start| {
            let mut shards: [Vec<(u64, u32)>; SHARDS] = std::array::from_fn(|_| Vec::new());
            // Generate this batch's node IDs without a temporary index vector.
            for node in start..start + (n - start).min(batch) {
                let value = hash(node);
                shards[(value >> 56) as usize].push((value, node as u32));
            }
            shards
        })
        .collect();
    let mut classes = vec![0; n];
    let writer = SharedMut::new(&mut classes);
    let count: usize = (0..SHARDS)
        .into_par_iter()
        .map(|shard| {
            let mut firsts = FxHashMap::default();
            for batch in &batches {
                for &(value, node) in &batch[shard] {
                    let first = *firsts.entry(value).or_insert(node);
                    // SAFETY: indexed batches cover each node once, and its
                    // cached hash assigns it to exactly one shard.
                    unsafe { writer.write(node as usize, first) };
                }
            }
            firsts.len()
        })
        .sum();
    // Revisit candidates in input order, keeping the current object's
    // section, relocation and unwind metadata useful across comparisons.
    let mut failed: Vec<_> = classes
        .par_iter_mut()
        .enumerate()
        .filter_map(|(node, first)| {
            (node != *first as usize && !equal(node, *first as usize)).then_some(node)
        })
        .collect();
    if failed.is_empty() {
        return (classes, count);
    }
    // A node unequal to the first cannot equal any verified member of
    // that class. Partition only failures with the original exact method.
    failed.sort_unstable();
    let (fallback, extra) = bald_icf_partition::partition(
        failed.len(),
        |i| hash(failed[i]),
        |a, b| equal(failed[a], failed[b]),
    );
    for (i, &representative) in fallback.iter().enumerate() {
        classes[failed[i]] = failed[representative as usize] as u32;
    }
    (classes, count + extra)
}

#[cfg(test)]
mod tests;
