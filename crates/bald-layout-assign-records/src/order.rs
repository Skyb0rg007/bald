//! LLD's symbol table follows first mention in input order.
use bald_resolve_types::Resolution;
use std::borrow::Cow;

#[inline]
pub fn indices(resolution: &Resolution<'_>) -> Vec<usize> {
    if !resolution.lld_symbol_ranks.is_empty() {
        let mut ordered = vec![usize::MAX; resolution.globals.len()];
        let mut tail = Vec::new();
        for (index, &rank) in resolution.lld_symbol_ranks.iter().enumerate() {
            if rank < ordered.len() {
                ordered[rank] = index;
            } else {
                tail.push(index);
            }
        }
        ordered.retain(|&index| index != usize::MAX);
        ordered.extend(tail);
        return ordered;
    }
    // First mention in input order, found in parallel: every global keeps
    // the smallest flattened position that names it, and each position that
    // won is emitted in file order.
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    let first: Vec<AtomicU64> =
        (0..resolution.globals.len()).into_par_iter().map(|_| AtomicU64::new(u64::MAX)).collect();
    let mut bases = Vec::with_capacity(resolution.file_globals.len());
    let mut at = 0u64;
    for ids in &resolution.file_globals {
        bases.push(at);
        at += ids.len() as u64;
    }
    resolution.file_globals.par_iter().zip(bases.par_iter()).for_each(|(ids, &base)| {
        for (offset, id) in ids.iter().enumerate() {
            let position = base + offset as u64;
            let slot = &first[id.index()];
            // Popular globals settle early; a plain load keeps their lines shared.
            if slot.load(Ordering::Relaxed) > position {
                slot.fetch_min(position, Ordering::Relaxed);
            }
        }
    });
    let mut ordered: Vec<usize> = resolution
        .file_globals
        .par_iter()
        .zip(bases.par_iter())
        .flat_map_iter(|(ids, &base)| {
            let first = &first;
            ids.iter().enumerate().filter_map(move |(offset, id)| {
                (first[id.index()].load(Ordering::Relaxed) == base + offset as u64).then_some(id.index())
            })
        })
        .collect();
    ordered.extend((0..first.len()).filter(|&i| first[i].load(Ordering::Relaxed) == u64::MAX));
    ordered
}

#[inline]
pub fn records<'a, T: Copy + Send + Sync>(records: &'a [Option<T>], indices: &[usize]) -> Cow<'a, [Option<T>]> {
    use rayon::prelude::*;
    if indices.is_empty() {
        Cow::Borrowed(records)
    } else {
        Cow::Owned(indices.par_iter().with_min_len(4096).map(|&i| records[i]).collect())
    }
}
