//! LLD's symbol table follows first mention in input order.
use bald_resolve_types::Resolution;

#[inline]
pub fn indices(resolution: &Resolution<'_>) -> Vec<usize> {
    if !resolution.lld_symbol_ranks.is_empty() {
        return crate::ranked_mentions(resolution);
    }
    let entries: usize = resolution.file_globals.iter().map(|ids| ids.len()).sum();
    if entries < 2_000_000 {
        return crate::first_mentions(resolution);
    }
    // Emit globals by their earliest parallel-ranked input mention.
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    let mut bases = Vec::with_capacity(resolution.file_globals.len());
    let mut at = 0u64;
    for ids in &resolution.file_globals {
        bases.push(at);
        at += ids.len() as u64;
    }
    // Positions fit 32 bits (4 bytes per global instead of 8) unless a
    // link lists four billion mentions.
    if u32::try_from(at).is_err() {
        return crate::first_mentions(resolution);
    }
    let first: Vec<AtomicU32> =
        (0..resolution.globals.len()).into_par_iter().map(|_| AtomicU32::new(u32::MAX)).collect();
    resolution.file_globals.par_iter().zip(bases.par_iter()).for_each(|(ids, &base)| {
        for (offset, id) in ids.iter().enumerate() {
            let position = (base + offset as u64) as u32;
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
                (u64::from(first[id.index()].load(Ordering::Relaxed)) == base + offset as u64).then_some(id.index())
            })
        })
        .collect();
    ordered.extend((0..first.len()).filter(|&i| first[i].load(Ordering::Relaxed) == u32::MAX));
    ordered
}
