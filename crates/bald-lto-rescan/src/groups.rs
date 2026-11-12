//! Group rescans can claim an earlier IR provider for a shared-defined weak hook.
use bald_input_name::NameHashKeys;
use bald_input_types::{LazySym, RawInput};
use bald_resolve_extract_demand::{DemandScan, first_read_libraries};
use bald_resolve_extract_types::Selection;
use rustc_hash::FxHashMap;
use std::sync::atomic::Ordering;

/// Making claimed members eager during a replay must not rewrite the original
/// read order. Newly loaded members join only after the original scan.
pub fn preserve_read_order(previous: &mut Selection, next: &mut Selection) {
    if let Some(ranks) = &mut previous.load_order {
        let mut rank = ranks.iter().copied().max().unwrap_or_default();
        for &member in next.order.iter().filter(|&&member| !previous.live[member]) {
            rank += 1;
            ranks[member] = rank;
        }
    }
    next.load_order = previous.load_order.take();
}

/// Reuse the DSO name catalog but restore sparse backward member arrivals
/// before querying original IR demand again after input compaction.
pub fn restore_reads(
    keys: &NameHashKeys,
    raw: &[RawInput<'_>],
    libraries: &[usize],
    live: &[bool],
    loads: &[(usize, usize)],
    scan: &mut Option<DemandScan>,
) {
    if loads.is_empty() {
        return;
    }
    if scan.is_none() {
        first_read_libraries(keys, raw, libraries, live, scan);
    }
    *scan = scan.as_ref().map(|scan| scan.after_loads(loads));
}

pub fn weak_ir_references<'link>(raw: &[RawInput<'link>], live: &[bool]) -> Vec<&'link [u8]> {
    let mut references: FxHashMap<u32, FxHashMap<&[u8], usize>> = FxHashMap::default();
    for (index, unit) in raw.iter().enumerate() {
        if live[index]
            && let RawInput::Member(unit) = unit
            && unit.grouped.load(Ordering::Relaxed)
        {
            for symbol in unit.syms {
                if let LazySym::WeakUndef(name) = symbol {
                    references.entry(unit.rank).or_default().entry(name).or_insert(index);
                }
            }
        }
    }
    // Most links have no native weak referrer in a group. Do not walk or
    // index unused IR symbols unless one can actually require a provider.
    if references.is_empty() {
        return Vec::new();
    }
    let mut providers = FxHashMap::default();
    for (index, unit) in raw.iter().enumerate() {
        if !live[index]
            && let RawInput::Lto(unit) = unit
            && unit.lazy
            && unit.grouped.load(Ordering::Relaxed)
            && let Some(references) = references.get(&unit.rank)
        {
            for symbol in unit.syms.into_iter().flatten() {
                if let LazySym::StrongDef(name) | LazySym::Def(name) | LazySym::Common(name) = symbol
                    && references.get(name).is_some_and(|&referrer| index < referrer)
                {
                    providers.entry((unit.rank, *name)).or_insert(index);
                }
            }
        }
    }
    if providers.is_empty() {
        return Vec::new();
    }
    let mut wanted = FxHashMap::default();
    for (index, unit) in raw.iter().enumerate() {
        if let RawInput::Dso(dso) = unit
            && dso.grouped
            && let Some(references) = references.get(&dso.rank)
        {
            for (&name, &referrer) in references {
                if referrer < index
                    && let Some(&provider) = providers.get(&(dso.rank, name))
                    && dso.definition(name).is_some()
                {
                    let first = wanted.entry(name).or_insert(provider);
                    *first = (*first).min(provider);
                }
            }
        }
    }
    let mut wanted: Vec<_> = wanted.into_iter().collect();
    wanted.sort_unstable_by_key(|&(name, provider)| (provider, name));
    wanted.into_iter().map(|(name, _)| name).collect()
}
