//! Group rescans can claim an earlier IR provider for a shared-defined weak hook.
use bald_input_types::{LazySym, RawInput};
use rustc_hash::FxHashMap;
use std::sync::atomic::Ordering;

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
