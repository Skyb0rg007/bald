//! Keep settled IR binding history after replacing the IR with native code.
use crate::FileSeed;
use bald_input_name::NameHashKeys;
use bald_resolve_lazy_table::LazyTable;
use rustc_hash::FxHashMap;

/// Only original names that still have lazy providers need a replay barrier.
/// This joins by table probes; no member or archive scan is necessary.
pub fn preserve(
    keys: &NameHashKeys,
    lazy: &LazyTable,
    seeds: &mut [FileSeed<'_, '_>],
    definitions: &[(Vec<u8>, u8)],
    weak: &[Vec<u8>],
    shared: &[Vec<u8>],
) -> FxHashMap<usize, u8> {
    let mut matched: FxHashMap<usize, u8> = FxHashMap::default();
    for (name, bit) in definitions
        .iter()
        .map(|(name, _)| (name, 1))
        .chain(weak.iter().map(|name| (name, 2)))
        .chain(shared.iter().map(|name| (name, 4)))
    {
        if let Some(entry) = lazy.entry_by_name(keys, name) {
            *matched.entry(entry.key()).or_default() |= bit;
        }
    }
    if matched.is_empty() {
        return matched;
    }
    for seed in seeds {
        let (mut index, mut kept) = (0, 0);
        let names = !seed.names.is_empty();
        seed.queue.retain(|entry| {
            let bits = matched.get(&entry.entry.key()).copied().unwrap_or(0);
            let shared = bits & 4 == 0 || !seed.dso && lazy.order().rescanned_at_end(entry.target());
            let keep = bits & 1 == 0 && shared && (!seed.dso || bits & 2 == 0);
            if keep && names {
                seed.names[kept] = seed.names[index];
            }
            index += 1;
            kept += usize::from(keep);
            keep
        });
        if names {
            seed.names.truncate(kept);
        }
    }
    matched
}

/// Preserve settled names and extraction-only COMMONs across backend elimination.
pub fn preserve_ir<'link, 'table>(
    storage: &'link bald_input_storage::LinkStorage,
    keys: &NameHashKeys,
    lazy: &'table LazyTable,
    seeds: &mut [FileSeed<'link, 'table>],
    ir: &bald_lto_abi::IrFacts,
    (at, count, why): (usize, usize, bool),
) -> FxHashMap<usize, u8> {
    let matched = preserve(keys, lazy, seeds, &ir.definitions, &ir.weak_undefined, &ir.shared_definitions);
    if !lazy.order().is_lld() && count != 0 {
        for name in &ir.common_definitions {
            if let Some(target) = lazy.entry_by_name(keys, name) {
                let name = storage.retain(name.clone()).as_slice();
                super::common(lazy, at, target, name, why, &mut seeds[at]);
            }
        }
    }
    matched
}
