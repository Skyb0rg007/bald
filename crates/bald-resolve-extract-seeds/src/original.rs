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
) -> FxHashMap<usize, u8> {
    let mut matched: FxHashMap<usize, u8> = FxHashMap::default();
    for (name, _) in definitions {
        if let Some(entry) = lazy.entry_by_name(keys, name) {
            *matched.entry(entry.key()).or_default() |= 1;
        }
    }
    for name in weak {
        if let Some(entry) = lazy.entry_by_name(keys, name) {
            *matched.entry(entry.key()).or_default() |= 2;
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
            let keep = bits & 1 == 0 && (!seed.dso || bits & 2 == 0);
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
