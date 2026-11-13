//! Keep settled IR binding history after replacing the IR with native code.
use bald_input_name::NameHashKeys;
use bald_resolve_extract_seed_inputs::FileSeed;
use bald_resolve_lazy_table::LazyTable;
use rustc_hash::FxHashMap;

/// Do not replay definitions from an explicit library GNU already encountered
/// through an earlier DSO's DT_NEEDED. Its runtime definitions remain intact.
pub fn reopen<'link, T: bald_resolve_extract_types::ExtractionInput<'link>>(
    keys: &NameHashKeys,
    lazy: &LazyTable,
    files: &[T],
    seeds: &mut [FileSeed<'_, '_>],
    names: &[(Vec<u8>, String)],
) {
    if names.is_empty() {
        return;
    }
    for (file, seed) in files.iter().zip(seeds) {
        let bald_resolve_extract_types::ExtractionView::Dso(dso) = file.extraction_view() else { continue };
        for (name, _) in names.iter().filter(|(_, library)| *library == dso.name) {
            let Some(entry) = lazy.entry_by_name(keys, name) else { continue };
            let state = entry.shared_state(lazy);
            seed.definitions.retain(|definition| !std::ptr::eq(definition.target, state));
            seed.ordered_dso.retain(|definition| definition.reference || !std::ptr::eq(definition.target, state));
            seed.shadows.retain(|shadow| shadow.key() != entry.key());
            seed.strong_shadows.retain(|shadow| shadow.key() != entry.key());
            seed.codegen_shadows.retain(|(shadow, _)| shadow.key() != entry.key());
        }
    }
}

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
    preserve_impl(keys, lazy, seeds, definitions, weak, shared, &FxHashMap::default())
}

/// Reuse the existing lazy-name index to bound relocated IR demand by its
/// original shared provider. Archives outside the plugin rescan remain settled.
pub fn preserve_with_replays<'link, T: bald_resolve_extract_types::ExtractionInput<'link>>(
    keys: &NameHashKeys,
    lazy: &LazyTable,
    seeds: &mut [FileSeed<'_, '_>],
    definitions: &[(Vec<u8>, u8)],
    weak: &[Vec<u8>],
    shared: &[Vec<u8>],
    (files, names): (&[T], &[(Vec<u8>, String)]),
) -> FxHashMap<usize, u8> {
    let mut replayed = FxHashMap::default();
    for (name, library) in names {
        if let Some(entry) = lazy.entry_by_name(keys, name)
            && let Some(provider) = files.iter().position(|file| {
                matches!(file.extraction_view(), bald_resolve_extract_types::ExtractionView::Dso(dso) if dso.name == *library)
            })
        {
            replayed.insert(entry.key(), provider);
        }
    }
    preserve_impl(keys, lazy, seeds, definitions, weak, shared, &replayed)
}

fn preserve_impl(
    keys: &NameHashKeys,
    lazy: &LazyTable,
    seeds: &mut [FileSeed<'_, '_>],
    definitions: &[(Vec<u8>, u8)],
    weak: &[Vec<u8>],
    shared: &[Vec<u8>],
    replayed: &FxHashMap<usize, usize>,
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
            // An original IR COMMON may disappear after a DSO prevails. Its
            // native users still cannot extract another COMMON-only member.
            // A generated local reference still requires a regular provider;
            // GCC's early IR summary may not expose its protected visibility.
            let shared = bits & 4 == 0
                || entry.local
                || !seed.dso
                    && lazy.order().rescanned_at_end(entry.target())
                    && (lazy.order().is_lld()
                        || entry.entry.state_and_members(lazy).2.is_some()
                        || replayed
                            .get(&entry.entry.key())
                            .is_some_and(|&provider| lazy.order().precedes(entry.target(), provider)));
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
