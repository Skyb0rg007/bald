//! A later archive COMMON cannot settle a DSO reference read before its provider.
use crate::{HeldReferences, Worklist, keeps_seed};
use bald_input_name::NameHashKeys;
use bald_input_types::LazySym;
use bald_resolve_extract_queue::{COMMON_DEF, QueueEntry};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::LazyTable;
use rustc_hash::FxHashMap;

pub fn keeps(lazy: &LazyTable, entry: &QueueEntry<'_>, commons: &FxHashMap<usize, usize>) -> bool {
    keeps_seed(lazy, entry)
        || !entry.after_provider
            && !entry.blocked
            && entry.entry.definition_state(lazy) == COMMON_DEF
            && commons
                .get(&entry.entry.key())
                .is_some_and(|&input| input > entry.target())
}

pub fn commons<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    held: &[HeldReferences<'_, 'link, '_>],
    worklist: &Worklist<'_, '_>,
) -> FxHashMap<usize, usize> {
    let lazy = worklist.lazy;
    let mut commons = FxHashMap::default();
    if !held.iter().any(|h| {
        h.seed.queue.iter().any(|entry| {
            !entry.after_provider
                && !entry.blocked
                && entry.entry.definition_state(lazy) == COMMON_DEF
        })
    }) {
        return commons;
    }
    for (input, file) in files.iter().enumerate() {
        if !worklist.live[input] {
            continue;
        }
        let mut record = |name: &[u8]| {
            if let Some(entry) = lazy.entry_by_name(keys, name) {
                commons.entry(entry.key()).or_insert(input);
            }
        };
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if symbol.is_common() {
                        record(object.sym_name(symbol));
                    }
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    if let LazySym::Common(name) = symbol {
                        record(name);
                    }
                }
            }
            ExtractionView::Dso(_) => {}
        }
    }
    commons
}

/// Replay only when an already-needed library lost a forward provider to
/// definitions selected before its deferred references were released.
pub fn requires_replay<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    seeds: &[bald_resolve_extract_seeds::FileSeed<'link, '_>],
    live: &[bool],
    scan: &mut Option<bald_resolve_extract_demand::DemandScan>,
) -> bool {
    seeds.iter().enumerate().any(|(index, seed)| {
        seed.as_needed
            && seed
                .queue
                .iter()
                .any(|entry| !entry.after_provider && !entry.blocked && !live[entry.target()])
            && bald_resolve_extract_demand::as_needed_libraries_demanded_at_read(
                keys, files, index, live, scan,
            )
    })
}
pub fn defer_unneeded<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    live: &[bool],
    scan: &mut Option<bald_resolve_extract_demand::DemandScan>,
    held: &mut Vec<HeldReferences<'_, 'link, '_>>,
) {
    held.retain(|library| {
        !bald_resolve_extract_demand::as_needed_libraries_demanded_at_read(
            keys,
            files,
            library.library,
            live,
            scan,
        )
    });
}
