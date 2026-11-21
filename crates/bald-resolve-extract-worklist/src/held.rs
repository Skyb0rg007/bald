//! A later archive COMMON cannot settle a DSO reference read before its provider.
use crate::{HeldReferences, Worklist, keeps_seed};
use bald_input_name::NameHashKeys;
use bald_input_types::FileId;
use bald_input_types::LazySym;
use bald_resolve_extract_chosen::Chosen;
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_shadows::DsoShadows;
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::Definition;
use bald_resolve_lazy_table::LazyTable;
use rustc_hash::{FxHashMap, FxHashSet};

/// An original IR name whose referrer became native weak cannot guarantee
/// that a conditional DSO settles the archive lookup before code generation.
pub fn defer_replaced_ir<'link, T: ExtractionInput<'link>>(
    (keys, files, seeds, live): (
        &NameHashKeys,
        &[T],
        &[bald_resolve_extract_seed_inputs::FileSeed<'link, '_>],
        &[bool],
    ),
    (shadows, lazy, scan): (&mut DsoShadows, &LazyTable, &mut Option<DemandScan>),
) {
    if !shadows.plugin_inputs.iter().any(|&input| files[input].is_plugin_input())
        || !seeds.iter().any(|seed| !seed.weak_undefined.is_empty())
    {
        return;
    }
    let weak: FxHashSet<_> =
        seeds.iter().flat_map(|seed| seed.weak_undefined.iter().map(|entry| entry.key())).collect();
    let mut ir = FxHashSet::default();
    for &input in &shadows.plugin_inputs {
        if files[input].is_plugin_input() {
            for entry in &seeds[input].queue {
                if !entry.expression && !entry.local && weak.contains(&entry.entry.key()) {
                    ir.insert(entry.entry.key());
                }
            }
        }
    }
    if ir.is_empty() {
        return;
    }
    let libraries: Vec<_> = seeds
        .iter()
        .enumerate()
        .filter_map(|(index, seed)| {
            (seed.as_needed && seed.codegen_shadows.iter().any(|(entry, _)| ir.contains(&entry.key()))).then_some(index)
        })
        .collect();
    if libraries.is_empty() {
        return;
    }
    let kept = bald_resolve_extract_demand::first_read_libraries(keys, files, &libraries, live, scan);
    let Some(scan) = scan else { return };
    for (library, kept) in libraries.into_iter().zip(kept) {
        if kept {
            continue;
        }
        let ExtractionView::Dso(dso) = files[library].extraction_view() else { continue };
        let end = bald_resolve_extract_types::demand::group_limit(files, library);
        for &name in dso.defs.keys() {
            if let Some(entry) = lazy.entry_by_name(keys, name)
                && ir.contains(&entry.key())
                && scan.replaced_ir(keys, (name, library, end))
            {
                shadows.plugin_version_aliases.insert((entry.key(), library));
            }
        }
    }
}

/// GNU's explicit undefined entry contributes regular flags to its first default alias.
/// A weak IR declaration or a command root alone contributes no retention demand.
pub fn rooted_ir_libraries<'link, T: ExtractionInput<'link>>(
    (keys, files, lazy): (&NameHashKeys, &[T], Option<&LazyTable>),
    roots: bald_resolve_extract_types::Roots<'_>,
    libraries: &[usize],
    live: &[bool],
    scan: &mut Option<DemandScan>,
) {
    if roots.ld_lld || roots.forced.is_empty() && roots.expressions.is_none_or(|plan| plan.externs.is_empty()) {
        return;
    }
    let mut candidates: Vec<_> = roots
        .forced
        .iter()
        .map(|name| (name, 0))
        .chain(
            roots.expressions.into_iter().flat_map(|plan| &plan.externs).map(|read| (&read.name, read.scan_position)),
        )
        .filter_map(|(name, read)| {
            files
                .iter()
                .enumerate()
                .find_map(|(input, file)| {
                    let ExtractionView::Dso(dso) = file.extraction_view() else { return None };
                    dso.defs.get(name.as_bytes()).map(|symbol| (input, dso.as_needed, symbol.version.is_some()))
                })
                .filter(|(input, needed, versioned)| {
                    *input >= read && *needed && *versioned && (libraries.is_empty() || libraries.contains(input))
                })
                .map(|(input, _, _)| (name.as_bytes(), input))
        })
        .collect();
    if candidates.is_empty() {
        return;
    }
    let mut undefined: FxHashSet<_> = candidates.iter().map(|&(name, _)| name).collect();
    if let Some(lazy) = lazy {
        undefined.retain(|name| lazy.entry_by_name(keys, name).is_none());
    }
    let mut defined = |name: &[u8]| {
        undefined.remove(name);
        if name.contains(&b'@')
            && let Some(at) = name.windows(2).position(|bytes| bytes == b"@@")
        {
            undefined.remove(&name[..at]);
        }
    };
    for (input, file) in files.iter().enumerate() {
        match file.extraction_view() {
            ExtractionView::Summary { lazy: true, .. } if lazy.is_some() || !live[input] => {}
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    if let LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) = symbol {
                        defined(name);
                    }
                }
            }
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if !symbol.is_undef() {
                        defined(object.sym_name(symbol));
                    }
                }
            }
            ExtractionView::Dso(_) => {}
        }
    }
    candidates.retain(|(name, _)| {
        undefined.contains(name)
            && !files.iter().any(|file| {
                matches!(file.extraction_view(),
            ExtractionView::Dso(dso) if !dso.as_needed && dso.definition(name).is_some())
            })
    });
    if candidates.is_empty() {
        return;
    }
    let mut asked: Vec<_> = candidates.iter().map(|&(_, input)| input).collect();
    asked.sort_unstable();
    asked.dedup();
    bald_resolve_extract_demand::first_read_libraries(keys, files, &asked, live, scan);
    if let Some(scan) = scan {
        for (name, input) in candidates {
            scan.root_ir_reference(keys, name, input);
        }
    }
}

/// Command roots bind only when another demand independently retains the library.
/// Native first-read keepers still make that DSO an ordinary binding provider.
pub fn command_ir_roots<'link, T: ExtractionInput<'link>>(
    (keys, files, seeds, live): (
        &NameHashKeys,
        &[T],
        &[bald_resolve_extract_seed_inputs::FileSeed<'link, '_>],
        &[bool],
    ),
    (shadows, scan): (&DsoShadows, &Option<DemandScan>),
    (lazy, queue): (&LazyTable, &mut [QueueEntry<'_>]),
) {
    if lazy.order().is_lld() || !queue.iter().any(|entry| entry.early) {
        return;
    }
    let ir: FxHashSet<_> = shadows
        .plugin_inputs
        .iter()
        .filter(|&&input| files[input].is_plugin_input())
        .flat_map(|&input| &seeds[input].queue)
        .filter(|entry| !entry.local && !entry.expression)
        .map(|entry| entry.entry.key())
        .collect();
    if ir.is_empty() {
        return;
    }
    let roots: FxHashSet<_> = queue
        .iter()
        .filter(|entry| entry.early && ir.contains(&entry.entry.key()))
        .map(|entry| entry.entry.key())
        .collect();
    if roots.is_empty() {
        return;
    }
    if !seeds
        .iter()
        .any(|seed| seed.as_needed && seed.codegen_shadows.iter().any(|(entry, _)| roots.contains(&entry.key())))
    {
        return;
    }
    let mut root_names = FxHashSet::default();
    let providers: Vec<_> = files
        .iter()
        .enumerate()
        .filter_map(|(input, file)| {
            let ExtractionView::Dso(dso) = file.extraction_view() else { return None };
            let names: FxHashSet<_> = dso
                .defs
                .keys()
                .filter_map(|name| {
                    lazy.entry_by_name(keys, name).filter(|entry| roots.contains(&entry.key())).map(|entry| {
                        root_names.insert(*name);
                        entry.key()
                    })
                })
                .collect();
            (!names.is_empty()).then_some((input, dso.as_needed, names))
        })
        .collect();
    let libraries: Vec<_> = providers.iter().filter(|(_, needed, _)| *needed).map(|(input, _, _)| *input).collect();
    if libraries.is_empty() {
        return;
    }
    let mut native_scan = scan.clone();
    bald_resolve_extract_demand::first_read_libraries(keys, files, &libraries, live, &mut native_scan);
    if let Some(scan) = &mut native_scan {
        for name in root_names {
            scan.omit_ir_reference(keys, name);
        }
    }
    let kept = bald_resolve_extract_demand::first_read_libraries(keys, files, &libraries, live, &mut native_scan);
    for root in queue {
        let key = root.entry.key();
        if !root.early || !roots.contains(&key) {
            continue;
        }
        let before: Vec<_> =
            providers.iter().filter(|(input, _, names)| *input < root.target() && names.contains(&key)).collect();
        root.local = !before.is_empty()
            && before.iter().all(|(input, conditional, _)| {
                *conditional && libraries.iter().position(|library| library == input).is_some_and(|i| !kept[i])
            });
    }
}

/// Apply the same binding proof to positional EXTERNs without moving their read boundary.
/// Tracked expression reads use only the settled original regular-definition history.
pub fn queue_script_seeds<'link, 'table, T: ExtractionInput<'link>>(
    storage: &'link bald_input_storage::LinkStorage,
    (keys, files, seeds, shadows, scan): (
        &NameHashKeys,
        &[T],
        &[bald_resolve_extract_seed_inputs::FileSeed<'link, 'table>],
        &DsoShadows,
        &Option<DemandScan>,
    ),
    (lazy, live): (&'table LazyTable, &[bool]),
    chosen: &mut Chosen<'link>,
    want_why: bool,
    (queue, causes): (&mut Vec<QueueEntry<'table>>, &mut Vec<bald_resolve_extract_queue::Cause<'link>>),
) {
    let mut script = chosen.map_walk.script_seeds(keys, lazy);
    if !lazy.order().is_lld()
        && shadows.has_conditional()
        && script.iter().any(|seed| seed.external)
        && !shadows.plugin_inputs.is_empty()
    {
        let mut probes: Vec<_> = script
            .iter()
            .map(|seed| {
                let mut entry = seed.entry;
                entry.early =
                    seed.external && shadows.first.get(&entry.entry.key()).is_none_or(|&input| input >= seed.position);
                entry
            })
            .collect();
        command_ir_roots((keys, files, seeds, live), (shadows, scan), (lazy, &mut probes));
        for (seed, probe) in script.iter_mut().zip(probes) {
            seed.entry.local = probe.local;
        }
    }
    for seed in script {
        let settled = if seed.entry.expression {
            shadows.original_ir.get(&seed.entry.entry.key()).is_some_and(|bits| bits & 1 != 0)
        } else {
            !keeps_seed(lazy, &seed.entry) || shadows.hides_root(&seed.entry, lazy.order())
        };
        if settled {
            continue;
        }
        queue.push(seed.entry);
        if want_why {
            let name = storage.retain(seed.name.into_bytes());
            chosen.map_walk.script_cause(seed.command, name);
            let referrer = if seed.external {
                WhyReferrer::CommandLine
            } else {
                WhyReferrer::File(FileId::from_usize_unchecked(seed.position))
            };
            causes.push((name, referrer));
        }
    }
}

pub fn at_read<'a, 'link, T: ExtractionInput<'link>>(
    keys: &'a NameHashKeys,
    files: &'a [T],
    live: &'a [bool],
    scan: &'a mut Option<DemandScan>,
) -> impl FnMut(usize) -> Option<usize> + 'a {
    move |library| visible_at(keys, files, library, live, scan)
}

fn visible_at<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    library: usize,
    live: &[bool],
    scan: &mut Option<DemandScan>,
) -> Option<usize> {
    if bald_resolve_extract_demand::as_needed_libraries_demanded_at_read(keys, files, library, live, scan) {
        return Some(library);
    }
    let end = bald_resolve_extract_types::demand::group_limit(files, library);
    (end > library && as_needed_libraries_demanded(keys, files, &[library], live, scan).first() == Some(&true))
        .then(|| end - 1)
}

/// Provisional expression expansion must not observe references of dropped libraries.
pub fn retain_libraries<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    values: &[bald_resolve_extract_types::expressions::Provide],
    live: &mut [bool],
    scan: &mut Option<DemandScan>,
) {
    let names = bald_resolve_extract_types::demand::script_names(values);
    if names.is_empty() {
        return;
    }
    let mut retained = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let ExtractionView::Dso(dso) = file.extraction_view() else {
            continue;
        };
        if dso.as_needed
            && names.iter().any(|name| {
                dso.definition(name).is_some()
                    || dso.refs.iter().any(|reference| !reference.versioned && reference.name == *name)
            })
        {
            retained.push((index, visible_at(keys, files, index, live, scan).is_some()));
        }
    }
    for (library, retained) in retained {
        live[library] = retained;
    }
}

/// Reuse fused first-read facts while forward input arrivals preserve them.
/// Backward archive loads need their actual chronological positions instead.
pub fn script_scan(scan: &Option<DemandScan>, live: &[bool], loads: &[(usize, usize)]) -> Option<DemandScan> {
    scan.as_ref().map(|scan| {
        if loads.is_empty() {
            let mut actual = scan.clone();
            actual.prepare_group_query(live);
            actual
        } else {
            scan.after_loads(loads)
        }
    })
}

/// A member loaded before the script can retain a definition-only DSO too.
pub fn script_replay<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    proofs: &[(usize, Option<usize>)],
    events: &[(&[u8], usize, bool)],
    live: &[bool],
    scan: &Option<DemandScan>,
    loads: &[(usize, usize)],
) -> Option<Option<DemandScan>> {
    if proofs.is_empty() {
        return None;
    }
    let mut actual = script_scan(scan, live, loads);
    if let Some(scan) = &mut actual {
        scan.script_events(keys, events);
    }
    proofs.iter().any(|&(library, kept)| visible_at(keys, files, library, live, &mut actual) != kept).then_some(actual)
}

pub fn keeps(lazy: &LazyTable, entry: &QueueEntry<'_>, commons: &FxHashMap<usize, usize>) -> bool {
    !entry.expression
        && (keeps_seed(lazy, entry)
            || !entry.after_provider
                && !entry.blocked
                && entry.definition_state(lazy) == Definition::Common
                && commons.get(&entry.entry.key()).is_some_and(|&input| input > entry.target()))
}

pub(crate) fn commons<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    held: &[HeldReferences<'_, 'link, '_>],
    worklist: &Worklist<'_, '_>,
) -> FxHashMap<usize, usize> {
    let lazy = worklist.lazy;
    let mut commons = FxHashMap::default();
    if !held.iter().any(|h| {
        h.seed
            .queue
            .iter()
            .any(|entry| !entry.after_provider && !entry.blocked && entry.definition_state(lazy) == Definition::Common)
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
    seeds: &[bald_resolve_extract_seed_inputs::FileSeed<'link, '_>],
    live: &[bool],
    unordered: bool,
    scan: &mut Option<bald_resolve_extract_demand::DemandScan>,
) -> bool {
    seeds.iter().enumerate().any(|(index, seed)| {
        seed.as_needed
            && seed.queue.iter().any(|entry| {
                !entry.expression && !entry.after_provider && !entry.blocked && (!live[entry.target()] || unordered)
            })
            && bald_resolve_extract_demand::as_needed_libraries_demanded_at_read(keys, files, index, live, scan)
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
        !bald_resolve_extract_demand::as_needed_libraries_demanded_at_read(keys, files, library.library, live, scan)
    });
}

pub fn release<'link, 'table, T: ExtractionInput<'link>, R: Fn(&[u8]) -> Option<&'link [u8]>>(
    (name_hash_keys, files, shadows): (&NameHashKeys, &[T], &DsoShadows),
    want_why: bool,
    held: &mut Vec<HeldReferences<'_, 'link, 'table>>,
    scan: &mut Option<DemandScan>,
    worklist: &mut Worklist<'link, 'table>,
    chosen: &mut Chosen<'link>,
    rename: &R,
) -> bool {
    let lazy = worklist.lazy;
    let order = lazy.order();
    let commons = commons(name_hash_keys, files, held, worklist);
    held.retain(|library| {
        library
            .seed
            .queue
            .iter()
            .any(|entry| keeps(lazy, entry, &commons) && !shadows.hides(entry, library.library, order, false))
    });
    if held.is_empty() {
        return false;
    }
    let libraries: Vec<usize> = held.iter().map(|library| library.library).collect();
    let demanded = as_needed_libraries_demanded(name_hash_keys, files, &libraries, &worklist.live, scan);
    let mut demanded = demanded.into_iter();
    worklist.queue.clear();
    worklist.causes.clear();
    held.retain(|library| {
        if demanded.next() != Some(true) {
            return true;
        }
        if chosen.group_passes.active()
            && let ExtractionView::Dso(dso) = files[library.library].extraction_view()
        {
            let symbols = bald_resolve_group_growing::eager::dso_symbols(dso);
            let entries = vec![None; symbols.len()];
            // A library a group keeps on a later pass reads its references
            // there, not at its first read.
            let visit = chosen.visits().map_or_else(|| order.read(library.library), |visits| visits[library.library]);
            chosen.group_passes.allows(visit);
            chosen.group_passes.extracted(lazy, (usize::MAX, visit), &symbols, &[], &entries, rename);
        }
        let referrer = WhyReferrer::File(FileId::from_usize_unchecked(library.library));
        for (index, entry) in library.seed.queue.iter().enumerate() {
            if keeps(lazy, entry, &commons)
                && !shadows.hides(entry, library.library, worklist.lazy.order(), false)
                && shadows.conditional_for(entry, library.library, order).is_empty()
            {
                worklist.queue.push(*entry);
                if want_why {
                    worklist.causes.push((library.seed.names.get(index).copied().unwrap_or_default(), referrer));
                }
            }
        }
        false
    });
    !worklist.queue.is_empty()
}
