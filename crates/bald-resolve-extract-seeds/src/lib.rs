//! The extraction seeds each eager input contributes: the definitions that
//! settle archive names before the drain, the references that queue
//! lookups, and the definitions that follow an archive's provider.
pub mod activation;
pub mod original;
pub mod shadows;
mod visibility;
use bald_dynamic::{DsoRef, DsoRefKind};
use bald_elf_types::STB_WEAK;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_demand::DemandScan;
use bald_resolve_extract_seed_inputs::{
    DefinitionSeed, FileSeed, collect_dso_definitions, collect_object_seed, collect_summary_seed, dso_reference,
    upgrade_common,
};
use bald_resolve_extract_shadows::common_names::Names;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::Definition;
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_types::name_confirm;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
pub fn collect_eager_seeds<'link, 'table, T, R>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
    (demand, commons): (Option<&DemandScan>, &Names),
) -> Vec<FileSeed<'link, 'table>>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let lld = lazy.order().is_lld();
    let track_weak = !lld || files.iter().any(|file| matches!(file.extraction_view(), ExtractionView::Dso(_)));
    let shared_weak = std::sync::Mutex::new(FxHashMap::default());
    let mut seeds: Vec<_> = files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let mut seed = FileSeed { track_weak, ..Default::default() };
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    if object.e_machine == bald_elf_types::EM_SPARCV9 {
                        collect_object_seed::<true, _>(
                            name_hash_keys,
                            file_index,
                            object,
                            lazy,
                            rename,
                            has_wrap,
                            want_why,
                            &mut seed,
                        );
                    } else {
                        collect_object_seed::<false, _>(
                            name_hash_keys,
                            file_index,
                            object,
                            lazy,
                            rename,
                            has_wrap,
                            want_why,
                            &mut seed,
                        );
                    }
                    if !lld && object.gsym_meta.first().is_some_and(|m| m.flags & GsymMeta::NATIVE_PLUGIN_OBJECT != 0) {
                        for entry in &mut seed.queue {
                            entry.blocked |= !entry.upgrade_common && lazy.order().backward(entry.target(), file_index);
                        }
                    }
                    if let Some(demand) = demand {
                        demand.note_object(name_hash_keys, object, &mut seed.demand_hits);
                    }
                }
                ExtractionView::Summary { syms, meta, lazy: false, .. } => {
                    let plugin = !lld && file.is_plugin_input();
                    collect_summary_seed(
                        name_hash_keys,
                        file_index,
                        syms,
                        meta,
                        lazy,
                        rename,
                        has_wrap,
                        want_why,
                        plugin,
                        &mut seed,
                    );
                    if let Some(demand) = demand {
                        if plugin {
                            demand.note_summary::<true>(name_hash_keys, syms, meta, &mut seed.demand_hits);
                        } else {
                            demand.note_summary::<false>(name_hash_keys, syms, meta, &mut seed.demand_hits);
                        }
                    }
                }
                ExtractionView::Dso(dso) => {
                    seed.dso = true;
                    seed.as_needed = dso.as_needed;
                    collect_dso_definitions(name_hash_keys, dso, file_index, lazy, lld, commons, &mut seed);
                    // GNU extracts for strong unversioned DSO references;
                    // LLD also records weak and exact qualified references.
                    let references = dso.refs.iter().filter(|reference| {
                        (reference.kind == DsoRefKind::Strong || lld && reference.kind == DsoRefKind::Weak)
                            && (lld || !reference.versioned)
                    });
                    for &DsoRef { name, symbol_index, kind, .. } in references {
                        if let Some(target) = lazy.entry_by_name(name_hash_keys, name) {
                            if kind == DsoRefKind::Weak {
                                shared_weak
                                    .lock()
                                    .unwrap()
                                    .entry(target.key())
                                    .and_modify(|at: &mut (usize, u32)| *at = (*at).min((file_index, symbol_index)))
                                    .or_insert((file_index, symbol_index));
                                seed.ordered_dso.push(
                                    DefinitionSeed::new(target.as_match(lazy), Definition::Weak)
                                        .ordered(symbol_index, true),
                                );
                                continue;
                            }
                            if !lld
                                && dso.extraction_resolved.contains(name)
                                && lazy.order().backward(target.as_match(lazy).member.index(), file_index)
                            {
                                continue;
                            }
                            seed.queue.push(dso_reference(lazy, target, file_index));
                            if lld {
                                seed.ordered_dso.push(
                                    DefinitionSeed::new(target.as_match(lazy), Definition::None)
                                        .ordered(symbol_index, true),
                                );
                            }
                            if want_why {
                                seed.names.push(name);
                            }
                        }
                    }
                    {
                        let mut qualified = Vec::new();
                        for &(name, version) in
                            dso.strong_undefs.iter().take(if lld { 0 } else { dso.strong_undefs.len() })
                        {
                            let Some(version) = version else {
                                continue;
                            };
                            qualified.clear();
                            qualified.extend_from_slice(name);
                            qualified.push(b'@');
                            qualified.extend_from_slice(version.name);
                            let resolved = dso.extraction_resolved.contains(qualified.as_slice());
                            let target = lazy.entry_by_name(name_hash_keys, &qualified).or_else(|| {
                                if lld {
                                    return None;
                                }
                                qualified.insert(name.len(), b'@');
                                lazy.entry_by_name(name_hash_keys, &qualified)
                            });
                            if let Some(target) = target {
                                if resolved && lazy.order().backward(target.as_match(lazy).member.index(), file_index) {
                                    continue;
                                }
                                seed.queue.push(dso_reference(lazy, target, file_index));
                                if want_why {
                                    seed.names.push(name);
                                }
                            }
                        }
                    }
                }
                ExtractionView::Summary { lazy: true, .. } => {}
            }
            debug_assert!(!want_why || seed.names.len() == seed.queue.len());
            seed
        })
        .collect();
    if lld && track_weak {
        let weak: rustc_hash::FxHashSet<_> =
            seeds.iter().flat_map(|seed| seed.weak_undefined.iter().map(|entry| entry.key())).collect();
        let mut shared_weak = shared_weak.into_inner().unwrap_or_else(|error| error.into_inner());
        for (file, seed) in seeds.iter_mut().enumerate().filter(|(_, seed)| seed.dso) {
            let mut references = (!shared_weak.is_empty())
                .then(|| seed.ordered_dso.iter().filter(|event| event.reference && event.state == Definition::None));
            let mut index = 0;
            let mut kept = 0;
            seed.queue.retain(|entry| {
                let shared = references
                    .as_mut()
                    .and_then(|events| events.next())
                    .and_then(|event| {
                        shared_weak.get(&entry.entry.key()).copied().map(|first| {
                            if first < (file, event.symbol) {
                                true
                            } else {
                                shared_weak.remove(&entry.entry.key());
                                false
                            }
                        })
                    })
                    .unwrap_or(false);
                let keep =
                    lazy.order().precedes(entry.target(), file) || (!shared && !weak.contains(&entry.entry.key()));
                if keep && want_why {
                    seed.names[kept] = seed.names[index];
                }
                index += 1;
                kept += usize::from(keep);
                keep
            });
            if want_why {
                seed.names.truncate(kept);
            }
        }
    }
    if lld && track_weak {
        visibility::settle(lazy, &mut seeds);
    }
    if !lazy.order().upgrades_commons() {
        // Each late common shadows its provider like any later definition.
        for seed in &mut seeds {
            let late = std::mem::take(&mut seed.late_commons);
            seed.shadows.extend(late.into_iter().map(|(target, _)| target));
        }
    } else if seeds.iter().any(|seed| !seed.late_commons.is_empty()) {
        settle_late_commons(name_hash_keys, files, lazy, &mut seeds, want_why);
    }
    seeds
}

/// Commons read after their name's first archive provider. GNU ld still
/// upgrades one to a member's definition when it scans an archive whose
/// member defines the name strongly again after the common: the same
/// archive repeated, a later one, or its group's rescan (a group's inputs
/// share one rank). A weak definition never replaces a common there.
/// Otherwise the common shadows the provider. Rare, so one pass over the
/// members decides them all.
#[cold]
fn settle_late_commons<'link, 'table, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy: &'table LazyTable,
    seeds: &mut [FileSeed<'link, 'table>],
    want_why: bool,
) {
    let mut late: Vec<LateCommon<'link, 'table>> = Vec::new();
    for (file, seed) in seeds.iter_mut().enumerate() {
        let rank = files[file].rank();
        for (target, name) in std::mem::take(&mut seed.late_commons) {
            late.push((file, rank, target, name, None));
        }
    }
    let mut wanted: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
    for (index, &(_, _, _, name, _)) in late.iter().enumerate() {
        let confirm = name_confirm(name_hash_keys, name);
        wanted.entry(confirm).or_default().push(index);
    }
    let earliest = late.iter().map(|late| late.1).min().unwrap_or(0);
    for (member, file) in files.iter().enumerate() {
        let ExtractionView::Summary { syms, meta, lazy: true, .. } = file.extraction_view() else {
            continue;
        };
        let (rank, until) = (file.rank(), file.read_until());
        if until < earliest {
            continue;
        }
        for (symbol, meta) in syms.iter().zip(meta) {
            let name = match *symbol {
                LazySym::StrongDef(name) => name,
                LazySym::StrongUndef(_) | LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::Common(_) => continue,
            };
            for &index in wanted.get(&meta.c).into_iter().flatten() {
                let (file, common, _, common_name, upgrade) = &mut late[index];
                if *common_name != name
                    || (lazy.order().is_lld() && member < *file)
                    || (!lazy.order().is_lld() && meta.flags & GsymMeta::NON_DATA_DEFINITION != 0)
                {
                    continue;
                }
                let visit = rescan(member, (rank, until), (*file, *common));
                if visit.is_some_and(|visit| upgrade.is_none_or(|(first, _)| visit < first)) {
                    *upgrade = visit.map(|visit| (visit, member));
                }
            }
        }
    }
    drop_overridden_upgrades(files, seeds, &mut late);
    for (file, _, target, name, upgrade) in late {
        // The COMMON settles plain references even when a later strong member upgrades it.
        seeds[file].shadows.push(target);
        if let Some((_, member)) = upgrade {
            // The archive's first member to define the name strongly.
            let member = lazy.pick_strong(target, member);
            upgrade_common(lazy, target, member, name, want_why, &mut seeds[file]);
        }
    }
}

/// A late common (input, rank, entry, name, upgrade) and the first rescan
/// that upgrades it, with the member it extracts.
type LateCommon<'link, 'table> = (usize, u32, EntryRef<'table>, &'link [u8], Option<((u8, u32, usize), usize)>);

/// Drop the upgrade of a late common where an object read before the rescan
/// defines the name strongly: GNU ld then finds it defined, not common, and
/// extracts nothing. Such an object defines the name after its first
/// provider, so it is among the inputs' shadows.
#[cold]
fn drop_overridden_upgrades<'link, 'table, T: ExtractionInput<'link>>(
    files: &[T],
    seeds: &[FileSeed<'link, 'table>],
    late: &mut [LateCommon<'link, 'table>],
) {
    let mut upgraded: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
    for (index, late) in late.iter().enumerate() {
        if late.4.is_some() {
            upgraded.entry(late.2.key()).or_default().push(index);
        }
    }
    if upgraded.is_empty() {
        return;
    }
    for (definer, seed) in seeds.iter().enumerate() {
        if seed.dso {
            continue;
        }
        for shadow in &seed.shadows {
            for &index in upgraded.get(&shadow.key()).into_iter().flatten() {
                let (file, common, _, name, upgrade) = &mut late[index];
                let Some((visit, _)) = *upgrade else {
                    continue;
                };
                let rank = files[definer].rank();
                let read = (u8::from(rank != *common) * 2, rank, definer);
                let first = definer < *file || (rank >= *common && read < visit);
                if first && defines_strongly(&files[definer], name) {
                    *upgrade = None;
                }
            }
        }
    }
}

/// Whether an object or LTO input defines `name` strongly (not as a common).
fn defines_strongly<'link, T: ExtractionInput<'link>>(file: &T, name: &[u8]) -> bool {
    match file.extraction_view() {
        ExtractionView::Object(object) => {
            let first_global = object.first_global.min(object.symbols.len());
            object.symbols[first_global..].iter().any(|symbol| {
                !symbol.is_undef()
                    && !symbol.is_common()
                    && symbol.binding() != STB_WEAK
                    && object.sym_name(symbol) == name
            })
        }
        ExtractionView::Summary { syms, .. } => {
            (syms.iter()).any(|symbol| matches!(*symbol, LazySym::StrongDef(defined) if defined == name))
        }
        ExtractionView::Dso(_) => false,
    }
}

/// When GNU ld's scan next reads the archive member at input `member`,
/// ranked `rank` and read until `until`, after the common at input `file`
/// ranked `common`: in its group's next pass, or at the later rank where
/// its archive is read (again). `None` if it never does. Earlier compares
/// less.
fn rescan(member: usize, (rank, until): (u32, u32), (file, common): (usize, u32)) -> Option<(u8, u32, usize)> {
    if common == 0 {
        None
    } else if rank == common {
        Some((u8::from(member < file), rank, member))
    } else if rank > common {
        Some((2, rank, member))
    } else {
        (until > common).then_some((2, until, member))
    }
}
