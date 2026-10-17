use anyhow::{Context, Result};
use rayon::prelude::*;
use std::cell::Cell;

use bald_input_materialize::PreParsed;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, GsymMeta, LazySym, ObjectFile};
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded};
use bald_resolve_extract_seeds::shadows::{DsoShadows, dso_shadows};
use bald_resolve_extract_seeds::{FileSeed, collect_eager_seeds};
use bald_resolve_lazy_table::{EntryRef, LazyTable, build_lazy_table};
use bald_resolve_scan_order::ScanOrder;
use bald_resolve_types::{name_confirm, name_hash};

use crate::{LtoObjects, Roots, Selection};
use bald_performance_policy::extraction::PRODUCTION as EXTRACTION;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyExtract, WhyReferrer};

use bald_resolve_extract_chosen::Chosen;
use bald_resolve_extract_drain::{DrainState, ReadDefinition};
use bald_resolve_extract_queue::{Cause, NO_DEF, QueueEntry, REAL_DEF, WEAK_DEF};

struct Worklist<'link, 'table> {
    lazy: &'table LazyTable,
    /// Draining in lld's order, the definitions inputs make after their
    /// name's first provider, by input.
    read_definitions: Vec<ReadDefinition<'table>>,
    queue: Vec<QueueEntry<'table>>,
    causes: Vec<Cause<'link>>,
    live: Vec<bool>,
    order: Vec<usize>,
}

struct Pipeline<'a, 'link> {
    pre: Option<&'a PreParsed<'link>>,
    on_parsed: Option<&'a (dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&'a mut Vec<WhyExtract<'link>>>,
    chosen: &'a mut Chosen,
}

pub(super) fn select_live_inputs<'link, T: ExtractionInput<'link>>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    roots: Roots<'_>,
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Selection> {
    u32::try_from(files.len()).context("linker input count exceeds u32")?;
    let name_hash_keys = storage.name_hash().keys();
    let live = eager_inputs(files);
    if live.iter().all(|is_live| *is_live) {
        return Ok(Selection {
            live,
            order: Vec::new(),
        });
    }
    let Roots {
        undefined,
        wrap,
        lto,
        ld_lld,
        keep_commons,
    } = roots;
    let wrap_rename = bald_resolve_types::build_wrap_rename(storage, wrap);
    let rename = |name: &[u8]| wrap_rename.get(name).copied();
    let lazy_metadata = collect_lazy_metadata(files, pre);
    let mut lazy = build_lazy_table(name_hash_keys, files, &lazy_metadata);
    if ld_lld {
        lazy.choose_as_lld();
    }
    if keep_commons {
        lazy.keep_commons();
    }
    let link = Link {
        storage,
        files,
        undefined,
        lto: &lto,
        rename: &rename,
        has_wrap: !wrap_rename.is_empty(),
        lazy_metadata: &lazy_metadata,
        pre,
        on_parsed,
    };
    let mut why = why;
    let recorded = why.as_ref().map_or(0, |records| records.len());
    let mut chosen = Chosen::default();
    chosen.lld_watch = ld_lld;
    let topology = bald_pool_topology::TopologySnapshot::current();
    chosen.restart_on_conflict = EXTRACTION.restart_on_conflict(
        topology
            .logical_cpus()
            .max(bald_pool_topology::inherited_cpus().map_or(0, <[usize]>::len)),
        topology.logical_per_core(),
        topology.performance_cores(),
    ) && !bald_pool_topology::linux_hybrid_host();
    let selected = extract(&link, &lazy, live, &mut chosen, why.as_deref_mut())?;
    // lld extracts in its own order, whatever GNU ld's scan would: depth
    // first, as it reads the inputs. That differs from the breadth-first
    // drain only where several members, or a later input, define a name the
    // drain extracted a member for: drain again in lld's order then.
    if ld_lld && chosen.lld_conflict() {
        lazy.reset_states();
        if let Some(records) = why.as_deref_mut() {
            records.truncate(recorded);
        }
        let mut chosen = Chosen::default();
        chosen.lld_order = true;
        return extract(&link, &lazy, eager_inputs(files), &mut chosen, why);
    }
    if ld_lld || !chosen.contested() {
        return Ok(selected);
    }
    // A name more than one archive provides may have taken another
    // provider than the one GNU ld's scan reaches first: start over in
    // that order.
    lazy.reset_states();
    if let Some(records) = why.as_deref_mut() {
        records.truncate(recorded);
    }
    let mut chosen = Chosen::in_scan_order(&lazy, files.len());
    chosen.map_walk.track_commons(name_hash_keys, files, &lazy);
    extract(&link, &lazy, eager_inputs(files), &mut chosen, why)
}

/// The definitions each input makes after its name's first provider, in
/// input order: shared libraries' (not --as-needed ones') raise the state
/// shared libraries give, objects' the regular one.
fn read_definitions<'table>(file_seeds: &[FileSeed<'_, 'table>]) -> Vec<ReadDefinition<'table>> {
    let mut definitions = Vec::new();
    for (input, seed) in file_seeds.iter().enumerate() {
        for &entry in &seed.shadows {
            definitions.push(if seed.dso {
                (input, entry.shared_state(), REAL_DEF)
            } else {
                (input, entry.state(), WEAK_DEF)
            });
        }
        for &entry in &seed.strong_shadows {
            definitions.push((input, entry.state(), REAL_DEF));
        }
    }
    definitions
}

/// Every input but the archive members, which start out not live.
fn eager_inputs<'link, T: ExtractionInput<'link>>(files: &[T]) -> Vec<bool> {
    let member = |view| matches!(view, ExtractionView::Summary { lazy: true, .. });
    files
        .iter()
        .map(|file| !member(file.extraction_view()))
        .collect()
}

/// What extraction reads besides the table.
struct Link<'a, 'link, T, R> {
    storage: &'link bald_input_storage::LinkStorage,
    files: &'a [T],
    undefined: &'a [String],
    lto: &'a LtoObjects<'a>,
    rename: &'a R,
    has_wrap: bool,
    lazy_metadata: &'a [(&'link [GsymMeta], usize)],
    pre: Option<&'a PreParsed<'link>>,
    on_parsed: Option<&'a (dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
}

/// Select the live members from the eager inputs' references, choosing
/// providers as `chosen` says.
fn extract<'link, T, R>(
    link: &Link<'_, 'link, T, R>,
    lazy: &LazyTable,
    live: Vec<bool>,
    chosen: &mut Chosen,
    mut why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Selection>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let &Link {
        storage,
        files,
        undefined,
        lto,
        rename,
        has_wrap,
        lazy_metadata,
        pre,
        on_parsed,
    } = link;
    let name_hash_keys = storage.name_hash().keys();
    // Draining in scan order follows every reference's referrer.
    let want_why = why.is_some() || chosen.in_order() || chosen.lld_order;
    let mut worklist = Worklist {
        lazy,
        read_definitions: Vec::new(),
        queue: Vec::new(),
        causes: Vec::new(),
        live,
        order: Vec::new(),
    };
    seed_command_line(storage, name_hash_keys, undefined, want_why, &mut worklist);
    let command_line_seeds = worklist.queue.len();
    let mut scan = DemandScan::for_candidates(name_hash_keys, files, lazy);
    let mut file_seeds = collect_eager_seeds(
        name_hash_keys,
        files,
        worklist.lazy,
        rename,
        has_wrap,
        want_why,
        scan.as_ref(),
    );
    if let Some(scan) = &mut scan {
        let hits = file_seeds
            .iter_mut()
            .map(|seed| std::mem::take(&mut seed.demand_hits));
        scan.absorb(hits, &worklist.live);
    }
    for (file, seed) in file_seeds.iter().enumerate() {
        for &entry in &seed.strong_shadows {
            chosen.note_strong_definer(entry, file);
        }
        if chosen.lld_watch {
            (chosen.lld_shadowed).extend(seed.shadows.iter().map(|entry| entry.key()));
        }
    }
    let shadows = dso_shadows(
        name_hash_keys,
        lazy,
        &file_seeds,
        (lto.start..lto.start + lto.count, lto.references),
        rename,
    );
    for (key, input, regular) in shadows.grouped(lazy.order()) {
        chosen.note_group_shadow(key, input, regular);
    }
    apply_definitions(&file_seeds);
    let mut held = hold_unneeded_libraries(
        name_hash_keys,
        files,
        &worklist.live,
        (&shadows, lazy.order()),
        &mut file_seeds,
        &mut scan,
    );
    // Resolve members once, including shared definitions that shadow their
    // references. The drain then follows entries without extra DSO probes.
    let resolved = resolve_lazy_members(
        files,
        MemberResolver {
            name_hash_keys,
            lazy_metadata,
            lazy,
            rename,
            has_wrap,
            shadows: &shadows,
        },
    );
    if chosen.lld_order {
        worklist.read_definitions = read_definitions(&file_seeds);
    }
    if file_seeds
        .iter()
        .any(|seed| !seed.deferred_commons.is_empty())
    {
        if !chosen.in_order() && !chosen.lld_order {
            chosen.contest();
        }
        for (file, seed) in file_seeds.iter().enumerate() {
            worklist.read_definitions.extend(
                seed.deferred_commons
                    .iter()
                    .map(|common| common.read_at(file)),
            );
        }
        worklist
            .read_definitions
            .sort_unstable_by_key(|&(input, _, _)| input);
    }
    let deferred_commons: Vec<_> = (file_seeds.iter())
        .flat_map(|file| file.deferred_commons.iter().copied())
        .collect();
    queue_file_seeds(
        file_seeds,
        &shadows,
        lazy.order(),
        want_why,
        &mut worklist.queue,
        &mut worklist.causes,
    );
    drop_defined_command_line_seeds(&mut worklist, command_line_seeds, want_why);
    // The references read before these commons extract their own pick.
    if !chosen.in_order() {
        for common in &deferred_commons {
            common.apply();
        }
    }
    loop {
        drain_with_pipeline(
            storage,
            files,
            &resolved,
            rename,
            want_why,
            Pipeline {
                pre,
                on_parsed,
                why: why.as_deref_mut(),
                chosen: &mut *chosen,
            },
            &mut worklist,
        )?;
        if chosen.needs_restart()
            || !release_needed_libraries(
                name_hash_keys,
                files,
                &shadows,
                want_why,
                &mut held,
                &mut scan,
                &mut worklist,
            )
        {
            chosen.reorder_weaks(lazy.order(), &mut worklist.order);
            return Ok(Selection {
                live: worklist.live,
                order: worklist.order,
            });
        }
    }
}

/// The references of --as-needed libraries nothing before them needs yet,
/// by library: GNU ld drops such a library with its references, so they
/// extract nothing unless an extracted member turns out to need it.
struct HeldReferences<'link, 'table> {
    library: usize,
    seed: FileSeed<'link, 'table>,
}

fn hold_unneeded_libraries<'link, 'table, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    live: &[bool],
    (shadows, order): (&DsoShadows, &ScanOrder),
    file_seeds: &mut [FileSeed<'link, 'table>],
    scan: &mut Option<DemandScan>,
) -> Vec<HeldReferences<'link, 'table>> {
    // Only a library a reference of which would still extract something is
    // asked: every definition is applied, so the rest extract nothing.
    let mut held: Vec<HeldReferences<'link, 'table>> = file_seeds
        .iter_mut()
        .enumerate()
        .filter(|(library, seed)| {
            seed.as_needed
                && seed
                    .queue
                    .iter()
                    .any(|entry| keeps_seed(entry) && !shadows.hides(entry, *library, order))
        })
        .map(|(library, seed)| HeldReferences {
            library,
            seed: FileSeed {
                queue: std::mem::take(&mut seed.queue),
                names: std::mem::take(&mut seed.names),
                ..FileSeed::default()
            },
        })
        .collect();
    if held.is_empty() {
        return held;
    }
    let libraries: Vec<usize> = held.iter().map(|library| library.library).collect();
    let demanded = as_needed_libraries_demanded(name_hash_keys, files, &libraries, live, scan);
    let mut demanded = demanded.into_iter();
    held.retain_mut(|library| {
        if demanded.next() != Some(true) {
            return true;
        }
        // Give a demanded library its references back, in place.
        let seed = &mut file_seeds[library.library];
        seed.queue = std::mem::take(&mut library.seed.queue);
        seed.names = std::mem::take(&mut library.seed.names);
        false
    });
    held
}

/// Queue the held references of each library a member extracted since now
/// needs. Returns whether there is more to drain.
fn release_needed_libraries<'link, 'table, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    shadows: &DsoShadows,
    want_why: bool,
    held: &mut Vec<HeldReferences<'link, 'table>>,
    scan: &mut Option<DemandScan>,
    worklist: &mut Worklist<'link, 'table>,
) -> bool {
    // A library whose references the drain has since settled extracts
    // nothing either way.
    let order = worklist.lazy.order();
    held.retain(|library| {
        library
            .seed
            .queue
            .iter()
            .any(|entry| keeps_seed(entry) && !shadows.hides(entry, library.library, order))
    });
    if held.is_empty() {
        return false;
    }
    let libraries: Vec<usize> = held.iter().map(|library| library.library).collect();
    let demanded =
        as_needed_libraries_demanded(name_hash_keys, files, &libraries, &worklist.live, scan);
    let mut demanded = demanded.into_iter();
    worklist.queue.clear();
    worklist.causes.clear();
    held.retain(|library| {
        if demanded.next() != Some(true) {
            return true;
        }
        let referrer = WhyReferrer::File(FileId::from_usize_unchecked(library.library));
        for (index, entry) in library.seed.queue.iter().enumerate() {
            if keeps_seed(entry) && !shadows.hides(entry, library.library, worklist.lazy.order()) {
                worklist.queue.push(*entry);
                if want_why {
                    worklist.causes.push((library.seed.names[index], referrer));
                }
            }
        }
        false
    });
    !worklist.queue.is_empty()
}

fn collect_lazy_metadata<'link, T: ExtractionInput<'link>>(
    files: &[T],
    pre: Option<&PreParsed<'link>>,
) -> Vec<(&'link [GsymMeta], usize)> {
    // Counting each member's definitions walks every lazy symbol: Godot's
    // archives hold thousands of members, so count them in parallel.
    files
        .par_iter()
        .enumerate()
        .map(|(index, file)| {
            let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = file.extraction_view()
            else {
                return (&[][..], 0);
            };
            debug_assert_eq!(syms.len(), meta.len());
            let definition_count = syms
                .iter()
                .filter(|&&symbol| {
                    matches!(
                        symbol,
                        LazySym::Def(_) | LazySym::Common(_) | LazySym::StrongDef(_)
                    )
                })
                .count();
            if let Some(parsed) = pre {
                parsed.remember_globals(index, meta);
            }
            (meta, definition_count)
        })
        .collect()
}

fn seed_command_line<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    name_hash_keys: &NameHashKeys,
    undefined: &[String],
    want_why: bool,
    worklist: &mut Worklist<'link, '_>,
) {
    // GNU does not apply --wrap to option-level -u names.
    for name in undefined {
        let name: &'link [u8] = storage.retain(name.clone().into_bytes());
        let Some(entry) = worklist.lazy.entry(
            name_hash(name),
            name_confirm(name_hash_keys, name),
            name.len(),
        ) else {
            continue;
        };
        worklist.queue.push(QueueEntry::new(entry, false));
        if want_why {
            worklist.causes.push((name, WhyReferrer::CommandLine));
        }
    }
}

/// Drop command-line roots that an input defines. The drain extracts for
/// every queued plain reference, so a root needs a provider only if no
/// input defines its name, as for an object's references.
fn drop_defined_command_line_seeds(worklist: &mut Worklist<'_, '_>, count: usize, want_why: bool) {
    let keep: Vec<bool> = worklist.queue[..count]
        .iter()
        .map(|entry| entry.entry.state_and_members().0 == NO_DEF)
        .collect();
    if keep.iter().all(|&kept| kept) {
        return;
    }
    let mut index = 0;
    worklist.queue.retain(|_| {
        index += 1;
        keep.get(index - 1).copied().unwrap_or(true)
    });
    if want_why {
        let mut index = 0;
        worklist.causes.retain(|_| {
            index += 1;
            keep.get(index - 1).copied().unwrap_or(true)
        });
    }
}

fn seed_merge_is_parallel(file_seeds: &[FileSeed<'_, '_>]) -> bool {
    let seeds: usize = file_seeds
        .iter()
        .map(|file| file.definitions.len() + file.queue.len())
        .sum();
    EXTRACTION.parallel_seed_merge(seeds)
}

fn apply_definitions(file_seeds: &[FileSeed<'_, '_>]) {
    // Definition states form a monotone max lattice, so this fold is order
    // independent and runs per file in parallel.
    let apply_file = |file: &FileSeed<'_, '_>| {
        for definition in &file.definitions {
            definition.apply();
        }
    };
    if seed_merge_is_parallel(file_seeds) {
        file_seeds.par_iter().for_each(apply_file);
    } else {
        file_seeds.iter().for_each(apply_file);
    }
}

fn queue_file_seeds<'link, 'table>(
    file_seeds: Vec<FileSeed<'link, 'table>>,
    shadows: &DsoShadows,
    order: &ScanOrder,
    want_why: bool,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
) {
    let parallel = seed_merge_is_parallel(&file_seeds);
    // Queue seeds remain in file/symbol order: each file filters its own
    // after every definition.
    let filter = |file_index: usize, file: &FileSeed<'link, 'table>| {
        let referrer = WhyReferrer::File(FileId::from_usize_unchecked(file_index));
        let mut entries = Vec::new();
        let mut file_causes = Vec::new();
        for (symbol_index, entry) in file.queue.iter().enumerate() {
            let keep = keeps_seed(entry) && !shadows.hides(entry, file_index, order);
            if keep {
                entries.push(*entry);
                if want_why {
                    file_causes.push((file.names[symbol_index], referrer));
                }
            }
        }
        (entries, file_causes)
    };
    if !parallel {
        for (file_index, file) in file_seeds.iter().enumerate() {
            let (entries, file_causes) = filter(file_index, file);
            queue.extend(entries);
            causes.extend(file_causes);
        }
        return;
    }
    let kept: Vec<(Vec<QueueEntry<'table>>, Vec<Cause<'link>>)> = file_seeds
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| filter(file_index, file))
        .collect();
    let (entries, file_causes): (Vec<_>, Vec<_>) = kept.into_iter().unzip();
    queue.extend(bald_parallel_write::par_flatten(entries));
    causes.extend(bald_parallel_write::par_flatten(file_causes));
}

/// Whether a seed reference still needs a provider once every definition is
/// applied. A hidden or protected one needs a definition in the output, as
/// in GNU ld and lld, so a shared library's does not count.
#[inline]
fn keeps_seed(entry: &QueueEntry<'_>) -> bool {
    if entry.local {
        return entry.entry.regular_state() == NO_DEF;
    }
    let (state, _, _) = entry.entry.state_and_members();
    if entry.upgrade_common {
        state != REAL_DEF
    } else {
        state == NO_DEF
    }
}

/// Every lazy member's symbols, resolved against the extraction table in
/// symbol order. Undefined names are resolved after --wrap renaming. A large
/// table resolves every member up front, in parallel; otherwise a member is
/// resolved when the drain first scans it, so the many never extracted cost
/// nothing.
struct ResolvedMembers<'r, 'link, 'table> {
    starts: Vec<usize>,
    entries: Vec<Option<EntryRef<'table>>>,
    on_demand: Option<OnDemand<'r, 'link, 'table>>,
}

struct OnDemand<'r, 'link, 'table> {
    cells: Vec<std::sync::OnceLock<Box<[Option<EntryRef<'table>>]>>>,
    syms: Vec<&'link [LazySym<'link>]>,
    resolver: MemberResolver<'r, 'link, 'table>,
}

struct MemberResolver<'r, 'link, 'table> {
    name_hash_keys: &'r NameHashKeys,
    lazy_metadata: &'r [(&'link [GsymMeta], usize)],
    lazy: &'table LazyTable,
    rename: &'r (dyn Fn(&[u8]) -> Option<&'link [u8]> + Sync),
    has_wrap: bool,
    shadows: &'r DsoShadows,
}

impl<'link, 'table> MemberResolver<'_, 'link, 'table> {
    fn resolve(
        &self,
        index: usize,
        syms: &[LazySym<'link>],
        slots: &mut [Option<EntryRef<'table>>],
    ) {
        // Static links keep the existing loop: no per-symbol shadow test.
        if self.shadows.is_empty() {
            self.resolve_with::<false>(index, syms, slots);
        } else {
            self.resolve_with::<true>(index, syms, slots);
        }
    }

    fn resolve_with<const SHADOWS: bool>(
        &self,
        index: usize,
        syms: &[LazySym<'link>],
        slots: &mut [Option<EntryRef<'table>>],
    ) {
        let metadata = self.lazy_metadata[index].0;
        for ((slot, symbol), meta) in slots.iter_mut().zip(syms).zip(metadata) {
            *slot = match *symbol {
                LazySym::WeakUndef(_) => None,
                LazySym::StrongUndef(name) if self.has_wrap => match (self.rename)(name) {
                    Some(renamed) => self.lazy.entry(
                        name_hash(renamed),
                        name_confirm(self.name_hash_keys, renamed),
                        renamed.len(),
                    ),
                    None => self.lazy.entry(meta.h, meta.c, name.len()),
                },
                LazySym::StrongUndef(name)
                | LazySym::Common(name)
                | LazySym::Def(name)
                | LazySym::StrongDef(name) => self.lazy.entry(meta.h, meta.c, name.len()),
            };
            if SHADOWS
                && matches!(symbol, LazySym::StrongUndef(_))
                && slot.is_some_and(|entry| {
                    let reference = QueueEntry {
                        local: meta.flags & GsymMeta::LOCAL_REFERENCE != 0,
                        ..QueueEntry::picked(entry, self.lazy.pick(entry, index))
                    };
                    self.shadows.hides(&reference, index, self.lazy.order())
                })
            {
                *slot = None;
            }
        }
    }
}

impl<'table> ResolvedMembers<'_, '_, 'table> {
    fn member(&self, index: usize) -> &[Option<EntryRef<'table>>] {
        match &self.on_demand {
            None => &self.entries[self.starts[index]..self.starts[index + 1]],
            Some(on_demand) => on_demand.cells[index].get_or_init(|| {
                let syms = on_demand.syms[index];
                let mut slots = vec![None; syms.len()].into_boxed_slice();
                on_demand.resolver.resolve(index, syms, &mut slots);
                slots
            }),
        }
    }
}

fn resolve_lazy_members<'r, 'link, 'table, T: ExtractionInput<'link>>(
    files: &[T],
    resolver: MemberResolver<'r, 'link, 'table>,
) -> ResolvedMembers<'r, 'link, 'table> {
    let total: usize = resolver
        .lazy_metadata
        .iter()
        .map(|(metadata, _)| metadata.len())
        .sum();
    if EXTRACTION.eager_member_resolution(total) {
        resolve_eagerly(files, resolver)
    } else {
        resolve_on_demand(files, resolver)
    }
}

fn lazy_syms<'link, T: ExtractionInput<'link>>(file: &T) -> &'link [LazySym<'link>] {
    match file.extraction_view() {
        ExtractionView::Summary {
            syms, lazy: true, ..
        } => syms,
        _ => &[],
    }
}

fn resolve_on_demand<'r, 'link, 'table, T: ExtractionInput<'link>>(
    files: &[T],
    resolver: MemberResolver<'r, 'link, 'table>,
) -> ResolvedMembers<'r, 'link, 'table> {
    ResolvedMembers {
        starts: Vec::new(),
        entries: Vec::new(),
        on_demand: Some(OnDemand {
            cells: (0..files.len())
                .map(|_| std::sync::OnceLock::new())
                .collect(),
            syms: files.iter().map(lazy_syms).collect(),
            resolver,
        }),
    }
}

fn resolve_eagerly<'r, 'link, 'table, T: ExtractionInput<'link>>(
    files: &[T],
    resolver: MemberResolver<'r, 'link, 'table>,
) -> ResolvedMembers<'r, 'link, 'table> {
    let mut starts = Vec::with_capacity(files.len() + 1);
    let mut total = 0usize;
    for &(metadata, _) in resolver.lazy_metadata {
        starts.push(total);
        total += metadata.len();
    }
    starts.push(total);
    let mut entries = vec![None; total];
    let mut rest = entries.as_mut_slice();
    let mut slots = Vec::with_capacity(files.len());
    for &(metadata, _) in resolver.lazy_metadata {
        let (head, tail) = std::mem::take(&mut rest).split_at_mut(metadata.len());
        slots.push(head);
        rest = tail;
    }
    slots
        .into_par_iter()
        .zip(files)
        .enumerate()
        .for_each(|(index, (slots, file))| {
            resolver.resolve(index, lazy_syms(file), slots);
        });
    ResolvedMembers {
        starts,
        entries,
        on_demand: None,
    }
}

fn drain_with_pipeline<'link, 'table, T, R>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    resolved: &ResolvedMembers<'_, 'link, 'table>,
    rename: &R,
    want_why: bool,
    pipeline: Pipeline<'_, 'link>,
    worklist: &mut Worklist<'link, 'table>,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let Pipeline {
        pre,
        on_parsed,
        why,
        chosen,
    } = pipeline;
    match pre {
        Some(parsed) => rayon::scope(|scope| {
            let mut extracted_bytes = 0usize;
            let spawned = Cell::new(false);
            drain(
                files,
                resolved,
                rename,
                want_why,
                (why, chosen),
                worklist,
                &spawned,
                |member, name, data| {
                    extracted_bytes += data.len();
                    if EXTRACTION.spawn_parsed_member(extracted_bytes, data.len()) {
                        spawned.set(true);
                        scope.spawn(move |_| {
                            if let Some(object) = parsed.fill(
                                storage,
                                member,
                                name,
                                data,
                                files[member].archive_name_len(),
                            ) && let Some(analyze) = on_parsed
                            {
                                analyze(member, object);
                            }
                        });
                    }
                },
            )
        }),
        None => drain(
            files,
            resolved,
            rename,
            want_why,
            (why, chosen),
            worklist,
            &Cell::new(false),
            |_, _, _| {},
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the drain keeps its tables, reporting and pool choice explicit"
)]
fn drain<'link, 'table, T, R, S>(
    files: &[T],
    resolved: &ResolvedMembers<'_, 'link, 'table>,
    rename: &R,
    want_why: bool,
    (mut why, chosen): (Option<&mut Vec<WhyExtract<'link>>>, &mut Chosen),
    worklist: &mut Worklist<'link, 'table>,
    own_pool: &Cell<bool>,
    mut spawn: S,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    S: FnMut(usize, &'link str, &'link [u8]),
{
    let members = |index: usize| match files[index].extraction_view() {
        ExtractionView::Summary {
            syms,
            meta,
            lazy: true,
            ..
        } => Some((syms, meta, resolved.member(index))),
        _ => None,
    };
    bald_resolve_extract_drain::drain(
        &members,
        rename,
        want_why,
        DrainState {
            lazy: worklist.lazy,
            queue: &mut worklist.queue,
            causes: &mut worklist.causes,
            live: &mut worklist.live,
            chosen,
            own_pool,
            read_definitions: &worklist.read_definitions,
        },
        |member, cause| {
            worklist.order.push(member);
            if let Some(records) = why.as_deref_mut()
                && let Some((symbol, referrer)) = cause
            {
                records.push(WhyExtract {
                    member: FileId::from_usize_unchecked(member),
                    referrer,
                    symbol,
                });
            }
            if let ExtractionView::Summary {
                name,
                data,
                lazy: true,
                ..
            } = files[member].extraction_view()
            {
                spawn(member, name, data);
            }
        },
    )
}

#[cfg(test)]
#[path = "../tests/support/engine.rs"]
mod tests;
