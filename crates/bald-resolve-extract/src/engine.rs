use anyhow::{Context, Result};
use rayon::prelude::*;
use std::cell::Cell;

use bald_input_materialize::PreParsed;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, GsymMeta, LazySym, ObjectFile};
use bald_resolve_extract_demand::{DemandScan, as_needed_libraries_demanded};
use bald_resolve_extract_seeds::{FileSeed, collect_eager_seeds};
use bald_resolve_lazy_table::order::ScanOrder;
use bald_resolve_lazy_table::{EntryRef, LazyTable, build_lazy_table};
use bald_resolve_types::{name_confirm, name_hash};

use crate::{LtoObjects, Roots};
use bald_performance_policy::extraction::PRODUCTION as EXTRACTION;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyExtract, WhyReferrer};
use rustc_hash::{FxHashMap, FxHashSet};
use std::ops::Range;

use bald_resolve_extract_drain::{Cause, Chosen, DrainState, NO_DEF, QueueEntry, REAL_DEF};

/// Where a shared library or an object defines a name after an archive that
/// provides it. GNU ld scans an archive only at its position, and lld lets
/// the later definition replace the lazy one: either way a reference read
/// after the input binds to it rather than extracting the earlier member.
/// One read before still extracts the member it picked if GNU ld's scan
/// reaches that first; otherwise GNU ld binds it to the definition, and so
/// does bald. Keyed by table entry, valued by the first such input's index.
#[derive(Default)]
struct DsoShadows {
    first: FxHashMap<usize, usize>,
    /// The same for objects alone: a hidden reference binds to no shared
    /// library's definition.
    regular: FxHashMap<usize, usize>,
    /// The LTO plugin's objects. They sit where the first IR file did, but
    /// a reference codegen added (a library call) is read after every
    /// input, as GNU ld's rescan and lld read it.
    lto_objects: Range<usize>,
    /// Entries the IR referenced itself; those keep the objects' position.
    lto_references: FxHashSet<usize>,
    /// Entries an --as-needed shared library defines after their first
    /// archive provider, which only a reference codegen added binds to.
    /// Filled only when there are LTO objects.
    codegen: FxHashSet<usize>,
    /// The same entries, valued by the last such library: a reference read
    /// before it binds to it, and so needs it, where GNU ld's scan reaches
    /// it before the member the reference picked.
    needed: FxHashMap<usize, usize>,
}

impl DsoShadows {
    /// Whether a plain reference from input `file` binds to a later input.
    #[inline]
    fn hides(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> bool {
        if entry.local {
            return self.hides_regular(entry, file, order);
        }
        // `codegen` holds only `needed`'s entries.
        if (self.first.is_empty() && self.needed.is_empty()) || entry.upgrade_common {
            return false;
        }
        let key = entry.entry.key();
        let added_by_codegen =
            || self.lto_objects.contains(&file) && !self.lto_references.contains(&key);
        let hidden = match self.first.get(&key) {
            Some(&library) => read_first(order, library, entry, file) || added_by_codegen(),
            None => self.codegen.contains(&key) && added_by_codegen(),
        };
        // Only a pick before the reference, or among several providers, can
        // come after a later library in the scan.
        hidden
            || ((entry.target() < file || entry.entry.multi())
                && self.needed.get(&key).is_some_and(|&library| {
                    library > file && read_first(order, library, entry, file)
                }))
    }

    /// Whether a non-default-visibility reference from input `file` binds to
    /// a later object.
    fn hides_regular(&self, entry: &QueueEntry<'_>, file: usize, order: &ScanOrder) -> bool {
        self.regular
            .get(&entry.entry.key())
            .is_some_and(|&object| read_first(order, object, entry, file))
    }
}

/// Whether GNU ld reads the input at `definer`, the first after the name's
/// first provider to define it, before the member a reference from input
/// `file` extracts: it is read already, or comes first in the scan from
/// `file`, or the scan never reaches the member (where lld takes it).
#[inline]
fn read_first(order: &ScanOrder, definer: usize, entry: &QueueEntry<'_>, file: usize) -> bool {
    let member = entry.target();
    definer < file
        || order.backward(member, file)
        || order.key(definer, file) < order.key(member, file)
}

struct Worklist<'link, 'table> {
    lazy: &'table LazyTable,
    queue: Vec<QueueEntry<'table>>,
    causes: Vec<Cause<'link>>,
    live: Vec<bool>,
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
) -> Result<Vec<bool>> {
    u32::try_from(files.len()).context("linker input count exceeds u32")?;
    let name_hash_keys = storage.name_hash().keys();
    let live = eager_inputs(files);
    if live.iter().all(|is_live| *is_live) {
        return Ok(live);
    }
    let Roots {
        undefined,
        wrap,
        lto,
    } = roots;
    let wrap_rename = bald_resolve_types::build_wrap_rename(storage, wrap);
    let rename = |name: &[u8]| wrap_rename.get(name).copied();
    let lazy_metadata = collect_lazy_metadata(files, pre);
    let lazy = build_lazy_table(name_hash_keys, files, &lazy_metadata);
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
    let selected = extract(&link, &lazy, live, &mut chosen, why.as_deref_mut())?;
    if !chosen.contested() {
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
    extract(&link, &lazy, eager_inputs(files), &mut chosen, why)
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
) -> Result<Vec<bool>>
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
    let want_why = why.is_some() || chosen.in_order();
    let mut worklist = Worklist {
        lazy,
        queue: Vec::new(),
        causes: Vec::new(),
        live,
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
    let shadows = dso_shadows(name_hash_keys, lazy, &file_seeds, lto, rename);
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
    for common in &deferred_commons {
        common.apply();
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
        if !release_needed_libraries(
            name_hash_keys,
            files,
            &shadows,
            want_why,
            &mut held,
            &mut scan,
            &mut worklist,
        ) {
            return Ok(worklist.live);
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

/// Gather the shared definitions that follow an archive provider.
fn dso_shadows<'link, R>(
    name_hash_keys: &NameHashKeys,
    lazy: &LazyTable,
    file_seeds: &[FileSeed<'link, '_>],
    lto: &LtoObjects<'_>,
    rename: &R,
) -> DsoShadows
where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let mut shadows = DsoShadows::default();
    for (file_index, file) in file_seeds.iter().enumerate() {
        for entry in &file.shadows {
            shadows.first.entry(entry.key()).or_insert(file_index);
            if !file.dso {
                shadows.regular.entry(entry.key()).or_insert(file_index);
            }
        }
        for entry in &file.codegen_shadows {
            shadows.needed.insert(entry.key(), file_index);
        }
        if lto.count != 0 {
            shadows
                .codegen
                .extend(file.codegen_shadows.iter().map(|entry| entry.key()));
        }
    }
    if (shadows.first.is_empty() && shadows.needed.is_empty()) || lto.count == 0 {
        return shadows;
    }
    shadows.lto_objects = lto.start..lto.start + lto.count;
    for name in lto.references {
        let name = rename(name.as_bytes()).unwrap_or(name.as_bytes());
        if let Some(entry) = lazy.entry_by_name(name_hash_keys, name) {
            shadows.lto_references.insert(entry.key());
        }
    }
    shadows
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
        if self.shadows.first.is_empty() && self.shadows.needed.is_empty() {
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
        },
        |member, cause| {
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
