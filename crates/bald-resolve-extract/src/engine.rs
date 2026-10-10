use anyhow::{Context, Result};
use rayon::prelude::*;
use std::cell::Cell;

use bald_elf::STB_WEAK;
use bald_elf_abi::Sym;
use bald_input_materialize::PreParsed;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, GsymMeta, LazySym, ObjectFile};
use bald_resolve_lazy_table::{
    EntryRef, LazyMatch, LazyTable, build_lazy_table, raise_definition_state,
};
use bald_resolve_types::{name_confirm, name_hash};

use bald_performance_policy::extraction::PRODUCTION as EXTRACTION;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, WhyExtract, WhyReferrer};

use bald_resolve_extract_drain::{
    COMMON_DEF, Cause, DrainState, NO_DEF, QueueEntry, REAL_DEF, WEAK_DEF,
};

#[derive(Clone, Copy)]
struct DefinitionSeed<'table> {
    target: &'table std::sync::atomic::AtomicU8,
    state: u8,
}

impl<'table> DefinitionSeed<'table> {
    fn new(target: LazyMatch<'table>, state: u8) -> Self {
        Self {
            target: target.state,
            state,
        }
    }

    #[inline]
    fn apply(&self) {
        raise_definition_state(self.target, self.state);
    }
}

#[derive(Default)]
struct FileSeed<'link, 'table> {
    definitions: Vec<DefinitionSeed<'table>>,
    queue: Vec<QueueEntry<'table>>,
    /// Lockstep with `queue`, and populated only under --why-extract.
    names: Vec<&'link [u8]>,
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
}

pub(super) fn select_live_inputs<'link, T: ExtractionInput<'link>>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Vec<bool>> {
    u32::try_from(files.len()).context("linker input count exceeds u32")?;
    let name_hash_keys = storage.name_hash().keys();
    let want_why = why.is_some();
    let live: Vec<bool> = files
        .iter()
        .map(|file| {
            !matches!(
                file.extraction_view(),
                ExtractionView::Summary { lazy: true, .. }
            )
        })
        .collect();
    if live.iter().all(|is_live| *is_live) {
        return Ok(live);
    }
    let wrap_rename = bald_resolve_types::build_wrap_rename(storage, wrap);
    let rename = |name: &[u8]| wrap_rename.get(name).copied();
    let lazy_metadata = collect_lazy_metadata(files, pre);
    let lazy = build_lazy_table(name_hash_keys, files, &lazy_metadata);
    // Resolve lazy members' symbols against the table (see ResolvedMembers);
    // the drain then follows entries instead of probing names.
    let resolved = resolve_lazy_members(
        files,
        MemberResolver {
            name_hash_keys,
            lazy_metadata: &lazy_metadata,
            lazy: &lazy,
            rename: &rename,
            has_wrap: !wrap_rename.is_empty(),
        },
    );
    let mut worklist = Worklist {
        lazy: &lazy,
        queue: Vec::new(),
        causes: Vec::new(),
        live,
    };
    seed_command_line(storage, name_hash_keys, undefined, want_why, &mut worklist);
    let command_line_seeds = worklist.queue.len();
    let file_seeds = collect_eager_seeds(
        name_hash_keys,
        files,
        worklist.lazy,
        &rename,
        !wrap_rename.is_empty(),
        want_why,
    );
    merge_file_seeds(
        file_seeds,
        want_why,
        &mut worklist.queue,
        &mut worklist.causes,
    );
    drop_defined_command_line_seeds(&mut worklist, command_line_seeds, want_why);
    drain_with_pipeline(
        storage,
        files,
        &resolved,
        &rename,
        want_why,
        Pipeline {
            pre,
            on_parsed,
            why,
        },
        &mut worklist,
    )?;
    Ok(worklist.live)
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

fn collect_eager_seeds<'link, 'table, T, R>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
) -> Vec<FileSeed<'link, 'table>>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let mut seed = FileSeed::default();
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    collect_object_seed(
                        name_hash_keys,
                        object,
                        lazy,
                        rename,
                        has_wrap,
                        want_why,
                        &mut seed,
                    );
                }
                ExtractionView::Summary {
                    syms,
                    meta,
                    lazy: false,
                    ..
                } => {
                    collect_summary_seed(
                        name_hash_keys,
                        syms,
                        meta,
                        lazy,
                        rename,
                        has_wrap,
                        want_why,
                        &mut seed,
                    );
                }
                ExtractionView::Dso(dso) => {
                    collect_dso_definitions(name_hash_keys, dso, file_index, lazy, &mut seed);
                    // GNU ld extracts archive members for what a shared
                    // library needs defined, as for an object's references.
                    for &name in &dso.strong_undefs {
                        if let Some(target) = lazy.entry(
                            name_hash(name),
                            name_confirm(name_hash_keys, name),
                            name.len(),
                        ) {
                            seed.queue.push(QueueEntry::new(target, false));
                            if want_why {
                                seed.names.push(name);
                            }
                        }
                    }
                }
                ExtractionView::Summary { lazy: true, .. } => {}
            }
            debug_assert!(!want_why || seed.names.len() == seed.queue.len());
            seed
        })
        .collect()
}

fn collect_object_seed<'link, 'table, R>(
    name_hash_keys: &NameHashKeys,
    object: &ObjectFile<'link>,
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) where
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let first_global = object.first_global.min(object.symbols.len());
    let metadata = object.gsym_meta_all();
    if !has_wrap {
        // Drive the ordinary path from compact metadata. Most symbols die at
        // the Bloom before the larger Sym and string-table streams are read.
        for index in 0..object.symbols.len() - first_global {
            let hash = match metadata.get(index) {
                Some(meta) => meta.h,
                None => {
                    object
                        .sym_name_hashed2_at(name_hash_keys, first_global + index)
                        .1
                }
            };
            if !lazy.may_contain(hash) {
                continue;
            }
            let symbol = &object.symbols[first_global + index];
            let (name, hash, confirm) =
                object.sym_name_hashed2_at(name_hash_keys, first_global + index);
            let Some(target) = lazy.entry(hash, confirm, name.len()) else {
                continue;
            };
            record_object_hit(symbol, name, target, want_why, seed);
        }
        return;
    }
    for index in 0..object.symbols.len() - first_global {
        let symbol = &object.symbols[first_global + index];
        let (mut name, mut hash, mut confirm) =
            object.sym_name_hashed2_at(name_hash_keys, first_global + index);
        if symbol.is_undef()
            && let Some(renamed) = rename(name)
        {
            name = renamed;
            hash = name_hash(renamed);
            confirm = name_confirm(name_hash_keys, renamed);
        }
        if !lazy.may_contain(hash) {
            continue;
        }
        let Some(target) = lazy.entry(hash, confirm, name.len()) else {
            continue;
        };
        record_object_hit(symbol, name, target, want_why, seed);
    }
}

#[inline(always)]
fn record_object_hit<'link, 'table>(
    symbol: &Sym,
    name: &'link [u8],
    target: EntryRef<'table>,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    if symbol.is_undef() {
        if symbol.binding() != STB_WEAK {
            seed.queue.push(QueueEntry::new(target, false));
            if want_why {
                seed.names.push(name);
            }
        }
    } else if symbol.is_common() {
        seed.definitions
            .push(DefinitionSeed::new(target.as_match(), COMMON_DEF));
        seed.queue.push(QueueEntry::new(target, true));
        if want_why {
            seed.names.push(name);
        }
    } else {
        let state = if symbol.binding() == STB_WEAK {
            WEAK_DEF
        } else {
            REAL_DEF
        };
        seed.definitions
            .push(DefinitionSeed::new(target.as_match(), state));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "summary scanning keeps independent hash, rename, and reporting inputs explicit"
)]
fn collect_summary_seed<'link, 'table, R>(
    name_hash_keys: &NameHashKeys,
    symbols: &[LazySym<'link>],
    metadata: &[GsymMeta],
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    debug_assert_eq!(symbols.len(), metadata.len());
    for (symbol, meta) in symbols.iter().zip(metadata) {
        if has_wrap
            && let LazySym::StrongUndef(name) = *symbol
            && let Some(renamed) = rename(name)
        {
            let (hash, confirm) = (name_hash(renamed), name_confirm(name_hash_keys, renamed));
            if let Some(entry) = lazy.entry(hash, confirm, renamed.len()) {
                seed.queue.push(QueueEntry::new(entry, false));
                if want_why {
                    seed.names.push(renamed);
                }
            }
            continue;
        }
        let (name, state, upgrade) = match *symbol {
            LazySym::StrongUndef(name) => (name, NO_DEF, false),
            LazySym::WeakUndef(_) => continue,
            LazySym::Common(name) => (name, COMMON_DEF, true),
            LazySym::Def(name) => (name, WEAK_DEF, false),
            LazySym::StrongDef(name) => (name, REAL_DEF, false),
        };
        let Some(target) = lazy.entry(meta.h, meta.c, name.len()) else {
            continue;
        };
        // A definition raises its state; a strong reference, and a common
        // that a real definition may still upgrade, queues a lookup.
        if state != NO_DEF {
            seed.definitions
                .push(DefinitionSeed::new(target.as_match(), state));
        }
        if state == NO_DEF || upgrade {
            seed.queue.push(QueueEntry::new(target, upgrade));
            if want_why {
                seed.names.push(name);
            }
        }
    }
}

fn collect_dso_definitions<'link, 'table>(
    name_hash_keys: &NameHashKeys,
    dso: &bald_dynamic::SharedObject<'link>,
    file_index: usize,
    lazy: &'table LazyTable,
    seed: &mut FileSeed<'link, 'table>,
) {
    for name in dso.defs.keys() {
        // A later DSO must not suppress an earlier archive's provider.
        if let Some(target) = lazy.find_name(name_hash_keys, name)
            && file_index < target.member.index()
        {
            seed.definitions.push(DefinitionSeed::new(target, REAL_DEF));
        }
    }
}

fn merge_file_seeds<'link, 'table>(
    file_seeds: Vec<FileSeed<'link, 'table>>,
    want_why: bool,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
) {
    let seeds: usize = file_seeds
        .iter()
        .map(|file| file.definitions.len() + file.queue.len())
        .sum();
    if !EXTRACTION.parallel_seed_merge(seeds) {
        for file in &file_seeds {
            for definition in &file.definitions {
                definition.apply();
            }
        }
        for (file_index, file) in file_seeds.iter().enumerate() {
            let referrer = WhyReferrer::File(FileId::from_usize_unchecked(file_index));
            for (symbol_index, entry) in file.queue.iter().enumerate() {
                if keeps_seed(entry) {
                    queue.push(*entry);
                    if want_why {
                        causes.push((file.names[symbol_index], referrer));
                    }
                }
            }
        }
        return;
    }
    // Definition states form a monotone max lattice, so this fold is order
    // independent and runs per file in parallel. Queue seeds remain in
    // file/symbol order: each file filters its own after every definition.
    file_seeds.par_iter().for_each(|file| {
        for definition in &file.definitions {
            definition.apply();
        }
    });
    let kept: Vec<(Vec<QueueEntry<'table>>, Vec<Cause<'link>>)> = file_seeds
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let referrer = WhyReferrer::File(FileId::from_usize_unchecked(file_index));
            let mut entries = Vec::new();
            let mut file_causes = Vec::new();
            for (symbol_index, entry) in file.queue.iter().enumerate() {
                if keeps_seed(entry) {
                    entries.push(*entry);
                    if want_why {
                        file_causes.push((file.names[symbol_index], referrer));
                    }
                }
            }
            (entries, file_causes)
        })
        .collect();
    let (entries, file_causes): (Vec<_>, Vec<_>) = kept.into_iter().unzip();
    queue.extend(bald_parallel_write::par_flatten(entries));
    causes.extend(bald_parallel_write::par_flatten(file_causes));
}

/// Whether a seed reference still needs a provider once every definition is
/// applied.
#[inline]
fn keeps_seed(entry: &QueueEntry<'_>) -> bool {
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
}

impl<'link, 'table> MemberResolver<'_, 'link, 'table> {
    fn resolve(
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
                why,
                worklist,
                &spawned,
                |member, name, data| {
                    extracted_bytes += data.len();
                    if EXTRACTION.spawn_parsed_member(extracted_bytes, data.len()) {
                        spawned.set(true);
                        scope.spawn(move |_| {
                            if let Some(object) = parsed.fill(storage, member, name, data)
                                && let Some(analyze) = on_parsed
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
            why,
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
    mut why: Option<&mut Vec<WhyExtract<'link>>>,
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
            syms, lazy: true, ..
        } => Some((syms, resolved.member(index))),
        _ => None,
    };
    bald_resolve_extract_drain::drain(
        &members,
        rename,
        want_why,
        DrainState {
            queue: &mut worklist.queue,
            causes: &mut worklist.causes,
            live: &mut worklist.live,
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
mod tests {
    use super::*;
    use bald_input_name::NameHashContext;
    use bald_input_types::LoadedFile;

    /// Members resolved on demand, as small archive sets are, match the eager
    /// parallel resolution large ones take, --wrap renaming included.
    #[test]
    fn on_demand_member_resolution_matches_eager() {
        let context = NameHashContext::default();
        let keys = context.keys();
        let meta = |name: &[u8]| GsymMeta {
            len: name.len() as u32,
            flags: 0,
            h: name_hash(name),
            c: name_confirm(keys, name),
        };
        let first_syms = [
            LazySym::StrongDef(b"alpha"),
            LazySym::StrongUndef(b"beta"),
            LazySym::WeakUndef(b"gamma"),
            LazySym::StrongUndef(b"wrapped"),
        ];
        let second_syms = [LazySym::StrongDef(b"beta"), LazySym::Def(b"__wrap_wrapped")];
        let first_meta: Vec<GsymMeta> = [&b"alpha"[..], b"beta", b"gamma", b"wrapped"]
            .iter()
            .map(|name| meta(name))
            .collect();
        let second_meta: Vec<GsymMeta> = [&b"beta"[..], b"__wrap_wrapped"]
            .iter()
            .map(|name| meta(name))
            .collect();
        let files = [
            LoadedFile::Lazy {
                name: "a.a(first.o)",
                data: &[],
                syms: &first_syms,
                meta: &first_meta,
            },
            LoadedFile::Lazy {
                name: "a.a(second.o)",
                data: &[],
                syms: &second_syms,
                meta: &second_meta,
            },
        ];
        let lazy_metadata = [(&first_meta[..], 1), (&second_meta[..], 2)];
        let table = build_lazy_table(keys, &files, &lazy_metadata);
        let rename = |name: &[u8]| (name == b"wrapped").then_some(&b"__wrap_wrapped"[..]);
        let resolver = || MemberResolver {
            name_hash_keys: keys,
            lazy_metadata: &lazy_metadata,
            lazy: &table,
            rename: &rename,
            has_wrap: true,
        };
        let eager = resolve_eagerly(&files, resolver());
        let on_demand = resolve_on_demand(&files, resolver());
        // A handful of symbols is the on-demand route's territory.
        assert!(resolve_lazy_members(&files, resolver()).on_demand.is_some());
        let keys_of = |members: &[Option<EntryRef<'_>>]| -> Vec<Option<usize>> {
            members
                .iter()
                .map(|entry| entry.map(EntryRef::key))
                .collect()
        };
        for index in 0..files.len() {
            assert_eq!(
                keys_of(on_demand.member(index)),
                keys_of(eager.member(index))
            );
        }
        let first = keys_of(eager.member(0));
        // The weak reference resolves to nothing; the wrapped one to its
        // __wrap_ definition in the second member.
        assert!(first[2].is_none());
        assert_eq!(first[3], keys_of(eager.member(1))[1]);
    }

    #[test]
    fn route_filter_collisions_still_require_keyed_name_identity() {
        let context = NameHashContext::default();
        let keys = context.keys();
        let mut first = [b'x'; 40];
        let mut collision = first;
        // Outside the beginning/middle/end words sampled by name_hash.
        first[10] = b'a';
        collision[10] = b'b';
        let hash = name_hash(&first);
        let confirm = name_confirm(keys, &first);
        assert_eq!(hash, name_hash(&collision));
        assert_ne!(confirm, name_confirm(keys, &collision));

        let symbols = [LazySym::StrongDef(&first)];
        let metadata = [GsymMeta {
            len: first.len() as u32,
            flags: 0,
            h: hash,
            c: confirm,
        }];
        let files = [LoadedFile::Lazy {
            name: "archive(member)",
            data: &[],
            syms: &symbols,
            meta: &metadata,
        }];
        let table = build_lazy_table(keys, &files, &[(&metadata, 1)]);
        assert!(table.may_contain(hash));
        let hit = table.find_name(keys, &first).unwrap();
        raise_definition_state(hit.state, REAL_DEF);
        let cached = table.find(hash, confirm, first.len()).unwrap();
        assert_eq!(
            cached.state.load(std::sync::atomic::Ordering::Relaxed),
            REAL_DEF
        );
        assert!(table.find_name(keys, &collision).is_none());
        assert!(table.find_name(keys, b"unrelated").is_none());
    }
}
