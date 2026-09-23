use anyhow::{Context, Result};
use rayon::prelude::*;

use bald_elf::STB_WEAK;
use bald_elf_abi::Sym;
use bald_input_materialize::PreParsed;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, GsymMeta, LazySym, ObjectFile};
use bald_resolve_lazy_table::{
    EntryRef, LazyMatch, LazyTable, build_lazy_table, raise_definition_state,
};
use bald_resolve_types::{name_confirm, name_hash};

use bald_resolve_extract_types::ExtractionInput;
use bald_resolve_extract_types::ExtractionView;
use bald_resolve_extract_types::WhyExtract;
use bald_resolve_extract_types::WhyReferrer;

const NO_DEF: u8 = 0;
const WEAK_DEF: u8 = 1;
const COMMON_DEF: u8 = 2;
const REAL_DEF: u8 = 3;

type Cause<'link> = (&'link [u8], WhyReferrer);

/// A queued reference, already resolved to its extraction-table entry.
/// Names absent from the table can never extract a member and are not queued.
#[derive(Clone, Copy)]
struct QueueEntry<'table> {
    entry: EntryRef<'table>,
    upgrade_common: bool,
}

impl<'table> QueueEntry<'table> {
    fn new(entry: EntryRef<'table>, upgrade_common: bool) -> Self {
        Self {
            entry,
            upgrade_common,
        }
    }
}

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

struct FileSeed<'link, 'table> {
    definitions: Vec<DefinitionSeed<'table>>,
    queue: Vec<QueueEntry<'table>>,
    /// Lockstep with `queue`, and populated only under --why-extract.
    names: Vec<&'link [u8]>,
}

impl FileSeed<'_, '_> {
    fn new() -> Self {
        Self {
            definitions: Vec::new(),
            queue: Vec::new(),
            names: Vec::new(),
        }
    }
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
    let lazy = build_lazy_table(files, &lazy_metadata);
    // Resolve every lazy member's symbols against the table in parallel; the
    // serial drain then follows entries instead of probing names.
    let resolved = resolve_lazy_members(
        name_hash_keys,
        files,
        &lazy_metadata,
        &lazy,
        &rename,
        !wrap_rename.is_empty(),
    );
    let mut worklist = Worklist {
        lazy: &lazy,
        queue: Vec::new(),
        causes: Vec::new(),
        live,
    };
    seed_command_line(storage, name_hash_keys, undefined, want_why, &mut worklist);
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
    files
        .iter()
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
            let mut seed = FileSeed::new();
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
                    collect_dso_definitions(name_hash_keys, dso, file_index, lazy, &mut seed)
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
        match *symbol {
            LazySym::StrongUndef(_) => {
                seed.queue.push(QueueEntry::new(target, false));
                if want_why {
                    seed.names.push(name);
                }
            }
            LazySym::Common(_) => {
                seed.definitions
                    .push(DefinitionSeed::new(target.as_match(), state));
                seed.queue.push(QueueEntry::new(target, upgrade));
                if want_why {
                    seed.names.push(name);
                }
            }
            LazySym::Def(_) | LazySym::StrongDef(_) => {
                seed.definitions
                    .push(DefinitionSeed::new(target.as_match(), state));
            }
            LazySym::WeakUndef(_) => unreachable!(),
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
    // Definition states form a monotone max lattice, so this fold is order
    // independent. Queue seeds remain in file/symbol order.
    for file in &file_seeds {
        for definition in &file.definitions {
            definition.apply();
        }
    }
    for (file_index, file) in file_seeds.iter().enumerate() {
        for (symbol_index, entry) in file.queue.iter().enumerate() {
            let (state, _, _) = entry.entry.state_and_members();
            let keep = if entry.upgrade_common {
                state != REAL_DEF
            } else {
                state == NO_DEF
            };
            if keep {
                queue.push(*entry);
                if want_why {
                    causes.push((
                        file.names[symbol_index],
                        WhyReferrer::File(FileId::from_usize_unchecked(file_index)),
                    ));
                }
            }
        }
    }
}

/// Every lazy member's symbols, resolved against the extraction table in
/// symbol order. Undefined names are resolved after --wrap renaming.
struct ResolvedMembers<'table> {
    starts: Vec<usize>,
    entries: Vec<Option<EntryRef<'table>>>,
}

impl<'table> ResolvedMembers<'table> {
    fn member(&self, index: usize) -> &[Option<EntryRef<'table>>] {
        &self.entries[self.starts[index]..self.starts[index + 1]]
    }
}

fn resolve_lazy_members<'link, 'table, T, R>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
) -> ResolvedMembers<'table>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let mut starts = Vec::with_capacity(files.len() + 1);
    let mut total = 0usize;
    for &(metadata, _) in lazy_metadata {
        starts.push(total);
        total += metadata.len();
    }
    starts.push(total);
    let mut entries = vec![None; total];
    let mut rest = entries.as_mut_slice();
    let mut slots = Vec::with_capacity(files.len());
    for &(metadata, _) in lazy_metadata {
        let (head, tail) = std::mem::take(&mut rest).split_at_mut(metadata.len());
        slots.push(head);
        rest = tail;
    }
    slots
        .into_par_iter()
        .zip(files)
        .zip(lazy_metadata)
        .for_each(|((slots, file), &(metadata, _))| {
            let ExtractionView::Summary {
                syms, lazy: true, ..
            } = file.extraction_view()
            else {
                return;
            };
            for ((slot, symbol), meta) in slots.iter_mut().zip(syms).zip(metadata) {
                *slot = match *symbol {
                    LazySym::WeakUndef(_) => None,
                    LazySym::StrongUndef(name) if has_wrap => match rename(name) {
                        Some(renamed) => lazy.entry(
                            name_hash(renamed),
                            name_confirm(name_hash_keys, renamed),
                            renamed.len(),
                        ),
                        None => lazy.entry(meta.h, meta.c, name.len()),
                    },
                    LazySym::StrongUndef(name)
                    | LazySym::Common(name)
                    | LazySym::Def(name)
                    | LazySym::StrongDef(name) => lazy.entry(meta.h, meta.c, name.len()),
                };
            }
        });
    ResolvedMembers { starts, entries }
}

fn scan_member<'link, 'table, R>(
    symbols: &[LazySym<'link>],
    resolved: &[Option<EntryRef<'table>>],
    rename: &R,
    want_why: bool,
    referrer: WhyReferrer,
    worklist: &mut Worklist<'link, 'table>,
) -> Result<()>
where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    debug_assert_eq!(symbols.len(), resolved.len());
    let defined = |entry: Option<EntryRef<'table>>| entry.ok_or_else(missing_lazy_definition);
    for (index, (symbol, &entry)) in symbols.iter().zip(resolved).enumerate() {
        if let Some(Some(ahead)) = resolved.get(index + 8) {
            ahead.prefetch();
        }
        match *symbol {
            LazySym::StrongUndef(name) => {
                // A name absent from the table can never extract a member.
                let Some(entry) = entry else {
                    continue;
                };
                // Definition states only rise and members only become live,
                // so an entry the drain would already skip is never queued.
                let (state, any_member, _) = entry.state_and_members();
                if state != NO_DEF || worklist.live[any_member.index()] {
                    continue;
                }
                worklist.queue.push(QueueEntry::new(entry, false));
                if want_why {
                    worklist
                        .causes
                        .push((rename(name).unwrap_or(name), referrer));
                }
            }
            LazySym::WeakUndef(_) => {}
            LazySym::Common(name) => {
                let entry = defined(entry)?;
                raise_definition_state(entry.state(), COMMON_DEF);
                worklist.queue.push(QueueEntry::new(entry, true));
                if want_why {
                    worklist.causes.push((name, referrer));
                }
            }
            LazySym::Def(_) => raise_definition_state(defined(entry)?.state(), WEAK_DEF),
            LazySym::StrongDef(_) => raise_definition_state(defined(entry)?.state(), REAL_DEF),
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn missing_lazy_definition() -> anyhow::Error {
    bald_error::internal("lazy definition is missing from its extraction table")
}

fn drain_with_pipeline<'link, 'table, T, R>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    resolved: &ResolvedMembers<'table>,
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
            drain(
                files,
                resolved,
                rename,
                want_why,
                why,
                worklist,
                |member, name, data| {
                    extracted_bytes += data.len();
                    if bald_performance_policy::extraction::PRODUCTION
                        .spawn_parsed_member(extracted_bytes, data.len())
                    {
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
            |_, _, _| {},
        ),
    }
}

fn drain<'link, 'table, T, R, S>(
    files: &[T],
    resolved: &ResolvedMembers<'table>,
    rename: &R,
    want_why: bool,
    mut why: Option<&mut Vec<WhyExtract<'link>>>,
    worklist: &mut Worklist<'link, 'table>,
    mut spawn: S,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
    S: FnMut(usize, &'link str, &'link [u8]),
{
    let mut queue_head = 0usize;
    while queue_head < worklist.queue.len() {
        if let Some(ahead) = worklist.queue.get(queue_head + 16) {
            ahead.entry.prefetch();
        }
        let entry = worklist.queue[queue_head];
        queue_head += 1;
        let (state, any_member, real_member) = entry.entry.state_and_members();
        let member = if entry.upgrade_common {
            if state != COMMON_DEF {
                continue;
            }
            real_member
        } else {
            if state != NO_DEF {
                continue;
            }
            Some(any_member)
        };
        let Some(member) = member else {
            continue;
        };
        let member_index = member.index();
        if worklist.live[member_index] {
            continue;
        }
        worklist.live[member_index] = true;
        if let Some(records) = why.as_deref_mut() {
            let (symbol, referrer) = worklist.causes[queue_head - 1];
            records.push(WhyExtract {
                member: FileId::from_usize_unchecked(member_index),
                referrer,
                symbol,
            });
        }
        if let ExtractionView::Summary {
            syms,
            name,
            data,
            lazy: true,
            ..
        } = files[member_index].extraction_view()
        {
            scan_member(
                syms,
                resolved.member(member_index),
                rename,
                want_why,
                WhyReferrer::File(FileId::from_usize_unchecked(member_index)),
                worklist,
            )?;
            spawn(member_index, name, data);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_name::NameHashContext;
    use bald_input_types::LoadedFile;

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
            _pad: 0,
            h: hash,
            c: confirm,
        }];
        let files = [LoadedFile::Lazy {
            name: "archive(member)",
            data: &[],
            syms: &symbols,
            meta: &metadata,
        }];
        let table = build_lazy_table(&files, &[(&metadata, 1)]);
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
