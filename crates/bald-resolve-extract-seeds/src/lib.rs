//! The extraction seeds each eager input contributes: the definitions that
//! settle archive names before the drain, the references that queue
//! lookups, and the definitions that follow an archive's provider.

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use bald_dynamic::{DsoRef, DsoRefKind};
use bald_elf_abi::Sym;
use bald_elf_types::STB_WEAK;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym, ObjectFile};
use bald_resolve_extract_drain::{COMMON_DEF, NO_DEF, QueueEntry, REAL_DEF, WEAK_DEF};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::{EntryRef, LazyMatch, LazyTable, raise_definition_state};
use bald_resolve_types::{name_confirm, name_hash};

#[derive(Clone, Copy)]
pub struct DefinitionSeed<'table> {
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

    /// A shared library's definition, which only default-visibility
    /// references bind to.
    fn shared(target: EntryRef<'table>) -> Self {
        Self {
            target: target.shared_state(),
            state: REAL_DEF,
        }
    }

    #[inline]
    pub fn apply(&self) {
        raise_definition_state(self.target, self.state);
    }
}

#[derive(Default)]
pub struct FileSeed<'link, 'table> {
    pub definitions: Vec<DefinitionSeed<'table>>,
    pub queue: Vec<QueueEntry<'table>>,
    /// Lockstep with `queue`, and populated only under --why-extract.
    pub names: Vec<&'link [u8]>,
    /// Entries this input defines after their first archive provider: a
    /// reference read after the input binds to it rather than extracting.
    pub shadows: Vec<EntryRef<'table>>,
    /// The same from an --as-needed shared library: only a reference that
    /// LTO code generation added binds to it.
    pub codegen_shadows: Vec<EntryRef<'table>>,
    /// The input is a shared library.
    pub dso: bool,
    /// The input is a shared library linked --as-needed: its references
    /// extract members only once something before it needs the library.
    pub as_needed: bool,
    /// Commons read after their first provider, settled once every
    /// input's are known (`settle_late_commons`).
    pub late_commons: Vec<(EntryRef<'table>, &'link [u8])>,
}

pub fn collect_eager_seeds<'link, 'table, T, R>(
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
    let mut seeds: Vec<_> = files
        .par_iter()
        .enumerate()
        .map(|(file_index, file)| {
            let mut seed = FileSeed::default();
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    collect_object_seed(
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
                ExtractionView::Summary {
                    syms,
                    meta,
                    lazy: false,
                    ..
                } => {
                    collect_summary_seed(
                        name_hash_keys,
                        file_index,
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
                    seed.dso = true;
                    seed.as_needed = dso.as_needed;
                    collect_dso_definitions(name_hash_keys, dso, file_index, lazy, &mut seed);
                    // GNU ld extracts archive members for what a shared
                    // library needs defined, as for an object's references.
                    // A versioned need (`memset@GLIBC_2.2.5`) asks for another
                    // library's definition, so neither GNU ld nor lld extracts
                    // an archive's plain one for it.
                    let strong = dso.refs.iter().filter(|reference| {
                        matches!(reference.kind, DsoRefKind::Strong) && !reference.versioned
                    });
                    for &DsoRef { name, .. } in strong {
                        if let Some(target) = lazy.entry_by_name(name_hash_keys, name) {
                            seed.queue
                                .push(QueueEntry::reference_from(lazy, target, file_index));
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
        .collect();
    if seeds.iter().any(|seed| !seed.late_commons.is_empty()) {
        settle_late_commons(name_hash_keys, files, &mut seeds, want_why);
    }
    seeds
}

/// Commons read after their name's first archive provider. GNU ld still
/// upgrades one to a member's definition when it scans an archive defining
/// the name again after the common: the same archive repeated, a later
/// one, or its group's rescan (a group's inputs share one rank). Otherwise
/// it shadows the provider. Rare, so one pass over the members decides
/// them all.
#[cold]
fn settle_late_commons<'link, 'table, T: ExtractionInput<'link>>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    seeds: &mut [FileSeed<'link, 'table>],
    want_why: bool,
) {
    let mut late = Vec::new();
    for (file, seed) in seeds.iter_mut().enumerate() {
        let rank = files[file].rank();
        for (target, name) in std::mem::take(&mut seed.late_commons) {
            late.push((file, rank, target, name, false));
        }
    }
    let mut wanted: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
    for (index, &(_, _, _, name, _)) in late.iter().enumerate() {
        let confirm = name_confirm(name_hash_keys, name);
        wanted.entry(confirm).or_default().push(index);
    }
    let earliest = late.iter().map(|late| late.1).min().unwrap_or(0);
    for file in files {
        let ExtractionView::Summary {
            syms,
            meta,
            lazy: true,
            ..
        } = file.extraction_view()
        else {
            continue;
        };
        let (rank, until) = (file.rank(), file.read_until());
        if until < earliest {
            continue;
        }
        for (symbol, meta) in syms.iter().zip(meta) {
            let (LazySym::Def(name) | LazySym::StrongDef(name)) = *symbol else {
                continue;
            };
            for &index in wanted.get(&meta.c).into_iter().flatten() {
                let (_, common, _, common_name, upgrade) = &mut late[index];
                let rescanned = *common != 0 && (until > *common || rank == *common);
                *upgrade |= *common_name == name && rescanned;
            }
        }
    }
    for (file, _, target, name, upgrade) in late {
        if upgrade {
            upgrade_common(target, name, want_why, &mut seeds[file]);
        } else {
            seeds[file].shadows.push(target);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "object scanning keeps position, hash, rename, and reporting inputs explicit"
)]
fn collect_object_seed<'link, 'table, R>(
    name_hash_keys: &NameHashKeys,
    file_index: usize,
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
    if object.versioned_globals {
        define_default_versions(name_hash_keys, file_index, object, first_global, lazy, seed);
    }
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
            record_object_hit(lazy, file_index, symbol, name, target, want_why, seed);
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
        record_object_hit(lazy, file_index, symbol, name, target, want_why, seed);
    }
}

/// A default-version definition (`foo@@V`, as `.symver` leaves it) also
/// defines plain `foo`, as in GNU ld and lld: an object defining it does not
/// extract an archive's `foo` for its own or another input's reference.
#[cold]
fn define_default_versions<'table>(
    name_hash_keys: &NameHashKeys,
    file_index: usize,
    object: &ObjectFile<'_>,
    first_global: usize,
    lazy: &'table LazyTable,
    seed: &mut FileSeed<'_, 'table>,
) {
    for symbol in &object.symbols[first_global..] {
        if symbol.is_undef() || symbol.is_common() {
            continue;
        }
        let name = object.sym_name(symbol);
        let Some(at) = name.windows(2).position(|pair| pair == b"@@") else {
            continue;
        };
        let Some(target) = lazy.entry_by_name(name_hash_keys, &name[..at]) else {
            continue;
        };
        let state = if symbol.binding() == STB_WEAK {
            WEAK_DEF
        } else {
            REAL_DEF
        };
        define(file_index, target, state, seed);
    }
}

#[inline(always)]
fn record_object_hit<'link, 'table>(
    lazy: &LazyTable,
    file_index: usize,
    symbol: &Sym,
    name: &'link [u8],
    target: EntryRef<'table>,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    if symbol.is_undef() {
        if symbol.binding() != STB_WEAK {
            // Only a definition in the output satisfies a reference with a
            // non-default visibility.
            seed.queue.push(QueueEntry {
                local: symbol.st_other & 3 != 0,
                ..QueueEntry::reference_from(lazy, target, file_index)
            });
            if want_why {
                seed.names.push(name);
            }
        }
    } else if symbol.is_common() {
        common(file_index, target, name, want_why, seed);
    } else {
        let state = if symbol.binding() == STB_WEAK {
            WEAK_DEF
        } else {
            REAL_DEF
        };
        define(file_index, target, state, seed);
    }
}

/// An object's definition of a name an archive provides. One that follows
/// the first provider acts as a later shared library's does (a shadow):
/// GNU ld and lld still extract the member for a reference
/// read before the definition, which then wins (strong), loses (weak), or
/// collides with it, so only references read after it bind to it.
#[inline(always)]
fn define<'table>(
    file_index: usize,
    target: EntryRef<'table>,
    state: u8,
    seed: &mut FileSeed<'_, 'table>,
) {
    let target_match = target.as_match();
    if file_index < target_match.member.index() {
        seed.definitions
            .push(DefinitionSeed::new(target_match, state));
    } else {
        seed.shadows.push(target);
    }
}

/// A common symbol. One before the name's first archive provider may be
/// upgraded to the member's real definition (GNU ld); one after it is read
/// after the archive and, as in GNU ld and lld, extracts nothing: it shadows
/// the provider like any later definition, unless an archive defining the
/// name is scanned again after it (see `settle_late_commons`).
#[inline(always)]
fn common<'link, 'table>(
    file_index: usize,
    target: EntryRef<'table>,
    name: &'link [u8],
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    if file_index > target.as_match().member.index() {
        seed.late_commons.push((target, name));
        return;
    }
    upgrade_common(target, name, want_why, seed);
}

#[inline(always)]
fn upgrade_common<'link, 'table>(
    target: EntryRef<'table>,
    name: &'link [u8],
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    seed.definitions
        .push(DefinitionSeed::new(target.as_match(), COMMON_DEF));
    seed.queue.push(QueueEntry::new(target, true));
    if want_why {
        seed.names.push(name);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "summary scanning keeps independent hash, rename, and reporting inputs explicit"
)]
fn collect_summary_seed<'link, 'table, R>(
    name_hash_keys: &NameHashKeys,
    file_index: usize,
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
                seed.queue
                    .push(QueueEntry::reference_from(lazy, entry, file_index));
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
        if upgrade {
            common(file_index, target, name, want_why, seed);
        } else if state != NO_DEF {
            define(file_index, target, state, seed);
        } else {
            seed.queue
                .push(QueueEntry::reference_from(lazy, target, file_index));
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
        let Some(target) = lazy.entry_by_name(name_hash_keys, name) else {
            continue;
        };
        // A later DSO does not suppress an earlier archive's provider, only
        // the references that follow it. GNU ld drops an --as-needed
        // library's definitions until something before it needs one, so
        // only a library linked unconditionally does that for ordinary
        // references. A library call LTO code generation adds is read after
        // every input and binds to either, as in lld.
        if file_index < target.as_match().member.index() {
            seed.definitions.push(DefinitionSeed::shared(target));
        } else if !dso.as_needed {
            seed.shadows.push(target);
        } else {
            seed.codegen_shadows.push(target);
        }
    }
}

/// Whether a live input before the --as-needed shared library at `library`
/// has a strong reference to a name the library defines that no live input
/// or unconditional library before it defines: GNU ld keeps the library
/// then, and otherwise drops it with its own references. Only libraries
/// whose references would extract a member are asked, so this scan of the
/// earlier inputs is rare.
#[cold]
pub fn as_needed_library_demanded<'link, T: ExtractionInput<'link>>(
    files: &[T],
    library: usize,
    live: &[bool],
) -> bool {
    let ExtractionView::Dso(dso) = files[library].extraction_view() else {
        return true;
    };
    let mut defined = std::collections::HashSet::new();
    let mut wanted = Vec::new();
    let mut libraries = Vec::new();
    let mut note = |name: &'link [u8], reference: bool| {
        if dso.defs.contains_key(name) {
            if reference {
                wanted.push(name);
            } else {
                defined.insert(name);
            }
        }
    };
    for (file, &is_live) in files[..library].iter().zip(live) {
        if !is_live {
            continue;
        }
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                let first_global = object.first_global.min(object.symbols.len());
                for symbol in &object.symbols[first_global..] {
                    if symbol.is_undef() && symbol.binding() == STB_WEAK {
                        continue;
                    }
                    note(object.sym_name(symbol), symbol.is_undef());
                }
            }
            ExtractionView::Summary { syms, .. } => {
                for symbol in syms {
                    match *symbol {
                        LazySym::StrongUndef(name) => note(name, true),
                        LazySym::WeakUndef(_) => {}
                        LazySym::Common(name) | LazySym::Def(name) | LazySym::StrongDef(name) => {
                            note(name, false)
                        }
                    }
                }
            }
            ExtractionView::Dso(other) if !other.as_needed => libraries.push(other),
            ExtractionView::Dso(_) => {}
        }
    }
    wanted.into_iter().any(|name| {
        !defined.contains(name) && !libraries.iter().any(|other| other.defs.contains_key(name))
    })
}
