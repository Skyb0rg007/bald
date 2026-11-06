//! The extraction seeds each eager input contributes: the definitions that
//! settle archive names before the drain, the references that queue
//! lookups, and the definitions that follow an archive's provider.
pub mod activation;
pub mod original;
pub mod shadows;
use bald_dynamic::{DsoRef, DsoRefKind};
use bald_elf_abi::Sym;
use bald_elf_types::STB_WEAK;
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym, ObjectFile};
use bald_resolve_extract_demand::DemandScan;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_shadows::common_names::Names;
use bald_resolve_extract_types::demand::Kind as DemandKind;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_providers::MemberIndex;
use bald_resolve_lazy_table::Definition;
use bald_resolve_lazy_table::{EntryRef, LazyMatch, LazyTable, raise_definition_state};
use bald_resolve_types::{name_confirm, name_hash};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
#[derive(Clone, Copy)]
pub struct DefinitionSeed<'table> {
    symbol: u32,
    reference: bool,
    target: &'table std::sync::atomic::AtomicU8,
    state: Definition,
}
impl<'table> DefinitionSeed<'table> {
    pub fn new(target: LazyMatch<'table>, state: Definition) -> Self {
        Self { symbol: 0, reference: false, target: target.state, state }
    }
    /// A shared definition, bound only by default-visibility references.
    fn shared(lazy: &'table LazyTable, target: EntryRef<'table>, state: Definition) -> Self {
        Self { symbol: 0, reference: false, target: target.shared_state(lazy), state }
    }
    pub fn read_at(&self, input: usize) -> bald_resolve_extract_queue::ReadDefinition<'table> {
        bald_resolve_extract_queue::ReadDefinition {
            input,
            symbol: self.symbol,
            state: self.target,
            value: self.state,
            reference: self.reference,
        }
    }
    fn ordered(mut self, symbol: u32, reference: bool) -> Self {
        self.symbol = symbol;
        self.reference = reference;
        self
    }
    #[inline]
    pub fn apply(&self) {
        raise_definition_state(self.target, self.state);
    }
}
#[derive(Default)]
pub struct FileSeed<'link, 'table> {
    pub ordered_dso: Vec<DefinitionSeed<'table>>,
    pub definitions: Vec<DefinitionSeed<'table>>,
    pub weak_undefined: Vec<EntryRef<'table>>,
    /// GNU archive-map history, or LLD weak preservation for DSO references.
    pub track_weak: bool,
    pub queue: Vec<QueueEntry<'table>>,
    /// Lockstep with `queue`, and populated only under --why-extract.
    pub names: Vec<&'link [u8]>,
    /// Later regular definitions settle references instead of extracting.
    pub shadows: Vec<EntryRef<'table>>,
    /// Names this input defines strongly enough to stop COMMON upgrades:
    /// regular definitions and initialized, strong data from a GNU DSO.
    pub strong_shadows: Vec<EntryRef<'table>>,
    /// Conditional DSO definitions: earlier references retain the library
    /// before archive providers; later demand must come from code generation.
    /// The flag marks a plain default-version alias without a second DSO scan.
    pub codegen_shadows: Vec<(EntryRef<'table>, bool)>,
    /// The input is a shared library.
    pub dso: bool,
    /// The input is a shared library linked --as-needed: its references
    /// extract members only once something before it needs the library.
    pub as_needed: bool,
    /// Commons after their first provider, settled once all inputs are known.
    pub late_commons: Vec<(EntryRef<'table>, &'link [u8])>,
    /// Archive upgrades raised after earlier references queue their lookups.
    pub deferred_commons: Vec<DefinitionSeed<'table>>,
    /// Native reference, COMMON or definition facts for `DemandScan` names.
    pub demand_hits: Vec<(usize, DemandKind)>,
}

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
                            demand.note_summary::<true>(syms, meta, &mut seed.demand_hits);
                        } else {
                            demand.note_summary::<false>(syms, meta, &mut seed.demand_hits);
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
                LazySym::Def(name) | LazySym::Common(name)
                    if !lazy.order().is_lld() && meta.flags & GsymMeta::PLUGIN_IR_DEFINITION != 0 =>
                {
                    name
                }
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

#[expect(
    clippy::too_many_arguments,
    reason = "object scanning keeps position, hash, rename, and reporting inputs explicit"
)]
fn collect_object_seed<'link, 'table, const SPARC: bool, R>(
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
                None => object.sym_name_hashed2_at(name_hash_keys, first_global + index).1,
            };
            if !lazy.may_contain(hash) {
                continue;
            }
            let symbol = &object.symbols[first_global + index];
            let (name, hash, confirm) = object.sym_name_hashed2_at(name_hash_keys, first_global + index);
            let Some(target) = lazy.entry(hash, confirm, name.len()) else {
                continue;
            };
            record_object_hit::<SPARC>(lazy, file_index, symbol, name, target, want_why, seed);
        }
        return;
    }
    for index in 0..object.symbols.len() - first_global {
        let symbol = &object.symbols[first_global + index];
        let (mut name, mut hash, mut confirm) = object.sym_name_hashed2_at(name_hash_keys, first_global + index);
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
        record_object_hit::<SPARC>(lazy, file_index, symbol, name, target, want_why, seed);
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
        let state = if symbol.binding() == STB_WEAK { Definition::Weak } else { Definition::Real };
        define(lazy, file_index, target, state, seed);
    }
}

/// A reference from the shared library at position `file`.
fn dso_reference<'table>(lazy: &'table LazyTable, target: EntryRef<'table>, file: usize) -> QueueEntry<'table> {
    let entry = QueueEntry::reference_from(lazy, target, file);
    QueueEntry { blocked: lazy.order().blocks_from_dso(entry.target(), file), ..entry }
}

#[inline(always)]
fn record_object_hit<'link, 'table, const SPARC: bool>(
    lazy: &'table LazyTable,
    file_index: usize,
    symbol: &Sym,
    name: &'link [u8],
    target: EntryRef<'table>,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    if SPARC && symbol.sym_type() == 13 {
        return;
    }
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
        } else {
            weak_reference(lazy, file_index, target, seed);
        }
    } else if symbol.is_common() {
        common(lazy, file_index, target, name, want_why, seed);
    } else {
        let state = if symbol.binding() == STB_WEAK { Definition::Weak } else { Definition::Real };
        define(lazy, file_index, target, state, seed);
    }
}

fn weak_reference<'table>(lazy: &LazyTable, file: usize, target: EntryRef<'table>, seed: &mut FileSeed<'_, 'table>) {
    if seed.track_weak
        && if lazy.order().is_lld() {
            lazy.order().precedes(file, target.as_match(lazy).member.index())
        } else {
            target.state_and_members(lazy).2.is_some()
        }
    {
        seed.weak_undefined.push(target);
    }
}

/// An object's definition of a name an archive provides. One that follows
/// the first provider acts as a later shared library's does (a shadow):
/// GNU ld and lld still extract the member for a reference
/// read before the definition, which then wins (strong), loses (weak), or
/// collides with it, so only references read after it bind to it.
#[inline(always)]
fn define<'table>(
    lazy: &'table LazyTable,
    file_index: usize,
    target: EntryRef<'table>,
    state: Definition,
    seed: &mut FileSeed<'_, 'table>,
) {
    let target_match = target.as_match(lazy);
    if state == Definition::Real && lazy.order().upgrades_commons() {
        seed.strong_shadows.push(target);
    }
    if file_index < target_match.member.index() {
        seed.definitions.push(DefinitionSeed::new(target_match, state));
    } else {
        seed.shadows.push(target);
    }
}

/// COMMON upgrades accept native strong definitions or GNU plugin IR definitions.
/// An earlier archive is eligible only if GNU scans it again after this input.
#[inline(always)]
fn common<'link, 'table>(
    lazy: &'table LazyTable,
    file_index: usize,
    target: EntryRef<'table>,
    name: &'link [u8],
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    if file_index > target.as_match(lazy).member.index() {
        seed.late_commons.push((target, name));
        return;
    }
    upgrade_common(lazy, target, None, name, want_why, seed);
}

#[inline(always)]
fn upgrade_common<'link, 'table>(
    lazy: &'table LazyTable,
    target: EntryRef<'table>,
    member: Option<MemberIndex>,
    name: &'link [u8],
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    let definition = DefinitionSeed::new(target.as_match(lazy), Definition::Common);
    let mut upgrade = QueueEntry::new(lazy, target, true);
    if member.is_some() {
        upgrade.member = member;
        seed.deferred_commons.push(definition);
    } else {
        seed.definitions.push(definition);
    }
    seed.queue.push(upgrade);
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
    plugin: bool,
    seed: &mut FileSeed<'link, 'table>,
) where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    debug_assert_eq!(symbols.len(), metadata.len());
    for (symbol, meta) in symbols.iter().zip(metadata) {
        if meta.flags & GsymMeta::REGISTER_REFERENCE != 0 {
            continue;
        }
        if has_wrap
            && let LazySym::StrongUndef(name) = *symbol
            && let Some(renamed) = rename(name)
        {
            let (hash, confirm) = (name_hash(renamed), name_confirm(name_hash_keys, renamed));
            if let Some(entry) = lazy.entry(hash, confirm, renamed.len()) {
                let mut queued = QueueEntry::reference_from(lazy, entry, file_index);
                queued.local = meta.flags & GsymMeta::LOCAL_REFERENCE != 0;
                queued.blocked |= plugin && lazy.order().common_backward(queued.target(), file_index);
                seed.queue.push(queued);
                if want_why {
                    seed.names.push(renamed);
                }
            }
            continue;
        }
        let (name, state, upgrade) = match *symbol {
            LazySym::StrongUndef(name) => (name, Definition::None, false),
            LazySym::WeakUndef(name) => {
                if seed.track_weak
                    && let Some(target) = lazy.entry(meta.h, meta.c, name.len())
                {
                    weak_reference(lazy, file_index, target, seed);
                }
                continue;
            }
            LazySym::Common(name) => (name, Definition::Common, true),
            LazySym::Def(name) => (name, Definition::Weak, false),
            LazySym::StrongDef(name) => (name, Definition::Real, false),
        };
        let Some(target) = lazy.entry(meta.h, meta.c, name.len()) else {
            continue;
        };
        // Definitions raise state; references and upgradeable COMMON queue lookups.
        if upgrade {
            common(lazy, file_index, target, name, want_why, seed);
        } else if state != Definition::None {
            define(lazy, file_index, target, state, seed);
        } else {
            let mut queued = QueueEntry::reference_from(lazy, target, file_index);
            queued.local = meta.flags & GsymMeta::LOCAL_REFERENCE != 0;
            queued.blocked |= plugin && lazy.order().common_backward(queued.target(), file_index);
            seed.queue.push(queued);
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
    lld: bool,
    commons: &Names,
    seed: &mut FileSeed<'link, 'table>,
) {
    // With no library references, no extraction can observe an intermediate
    // dynsym state. Publish its definitions at the ordinary input boundary,
    // avoiding an ordinal vector/sort for definition-only providers.
    let ordered = lld && !dso.refs.is_empty();
    let mut record = |target: EntryRef<'table>, name: &[u8], symbol: Option<&bald_dynamic::DsoSym<'link>>| {
        if ordered {
            seed.ordered_dso.push(
                DefinitionSeed::shared(lazy, target, Definition::Real)
                    .ordered(dso.definition_index(symbol.unwrap_or_else(|| dso.defs[name])), false),
            );
            return;
        }
        if !lld
            && commons.contains(target.key())
            && dso.definition(name).is_some_and(|symbol| dso.displaces_common(symbol))
        {
            seed.strong_shadows.push(target);
        }
        // A later DSO does not suppress an earlier archive's provider, only
        // the references that follow it. GNU ld drops an --as-needed
        // library's definitions until something before it needs one, so
        // only a library linked unconditionally does that for ordinary
        // references; codegen references follow the plugin rescan order.
        if (!dso.as_needed || lld) && file_index < target.as_match(lazy).member.index() {
            // Ordinary DSO references are settled by any shared definition.
            // COMMON upgrades use the visibility/activation-aware sidecar.
            seed.definitions.push(DefinitionSeed::shared(
                lazy,
                target,
                if lld { Definition::Real } else { Definition::Weak },
            ));
        } else if !dso.as_needed || lld {
            seed.shadows.push(target);
        } else {
            seed.codegen_shadows
                .push((target, symbol.unwrap_or_else(|| dso.defs[name]).version.is_some() && !name.contains(&b'@')));
        }
    };
    if bald_performance_policy::extraction::PRODUCTION.parallel_dso_seeds(dso.defs.len(), rayon::current_num_threads())
    {
        // Parallel probes preserve key order; states are applied in order.
        let names: Vec<_> = dso.defs.keys().copied().collect();
        let targets: Vec<_> = names
            .par_iter()
            .with_min_len(1024)
            .filter_map(|name| lazy.entry_by_name(name_hash_keys, name).map(|target| (target, *name)))
            .collect();
        for (target, name) in targets {
            record(target, name, None);
        }
    } else {
        for (&name, &symbol) in &dso.defs {
            if let Some(target) = lazy.entry_by_name(name_hash_keys, name) {
                record(target, name, Some(symbol));
            }
        }
    }
}
