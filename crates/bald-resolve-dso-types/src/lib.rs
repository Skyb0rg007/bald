//! GNU read-time type compatibility, shared by export nomination and diagnostics.
use bald_dynamic::SharedObject;
use bald_elf_types::{STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, RANK_COMMON, RANK_STRONG, RANK_WEAK, Resolution, merge_visibility};
use rustc_hash::{FxHashMap, FxHashSet};
mod history;
mod lookups;
mod versions;

#[derive(Clone, Copy)]
enum Event {
    Regular { kind: u8, rank: u8, visibility: u8, file: usize },
    Shared { library: usize, slot: usize },
}
struct Candidate<'a> {
    name: &'a [u8],
    global: Option<GlobalId>,
    events: Vec<(usize, usize, Event)>,
}
#[derive(Clone, Copy)]
enum State {
    Empty,
    Regular { kind: u8, rank: u8, dynamic_common: bool },
    Shared(usize),
}
fn position(index: usize, arrivals: Option<&[u32]>) -> usize {
    arrivals.map_or(index, |order| order.get(index).copied().filter(|&v| v != 0).map_or(usize::MAX, |v| v as usize))
}
/// A uniform concrete type needs no name lookups: no possible pair can warn.
/// NOTYPE is compatible with every type; FUNC and IFUNC share GNU's category.
fn may_change_type(files: &[FileRef<'_>], libraries: &[&SharedObject<'_>]) -> bool {
    #[inline]
    fn bit(kind: u8) -> u16 {
        match kind {
            STT_NOTYPE => 0,
            STT_FUNC | STT_GNU_IFUNC => 1 << STT_FUNC,
            1..=15 => 1 << kind,
            _ => u16::MAX,
        }
    }
    let mut native = 0u16;
    for file in files {
        for symbol in &file.symbols[file.first_global..] {
            if !symbol.is_undef() {
                let kind =
                    if symbol.is_common() && symbol.sym_type() != STT_TLS { STT_OBJECT } else { symbol.sym_type() };
                native |= bit(kind);
            }
        }
    }
    if native == 0 {
        return false;
    }
    for library in libraries {
        if incompatible_types(native, library.defs.values().map(|symbol| symbol.sym_type)) {
            return true;
        }
    }
    false
}

#[inline(always)]
fn incompatible_types(native: u16, mut shared: impl Iterator<Item = u8>) -> bool {
    if native == 0 {
        return false;
    }
    if !native.is_power_of_two() {
        return shared.any(|kind| kind != STT_NOTYPE);
    }
    if native == 1 << STT_FUNC {
        return shared.any(|kind| !matches!(kind, STT_NOTYPE | STT_FUNC | STT_GNU_IFUNC));
    }
    // The native bit producer maps IFUNC into FUNC, so this concrete kind
    // is never IFUNC. No variable shift or aggregate shared mask is needed.
    let concrete = native.trailing_zeros() as u8;
    shared.any(|kind| kind != STT_NOTYPE && kind != concrete)
}
fn kind(files: &[FileRef<'_>], resolution: &Resolution<'_>, id: GlobalId) -> Option<u8> {
    let global = &resolution.globals[id.index()];
    match global.def {
        Definition::Section(r) => Some(files[r.file.index()].symbols[r.sym.index()].sym_type()),
        Definition::Common { .. } => {
            Some(if global.tls & bald_resolve_types::TLS_COMMON != 0 { STT_TLS } else { STT_OBJECT })
        }
        Definition::Absolute { sym_type, .. } => Some(sym_type),
        Definition::LinkerDefined
        | Definition::DiscardedCommon { .. }
        | Definition::Dynamic { .. }
        | Definition::WeakUndef
        | Definition::DeferredUndef => None,
    }
}
/// BFD skips a later dynamic definition with a different concrete ELF type.
/// GNU accepts both function kinds, as `_bfd_elf_merge_symbol` does.
fn conflict(regular: u8, shared: u8) -> bool {
    regular != STT_NOTYPE
        && shared != STT_NOTYPE
        && regular != shared
        && !(matches!(regular, STT_FUNC | STT_GNU_IFUNC) && matches!(shared, STT_FUNC | STT_GNU_IFUNC))
}
fn version_type_conflict(regular: u8, shared: u8) -> bool {
    conflict(regular, shared) || ((regular == STT_GNU_IFUNC) != (shared == STT_GNU_IFUNC))
}
#[cold]
fn mismatch(name: &[u8], tls: &str, ordinary: &str) -> anyhow::Error {
    bald_error::implementation::message(format!(
        "{}: TLS definition in {tls} mismatches non-TLS definition in {ordinary}",
        String::from_utf8_lossy(name)
    ))
}

/// Apply COMMON precedence before GNU's read-time type/export policy.
pub fn finish(
    resolution: &mut Resolution<'_>,
    (files, discarded): (&[FileRef<'_>], &[Option<Vec<bool>>]),
    libraries: (&[SharedObject<'_>], &[SharedObject<'_>]),
    positions: (&[usize], &[usize], Option<&[u32]>),
    (lld, shared): (bool, bool),
    version_script: Option<&bald_version_script::VersionScript>,
) -> anyhow::Result<()> {
    finish_with_warnings(resolution, (files, discarded), libraries, positions, (lld, shared), version_script, None, &[])
}

/// The driver supplies its warning sink; policy-only callers need no diagnostics.
#[expect(clippy::too_many_arguments)]
pub fn finish_with_warnings(
    resolution: &mut Resolution<'_>,
    (files, discarded): (&[FileRef<'_>], &[Option<Vec<bool>>]),
    libraries: (&[SharedObject<'_>], &[SharedObject<'_>]),
    positions: (&[usize], &[usize], Option<&[u32]>),
    (lld, shared): (bool, bool),
    version_script: Option<&bald_version_script::VersionScript>,
    warning: Option<&dyn Fn(&str)>,
    common_bindings: &[bald_lto_abi::CommonBinding],
) -> anyhow::Result<()> {
    if resolution.has_common || !common_bindings.is_empty() {
        bald_resolve_dso_commons::bind(
            resolution,
            libraries.0,
            files,
            &bald_resolve_dso_commons::CommonInputs {
                common_bindings,
                file_positions: positions.0,
                dso_positions: positions.1,
                discarded,
            },
            lld,
        )?;
    }
    if lld {
        return Ok(());
    }
    allocate_shared_commons(resolution, libraries.0);
    apply(resolution, files, discarded, libraries, positions, shared, warning)?;
    if !shared && let Some(script) = version_script {
        versions::filter(resolution, files, libraries, positions, script);
    }
    Ok(())
}

fn allocate_shared_commons(resolution: &mut Resolution<'_>, dsos: &[SharedObject<'_>]) {
    let mut allocated = false;
    for (index, dso) in dsos.iter().enumerate().filter(|(_, dso)| dso.has_common_definitions()) {
        for (&name, symbol) in dso.defs.iter().filter(|(_, symbol)| symbol.is_common()) {
            let Some(id) = resolution.lookup_idx(name) else { continue };
            let global = &mut resolution.globals[id.index()];
            if matches!(global.def, Definition::Dynamic { source, .. } if source.dso().is_some_and(|source| source.index() == index))
            {
                global.def = Definition::Common {
                    size: symbol.size,
                    align: symbol.value.max(1).checked_next_power_of_two().unwrap_or(1 << 63),
                };
                global.rank = RANK_COMMON;
                if symbol.sym_type == STT_TLS {
                    global.tls |= bald_resolve_types::TLS_COMMON;
                }
                resolution.has_common = true;
                allocated = true;
            }
        }
    }
    if allocated {
        let globals = &resolution.globals;
        resolution.strong_dynamic_references.retain(|id| !matches!(globals[id.index()].def, Definition::Common { .. }));
    }
}

/// Materialize the already shared export-lookup cache once. Only genuine
/// type/weak-history collisions replay regular definitions; compatible links
/// neither build an event map nor walk every regular symbol again.
fn apply(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    (dsos, needed): (&[SharedObject<'_>], &[SharedObject<'_>]),
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    shared: bool,
    warning: Option<&dyn Fn(&str)>,
) -> anyhow::Result<()> {
    let libraries: Vec<_> = dsos.iter().chain(needed).collect();
    // Shared output exports all its definitions; only TLS collisions
    // between native or shared definitions need this policy pass there.
    let native_tls =
        shared && resolution.globals.iter().any(|global| global.tls & bald_resolve_types::TLS_REFERENCE != 0);
    let diagnostic_replay = shared && warning.is_some() && {
        let last = file_positions.iter().copied().map(|at| position(at, arrivals)).max().unwrap_or(0);
        dsos.iter()
            .enumerate()
            .any(|(index, _)| position(dso_positions.get(index).copied().unwrap_or(usize::MAX), arrivals) < last)
            && may_change_type(files, &libraries)
    };
    if shared && !native_tls && !diagnostic_replay && !libraries.iter().any(|library| library.has_tls_definitions) {
        return Ok(());
    }
    // Only actual default-version definitions need the extra single-@ key.
    // Ordinary objects skip both the name scan and auxiliary allocation.
    let versioned = !shared && files.iter().any(|file| file.versioned_globals);
    let mut default_names = FxHashMap::default();
    if versioned {
        for (index, global) in resolution.globals.iter().enumerate() {
            if let Definition::Section(origin) = global.def
                && files[origin.file.index()].versioned_globals
                && let Some(at) = global.name().windows(2).position(|pair| pair == b"@@")
            {
                let mut name = global.name().to_vec();
                name.remove(at);
                default_names.insert(name, GlobalId::from_usize_unchecked(index));
            }
        }
    }
    let (mut cache, regular) = if shared {
        (Vec::new(), diagnostic_replay)
    } else {
        lookups::collect(
            dsos,
            needed,
            |name| resolution.lookup_idx(name),
            |id| {
                matches!(
                    resolution.globals[id.index()].def,
                    Definition::Section(_) | Definition::Common { .. } | Definition::Absolute { .. }
                )
            },
            versioned.then_some(&default_names),
        )
    };
    // Most DSO-heavy links only import these names. The lookup already proves
    // there is no regular definition/history to replay, and a single library
    // cannot have the cross-library TLS conflict checked below.
    if !shared && !regular && libraries.len() < 2 {
        resolution.dso_name_globals = cache;
        return Ok(());
    }
    let history = if shared { FxHashMap::default() } else { history::collect(resolution, files, &cache) };
    let mut candidates = Vec::new();
    let mut names = FxHashMap::default();
    let mut offset = 0;
    for library in &libraries {
        for (ordinal, (&name, symbol)) in library.defs.iter().enumerate() {
            let tls_collision = symbol.sym_type == STT_TLS
                && libraries.iter().any(|other| other.definition(name).is_some_and(|other| other.sym_type != STT_TLS));
            let global = if shared {
                (diagnostic_replay || tls_collision || native_tls || symbol.sym_type == STT_TLS)
                    .then(|| resolution.lookup_idx(name))
                    .flatten()
            } else {
                cache[offset + ordinal]
            };
            let native_tls_collision = global.is_some_and(|id| {
                let global = &resolution.globals[id.index()];
                matches!(global.def, Definition::Section(_))
                    && (shared && global.tls & bald_resolve_types::TLS_REFERENCE != 0
                        || kind(files, resolution, id)
                            .is_some_and(|kind| (kind == STT_TLS) != (symbol.sym_type == STT_TLS)))
            });
            let collision = regular
                && global.is_some_and(|id| {
                    kind(files, resolution, id).is_some_and(|kind| {
                        if symbol.version.is_some() {
                            version_type_conflict(kind, symbol.sym_type)
                        } else {
                            conflict(kind, symbol.sym_type)
                        }
                    }) || history.get(&id).is_some_and(|&kinds| history::requires_replay(kinds, symbol.sym_type))
                });
            if (collision || tls_collision || native_tls_collision) && !names.contains_key(name) {
                names.insert(name, candidates.len());
                candidates.push(Candidate { name, global, events: Vec::new() });
            }
        }
        offset +=
            library.defs.len() + library.refs.iter().filter(|r| r.kind != bald_dynamic::DsoRefKind::Needed).count();
    }
    if candidates.is_empty() {
        if !shared {
            resolution.dso_name_globals = cache;
        }
        return Ok(());
    }
    // BFD checks a candidate DSO against prior binding before rolling an
    // unused --as-needed DSO back. Such a DSO must not become prior state
    // for the next library. Reuse the existing positional retention policy.
    let selection = if dsos.iter().any(|dso| dso.as_needed) {
        Some(bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            resolution,
            bald_layout_dyn_select::SelectionOptions {
                script_facts: None,
                undefined_glob: &[],
                require_defined: &[],
                gc_sections: false,
                order: bald_dso_selection_policy::order::InputOrder { positional: true, file_positions, dso_positions },
                unresolved: bald_layout_dyn_select::UnresolvedPolicy {
                    undef_action: bald_args_elf::UndefAction::Fail,
                    shared: true,
                    no_undefined: false,
                    unresolved: bald_args_elf::Unresolved::IgnoreAll,
                    allow_shlib_undefined: true,
                },
                lld: false,
            },
            &bald_layout_dyn_select::ImportFlags::default(),
            &[],
            &resolution.strong_dynamic_references,
        )?)
    } else {
        None
    };
    let mut by_global: FxHashMap<GlobalId, Vec<usize>> = FxHashMap::default();
    for (index, candidate) in candidates.iter().enumerate() {
        if let Some(global) = candidate.global {
            by_global.entry(global).or_default().push(index);
        }
    }
    if !by_global.is_empty() {
        for (file, object) in files.iter().enumerate() {
            let at = position(file_positions.get(file).copied().unwrap_or(file), arrivals);
            for (local, id) in resolution.file_globals[file].iter().enumerate() {
                let Some(targets) = by_global.get(id) else {
                    continue;
                };
                let index = object.first_global + local;
                let symbol = &object.symbols[index];
                if symbol.is_undef()
                    || object.sym_real_section(index).is_some_and(|s| {
                        object.sections[s.index()].sh_flags & bald_elf_types::SHF_EXCLUDE != 0
                            || discarded.get(file).and_then(|m| m.as_deref()).is_some_and(|m| m[s.index()])
                    })
                {
                    continue;
                }
                let rank = if symbol.is_common() {
                    RANK_COMMON
                } else if symbol.binding() == STB_WEAK {
                    RANK_WEAK
                } else {
                    RANK_STRONG
                };
                for &target in targets {
                    candidates[target].events.push((
                        at,
                        index,
                        Event::Regular {
                            kind: if symbol.is_common() && symbol.sym_type() != STT_TLS {
                                STT_OBJECT
                            } else {
                                symbol.sym_type()
                            },
                            rank,
                            visibility: symbol.st_other & 3,
                            file,
                        },
                    ));
                }
            }
        }
    }
    offset = 0;
    for (library, object) in libraries.iter().enumerate() {
        let at = if library < dsos.len() {
            position(dso_positions.get(library).copied().unwrap_or(usize::MAX), arrivals)
        } else {
            usize::MAX
        };
        for (ordinal, &name) in object.defs.keys().enumerate() {
            if let Some(&target) = names.get(name) {
                candidates[target].events.push((at, 0, Event::Shared { library, slot: offset + ordinal }));
            }
        }
        offset += object.defs.len() + object.refs.iter().filter(|r| r.kind != bald_dynamic::DsoRefKind::Needed).count();
    }
    candidates.sort_by(|a, b| a.name.cmp(b.name));
    let mut common_references = None;
    for mut candidate in candidates {
        candidate.events.sort_by_key(|event| (event.0, event.1));
        let final_native = candidate.global.and_then(|id| {
            let global = &resolution.globals[id.index()];
            let at = match global.def {
                Definition::Section(reference) => position(
                    file_positions.get(reference.file.index()).copied().unwrap_or(reference.file.index()),
                    arrivals,
                ),
                Definition::Common { .. } => candidate
                    .events
                    .iter()
                    .filter_map(|&(at, _, event)| {
                        matches!(event, Event::Regular { rank: RANK_COMMON, .. }).then_some(at)
                    })
                    .min()?,
                Definition::Absolute { .. }
                | Definition::LinkerDefined
                | Definition::DiscardedCommon { .. }
                | Definition::Dynamic { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef => return None,
            };
            Some((id, kind(files, resolution, id)?, at))
        });
        let mut state = State::Empty;
        let mut visibility = 0;
        let mut regular_file = 0;
        for (at, _, event) in candidate.events {
            match event {
                Event::Shared { library, slot } => {
                    let incoming = libraries[library].defs[candidate.name];
                    if !shared
                        && let Some((id, kind, before)) = final_native
                        && before > at
                    {
                        let global = &resolution.globals[id.index()];
                        let late_common = matches!(global.def, Definition::Common { .. })
                            && matches!(incoming.sym_type, STT_FUNC | STT_GNU_IFUNC)
                            && global.strong_reference().is_none()
                            && !common_references
                                .get_or_insert_with(|| {
                                    let mut references = FxHashSet::default();
                                    for (file, object) in files.iter().enumerate() {
                                        for (symbol, &id) in object.symbols[object.first_global..]
                                            .iter()
                                            .zip(resolution.file_globals[file].iter())
                                        {
                                            if symbol.is_undef() {
                                                references.insert(id);
                                            }
                                        }
                                    }
                                    references
                                })
                                .contains(&id);
                        let version_conflict = incoming.version.is_some() && conflict(kind, incoming.sym_type);
                        if late_common || version_conflict {
                            cache[slot] = None;
                        }
                    }
                    let previous = match state {
                        State::Regular { kind, .. } => {
                            if conflict(kind, incoming.sym_type) {
                                if !shared {
                                    cache[slot] = None;
                                }
                                continue;
                            }
                            Some((kind, files[regular_file].name))
                        }
                        State::Shared(previous) => {
                            Some((libraries[previous].defs[candidate.name].sym_type, libraries[previous].name.as_str()))
                        }
                        State::Empty => None,
                    };
                    if let Some((kind, name)) = previous
                        && (kind == STT_TLS) != (incoming.sym_type == STT_TLS)
                    {
                        return Err(if kind == STT_TLS {
                            mismatch(candidate.name, name, &libraries[library].name)
                        } else {
                            mismatch(candidate.name, &libraries[library].name, name)
                        });
                    }
                    if visibility != 0
                        || library < dsos.len()
                            && libraries[library].as_needed
                            && selection.as_ref().is_some_and(|selection| {
                                !selection.used_dsos.contains(&bald_input_types::DsoId::from_usize_unchecked(library))
                            })
                    {
                        continue;
                    }
                    match state {
                        State::Empty => state = State::Shared(library),
                        State::Regular { rank: RANK_COMMON, .. } if libraries[library].displaces_common(incoming) => {
                            state = State::Shared(library)
                        }
                        State::Regular { .. } | State::Shared(_) => {}
                    }
                }
                Event::Regular { kind, rank, visibility: incoming, file } => {
                    visibility = merge_visibility(visibility, incoming);
                    if let State::Shared(provider) = state {
                        let symbol = libraries[provider].defs[candidate.name];
                        if symbol.version.is_none() && (kind == STT_TLS) != (symbol.sym_type == STT_TLS) {
                            return Err(if kind == STT_TLS {
                                mismatch(candidate.name, files[file].name, &libraries[provider].name)
                            } else {
                                mismatch(candidate.name, &libraries[provider].name, files[file].name)
                            });
                        }
                        if rank == RANK_COMMON && visibility == 0 && libraries[provider].displaces_common(symbol) {
                            continue;
                        }
                        // Only strong definitions change the prior strong DSO type.
                        // Dropped as-needed libraries never entered Shared state.
                        if let Some(warning) = warning
                            && rank == RANK_STRONG
                            && !symbol.weak
                            && conflict(kind, symbol.sym_type)
                        {
                            warning(&format!(
                                "type of symbol `{}' changed from {} to {} in {}",
                                String::from_utf8_lossy(candidate.name),
                                symbol.sym_type,
                                kind,
                                files[file].name
                            ));
                        }
                        state = State::Regular {
                            kind,
                            rank,
                            dynamic_common: rank == RANK_COMMON && libraries[provider].enlarges_common(symbol),
                        };
                        regular_file = file;
                    } else if !matches!(state, State::Regular { rank: old, dynamic_common, .. } if rank <= old && !(incoming != 0 && dynamic_common))
                    {
                        // GNU preserves a concrete earlier native type when
                        // a stronger NOTYPE definition takes its binding.
                        let kind = match state {
                            State::Regular { kind: previous, .. } if kind == STT_NOTYPE => previous,
                            State::Empty | State::Regular { .. } | State::Shared(_) => kind,
                        };
                        state = State::Regular { kind, rank, dynamic_common: false };
                        regular_file = file;
                    }
                }
            }
        }
    }
    if !shared {
        resolution.dso_name_globals = cache;
    }
    Ok(())
}

/// Reconcile weak COMMON copy provenance with the final live relocation set.
pub fn after_gc(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    discarded: &[Option<Vec<bool>>],
) -> anyhow::Result<()> {
    bald_resolve_dso_commons::after_gc(resolution, files, dsos, discarded)
}

/// COMMON displaced by a shared definition no longer blocks GNU PROVIDE.
pub fn apply_common_provides(result: &mut Resolution<'_>, script_symbols: &[(&[u8], bool, bool)], lld: bool) {
    if lld || !result.has_common {
        return;
    }
    let commons = std::cell::OnceCell::new();
    for &(name, provide, _) in script_symbols {
        if !provide {
            continue;
        }
        let Some(id) = result.lookup_idx(name) else {
            continue;
        };
        if !matches!(result.globals[id.index()].def, Definition::Dynamic { .. }) {
            continue;
        }
        let displaced = commons.get_or_init(|| {
            result
                .positional_history
                .iter()
                .filter_map(|event| {
                    if let bald_resolve_types::PositionalHistory::CommonDefinition { global, .. } = event {
                        Some(*global)
                    } else {
                        None
                    }
                })
                .collect::<FxHashSet<_>>()
        });
        if displaced.contains(&id) {
            let global = &mut result.globals[id.index()];
            result.original_script_defs.entry(id).or_insert(global.def);
            global.def = Definition::LinkerDefined;
            global.rank = RANK_STRONG;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{conflict, version_type_conflict};
    use bald_elf_types::{STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS};
    #[test]
    fn category_summary_matches_the_original_mask_rule() {
        let types =
            [STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_GNU_IFUNC, STT_TLS, 3, 4, 5, 7, 8, 9, 11, 12, 13, 14, 15, 16, 255];
        // This is the former aggregate rule, including its unknown-kind
        // sentinel and function-category normalization.
        let bit = |kind| match kind {
            STT_NOTYPE => 0u16,
            STT_FUNC | STT_GNU_IFUNC => 1 << STT_FUNC,
            1..=15 => 1 << kind,
            _ => u16::MAX,
        };
        for first in types {
            for second in types {
                let native = bit(first) | bit(second);
                for a in types {
                    for b in types {
                        let mask = bit(a) | bit(b);
                        let expected = native != 0 && mask != 0 && !(native | mask).is_power_of_two();
                        assert_eq!(
                            super::incompatible_types(native, [a, b].into_iter()),
                            expected,
                            "native {first},{second}, shared {a},{b}"
                        );
                    }
                }
                assert!(!super::incompatible_types(native, [].into_iter()));
            }
        }
    }

    #[test]
    fn gnu_type_rule_keeps_notype_and_function_category_compatibility() {
        for kind in [STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_GNU_IFUNC, STT_TLS] {
            assert!(!conflict(kind, kind));
            assert!(!conflict(kind, STT_NOTYPE));
            assert!(!conflict(STT_NOTYPE, kind));
        }
        assert!(!conflict(STT_FUNC, STT_GNU_IFUNC));
        assert!(!conflict(STT_GNU_IFUNC, STT_FUNC));
        assert!(conflict(STT_OBJECT, STT_FUNC));
        assert!(conflict(STT_TLS, STT_OBJECT));
        assert!(conflict(STT_OBJECT, STT_TLS));
    }

    #[test]
    fn versioned_ifunc_identity_is_stricter_than_ordinary_function_compatibility() {
        for (regular, shared) in [
            (STT_FUNC, STT_GNU_IFUNC),
            (STT_GNU_IFUNC, STT_FUNC),
            (STT_NOTYPE, STT_GNU_IFUNC),
            (STT_GNU_IFUNC, STT_NOTYPE),
        ] {
            assert!(!conflict(regular, shared));
            assert!(version_type_conflict(regular, shared));
        }
        for kind in [STT_NOTYPE, STT_OBJECT, STT_FUNC, STT_GNU_IFUNC, STT_TLS] {
            assert!(!version_type_conflict(kind, kind));
        }
        assert!(!version_type_conflict(STT_NOTYPE, STT_FUNC));
        assert!(version_type_conflict(STT_OBJECT, STT_FUNC));
    }
}
