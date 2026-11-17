//! Contextual COMMON/DSO precedence, after archive membership is final.
use bald_dso_selection_policy::order::InputOrder;
use bald_dynamic::SharedObject;
use bald_elf_types::{SHF_EXCLUDE, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT, STT_TLS};
use bald_input_types::{DsoId, FileId, FileRef, GlobalId, InputSymbolId, SymbolId};
use bald_layout_dyn_select::{ImportFlags, SelectionOptions, UnresolvedPolicy};
use bald_lto_abi::CommonProvider;
use bald_resolve_types::{
    Definition, DynamicSource, PositionalHistory, RANK_COMMON, RANK_UNDEF, RANK_WEAK, Resolution,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy)]
enum Event {
    Common { size: u64, align: u64, local: bool },
    Weak(InputSymbolId),
    Provider(usize),
    LocalReference,
    Reference,
}
#[derive(Clone, Copy)]
enum Binding {
    Empty,
    Common { size: u64, align: u64, provider: Option<usize> },
    Weak(InputSymbolId),
    Dynamic { source: usize, binding: usize },
}
struct Candidate {
    global: GlobalId,
    events: Vec<(usize, usize, Event)>,
    positioned_local: bool,
    ir_common: bool,
}
pub(crate) fn position(index: usize, arrivals: Option<&[u32]>) -> usize {
    arrivals.map_or(index, |order| order.get(index).copied().filter(|&p| p != 0).map_or(usize::MAX, |p| p as usize))
}
fn alignment(value: u64) -> u64 {
    value.max(1).checked_next_power_of_two().unwrap_or(1 << 63)
}

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    input: &super::CommonInputs<'_>,
) -> anyhow::Result<()> {
    let (file_positions, dso_positions, arrivals) = (input.file_positions, input.dso_positions, None);
    let original: FxHashMap<&[u8], &CommonProvider> =
        input.common_bindings.iter().map(|fact| (fact.name.as_slice(), &fact.provider)).collect();
    let mut candidates = Vec::new();
    let mut copy_references = None;
    let mut by_global = FxHashMap::default();
    for (index, global) in resolution.globals.iter().enumerate() {
        if !matches!(global.def, Definition::Common { .. })
            && !(global.rank <= RANK_COMMON && original.contains_key(global.name()))
        {
            continue;
        }
        let events: Vec<_> = dsos
            .iter()
            .enumerate()
            .filter(|(_, dso)| dso.defs.contains_key(global.name()))
            .map(|(provider, _)| {
                (position(dso_positions.get(provider).copied().unwrap_or(0), arrivals), 0, Event::Provider(provider))
            })
            .collect();
        if !events.is_empty() {
            let id = GlobalId::from_usize_unchecked(index);
            by_global.insert(id, candidates.len());
            candidates.push(Candidate { global: id, events, positioned_local: false, ir_common: false });
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }
    // Only COMMON/weak declarations of collision candidates need replay.
    // Walk each file once, rather than rescanning all symbols per COMMON.
    for (file_index, file) in files.iter().enumerate() {
        let at = position(file_positions.get(file_index).copied().unwrap_or(file_index), arrivals);
        for (local, &global) in resolution.file_globals[file_index].iter().enumerate() {
            let symbol_index = file.first_global + local;
            let symbol = &file.symbols[symbol_index];
            if let Some(section) = file.sym_real_section(symbol_index)
                && (file.sections[section.index()].sh_flags & SHF_EXCLUDE != 0
                    || input.discarded[file_index].as_ref().is_some_and(|mask| mask[section.index()]))
            {
                continue;
            }
            let event = if symbol.is_common() {
                Event::Common {
                    size: symbol.st_size,
                    align: alignment(symbol.st_value),
                    local: symbol.st_other & 3 != 0,
                }
            } else if !symbol.is_undef() && symbol.binding() == STB_WEAK {
                Event::Weak(InputSymbolId::new(
                    FileId::from_usize_unchecked(file_index),
                    SymbolId::from_usize_unchecked(symbol_index),
                ))
            } else if symbol.is_undef() && symbol.st_other & 3 != 0 {
                Event::LocalReference
            } else if symbol.is_undef() {
                Event::Reference
            } else {
                continue;
            };
            if let Some(&candidate) = by_global.get(&global) {
                candidates[candidate].positioned_local |= symbol.st_other & 3 != 0;
                candidates[candidate].ir_common |= symbol.is_common() && file.symbol_features.lto_generated();
                candidates[candidate].events.push((at, symbol_index, event));
            }
        }
    }
    let selection = if candidates.iter().any(|candidate| {
        candidate
            .events
            .iter()
            .any(|&(_, _, event)| matches!(event, Event::Provider(provider) if dsos[provider].as_needed))
    }) {
        Some(bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            resolution,
            SelectionOptions {
                script_facts: None,
                undefined_glob: &[],
                require_defined: &[],
                gc_sections: false,
                order: InputOrder { positional: true, file_positions, dso_positions },
                unresolved: UnresolvedPolicy {
                    undef_action: bald_args_elf::UndefAction::Fail,
                    shared: true,
                    no_undefined: false,
                    unresolved: bald_args_elf::Unresolved::IgnoreAll,
                    allow_shlib_undefined: true,
                },
                lld: false,
            },
            &ImportFlags::default(),
            &[],
            &resolution.strong_dynamic_references,
        )?)
    } else {
        None
    };
    let mut historical_weaks: FxHashSet<_> = resolution
        .positional_history
        .iter()
        .filter_map(|history| {
            if let PositionalHistory::WeakDefinition { global, file } = *history { Some((global, file)) } else { None }
        })
        .collect();
    let mut historical_commons: FxHashSet<_> =
        resolution
            .positional_history
            .iter()
            .filter_map(|history| {
                if let PositionalHistory::CommonDefinition { global, .. } = *history { Some(global) } else { None }
            })
            .collect();
    for mut candidate in candidates {
        candidate.events.sort_by_key(|&(at, within, _)| (at, within));
        let name = resolution.globals[candidate.global.index()].name();
        let preferred = original.get(name).copied();
        let (mut preferred_weak, mut preferred_dso) = (None, None);
        let mut state = Binding::Empty;
        let mut first_provider = None;
        let mut bound_common = false;
        // Native visibility takes effect at its declaration, not retroactively
        // from the final merged symbol. Retain undated archive exclusions.
        let mut local = !candidate.positioned_local && resolution.globals[candidate.global.index()].visibility() != 0;
        let mut initialized_provider = None;
        let mut common_size = 0;
        let mut common_align = 1;
        let referenced = files.first().is_some_and(|file| {
            matches!(file.e_machine, bald_elf_types::EM_X86_64 | bald_elf_types::EM_AARCH64 | bald_elf_types::EM_RISCV)
        }) || candidate.events.iter().any(|&(_, _, event)| matches!(event, Event::Reference));
        for (_, _, event) in candidate.events {
            match event {
                Event::Provider(provider) => {
                    if matches!(preferred, Some(CommonProvider::Dynamic { library }) if library == &dsos[provider].name)
                    {
                        preferred_dso = Some(provider);
                    }
                    if local {
                        continue;
                    }
                    let dso = &dsos[provider];
                    if dso.as_needed
                        && selection.as_ref().is_some_and(|selection| {
                            !selection.used_dsos.contains(&DsoId::from_usize_unchecked(provider))
                        })
                    {
                        continue;
                    }
                    let symbol = dso.defs[name];
                    if dso.displaces_common(symbol) {
                        initialized_provider.get_or_insert(provider);
                    }
                    if matches!(state, Binding::Weak(_))
                        || (matches!(state, Binding::Common { .. }) && !dso.enlarges_common(symbol))
                    {
                        continue;
                    }
                    let source = *first_provider.get_or_insert(provider);
                    match state {
                        Binding::Empty => state = Binding::Dynamic { source, binding: provider },
                        Binding::Common { .. } if dso.displaces_common(symbol) => {
                            state = Binding::Dynamic { source, binding: provider };
                            bound_common = true;
                        }
                        Binding::Common { size, align, provider: inherited } if dso.enlarges_common(symbol) => {
                            state = Binding::Common {
                                size: size.max(symbol.size),
                                align: align.max(dso.copy_alignment(symbol)),
                                provider: inherited,
                            }
                        }
                        Binding::Common { .. } | Binding::Weak(_) | Binding::Dynamic { .. } => {}
                    }
                }
                Event::Common { size, align, local: hidden } => {
                    local |= hidden;
                    common_size = common_size.max(size);
                    common_align = common_align.max(align);
                    if let Binding::Dynamic { binding, .. } = state
                        && !dsos[binding].displaces_common(dsos[binding].defs[name])
                        && let Some(provider) = initialized_provider
                    {
                        // The later DSO was already ignored before COMMON
                        // arrived. Retain its possible copy provenance, not
                        // a new load event: a later regular weak must still
                        // lose to COMMON (or localize an inherited copy).
                        let symbol = dsos[binding].defs[name];
                        let enlarges = dsos[binding].enlarges_common(symbol);
                        state = Binding::Common {
                            size: if enlarges { size.max(symbol.size) } else { size },
                            align: if enlarges { align.max(dsos[binding].copy_alignment(symbol)) } else { align },
                            provider: Some(provider),
                        };
                    }
                    if let Binding::Dynamic { binding, .. } = state
                        && !dsos[binding].enlarges_common(dsos[binding].defs[name])
                    {
                        let ignored = dsos[binding].defs[name];
                        state = if referenced
                            && ignored.weak
                            && ignored.version.is_none()
                            && !matches!(ignored.sym_type, STT_FUNC | STT_GNU_IFUNC | STT_TLS)
                            && super::references::needs_copy(
                                &mut copy_references,
                                files,
                                resolution,
                                candidate.global,
                                input.discarded,
                                |id| by_global.contains_key(&id),
                            )? {
                            Binding::Dynamic { source: binding, binding }
                        } else {
                            first_provider = None;
                            Binding::Empty
                        };
                    }
                    state = match state {
                        Binding::Dynamic { source, binding }
                            if !local && dsos[binding].displaces_common(dsos[binding].defs[name]) =>
                        {
                            bound_common = true;
                            Binding::Dynamic { source, binding }
                        }
                        Binding::Dynamic { binding, .. }
                            if !local && dsos[binding].enlarges_common(dsos[binding].defs[name]) =>
                        {
                            Binding::Common {
                                size: size.max(dsos[binding].defs[name].size),
                                align: align.max(dsos[binding].copy_alignment(dsos[binding].defs[name])),
                                provider: first_provider,
                            }
                        }
                        Binding::Common { size: old_size, align: old_align, provider } => Binding::Common {
                            size: size.max(old_size),
                            align: align.max(old_align),
                            provider: if local { None } else { provider },
                        },
                        Binding::Weak(reference) => {
                            if historical_weaks.insert((candidate.global, reference.file)) {
                                resolution.positional_history.push(PositionalHistory::WeakDefinition {
                                    global: candidate.global,
                                    file: reference.file,
                                });
                            }
                            Binding::Common { size, align, provider: None }
                        }
                        Binding::Dynamic { source, .. } => {
                            Binding::Common { size, align, provider: (!local).then_some(source) }
                        }
                        Binding::Empty => Binding::Common { size, align, provider: None },
                    };
                }
                Event::Weak(reference) => {
                    let file = files[reference.file.index()];
                    if match preferred {
                        Some(CommonProvider::IrWeak) => file.symbol_features.lto_generated(),
                        Some(CommonProvider::NativeWeak { file: owner }) => *owner == file.name.as_ptr() as usize,
                        _ => false,
                    } {
                        preferred_weak.get_or_insert(reference);
                    }
                    local |= files[reference.file.index()].symbols[reference.sym.index()].st_other & 3 != 0;
                    match &mut state {
                        Binding::Empty | Binding::Dynamic { .. } => state = Binding::Weak(reference),
                        Binding::Common { provider, .. } => {
                            if local && provider.is_some() {
                                state = Binding::Weak(reference);
                            } else {
                                *provider = None;
                            }
                        }
                        Binding::Weak(_) => {}
                    }
                    first_provider = None;
                }
                Event::LocalReference => {
                    local = true;
                    // COMMON already displaced by a DSO does not return:
                    // a later regular weak can still replace that DSO.
                    if let Binding::Common { provider, .. } = &mut state {
                        *provider = None;
                    }
                }
                Event::Reference => {}
            }
        }
        state = match preferred {
            Some(CommonProvider::Common) => {
                // Original IR COMMON owns PIC storage, but a real direct
                // reference can still require GNU's weak-DSO copy-site policy.
                // A later strong provider has its own Dynamic binding above.
                let weak_copy = match state {
                    Binding::Dynamic { binding, .. } | Binding::Common { provider: Some(binding), .. } => {
                        dsos[binding].defs[name].weak
                    }
                    Binding::Empty | Binding::Common { .. } | Binding::Weak(_) => false,
                };
                if candidate.ir_common
                    && weak_copy
                    && super::references::needs_copy(
                        &mut copy_references,
                        files,
                        resolution,
                        candidate.global,
                        input.discarded,
                        |global| by_global.contains_key(&global),
                    )?
                {
                    state
                } else {
                    Binding::Common { size: common_size, align: common_align, provider: None }
                }
            }
            Some(CommonProvider::IrWeak | CommonProvider::NativeWeak { .. }) => {
                preferred_weak.map_or(state, Binding::Weak)
            }
            Some(CommonProvider::Dynamic { .. }) => {
                if let Some(provider) = preferred_dso.filter(|_| !local) {
                    // LTO may move COMMON before its original weak provider.
                    // Preserve that provenance for direct COPY accesses, while
                    // PIC/GOT references retain the program's COMMON storage.
                    if candidate.ir_common
                        && dsos[provider].defs[name].weak
                        && !super::references::needs_copy(
                            &mut copy_references,
                            files,
                            resolution,
                            candidate.global,
                            input.discarded,
                            |global| by_global.contains_key(&global),
                        )?
                    {
                        Binding::Common { size: common_size, align: common_align, provider: None }
                    } else {
                        bound_common = true;
                        Binding::Dynamic { source: provider, binding: provider }
                    }
                } else {
                    state
                }
            }
            None => state,
        };
        let (copy_size, copy_align) = match state {
            Binding::Common { size, align, .. } => (size, align),
            Binding::Empty | Binding::Weak(_) | Binding::Dynamic { .. } => (common_size, common_align),
        };
        let copy_provider = match state {
            Binding::Dynamic { binding, .. } => Some(binding),
            Binding::Common { provider, .. } => provider,
            Binding::Empty | Binding::Weak(_) => None,
        };
        if (bound_common || copy_provider.is_some()) && historical_commons.insert(candidate.global) {
            resolution.positional_history.push(PositionalHistory::CommonDefinition {
                global: candidate.global,
                copy_alignment: if copy_provider
                    .is_some_and(|provider| !dsos[provider].displaces_common(dsos[provider].defs[name]))
                {
                    copy_align.trailing_zeros() as u8 + 1
                } else {
                    0
                },
            });
        }
        // A DSO read before COMMON can leave a dynamic/copy provenance;
        // COMMON remains eligible for archive upgrades, and an ignored regular
        // weak definition clears that provenance without replacing COMMON.
        if let Binding::Common { provider: Some(source), .. } = state
            && !dsos[source].enlarges_common(dsos[source].defs[name])
        {
            state = Binding::Dynamic { source, binding: source };
        }
        let global = &mut resolution.globals[candidate.global.index()];
        match state {
            Binding::Common { size, align, .. } => {
                global.def = Definition::Common { size, align };
                global.rank = RANK_COMMON;
            }
            Binding::Weak(reference) => {
                global.def = Definition::Section(reference);
                global.rank = RANK_WEAK;
            }
            Binding::Dynamic { binding: source, .. } => {
                if matches!(preferred, Some(CommonProvider::Dynamic { .. })) {
                    global.undef_type |= bald_resolve_types::IR_COMMON_PROVIDER;
                }
                let symbol = dsos[source].defs[name];
                global.def = Definition::Dynamic {
                    source: DynamicSource::provider(DsoId::from_usize_unchecked(source)),
                    sym_type: if symbol.sym_type == STT_NOTYPE { STT_OBJECT } else { symbol.import_type() },
                    size: if !symbol.weak && dsos[source].displaces_common(symbol) && symbol.size != 0 {
                        symbol.size
                    } else {
                        copy_size
                    },
                    weak: false,
                };
                global.rank = RANK_UNDEF;
                resolution.strong_dynamic_references.push(candidate.global);
            }
            Binding::Empty => {}
        }
    }
    resolution.strong_dynamic_references.retain(|id| {
        !by_global.contains_key(id) || matches!(resolution.globals[id.index()].def, Definition::Dynamic { .. })
    });
    Ok(())
}
