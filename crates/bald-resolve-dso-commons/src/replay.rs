//! Contextual COMMON/DSO precedence, after archive membership is final.
use bald_dso_selection_policy::order::InputOrder;
use bald_dynamic::SharedObject;
use bald_elf_types::{STB_WEAK, STT_NOTYPE, STT_OBJECT};
use bald_input_types::{DsoId, FileId, FileRef, GlobalId, InputSymbolId, SymbolId};
use bald_layout_dyn_select::{ImportFlags, SelectionOptions, UnresolvedPolicy};
use bald_resolve_types::{
    Definition, DynamicSource, PositionalHistory, RANK_COMMON, RANK_UNDEF, RANK_WEAK, Resolution,
    merge_visibility,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy)]
enum Event {
    Common {
        size: u64,
        align: u64,
        visibility: u8,
    },
    Weak(InputSymbolId),
    Provider(usize),
}
#[derive(Clone, Copy)]
enum Binding {
    Empty,
    Common {
        size: u64,
        align: u64,
        provider: Option<usize>,
    },
    Weak(InputSymbolId),
    Dynamic {
        source: usize,
        binding: usize,
    },
}
struct Candidate {
    global: GlobalId,
    events: Vec<(usize, usize, Event)>,
}
fn position(index: usize, arrivals: Option<&[u32]>) -> usize {
    arrivals.map_or(index, |order| {
        order
            .get(index)
            .copied()
            .filter(|&p| p != 0)
            .map_or(usize::MAX, |p| p as usize)
    })
}
fn alignment(value: u64) -> u64 {
    value.max(1).checked_next_power_of_two().unwrap_or(1 << 63)
}

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    lld: bool,
) -> anyhow::Result<()> {
    let mut candidates = Vec::new();
    let mut by_global = FxHashMap::default();
    for (index, global) in resolution.globals.iter().enumerate() {
        if !matches!(global.def, Definition::Common { .. }) {
            continue;
        }
        let events: Vec<_> = dsos
            .iter()
            .enumerate()
            .filter(|(_, dso)| dso.defs.contains_key(global.name))
            .map(|(provider, _)| {
                (
                    position(dso_positions.get(provider).copied().unwrap_or(0), arrivals),
                    0,
                    Event::Provider(provider),
                )
            })
            .collect();
        if !events.is_empty() {
            let id = GlobalId::from_usize_unchecked(index);
            by_global.insert(id, candidates.len());
            candidates.push(Candidate { global: id, events });
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }
    // Only COMMON/weak declarations of collision candidates need replay.
    // Walk each file once, rather than rescanning all symbols per COMMON.
    for (file_index, file) in files.iter().enumerate() {
        let at = position(
            file_positions
                .get(file_index)
                .copied()
                .unwrap_or(file_index),
            arrivals,
        );
        for (local, &global) in resolution.file_globals[file_index].iter().enumerate() {
            let symbol_index = file.first_global + local;
            let symbol = &file.symbols[symbol_index];
            let event = if symbol.is_common() {
                Event::Common {
                    size: symbol.st_size,
                    align: alignment(symbol.st_value),
                    visibility: symbol.st_other & 3,
                }
            } else if !symbol.is_undef() && symbol.binding() == STB_WEAK {
                Event::Weak(InputSymbolId::new(
                    FileId::from_usize_unchecked(file_index),
                    SymbolId::from_usize_unchecked(symbol_index),
                ))
            } else {
                continue;
            };
            if let Some(&candidate) = by_global.get(&global) {
                candidates[candidate].events.push((at, symbol_index, event));
            }
        }
    }
    // A hidden declaration alone already excludes dynamic binding. Only a
    // non-default regular weak definition can change that result during replay.
    if !lld {
        candidates.retain(|candidate| {
            resolution.globals[candidate.global.index()].visibility == 0
                || candidate.events.iter().any(|&(_, _, event)| match event {
                    Event::Weak(reference) => {
                        files[reference.file.index()].symbols[reference.sym.index()].st_other & 3
                            != 0
                    }
                    Event::Common { .. } | Event::Provider(_) => false,
                })
        });
    }
    let selection = if !lld
        && candidates.iter().any(|candidate| {
            candidate.events.iter().any(
            |&(_, _, event)| matches!(event, Event::Provider(provider) if dsos[provider].as_needed),
        )
        }) {
        Some(bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            resolution,
            SelectionOptions {
                undefined_glob: &[],
                require_defined: &[],
                gc_sections: false,
                order: InputOrder {
                    positional: true,
                    file_positions,
                    dso_positions,
                    arrivals,
                },
                unresolved: UnresolvedPolicy {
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
            if let PositionalHistory::WeakDefinition { global, file } = *history {
                Some((global, file))
            } else {
                None
            }
        })
        .collect();
    let mut historical_commons: FxHashSet<_> = resolution
        .positional_history
        .iter()
        .filter_map(|history| {
            if let PositionalHistory::CommonDefinition { global } = *history {
                Some(global)
            } else {
                None
            }
        })
        .collect();
    for mut candidate in candidates {
        candidate
            .events
            .sort_by_key(|&(at, within, _)| (at, within));
        let name = resolution.globals[candidate.global.index()].name;
        let mut state = Binding::Empty;
        let mut first_provider = None;
        let mut bound_common = false;
        let mut visibility = 0;
        for (_, _, event) in candidate.events {
            match event {
                Event::Provider(provider) => {
                    if !lld && visibility != 0 {
                        continue;
                    }
                    let dso = &dsos[provider];
                    if dso.as_needed
                        && selection.as_ref().is_some_and(|selection| {
                            !selection
                                .used_dsos
                                .contains(&DsoId::from_usize_unchecked(provider))
                        })
                    {
                        continue;
                    }
                    let source = *first_provider.get_or_insert(provider);
                    let symbol = dso.defs[name];
                    match state {
                        Binding::Empty => {
                            state = Binding::Dynamic {
                                source,
                                binding: provider,
                            }
                        }
                        Binding::Common { size, align, .. } if lld => {
                            state = Binding::Common {
                                size: size.max(symbol.size),
                                align,
                                provider: None,
                            };
                        }
                        Binding::Common { .. } if dso.displaces_common(symbol) => {
                            state = Binding::Dynamic {
                                source,
                                binding: provider,
                            };
                            bound_common = true;
                        }
                        Binding::Common {
                            size,
                            align,
                            provider: inherited,
                        } if dso.enlarges_common(symbol) => {
                            state = Binding::Common {
                                size: size.max(symbol.size),
                                align: align.max(dso.copy_alignment(symbol)),
                                provider: inherited,
                            }
                        }
                        Binding::Common { .. } | Binding::Weak(_) | Binding::Dynamic { .. } => {}
                    }
                }
                Event::Common {
                    size,
                    align,
                    visibility: incoming,
                } => {
                    visibility = merge_visibility(visibility, incoming);
                    state = match state {
                        Binding::Dynamic { binding, .. } if lld => Binding::Common {
                            size: size.max(dsos[binding].defs[name].size),
                            align,
                            provider: None,
                        },
                        Binding::Dynamic { source, binding }
                            if visibility == 0
                                && dsos[binding].displaces_common(dsos[binding].defs[name]) =>
                        {
                            bound_common = true;
                            Binding::Dynamic { source, binding }
                        }
                        Binding::Dynamic { binding, .. }
                            if visibility == 0
                                && dsos[binding].enlarges_common(dsos[binding].defs[name]) =>
                        {
                            Binding::Common {
                                size: size.max(dsos[binding].defs[name].size),
                                align: align
                                    .max(dsos[binding].copy_alignment(dsos[binding].defs[name])),
                                provider: first_provider,
                            }
                        }
                        Binding::Common {
                            size: old_size,
                            align: old_align,
                            provider,
                        } => Binding::Common {
                            size: size.max(old_size),
                            align: align.max(old_align),
                            provider,
                        },
                        Binding::Weak(reference) => {
                            if !lld && historical_weaks.insert((candidate.global, reference.file)) {
                                resolution.positional_history.push(
                                    PositionalHistory::WeakDefinition {
                                        global: candidate.global,
                                        file: reference.file,
                                    },
                                );
                            }
                            Binding::Common {
                                size,
                                align,
                                provider: None,
                            }
                        }
                        Binding::Dynamic { source, .. } => Binding::Common {
                            size,
                            align,
                            provider: (visibility == 0).then_some(source),
                        },
                        Binding::Empty => Binding::Common {
                            size,
                            align,
                            provider: None,
                        },
                    };
                }
                Event::Weak(reference) => {
                    let symbol = &files[reference.file.index()].symbols[reference.sym.index()];
                    visibility = merge_visibility(visibility, symbol.st_other & 3);
                    match &mut state {
                        Binding::Empty | Binding::Dynamic { .. } => {
                            state = Binding::Weak(reference)
                        }
                        Binding::Common {
                            provider: Some(_), ..
                        } if !lld && symbol.st_other & 3 != 0 => state = Binding::Weak(reference),
                        Binding::Common { provider, .. } => {
                            if !lld {
                                *provider = None;
                            }
                        }
                        Binding::Weak(_) => {}
                    }
                }
            }
        }
        if bound_common && historical_commons.insert(candidate.global) {
            resolution
                .positional_history
                .push(PositionalHistory::CommonDefinition {
                    global: candidate.global,
                });
        }
        // A DSO read before COMMON can leave a dynamic/copy provenance;
        // COMMON remains eligible for archive upgrades, and an ignored regular
        // weak definition clears that provenance without replacing COMMON.
        if !lld
            && let Binding::Common {
                provider: Some(source),
                ..
            } = state
        {
            state = Binding::Dynamic {
                source,
                binding: source,
            };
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
            Binding::Dynamic { source, .. } => {
                let symbol = dsos[source].defs[name];
                global.def = Definition::Dynamic {
                    source: DynamicSource::provider(DsoId::from_usize_unchecked(source)),
                    sym_type: if symbol.sym_type == STT_NOTYPE {
                        STT_OBJECT
                    } else {
                        symbol.import_type()
                    },
                    size: symbol.size,
                    weak: false,
                };
                global.rank = RANK_UNDEF;
                resolution.strong_dynamic_references.push(candidate.global);
            }
            Binding::Empty => {}
        }
    }
    Ok(())
}
