//! GNU upgrades COMMON to a dynamic definition at the provider's load time.
//! A native weak definition loaded afterwards can then replace that import.
use crate::CommonInputs;
use bald_dynamic::SharedObject;
use bald_elf_types::{SHF_EXCLUDE, STB_WEAK, STT_NOTYPE, STT_OBJECT};
use bald_input_types::{DsoId, FileRef, GlobalId, InputSymbolId};
use bald_layout_dyn_select::DynamicSelection;
use bald_resolve_types::{
    Definition, DynamicSource, PositionalHistory, RANK_COMMON, RANK_UNDEF, RANK_WEAK, Resolution,
};
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
enum Event {
    Common,
    Dynamic { provider: usize, displaces: bool },
    Weak(InputSymbolId),
}

pub fn restore(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    selection: Option<&DynamicSelection>,
    input: &CommonInputs<'_>,
    bound: &[(usize, usize, Definition)],
) {
    if bound.is_empty() {
        return;
    }
    let position = |unit: usize| unit as u64 + 1;
    let mut events: FxHashMap<usize, Vec<(u64, Event)>> = FxHashMap::default();
    for &(global, _, _) in bound {
        let name = resolution.globals[global].name;
        let events = events.entry(global).or_default();
        for (provider, dso) in dsos.iter().enumerate() {
            if dso.as_needed
                && selection.is_some_and(|selected| {
                    !selected
                        .used_dsos
                        .contains(&DsoId::from_usize_unchecked(provider))
                })
            {
                continue;
            }
            if let Some(symbol) = dso.defs.get(name) {
                events.push((
                    position(input.dso_positions[provider]),
                    Event::Dynamic {
                        provider,
                        displaces: dso.displaces_common(symbol),
                    },
                ));
            }
        }
    }
    // The native candidate walk uses dense global IDs; ordinary links without
    // a displaced COMMON perform no replay scans or allocations.
    for (file_index, file) in files.iter().enumerate() {
        let rank = position(input.file_positions[file_index]);
        for (offset, symbol) in file.symbols[file.first_global..].iter().enumerate() {
            if symbol.is_undef() || (!symbol.is_common() && symbol.binding() != STB_WEAK) {
                continue;
            }
            let global = resolution.file_globals[file_index][offset].index();
            let Some(events) = events.get_mut(&global) else {
                continue;
            };
            let symbol_index = file.first_global + offset;
            if let Some(section) = file.sym_real_section(symbol_index) {
                let section_index = section.index();
                let section = &file.sections[section_index];
                if input.discarded[file_index]
                    .as_ref()
                    .is_some_and(|mask| mask[section_index])
                    || section.sh_flags & SHF_EXCLUDE != 0
                {
                    continue;
                }
            }
            events.push((
                rank,
                if symbol.is_common() {
                    Event::Common
                } else {
                    Event::Weak(InputSymbolId::from_usize_unchecked(
                        file_index,
                        symbol_index,
                    ))
                },
            ));
        }
    }
    let mut changed = false;
    for &(global, _, common) in bound {
        let Definition::Common { align, .. } = common else {
            unreachable!("replay starts with COMMON")
        };
        let events = events.get_mut(&global).unwrap();
        events.sort_by_key(|&(rank, _)| rank);
        let winner = winner(events.iter().map(|&(_, event)| event));
        let entry = &mut resolution.globals[global];
        match winner {
            Some(Event::Weak(definition)) => {
                entry.def = Definition::Section(definition);
                entry.rank = RANK_WEAK;
            }
            Some(Event::Common) => {
                entry.def = common;
                entry.rank = RANK_COMMON;
            }
            Some(Event::Dynamic { provider, .. }) => {
                let symbol = dsos[provider].defs[entry.name];
                if matches!(
                    symbol.sym_type,
                    bald_elf_types::STT_FUNC | bald_elf_types::STT_GNU_IFUNC
                ) {
                    continue;
                }
                if !matches!(entry.def, Definition::Dynamic { .. }) {
                    let id = GlobalId::from_usize_unchecked(global);
                    resolution
                        .positional_history
                        .push(PositionalHistory::CommonDefinition {
                            global: id,
                            copy_alignment: align.trailing_zeros() as u8 + 1,
                        });
                    resolution.strong_dynamic_references.push(id);
                }
                entry.def = Definition::Dynamic {
                    source: DynamicSource::provider(DsoId::from_usize_unchecked(provider)),
                    sym_type: if symbol.sym_type == STT_NOTYPE {
                        STT_OBJECT
                    } else {
                        symbol.import_type()
                    },
                    size: import_size(
                        common,
                        symbol.size,
                        !symbol.weak && dsos[provider].displaces_common(symbol),
                    ),
                    weak: false,
                };
                entry.rank = RANK_UNDEF;
                continue;
            }
            None => continue,
        }
        changed = true;
    }
    if changed {
        resolution.strong_dynamic_references.retain(|id| {
            !events.contains_key(&id.index())
                || matches!(
                    resolution.globals[id.index()].def,
                    Definition::Dynamic { .. }
                )
        });
    }
}

// A weak or NOBITS provider retains the COMMON's storage declaration; an
// initialized strong provider supplies its own nonzero object size.
pub(super) fn import_size(common: Definition, provider_size: u64, replaces: bool) -> u64 {
    let Definition::Common { size, .. } = common else {
        unreachable!("copy starts with COMMON")
    };
    if replaces && provider_size != 0 {
        provider_size
    } else {
        size
    }
}

// GNU first keeps the first dynamic provider. A weak/NOBITS provider can be
// replaced by COMMON, exposing a later initialized provider to that COMMON.
fn winner(events: impl IntoIterator<Item = Event>) -> Option<Event> {
    let mut regular_definition = false;
    let mut initialized = false;
    let mut before_common = None;
    let winner = events.into_iter().fold(None, |winner, event| {
        regular_definition |= matches!(event, Event::Weak(_));
        initialized |= matches!(
            event,
            Event::Dynamic {
                displaces: true,
                ..
            }
        );
        if matches!(event, Event::Common)
            && let Some(previous @ Event::Dynamic { .. }) = winner
        {
            before_common.get_or_insert(previous);
        }
        Some(match (winner, event) {
            (
                Some(Event::Common),
                Event::Weak(_)
                | Event::Dynamic {
                    displaces: false, ..
                },
            ) => Event::Common,
            (Some(Event::Weak(previous)), Event::Weak(_) | Event::Dynamic { .. }) => {
                Event::Weak(previous)
            }
            (
                Some(
                    previous @ Event::Dynamic {
                        displaces: true, ..
                    },
                ),
                Event::Common | Event::Dynamic { .. },
            ) => previous,
            (Some(previous @ Event::Dynamic { .. }), Event::Dynamic { .. }) => previous,
            (_, event) => event,
        })
    });
    // COMMON alone still takes the late initialized-DSO binding. A regular
    // weak definition sets GNU's regular-definition history even when COMMON
    // wins that native merge; that COMMON then keeps its own allocated storage.
    if matches!(winner, Some(Event::Common)) && !regular_definition {
        if initialized { None } else { before_common }
    } else {
        winner
    }
}

#[cfg(test)]
mod tests {
    use super::{Event, import_size, winner};
    use bald_input_types::InputSymbolId;
    use bald_resolve_types::Definition;
    #[test]
    fn common_copy_sizes_preserve_weak_and_zero_sized_provider_history() {
        let common = Definition::Common { size: 8, align: 64 };
        for size in [0, 4, 8, 16] {
            assert_eq!(import_size(common, size, false), 8);
            assert_eq!(
                import_size(common, size, true),
                if size == 0 { 8 } else { size }
            );
        }
    }
    #[test]
    fn first_weak_provider_blocks_later_strong_until_common_replaces_it() {
        let weak = Event::Dynamic {
            provider: 0,
            displaces: false,
        };
        let strong = Event::Dynamic {
            provider: 1,
            displaces: true,
        };
        assert!(winner([weak, strong, Event::Common]).is_none());
        assert!(matches!(
            winner([weak, Event::Common]),
            Some(Event::Dynamic { provider: 0, .. })
        ));
        assert!(winner([Event::Common, weak]).is_none());
        let native = Event::Weak(InputSymbolId::from_usize_unchecked(0, 0));
        assert!(matches!(
            winner([weak, strong, Event::Common, native]),
            Some(Event::Common)
        ));
        assert!(matches!(
            winner([weak, Event::Common, strong, native]),
            Some(Event::Weak(_))
        ));
        assert!(matches!(
            winner([weak, Event::Common, strong]),
            Some(Event::Dynamic { provider: 1, .. })
        ));
        assert!(matches!(
            winner([Event::Common, weak, strong]),
            Some(Event::Dynamic { provider: 1, .. })
        ));
        assert!(matches!(
            winner([strong, weak, Event::Common]),
            Some(Event::Dynamic { provider: 1, .. })
        ));
    }
}
