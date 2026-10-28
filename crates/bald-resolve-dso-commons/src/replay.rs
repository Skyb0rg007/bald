//! GNU upgrades COMMON to a dynamic definition at the provider's load time.
//! A native weak definition loaded afterwards can then replace that import.
use crate::CommonInputs;
use bald_elf_types::{SHF_EXCLUDE, STB_WEAK};
use bald_input_types::{FileRef, InputSymbolId};
use bald_resolve_types::{Definition, RANK_COMMON, RANK_WEAK, Resolution};
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
enum Event {
    Common,
    Dynamic,
    Weak(InputSymbolId),
}

pub fn restore(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    input: &CommonInputs<'_>,
    bound: &[(usize, usize, Definition)],
) {
    if bound.is_empty() {
        return;
    }
    let position = |unit: usize| {
        input
            .load_order
            .and_then(|ranks| ranks.get(unit))
            .map_or(unit as u64 + 1, |&rank| u64::from(rank))
    };
    let mut events: FxHashMap<usize, Vec<(u64, Event)>> = bound
        .iter()
        .map(|&(global, provider, _)| {
            (
                global,
                vec![(position(input.dso_positions[provider]), Event::Dynamic)],
            )
        })
        .collect();
    // Candidate-gated and dense-ID routed: no per-symbol name hashing, and no
    // scans or allocations on ordinary links without a displaced COMMON.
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
        let events = events.get_mut(&global).unwrap();
        events.sort_by_key(|&(rank, _)| rank);
        let mut winner = None;
        for &(_, event) in events.iter() {
            winner = Some(match (winner, event) {
                (Some(Event::Common), Event::Weak(_)) => Event::Common,
                (Some(Event::Weak(previous)), Event::Weak(_) | Event::Dynamic) => {
                    Event::Weak(previous)
                }
                (Some(Event::Dynamic), Event::Common | Event::Dynamic) => Event::Dynamic,
                (_, event) => event,
            });
        }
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
            Some(Event::Dynamic) | None => continue,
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
