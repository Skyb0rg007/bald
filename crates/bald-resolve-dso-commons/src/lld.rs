//! Replay only COMMONs whose displaced weak definitions can interrupt a DSO.
use bald_dynamic::SharedObject;
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, PositionalHistory, Resolution};
use rustc_hash::FxHashMap;
#[derive(Clone, Copy)]
enum Event {
    Common(u64),
    Weak,
    Shared(u64),
}
enum State {
    Empty,
    Shared(u64),
    Weak,
    Common(u64),
}
pub fn grow(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
) {
    let mut interrupted: FxHashMap<GlobalId, Vec<(usize, usize, Event)>> = FxHashMap::default();
    for history in &resolution.positional_history {
        if let PositionalHistory::WeakDefinition { global, .. } = *history
            && matches!(
                resolution.globals[global.index()].def,
                Definition::Common { .. }
            )
        {
            interrupted.entry(global).or_default();
        }
    }
    for (index, global) in resolution.globals.iter_mut().enumerate() {
        let Definition::Common { size, .. } = &mut global.def else {
            continue;
        };
        let events = interrupted.get_mut(&GlobalId::from_usize_unchecked(index));
        if let Some(events) = events {
            for (index, dso) in dsos.iter().enumerate() {
                if let Some(symbol) = dso.defs.get(global.name) {
                    events.push((
                        bald_resolve_dso_exports::position(
                            dso_positions.get(index).copied().unwrap_or(index),
                            arrivals,
                        ),
                        0,
                        Event::Shared(symbol.size),
                    ));
                }
            }
        } else {
            for dso in dsos {
                if let Some(symbol) = dso.defs.get(global.name) {
                    *size = (*size).max(symbol.size);
                }
            }
        }
    }
    if interrupted.is_empty() {
        return;
    }
    for (file_index, file) in files.iter().enumerate() {
        let at = bald_resolve_dso_exports::position(
            file_positions
                .get(file_index)
                .copied()
                .unwrap_or(file_index),
            arrivals,
        );
        for (symbol, id) in file.symbols[file.first_global..]
            .iter()
            .zip(resolution.file_globals[file_index].iter())
        {
            let Some(events) = interrupted.get_mut(id) else {
                continue;
            };
            if symbol.is_common() {
                events.push((at, 1, Event::Common(symbol.st_size)));
            } else if !symbol.is_undef() && symbol.binding() == bald_elf_types::STB_WEAK {
                events.push((at, 1, Event::Weak));
            }
        }
    }
    for (id, mut events) in interrupted {
        events.sort_by_key(|&(at, within, _)| (at, within));
        let mut state = State::Empty;
        for (_, _, event) in events {
            state = match (state, event) {
                (State::Empty, Event::Shared(size)) => State::Shared(size),
                (State::Common(old), Event::Shared(size) | Event::Common(size)) => {
                    State::Common(old.max(size))
                }
                (State::Shared(old), Event::Common(size)) => State::Common(old.max(size)),
                (State::Weak | State::Empty, Event::Common(size)) => State::Common(size),
                (State::Empty | State::Shared(_), Event::Weak) => State::Weak,
                (old, Event::Shared(_) | Event::Weak) => old,
            };
        }
        if let State::Common(size) = state
            && let Definition::Common { size: output, .. } = &mut resolution.globals[id.index()].def
        {
            *output = size;
        }
    }
}
