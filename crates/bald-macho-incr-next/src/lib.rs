//! The incremental state a patch leaves for the next one: the changed
//! objects' atoms, names and references in place of their old selves'.

use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::{
    AtomState, GlobalState, IncrState, ObjectState, SectionState, StateView,
};

/// The state after the patch: the changed objects' atoms and names, their
/// definitions, and the sections' new cursors.
pub fn next_state(
    state: &StateView<'_>,
    mini: &Mini,
    changed: &[bald_macho_incr_changed::Changed],
    renamed: &[(String, String)],
    slots: &[bald_macho_incr_slots::NewSlots],
    uuid: [u8; 16],
    strings_used: u64,
) -> IncrState {
    let changed_index: rustc_hash::FxHashMap<usize, usize> = changed
        .iter()
        .enumerate()
        .map(|(mini, object)| (object.index, mini))
        .collect();
    let renames: rustc_hash::FxHashMap<&str, &str> = renamed
        .iter()
        .map(|(old, new)| (old.as_str(), new.as_str()))
        .collect();
    let mut placed: Vec<Vec<AtomState>> = vec![Vec::new(); mini.objects.len()];
    for &(object, _, atom) in &mini.placed {
        placed[object].push(atom);
    }
    // The recorded objects, then those the patch adds; one an archive lost
    // keeps its place, holding nothing.
    let gone: rustc_hash::FxHashSet<usize> = mini.removed.iter().copied().collect();
    let added = (changed.iter())
        .filter(|object| object.index >= state.object_count())
        .count();
    let objects = (0..state.object_count() + added)
        .map(|index| match changed_index.get(&index) {
            Some(&mini_index) => {
                let (refs, weak_refs) = mini_refs(mini, mini_index);
                ObjectState {
                    name: changed[mini_index].name.clone(),
                    atoms: std::mem::take(&mut placed[mini_index]),
                    refs,
                    weak_refs,
                    weak_copies: mini_weak_copies(mini, mini_index),
                }
            }
            None if gone.contains(&index) => ObjectState {
                name: state.object_name(index).to_owned(),
                atoms: Vec::new(),
                refs: Vec::new(),
                weak_refs: Vec::new(),
                weak_copies: Vec::new(),
            },
            None => {
                let name = state.object_name(index);
                let mut weak_refs = Vec::new();
                let refs = state
                    .refs(index)
                    .map(|global| state.global_at(global).name.to_owned())
                    .chain(state.import_ref_strengths(index).map(|(import, weak)| {
                        let name = state.import_at(import).name.to_owned();
                        if weak {
                            weak_refs.push(name.clone());
                        }
                        name
                    }))
                    .collect();
                weak_refs.sort_unstable();
                ObjectState {
                    name: renames.get(name).map_or(name, |new| new).to_owned(),
                    atoms: state.atoms(index).collect(),
                    weak_refs,
                    refs,
                    weak_copies: (state.weak_copies(index))
                        .map(|(global, hidden)| (state.global_at(global).name.to_owned(), hidden))
                        .collect(),
                }
            }
        })
        .collect();
    let old_definers: rustc_hash::FxHashSet<u32> = (changed.iter().map(|object| object.index))
        .chain(mini.removed.iter().copied())
        .map(|index| index as u32)
        .collect();
    // A name a changed object now defines, whatever defined it before: a
    // weak one's dropped copy elsewhere loses its record.
    let redefined: rustc_hash::FxHashSet<&[u8]> = (mini.globals.iter())
        .filter(|(_, def)| matches!(def, bald_macho_core::Def::Section { .. }))
        .map(|(&name, _)| mini.names.get(name))
        .collect();
    let mut globals: Vec<GlobalState> = (0..state.global_count())
        .map(|index| state.global_at(index))
        .filter(|global| {
            !old_definers.contains(&global.definer) && !redefined.contains(global.name.as_bytes())
        })
        .map(|global| GlobalState {
            name: global.name.to_owned(),
            addr: global.addr,
            definer: global.definer,
            flags: global.flags,
        })
        .collect();
    // The absolute names the changed objects define, which the globals
    // above do not hold apart from the names they refer to.
    for (object_index, object) in mini.objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_absolute() {
                continue;
            }
            let name =
                mini.object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
            let spelled = String::from_utf8_lossy(mini.names.get(name)).into_owned();
            let flags = state
                .global(&spelled)
                .map_or(GlobalState::SEEN_OUTSIDE, |global| global.flags);
            globals.push(GlobalState {
                name: spelled,
                addr: symbol.n_value,
                definer: changed[object_index].index as u32,
                flags: flags | GlobalState::ABSOLUTE,
            });
        }
    }
    for (&name, &def) in &mini.globals {
        let bald_macho_core::Def::Section { obj, .. } = def else {
            continue;
        };
        let spelled = String::from_utf8_lossy(mini.names.get(name)).into_owned();
        let mut flags = state
            .global(&spelled)
            .map_or(GlobalState::SEEN_OUTSIDE, |global| global.flags);
        if mini.weak_defs.contains(&name) {
            flags |= GlobalState::WEAK;
        }
        // A thunked function keeps its address, which the thunk holds.
        let thunk = mini.thunks.iter().find(|thunk| thunk.name == name);
        flags &= !GlobalState::THUNK;
        if thunk.is_some() {
            flags |= GlobalState::THUNK;
        }
        globals.push(GlobalState {
            addr: thunk.map_or_else(
                || {
                    bald_macho_reloc_target::final_addr(
                        &mini.out_secs,
                        &mini.placements,
                        &mini.objects,
                        def,
                    )
                },
                |thunk| thunk.at,
            ),
            definer: changed[obj.index()].index as u32,
            name: spelled,
            flags,
        });
    }
    if !mini.interior.is_empty() {
        for global in &mut globals {
            if mini
                .names
                .find(global.name.as_bytes())
                .is_some_and(|name| mini.interior.contains(&name))
            {
                global.flags |= GlobalState::INTERIOR;
            }
        }
    }
    // A slot keeps its name while the image defines it: one a patch stops
    // defining holds an address the next patch must not trust, so a later
    // definition takes a new slot.
    let defined: rustc_hash::FxHashSet<&str> =
        globals.iter().map(|global| global.name.as_str()).collect();
    let local_got = (state.local_got())
        .filter(|(name, _)| defined.contains(name))
        .map(|(name, slot)| (name.to_owned(), slot))
        .chain(
            (slots.iter())
                .filter(|slot| slot.local.is_some())
                .map(|slot| (String::from_utf8_lossy(&slot.name).into_owned(), slot.got)),
        )
        .collect();
    IncrState {
        optional_dylibs: state.optional_dylibs().collect(),
        has_weak_dylib_exports: state.has_weak_dylib_exports,
        uuid,
        strings_used,
        object_bytes: state.object_bytes,
        sections: (0..state.section_count())
            .map(|index| SectionState {
                cursor: mini.cursors[index],
                ..state.section(index)
            })
            .collect(),
        globals,
        imports: imports_after(state, mini, slots),
        local_got,
        objects,
    }
}

/// The image's imports after the patch: its old ones, with any entries
/// they gained, then the new ones.
fn imports_after(
    state: &StateView<'_>,
    mini: &Mini,
    slots: &[bald_macho_incr_slots::NewSlots],
) -> Vec<bald_macho_incr_state::ImportState> {
    let gained: rustc_hash::FxHashMap<&[u8], &bald_macho_incr_slots::NewSlots> = slots
        .iter()
        .map(|slot| (slot.name.as_slice(), slot))
        .collect();
    let mut imports: Vec<bald_macho_incr_state::ImportState> = (state.imports())
        .map(|import| {
            let slot = gained.get(import.name.as_bytes());
            bald_macho_incr_state::ImportState {
                name: import.name.to_owned(),
                ordinal: import.ordinal,
                weak: import.weak,
                stub: slot.and_then(|slot| slot.stub).unwrap_or(import.stub),
                got: slot.map_or(import.got, |slot| slot.got),
                tlv: import.tlv,
                objc_stub: import.objc_stub,
            }
        })
        .collect();
    imports.extend(
        (slots.iter())
            .filter(|slot| !slot.known && slot.local.is_none())
            .map(|slot| bald_macho_incr_state::ImportState {
                name: String::from_utf8_lossy(&slot.name).into_owned(),
                ordinal: slot.ordinal,
                weak: slot.weak,
                stub: slot.stub.unwrap_or(0),
                got: slot.got,
                tlv: 0,
                objc_stub: 0,
            }),
    );
    // New imports bound only from data, which took no slot.
    for &name in &mini.imports.names {
        let spelled = String::from_utf8_lossy(mini.names.get(name)).into_owned();
        if state.import(&spelled).is_some() || gained.contains_key(spelled.as_bytes()) {
            continue;
        }
        imports.push(bald_macho_incr_state::ImportState {
            name: spelled,
            ordinal: mini
                .import_ordinal
                .get(&name)
                .map_or(0, |ordinal| ordinal.raw()),
            weak: mini.weak_imports.contains(&name),
            stub: 0,
            got: 0,
            tlv: 0,
            objc_stub: 0,
        });
    }
    imports
}

/// The weak names a changed object holds a copy of, and whether its copy
/// is hidden.
pub fn mini_weak_copies(mini: &Mini, object: usize) -> Vec<(String, bool)> {
    (bald_macho_incr_live::weak::weak_copies(&mini.objects[object]))
        .map(|(index, hidden)| {
            let name =
                mini.object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                        object, index,
                    ));
            (
                String::from_utf8_lossy(mini.names.get(name)).into_owned(),
                hidden,
            )
        })
        .collect()
}

/// The names a changed object refers to without defining them.
pub fn mini_refs(mini: &Mini, object: usize) -> (Vec<String>, Vec<String>) {
    bald_macho_incr_live::imports::references(
        &mini.objects[object],
        |index| {
            let name =
                mini.object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                        object, index,
                    ));
            Some(String::from_utf8_lossy(mini.names.get(name)).into_owned())
        },
        true,
    )
}
