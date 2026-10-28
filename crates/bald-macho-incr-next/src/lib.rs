//! The incremental state a patch leaves for the next one: the changed
//! objects' atoms, names and references in place of their old selves'.

use bald_id::NonMaxU32;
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
                    commons: bald_macho_incr_refs::commons::retained_shape(
                        state,
                        &mini.objects[mini_index],
                    ),
                    name: changed[mini_index].name.clone(),
                    atoms: std::mem::take(&mut placed[mini_index]),
                    refs,
                    selector_refs: selectors(mini, mini_index),
                    weak_refs,
                    weak_copies: mini_weak_copies(mini, mini_index),
                }
            }
            None if gone.contains(&index) => ObjectState {
                commons: 0,
                name: state.object_name(index).to_owned(),
                atoms: Vec::new(),
                refs: Vec::new(),
                selector_refs: Default::default(),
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
                    commons: state.object_commons(index),
                    name: renames.get(name).map_or(name, |new| new).to_owned(),
                    atoms: state.atoms(index).collect(),
                    selector_refs:
                        bald_macho_incr_slots_state::selector_refs::SelectorRefs::copy_from(
                            state.encoded_selector_refs(index),
                        ),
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
            !global
                .definer
                .is_some_and(|d| old_definers.contains(&d.get()))
                && !redefined.contains(global.name.as_bytes())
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
                definer: NonMaxU32::new(changed[object_index].index as u32),
                flags: (flags & !(GlobalState::WEAK | GlobalState::THUNK | GlobalState::COMMON))
                    | GlobalState::ABSOLUTE,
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
        // Definition kinds are current facts, not persistent address proofs.
        flags &= !(GlobalState::WEAK | GlobalState::ABSOLUTE | GlobalState::COMMON);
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
            definer: NonMaxU32::new(changed[obj.index()].index as u32),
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
                .filter(|slot| slot.local.is_some() && slot.local_owner.is_none() && !slot.tlv)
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
            .map(|index| {
                let out = &mini.out_secs[index];
                SectionState {
                    cursor: mini.cursors[index],
                    segname: out.segname.clone(),
                    sectname: out.sectname.clone(),
                    flags: out.flags,
                    align_pow2: out.align_pow2,
                    addr: out.addr,
                    offset: u64::from(out.offset),
                    size: out.size,
                }
            })
            .collect(),
        globals,
        imports: imports_after(state, mini, slots),
        local_got,
        local_symbol_slots: local_slots(state, slots, &gone),
        objects,
    }
}

fn local_slots(
    state: &StateView<'_>,
    slots: &[bald_macho_incr_slots::NewSlots],
    gone: &rustc_hash::FxHashSet<usize>,
) -> bald_macho_incr_slots_state::local_slots::LocalSlots {
    let mut result = bald_macho_incr_slots_state::local_slots::LocalSlots::copy_from(
        state.encoded_local_slots(),
    );
    if !gone.is_empty() {
        result.retain_owners(|owner| !gone.contains(&(owner as usize)));
    }
    for slot in slots {
        if let Some(object) = slot.local_owner
            && slot.local_new
        {
            result.push(bald_macho_incr_slots_state::local_slots::LocalSlot {
                object,
                slot: slot.got,
            });
        }
    }
    result
}

pub fn selectors(
    mini: &Mini,
    object: usize,
) -> bald_macho_incr_slots_state::selector_refs::SelectorRefs {
    bald_macho_incr_refs::slots::selectors(
        &mini.objects,
        &mini.placements,
        &mini.object_names,
        &mini.imports.objc_stub,
        object,
    )
}
pub fn selector_deltas(mini: &Mini, state: &StateView<'_>) -> rustc_hash::FxHashMap<u64, i64> {
    let mut delta = rustc_hash::FxHashMap::default();
    if mini.imports.objc_stub.is_empty()
        && mini
            .old
            .iter()
            .chain(&mini.removed)
            .all(|&old| state.encoded_selector_refs(old).is_empty())
    {
        return delta;
    }
    for (oi, &old) in mini.old.iter().enumerate() {
        let next = selectors(mini, oi);
        if next.encoded() == state.encoded_selector_refs(old) {
            continue;
        }
        for stub in state.selector_refs(old) {
            *delta.entry(stub).or_default() -= 1;
        }
        for stub in next.values() {
            *delta.entry(stub).or_default() += 1;
        }
    }
    for &old in &mini.removed {
        for stub in state.selector_refs(old) {
            *delta.entry(stub).or_default() -= 1;
        }
    }
    delta.retain(|_, value| *value != 0);
    delta
}

/// The image's imports after the patch: its old ones, with any entries
/// they gained, then the new ones.
fn imports_after(
    state: &StateView<'_>,
    mini: &Mini,
    slots: &[bald_macho_incr_slots::NewSlots],
) -> Vec<bald_macho_incr_state::ImportState> {
    #[derive(Default)]
    struct Gain {
        stub: Option<u64>,
        got: Option<u64>,
        tlv: Option<u64>,
        objc: Option<bald_macho_incr_slots_state::objc_slots::ObjcSlot>,
    }
    let mut gained: rustc_hash::FxHashMap<&[u8], Gain> = rustc_hash::FxHashMap::default();
    for slot in slots.iter().filter(|slot| slot.local.is_none()) {
        let gain = gained.entry(&slot.name).or_default();
        if let Some(objc) = &slot.objc {
            gain.objc = Some(bald_macho_incr_slots_state::objc_slots::ObjcSlot {
                stub: objc.stub,
                selref: objc.selref,
                string: objc.string,
                span: objc.span,
                users: 0,
            });
        } else if slot.tlv {
            gain.tlv = Some(slot.got);
            gain.got.get_or_insert(slot.got);
        } else {
            gain.got = Some(slot.got);
            if slot.stub.is_some() {
                gain.stub = slot.stub;
            }
        }
    }
    let mut imports: Vec<bald_macho_incr_state::ImportState> = (state.imports())
        .map(|import| {
            let slot = gained.get(import.name.as_bytes());
            bald_macho_incr_state::ImportState {
                name: import.name.to_owned(),
                ordinal: import.ordinal,
                weak: import.weak,
                stub: slot.and_then(|slot| slot.stub).unwrap_or(import.stub),
                got: slot.and_then(|slot| slot.got).unwrap_or(import.got),
                tlv: slot.and_then(|slot| slot.tlv).unwrap_or(import.tlv),
                objc_stub: slot
                    .and_then(|gain| gain.objc)
                    .map_or(import.objc_stub, |slot| slot.stub),
                objc: slot.and_then(|gain| gain.objc).or(import.objc),
            }
        })
        .collect();
    let mut seen = rustc_hash::FxHashSet::default();
    imports.extend(
        (slots.iter())
            .filter(|slot| !slot.known && slot.local.is_none() && seen.insert(slot.name.as_slice()))
            .map(|slot| bald_macho_incr_state::ImportState {
                name: String::from_utf8_lossy(&slot.name).into_owned(),
                ordinal: slot.ordinal,
                weak: slot.weak,
                stub: gained[slot.name.as_slice()].stub.unwrap_or(0),
                got: gained[slot.name.as_slice()].got.unwrap_or(0),
                tlv: gained[slot.name.as_slice()].tlv.unwrap_or(0),
                objc_stub: gained[slot.name.as_slice()]
                    .objc
                    .map_or(0, |slot| slot.stub),
                objc: gained[slot.name.as_slice()].objc,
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
            objc: None,
        });
    }
    let delta = selector_deltas(mini, state);
    for import in &mut imports {
        if let Some(meta) = &mut import.objc {
            let count = i64::from(meta.users as u32) + delta.get(&meta.stub).copied().unwrap_or(0);
            let count = u32::try_from(count).expect("selector users underflow");
            meta.users = u64::from(count) | (u64::from(count) << 32);
        }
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
    let live_symbols = mini.dead_strip.then(|| {
        bald_macho_incr_live::imports::live_symbols(&mini.objects[object], |section| {
            mini.placements
                .get(bald_macho_ids::AtomId::from_indices_unchecked(
                    object, section,
                ))
                .is_some()
        })
    });
    let (mut refs, mut weak) = bald_macho_incr_live::imports::references(
        &mini.objects[object],
        |index| {
            let name =
                mini.object_names
                    .get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                        object, index,
                    ));
            (!mini.imports.objc_stub.contains_key(&name))
                .then(|| String::from_utf8_lossy(mini.names.get(name)).into_owned())
        },
        true,
        live_symbols.as_ref(),
    );
    bald_macho_incr_refs::slots::objc_references(
        &mut refs,
        &mut weak,
        !selectors(mini, object).is_empty(),
    );
    (refs, weak)
}
