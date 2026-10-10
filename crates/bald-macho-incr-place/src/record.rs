//! Build an [`IncrState`] from a finished `--incremental` link.

use bald_macho_core::Def;
use bald_macho_ids::{AtomId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_incr_live::{atom_key, atom_symbols};
use bald_macho_incr_state::{
    AtomState, GlobalState, ImportState, IncrState, ObjectState, SectionState,
};
use bald_macho_input::MachoObject;
use bald_macho_names::NameId;
use bald_macho_patch_snapshot::record::{IncrementalSource, PatchSource};
use rustc_hash::{FxHashMap, FxHashSet};

/// The room a placed atom may fill, as the full link's layout gave it.
/// `frames_slack` is [`bald_macho_core::eh_frame_slack`] of the image's
/// frames, as the layout decided it.
pub fn slot(atom: &bald_macho_input::MachoSection, frames_slack: u64) -> u64 {
    bald_macho_core::incremental_atom_slot(
        &atom.segname,
        &atom.sectname,
        atom.flags,
        atom.size,
        frames_slack,
    )
}

/// Whether an atom, with its defined `symbols`, defines a name another
/// object may refer to.
pub fn defines_external(object: &MachoObject, symbols: &[usize]) -> bool {
    (symbols.iter()).any(|&index| object.symbols[index].is_ext())
}

/// The state of the image with `uuid`, or `None` if the link was not
/// incremental.
pub fn record(uuid: [u8; 16], source: &PatchSource<'_>) -> Option<IncrState> {
    let link = source.incremental.as_ref()?;
    let objects = &source.objects;
    // An atom another object's atom was folded into must keep its bytes.
    let shared: FxHashSet<AtomId> = (source.folds.iter())
        .filter(|(atom, representative)| atom.object() != representative.object())
        .map(|(_, &representative)| representative)
        .collect();
    let folded: FxHashSet<AtomId> = source.folds.keys().copied().collect();
    let mut cursor = vec![0u64; link.sections.len()];
    let mut states = Vec::with_capacity(objects.len());
    // The frames the layout weighed, to slot them as it did.
    let frames: u64 = (objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.sections.iter().enumerate()).filter_map(move |(atom_index, atom)| {
                let id = AtomId::from_indices_unchecked(object_index, atom_index);
                (atom.segname == "__TEXT" && atom.sectname == "__eh_frame")
                    .then_some((id, atom.size))
            })
        })
        .filter(|&(id, _)| source.placements.get(id).is_some() && !folded.contains(&id))
        .map(|(_, size)| size)
        .sum();
    let frames_slack = bald_macho_core::eh_frame_slack(frames);
    for (object_index, object) in objects.iter().enumerate() {
        let mut atoms = Vec::new();
        let by_atom = atom_symbols(object);
        let mut ranks: FxHashMap<(&str, &str), usize> = FxHashMap::default();
        for (atom_index, atom) in object.sections.iter().enumerate() {
            let rank = ranks
                .entry((atom.segname.as_str(), atom.sectname.as_str()))
                .or_default();
            *rank += 1;
            let id = AtomId::from_indices_unchecked(object_index, atom_index);
            let Some(placement) = source.placements.get(id) else {
                continue;
            };
            if folded.contains(&id) {
                continue;
            }
            let section = link.sections.get(placement.out_sec.index())?;
            let slot = slot(atom, frames_slack);
            let end = &mut cursor[placement.out_sec.index()];
            *end = (*end).max(placement.offset + slot);
            atoms.push(AtomState {
                key: atom_key(object, atom_index, *rank - 1, &by_atom[atom_index]),
                addr: section.addr + placement.offset,
                size: atom.size,
                slot,
                out_sec: u32::try_from(placement.out_sec.index()).ok()?,
                pinned: defines_external(object, &by_atom[atom_index]) || shared.contains(&id),
                shared: shared.contains(&id),
            });
        }
        states.push(ObjectState {
            name: object.name.clone(),
            atoms,
            refs: refs(object_index, object, link),
            weak_copies: (bald_macho_incr_live::weak::weak_copies(object))
                .map(|(symbol_index, hidden)| {
                    let name = link.object_names.get(InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
                    (name_string(link, name), hidden)
                })
                .collect(),
        });
    }
    // The stub and GOT tables are the linker's own: their used slots end
    // at the last one assigned.
    for (index, section) in link.sections.iter().enumerate() {
        let (slots, width): (Vec<u64>, u64) = match section.sectname.as_str() {
            "__stubs" => (
                (link
                    .imports
                    .stub
                    .values()
                    .chain(link.imports.weak_stub.values())
                    .copied())
                .collect(),
                u64::from(section.reserved2.max(1)),
            ),
            "__got" => (
                (link
                    .imports
                    .got
                    .values()
                    .chain(link.imports.local_got.values())
                    .chain(link.imports.local_got_symbol.values())
                    .copied())
                .collect(),
                8,
            ),
            _ => continue,
        };
        cursor[index] = slots
            .iter()
            .map(|&slot| slot - section.addr + width)
            .max()
            .unwrap_or(0);
    }
    let sections = (link.sections.iter().zip(cursor))
        .map(|(section, cursor)| SectionState {
            segname: section.segname.clone(),
            sectname: section.sectname.clone(),
            flags: section.flags,
            addr: section.addr,
            offset: u64::from(section.offset),
            size: section.size,
            cursor,
        })
        .collect();
    Some(IncrState {
        uuid,
        strings_used: 0,
        object_bytes: objects.iter().map(|object| object.data.len() as u64).sum(),
        sections,
        globals: globals(source, link),
        imports: imports(link),
        local_got: (link.imports.local_got.iter())
            .map(|(&name, &slot)| (name_string(link, name), slot))
            .collect(),
        objects: states,
    })
}

/// The globals and imports an object refers to and does not itself define.
fn refs(object_index: usize, object: &MachoObject, link: &IncrementalSource<'_>) -> Vec<String> {
    let mut seen = FxHashSet::default();
    (object.symbols.iter().enumerate())
        .filter(|(_, symbol)| !symbol.is_stab() && symbol.is_ext() && !symbol.is_defined_sect())
        .map(|(symbol_index, _)| {
            link.object_names.get(InputSymbolId::new(
                ObjectId::from_usize_unchecked(object_index),
                SymbolId::from_usize_unchecked(symbol_index),
            ))
        })
        .filter(|name| {
            (link.globals.contains_key(name) || link.import_ordinal.contains_key(name))
                && seen.insert(*name)
        })
        .map(|name| name_string(link, name))
        .collect()
}

fn name_string(link: &IncrementalSource<'_>, name: NameId) -> String {
    String::from_utf8_lossy(link.names.get(name)).into_owned()
}

fn globals(source: &PatchSource<'_>, link: &IncrementalSource<'_>) -> Vec<GlobalState> {
    // The object defining each absolute name, which its definition does
    // not carry.
    let absolute: FxHashMap<NameId, u32> = (source.objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.symbols.iter().enumerate())
                .filter(|(_, symbol)| symbol.is_ext() && symbol.is_absolute())
                .map(move |(symbol_index, _)| {
                    let name = link.object_names.get(InputSymbolId::new(
                        ObjectId::from_usize_unchecked(object_index),
                        SymbolId::from_usize_unchecked(symbol_index),
                    ));
                    (name, object_index as u32)
                })
        })
        .collect();
    // Which object defines each name, and which names another object uses.
    let definer = |name: NameId, def: &Def| match def {
        Def::Section { obj, .. } => obj.index() as u32,
        Def::Absolute { .. } => absolute.get(&name).copied().unwrap_or(u32::MAX),
        Def::Common { .. } => u32::MAX,
    };
    let mut seen_outside: FxHashSet<NameId> = FxHashSet::default();
    for (object_index, object) in source.objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() {
                continue;
            }
            let name = link.object_names.get(InputSymbolId::new(
                ObjectId::from_usize_unchecked(object_index),
                SymbolId::from_usize_unchecked(symbol_index),
            ));
            if link
                .globals
                .get(&name)
                .is_some_and(|def| definer(name, def) != object_index as u32)
            {
                seen_outside.insert(name);
            }
        }
    }
    let mut globals: Vec<GlobalState> = (link.globals.iter())
        .map(|(&name, &def)| {
            let weak = match def {
                Def::Section { obj, sect, value } => {
                    let object = &source.objects[obj.index()];
                    object.symbols.iter().enumerate().any(|(index, symbol)| {
                        symbol.is_weak_def()
                            && symbol.n_value == value
                            && object.sym_sect[index] == sect
                    })
                }
                Def::Common { .. } | Def::Absolute { .. } => false,
            };
            GlobalState {
                name: name_string(link, name),
                addr: bald_macho_reloc_target::final_addr(
                    &link.sections,
                    &source.placements,
                    &source.objects,
                    def,
                ),
                definer: definer(name, &def),
                flags: if seen_outside.contains(&name) {
                    GlobalState::SEEN_OUTSIDE
                } else {
                    0
                } | if weak { GlobalState::WEAK } else { 0 }
                    | if matches!(def, Def::Absolute { .. }) {
                        GlobalState::ABSOLUTE
                    } else {
                        0
                    },
            }
        })
        .collect();
    globals.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    globals
}

fn imports(link: &IncrementalSource<'_>) -> Vec<ImportState> {
    let slots = &link.imports;
    // Every name a linked dylib exports, used or not: a patch that needs a
    // new import finds its dylib here.
    let names: FxHashSet<NameId> = (slots.names.iter().copied())
        .chain(link.import_ordinal.keys().copied())
        .chain(slots.stub.keys().copied())
        .chain(slots.got.keys().copied())
        .chain(slots.tlv.keys().copied())
        .chain(slots.objc_stub.keys().copied())
        .collect();
    let mut imports: Vec<ImportState> = (names.into_iter())
        .map(|name| ImportState {
            name: name_string(link, name),
            ordinal: link
                .import_ordinal
                .get(&name)
                .map_or(0, |ordinal| ordinal.raw()),
            weak: link.weak_imports.contains(&name),
            stub: slots.stub.get(&name).copied().unwrap_or(0),
            got: slots.got.get(&name).copied().unwrap_or(0),
            tlv: slots.tlv.get(&name).copied().unwrap_or(0),
            objc_stub: slots.objc_stub.get(&name).copied().unwrap_or(0),
        })
        .collect();
    imports.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    imports
}
