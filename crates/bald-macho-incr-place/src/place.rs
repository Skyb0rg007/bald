//! The changed objects as a small link of their own: parsed and split as
//! the full link split them, their names resolved against the recorded
//! image, their live atoms found and placed in the room the image kept.

use crate::changed::Changed;
use crate::record::{defines_external, slot};
use bald_macho_core::{Def, Imports, MachoPlacements, OutSec, Placement};
use bald_macho_ids::{AtomId, DylibOrdinal, OutputSectionId};
use bald_macho_incr_live::match_atoms::{
    anchor_atoms, literal, literal_index, resolve_names, skipped,
};
use bald_macho_incr_live::{atom_keys, atom_symbols, live_atoms};
use bald_macho_incr_state::{AtomState, GlobalState, StateView};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames};
use rustc_hash::{FxHashMap, FxHashSet};

/// How the full link split objects into atoms.
#[derive(Clone, Copy)]
pub struct Split {
    /// Every symbol starts an atom (`-dead_strip` or `-order_file`).
    pub all: bool,
    /// Only atoms something live reaches are kept (`-dead_strip`).
    pub dead_strip: bool,
}

/// The changed objects, ready to relocate.
pub struct Mini {
    pub objects: Vec<MachoObject<'static>>,
    /// Which recorded object each replaces.
    pub old: Vec<usize>,
    pub names: NameTable<'static>,
    pub object_names: ObjectNames,
    pub globals: FxHashMap<NameId, Def>,
    pub imports: Imports,
    pub import_ordinal: FxHashMap<NameId, DylibOrdinal>,
    pub weak_imports: FxHashSet<NameId>,
    /// Functions other objects reach at an address their code left.
    pub thunks: Vec<Thunk>,
    pub placements: MachoPlacements,
    pub out_secs: Vec<OutSec>,
    /// Each placed atom's new state, by (object, atom).
    pub placed: Vec<(usize, usize, AtomState)>,
    /// The old atoms' `[addr, addr + slot)`: what the patch frees.
    pub old_ranges: Vec<(u64, u64)>,
    /// Where each section's free reserve now begins.
    pub cursors: Vec<u64>,
}

/// The room a thunk takes: `adrp`, `add` and `br`, or a `b` padded out.
pub const THUNK_SIZE: u64 = 12;

/// A branch at `at`, the address `name` keeps, to its code at `target`.
#[derive(Clone, Copy)]
pub struct Thunk {
    pub name: NameId,
    pub at: u64,
    pub target: u64,
}

/// Why the changed objects cannot be placed as they are.
pub enum Refusal {
    /// The link must run in full, for this reason.
    Fail(String),
    /// The changed objects need more: `pull`, recorded objects that define
    /// names the image dropped, to place too; and `imports`, names the image
    /// does not import, whose dylibs to find. Then try again.
    More {
        pull: Vec<usize>,
        imports: Vec<String>,
    },
}

impl From<String> for Refusal {
    fn from(message: String) -> Self {
        Self::Fail(message)
    }
}

impl From<&str> for Refusal {
    fn from(message: &str) -> Self {
        Self::Fail(message.into())
    }
}

fn fail<T>(message: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Fail(message.into()))
}

/// The changed objects, parsed, in parallel: [`prepare`] takes them.
pub fn parse(changed: &[Changed]) -> Result<Vec<MachoObject<'static>>, Refusal> {
    use rayon::prelude::*;
    let objects: Vec<MachoObject<'static>> = (changed.par_iter())
        .map(|object| bald_macho_input::parse_bytes(object.name.clone(), object.data))
        .collect::<Result<_, _>>()
        .map_err(|error| Refusal::Fail(error.to_string()))?;
    if objects
        .iter()
        .any(|object| object.cputype != bald_macho::CPU_TYPE_ARM64)
    {
        return fail("a changed object is not arm64");
    }
    Ok(objects)
}

/// `old_bytes(address, len)` reads the image as it is; `new_imports` are
/// the dylib ordinals of names the image does not import yet.
pub fn prepare(
    changed: &[Changed],
    parsed: Vec<MachoObject<'static>>,
    state: &StateView<'_>,
    split: Split,
    old_bytes: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    new_imports: &FxHashMap<String, i64>,
) -> Result<Mini, Refusal> {
    let mut objects = parsed;
    if split.all {
        bald_macho_atoms::split_atoms(&mut objects);
    } else {
        bald_macho_atoms::split_weak_functions(&mut objects, false);
    }
    let old: Vec<usize> = changed.iter().map(|object| object.index).collect();
    let old_set: FxHashSet<u32> = old.iter().map(|&index| index as u32).collect();
    // The globals some object that did not change refers to: those keep
    // their definition and address. Each global counts the objects that
    // refer to it, the changed ones' old selves among them.
    let mut changed_users: FxHashMap<usize, u32> = FxHashMap::default();
    for &index in &old {
        for global in state.refs(index) {
            *changed_users.entry(global).or_default() += 1;
        }
    }
    let used =
        |global: usize| state.users(global) > changed_users.get(&global).copied().unwrap_or(0);
    let symbol_count = objects.iter().map(|object| object.symbols.len()).sum();
    let mut names = NameTable::with_capacity(symbol_count);
    let mut object_names = ObjectNames::with_capacity(objects.len(), symbol_count);
    for object in &objects {
        object_names.start_object();
        for (name, hash) in object.symbol_names() {
            object_names.push(names.intern_hashed_unchecked(name, hash));
        }
    }
    object_names.finish();
    let name_of = |object: usize, symbol: usize| {
        object_names.get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
            object, symbol,
        ))
    };
    let text = |name: NameId| String::from_utf8_lossy(names.get(name)).into_owned();
    // Each name's recorded global, looked up once: every pass below asks.
    let resolved = resolve_names(&names, &objects, &name_of, state);
    let global_index = |name: NameId| resolved[name.index()].map(|index| index as usize);
    let global_of = |name: NameId| global_index(name).map(|index| state.global_at(index));
    // What the changed objects define, which must not take a name from an
    // object that did not change, nor give one up that such an object uses.
    let mut globals: FxHashMap<NameId, Def> = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
                continue;
            }
            let name = name_of(object_index, symbol_index);
            if symbol.is_weak_def() {
                return fail(format!("{} defines weak {}", object.name, text(name)));
            }
            match global_of(name) {
                Some(global) if !old_set.contains(&global.definer) => {
                    return fail(format!(
                        "{} defines {}, defined elsewhere",
                        object.name,
                        text(name)
                    ));
                }
                None if state.import(&text(name)).is_some() => {
                    return fail(format!(
                        "{} defines {}, which the image imports",
                        object.name,
                        text(name)
                    ));
                }
                _ => {}
            }
            let def = Def::Section {
                obj: bald_macho_ids::ObjectId::from_usize_unchecked(object_index),
                sect: object.sym_sect[symbol_index],
                value: symbol.n_value,
            };
            if globals.insert(name, def).is_some() {
                return fail(format!("{} is defined twice", text(name)));
            }
        }
    }
    let defined: FxHashSet<usize> = globals
        .keys()
        .filter_map(|&name| global_index(name))
        .collect();
    for index in old.iter().flat_map(|&object| state.defines(object)) {
        let global = state.global_at(index);
        if !defined.contains(&index) && used(index) {
            return fail(format!(
                "{} is no longer defined, and other objects use it",
                global.name
            ));
        }
    }
    // What the changed objects use: a recorded definition or an import.
    let mut pull = Vec::new();
    let mut missing = Vec::new();
    let mut imports = Imports::default();
    let mut import_ordinal = FxHashMap::default();
    let mut weak_imports = FxHashSet::default();
    let local_got: FxHashMap<&str, u64> = state.local_got().collect();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || symbol.is_defined_sect() {
                continue;
            }
            let name = name_of(object_index, symbol_index);
            if globals.contains_key(&name) || imports.names.contains(&name) {
                continue;
            }
            if let Some(global) = global_of(name) {
                if old_set.contains(&global.definer) || global.definer == u32::MAX {
                    return fail(format!(
                        "{} needs {}, which the image does not hold",
                        object.name, global.name
                    ));
                }
                if global.addr == 0 {
                    // Dead stripping dropped it: its object joins the patch.
                    pull.push(global.definer as usize);
                    continue;
                }
                globals.insert(name, Def::Common { addr: global.addr });
                continue;
            }
            // Not a recorded global: an import, old or new. Rare enough to
            // spell out.
            let spelled = text(name);
            if let Some(import) = state.import(&spelled) {
                imports.names.insert(name);
                for (slot, map) in [
                    (import.stub, &mut imports.stub),
                    (import.got, &mut imports.got),
                    (import.tlv, &mut imports.tlv),
                    (import.objc_stub, &mut imports.objc_stub),
                ] {
                    if slot != 0 {
                        map.insert(name, slot);
                    }
                }
                import_ordinal.insert(name, DylibOrdinal::from_raw(import.ordinal));
                if import.weak {
                    weak_imports.insert(name);
                }
            } else if let Some(&ordinal) = new_imports.get(&spelled) {
                imports.names.insert(name);
                import_ordinal.insert(name, DylibOrdinal::from_raw(ordinal));
                if symbol.n_desc & bald_macho::N_WEAK_REF != 0 {
                    weak_imports.insert(name);
                }
            } else {
                missing.push(spelled);
            }
        }
    }
    if !(pull.is_empty() && missing.is_empty()) {
        pull.sort_unstable();
        pull.dedup();
        missing.sort_unstable();
        missing.dedup();
        return Err(Refusal::More {
            pull,
            imports: missing,
        });
    }
    // A defined name loaded through the GOT needs the slot the image has.
    for &name in globals.keys() {
        if let Some(&slot) = local_got.get(text(name).as_str()) {
            imports.local_got.insert(name, slot);
        }
    }
    // Each atom's symbols and key, for liveness and placement alike.
    let (symbols_by_atom, keys): (Vec<Vec<Vec<usize>>>, Vec<Vec<u64>>) = {
        use rayon::prelude::*;
        (objects.par_iter())
            .map(|object| {
                let symbols = atom_symbols(object);
                let keys = atom_keys(object, &symbols);
                (symbols, keys)
            })
            .unzip()
    };
    let mut live = live_atoms(
        &objects,
        &globals,
        &object_names,
        &symbols_by_atom,
        &keys,
        &|name| global_of(name).is_some_and(|global| global.addr != 0),
        state,
        &old,
        split.dead_strip,
    );
    // Each object keeps the frames of its live functions, as the full link
    // keeps them; its pruned `__eh_frame` is then live if anything is left.
    bald_macho_eh_prune::prune_eh_frame(&mut objects, |atom| {
        live[atom.object().index()][atom.section().index()]
    });
    for (object, flags) in objects.iter().zip(&mut live) {
        for (atom, section) in object.sections.iter().enumerate() {
            if section.sectname == "__eh_frame" {
                flags[atom] = !object.section_bytes(section).is_empty();
            }
        }
    }
    let out_secs: Vec<OutSec> = (0..state.section_count())
        .map(|index| {
            let section = state.section(index);
            OutSec {
                zerofill: matches!(section.flags & bald_macho::SECTION_TYPE, 0x1 | 0xc | 0x12),
                segname: section.segname,
                sectname: section.sectname,
                flags: section.flags,
                align_pow2: 0,
                size: section.size,
                addr: section.addr,
                offset: section.offset as u32,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            }
        })
        .collect();
    let mut cursors: Vec<u64> = (0..state.section_count())
        .map(|i| state.section(i).cursor)
        .collect();
    let mut placements = MachoPlacements::new(objects.iter().map(|object| object.sections.len()));
    let mut placed = Vec::new();
    let mut old_ranges = Vec::new();
    let mut literals: FxHashMap<usize, FxHashMap<Vec<u8>, u64>> = FxHashMap::default();
    let old_atoms: Vec<Vec<AtomState>> = (old.iter())
        .map(|&index| state.atoms(index).collect())
        .collect();
    for atoms in &old_atoms {
        old_ranges.extend(atoms.iter().map(|atom| (atom.addr, atom.addr + atom.slot)));
    }
    let mut taken: Vec<Vec<bool>> = (old_atoms.iter())
        .map(|atoms| vec![false; atoms.len()])
        .collect();
    let anchors = anchor_atoms(
        &objects,
        &symbols_by_atom,
        &|object, symbol| global_index(name_of(object, symbol)),
        &live,
        &old,
        &old_atoms,
        &mut taken,
        state,
        &out_secs,
    );
    for (object_index, object) in objects.iter().enumerate() {
        let by_atom = &symbols_by_atom[object_index];
        let mut by_key: FxHashMap<u64, usize> = FxHashMap::default();
        for (index, atom) in old_atoms[object_index].iter().enumerate() {
            by_key.entry(atom.key).or_insert(index);
        }
        for (atom_index, atom) in object.sections.iter().enumerate() {
            if !live[object_index][atom_index] || skipped(atom) {
                continue;
            }
            let Some(out) = (out_secs.iter()).position(|section| {
                section.segname == atom.segname && section.sectname == atom.sectname
            }) else {
                return fail(format!(
                    "{} needs a new section {},{}",
                    object.name, atom.segname, atom.sectname
                ));
            };
            // Elsewhere an atom may only go back where it was: those sections
            // keep no room, and the runtime reads some of them as arrays.
            let room =
                bald_macho_core::incremental_section(&atom.segname, &atom.sectname, atom.flags);
            let symbols = &by_atom[atom_index];
            let key = keys[object_index][atom_index];
            let size = atom.size;
            let need = slot(out_secs[out].flags, size);
            let align = 1u64 << atom.align_pow2.min(16);
            let pinned = defines_external(object, symbols)
                || (!local_got.is_empty()
                    && (symbols.iter()).any(|&index| {
                        let name = object.sym_name(&object.symbols[index]);
                        local_got.contains_key(String::from_utf8_lossy(name).as_ref())
                    }));
            // Its old place, if it fits there, else room past the cursor. A
            // pinned literal may hold another object's folded copy: it is
            // reused only unchanged, and else left as it is.
            let is_literal = literal(atom.flags);
            // Its old self: the atom where a name it defines was, claimed
            // up front, else the one of its object with its key.
            let reuse = anchors
                .get(&(object_index, atom_index))
                .copied()
                .or_else(|| {
                    (by_key.get(&key).copied())
                        .map(|index| (object_index, index))
                        .filter(|&(changed, index)| {
                            let old_atom = &old_atoms[changed][index];
                            !taken[changed][index]
                                && old_atom.out_sec as usize == out
                                && old_atom.slot >= size
                                && old_atom.addr.is_multiple_of(align)
                        })
                        // A literal may be shared with other objects': it is
                        // reused only unchanged, and else left as it is.
                        .filter(|&(changed, index)| {
                            !is_literal
                                || old_bytes(old_atoms[changed][index].addr, size as usize)
                                    .as_deref()
                                    == Some(object.section_bytes(atom))
                        })
                });
            // A new literal shares an identical one the image holds, as the
            // full link merges them.
            let shared = if reuse.is_none() && is_literal {
                literals
                    .entry(out)
                    .or_insert_with(|| {
                        literal_index(&out_secs[out], state.section(out).cursor, old_bytes)
                    })
                    .get(object.section_bytes(atom))
                    .copied()
                    .filter(|addr| addr.is_multiple_of(align))
            } else {
                None
            };
            let addr = match reuse {
                Some((changed, index)) => {
                    taken[changed][index] = true;
                    old_atoms[changed][index].addr
                }
                None if shared.is_some() => shared.unwrap_or_default(),
                None if !room => {
                    return fail(format!(
                        "{} changes {},{}",
                        object.name, atom.segname, atom.sectname
                    ));
                }
                None => {
                    let section = &out_secs[out];
                    let addr = (section.addr + cursors[out]).next_multiple_of(align);
                    if addr + need > section.addr + section.size {
                        return fail(format!(
                            "{},{} has no room left",
                            section.segname, section.sectname
                        ));
                    }
                    cursors[out] = addr + need - section.addr;
                    if is_literal && let Some(index) = literals.get_mut(&out) {
                        index.insert(object.section_bytes(atom).to_vec(), addr);
                    }
                    addr
                }
            };
            let section = &out_secs[out];
            let placement = Placement {
                out_sec: OutputSectionId::from_usize_unchecked(out),
                offset: addr - section.addr,
            };
            placements.set(
                AtomId::from_indices_unchecked(object_index, atom_index),
                Some(placement),
            );
            let slot = reuse.map_or(need, |(changed, index)| old_atoms[changed][index].slot);
            placed.push((
                object_index,
                atom_index,
                AtomState {
                    key,
                    addr,
                    size,
                    slot,
                    out_sec: out as u32,
                    pinned,
                },
            ));
        }
    }
    // A name an unchanged object uses, or that a GOT slot holds, keeps its
    // address: those references are not revisited. A function that must
    // move leaves a thunk there, which every reference but a direct call
    // from its own object then takes, so that its address stays one.
    let mut thunks = Vec::new();
    for (&name, &def) in &globals {
        let Def::Section { obj, sect, .. } = def else {
            continue;
        };
        let Some(index) = global_index(name) else {
            continue;
        };
        let global = state.global_at(index);
        let held = used(index) || local_got.contains_key(global.name);
        let addr = bald_macho_reloc_target::final_addr(&out_secs, &placements, &objects, def);
        // A name dead stripping dropped had no live reference to keep.
        if !held || addr == global.addr || global.addr == 0 {
            continue;
        }
        let code = placements
            .get(AtomId::new(obj, sect))
            .is_some_and(|placement| {
                out_secs[placement.out_sec.index()].flags & bald_macho::S_ATTR_PURE_INSTRUCTIONS
                    != 0
            });
        let room = if global.flags & GlobalState::THUNK != 0 {
            THUNK_SIZE
        } else {
            (state.atoms(global.definer as usize))
                .find(|atom| atom.addr <= global.addr && global.addr < atom.addr + atom.slot)
                .map_or(0, |atom| atom.addr + atom.slot - global.addr)
        };
        if !code || room < THUNK_SIZE {
            return fail(format!(
                "{}, which other objects use, would move",
                global.name
            ));
        }
        thunks.push(Thunk {
            name,
            at: global.addr,
            target: addr,
        });
    }
    // Functions closer than a thunk apart cannot both keep theirs.
    thunks.sort_unstable_by_key(|thunk| thunk.at);
    if thunks
        .windows(2)
        .any(|pair| pair[0].at + THUNK_SIZE > pair[1].at)
    {
        return fail("two moved functions are too close for their thunks");
    }
    Ok(Mini {
        objects,
        old,
        names,
        object_names,
        globals,
        imports,
        import_ordinal,
        weak_imports,
        thunks,
        placements,
        out_secs,
        placed,
        old_ranges,
        cursors,
    })
}
