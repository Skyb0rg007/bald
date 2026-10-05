//! The changed objects as a small link of their own: parsed and split as
//! the full link split them, their names resolved against the recorded
//! image, their live atoms found and placed in the room the image kept.

use crate::changed::Changed;
use crate::record::{atom_key, defines_external, slot};
use bald_macho::ARM64_RELOC_ADDEND;
use bald_macho_core::{Def, Imports, MachoPlacements, OutSec, Placement};
use bald_macho_ids::{AtomId, DylibOrdinal, InputSectionId, OutputSectionId};
use bald_macho_incr_state::{AtomState, StateView};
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
    pub placements: MachoPlacements,
    pub out_secs: Vec<OutSec>,
    /// Each placed atom's new state, by (object, atom).
    pub placed: Vec<(usize, usize, AtomState)>,
    /// The old atoms' `[addr, addr + slot)`: what the patch frees.
    pub old_ranges: Vec<(u64, u64)>,
    /// Where each section's free reserve now begins.
    pub cursors: Vec<u64>,
}

/// Why the changed objects cannot be placed as they are.
pub enum Refusal {
    /// The link must run in full, for this reason.
    Fail(String),
    /// These recorded objects define names the changed ones need but the
    /// image dropped: place them too, and try again.
    Pull(Vec<usize>),
    /// The changed objects import these names, which the image does not:
    /// find their dylibs, and try again.
    Imports(Vec<String>),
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

/// Whether a section's atoms are literals another object's may be folded
/// into, so that a pinned one keeps its bytes.
fn literal(flags: u32) -> bool {
    matches!(flags & bald_macho::SECTION_TYPE, 2 | 3 | 4 | 0xe)
}

/// `old_bytes(address, len)` reads the image as it is; `new_imports` are
/// the dylib ordinals of names the image does not import yet.
pub fn prepare(
    changed: &[Changed],
    state: &StateView<'_>,
    split: Split,
    old_bytes: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    new_imports: &FxHashMap<String, i64>,
) -> Result<Mini, Refusal> {
    let mut objects = Vec::with_capacity(changed.len());
    for object in changed {
        let parsed = bald_macho_input::parse_bytes(object.name.clone(), object.data)
            .map_err(|error| Refusal::Fail(error.to_string()))?;
        if parsed.cputype != bald_macho::CPU_TYPE_ARM64 {
            return fail("a changed object is not arm64");
        }
        objects.push(parsed);
    }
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
    let used_outside = |name: &str| state.global_index(name).is_some_and(used);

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
            match state.global(&text(name)) {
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
    let defined: FxHashSet<String> = globals.keys().map(|&name| text(name)).collect();
    for index in old.iter().flat_map(|&object| state.defines(object)) {
        let global = state.global_at(index);
        if !defined.contains(global.name) && used(index) {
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
            let spelled = text(name);
            if let Some(global) = state.global(&spelled) {
                if old_set.contains(&global.definer) || global.definer == u32::MAX {
                    return fail(format!(
                        "{} needs {spelled}, which the image does not hold",
                        object.name
                    ));
                }
                if global.addr == 0 {
                    // Dead stripping dropped it: its object joins the patch.
                    pull.push(global.definer as usize);
                    continue;
                }
                globals.insert(name, Def::Common { addr: global.addr });
            } else if let Some(import) = state.import(&spelled) {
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
    if !pull.is_empty() {
        pull.sort_unstable();
        pull.dedup();
        return Err(Refusal::Pull(pull));
    }
    if !missing.is_empty() {
        missing.sort_unstable();
        missing.dedup();
        return Err(Refusal::Imports(missing));
    }
    // A defined name loaded through the GOT needs the slot the image has.
    for &name in globals.keys() {
        if let Some(&slot) = local_got.get(text(name).as_str()) {
            imports.local_got.insert(name, slot);
        }
    }

    let mut live = live_atoms(&objects, &globals, &object_names, state, &old, split)?;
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
                zerofill: matches!(section.flags & bald_macho::SECTION_TYPE, 0x1 | 0xc),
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
    for (object_index, object) in objects.iter().enumerate() {
        let old_atoms: Vec<AtomState> = state.atoms(old[object_index]).collect();
        old_ranges.extend(
            old_atoms
                .iter()
                .map(|atom| (atom.addr, atom.addr + atom.slot)),
        );
        let mut by_key: FxHashMap<u64, usize> = FxHashMap::default();
        for (index, atom) in old_atoms.iter().enumerate() {
            by_key.entry(atom.key).or_insert(index);
        }
        let mut taken = vec![false; old_atoms.len()];
        let mut ranks: FxHashMap<(&str, &str), usize> = FxHashMap::default();
        for (atom_index, atom) in object.sections.iter().enumerate() {
            let rank = ranks
                .entry((atom.segname.as_str(), atom.sectname.as_str()))
                .or_default();
            *rank += 1;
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
            let key = atom_key(object, atom_index, *rank - 1);
            let size = atom.size;
            let need = slot(out_secs[out].flags, size);
            let align = 1u64 << atom.align_pow2.min(16);
            let pinned = defines_external(object, atom_index)
                || (object.symbols.iter().enumerate()).any(|(index, symbol)| {
                    object.sym_sect[index].index() == atom_index
                        && symbol.is_defined_sect()
                        && local_got
                            .contains_key(String::from_utf8_lossy(object.sym_name(symbol)).as_ref())
                });
            // Its old place, if it fits there, else room past the cursor. A
            // pinned literal may hold another object's folded copy: it is
            // reused only unchanged, and else left as it is.
            let is_literal = literal(atom.flags);
            let reuse = (by_key.get(&key).copied())
                .filter(|&old| !taken[old] && old_atoms[old].out_sec as usize == out)
                .filter(|&old| {
                    old_atoms[old].slot >= size && old_atoms[old].addr.is_multiple_of(align)
                })
                .filter(|&old| {
                    !(is_literal && old_atoms[old].pinned)
                        || old_bytes(old_atoms[old].addr, size as usize).as_deref()
                            == Some(object.section_bytes(atom))
                });
            let addr = match reuse {
                Some(old) => {
                    taken[old] = true;
                    old_atoms[old].addr
                }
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
            let slot = reuse.map_or(need, |old| old_atoms[old].slot);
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
    // address: those references are not revisited.
    for (&name, &def) in &globals {
        let Def::Section { .. } = def else { continue };
        let spelled = text(name);
        let Some(global) = state.global(&spelled) else {
            continue;
        };
        let held = used_outside(&spelled) || local_got.contains_key(spelled.as_str());
        let addr = bald_macho_reloc_target::final_addr(&out_secs, &placements, &objects, def);
        if held && addr != global.addr {
            return fail(format!("{spelled}, which other objects use, would move"));
        }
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
        placements,
        out_secs,
        placed,
        old_ranges,
        cursors,
    })
}

/// Sections a link never places: they feed the linker's own tables.
fn skipped(section: &bald_macho_input::MachoSection) -> bool {
    matches!(section.segname.as_str(), "__LD" | "__DWARF" | "__LLVM")
        || section.sectname == "__compact_unwind"
}

/// Which atoms of the changed objects are live: under dead stripping,
/// those that were live before or define a name the image holds, and what
/// they reach; else all of them.
fn live_atoms(
    objects: &[MachoObject<'static>],
    globals: &FxHashMap<NameId, Def>,
    object_names: &ObjectNames,
    state: &StateView<'_>,
    old: &[usize],
    split: Split,
) -> Result<Vec<Vec<bool>>, Refusal> {
    let mut live: Vec<Vec<bool>> = (objects.iter())
        .map(|object| vec![!split.dead_strip; object.sections.len()])
        .collect();
    if !split.dead_strip {
        return Ok(live);
    }
    let mut queue = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        let old_keys: FxHashSet<u64> = state
            .atoms(old[object_index])
            .map(|atom| atom.key)
            .collect();
        let mut ranks: FxHashMap<(&str, &str), usize> = FxHashMap::default();
        for (atom_index, atom) in object.sections.iter().enumerate() {
            let rank = ranks
                .entry((atom.segname.as_str(), atom.sectname.as_str()))
                .or_default();
            *rank += 1;
            let defines_held_name = (object.symbols.iter().enumerate()).any(|(index, symbol)| {
                symbol.is_ext()
                    && symbol.is_defined_sect()
                    && object.sym_sect[index].index() == atom_index
                    && state
                        .global(&String::from_utf8_lossy(object.sym_name(symbol)))
                        .is_some_and(|global| global.addr != 0)
            });
            if defines_held_name || old_keys.contains(&atom_key(object, atom_index, *rank - 1)) {
                live[object_index][atom_index] = true;
                queue.push((object_index, atom_index));
            }
        }
    }
    let lsda = lsda_edges(objects);
    while let Some((object_index, atom_index)) = queue.pop() {
        let object = &objects[object_index];
        let mut reach =
            |object_index: usize, atom_index: usize, queue: &mut Vec<(usize, usize)>| {
                if let Some(flag) = live
                    .get_mut(object_index)
                    .and_then(|atoms| atoms.get_mut(atom_index))
                    && !*flag
                {
                    *flag = true;
                    queue.push((object_index, atom_index));
                }
            };
        for relocation in &object.sections[atom_index].relocs {
            if relocation.r_type() == ARM64_RELOC_ADDEND {
                continue;
            }
            if !relocation.is_extern() {
                if let Some(target) = InputSectionId::from_macho_ordinal(relocation.symbolnum()) {
                    reach(object_index, target.index(), &mut queue);
                }
                continue;
            }
            let symbol_index = relocation.symbolnum() as usize;
            let Some(symbol) = object.symbols.get(symbol_index) else {
                continue;
            };
            if symbol.is_defined_sect() {
                reach(
                    object_index,
                    object.sym_sect[symbol_index].index(),
                    &mut queue,
                );
            } else {
                let name = object_names.get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                    object_index,
                    symbol_index,
                ));
                if let Some(Def::Section { obj, sect, .. }) = globals.get(&name) {
                    reach(obj.index(), sect.index(), &mut queue);
                }
            }
        }
        for &(lsda_object, lsda_atom) in lsda.get(&(object_index, atom_index)).into_iter().flatten()
        {
            reach(lsda_object, lsda_atom, &mut queue);
        }
    }
    Ok(live)
}

/// Each function atom's exception table, from its `__compact_unwind` record.
fn lsda_edges(objects: &[MachoObject<'static>]) -> FxHashMap<(usize, usize), Vec<(usize, usize)>> {
    let mut edges: FxHashMap<(usize, usize), Vec<(usize, usize)>> = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for section in &object.sections {
            if section.sectname != "__compact_unwind" {
                continue;
            }
            let target = |field: i32| -> Option<usize> {
                let relocation = section.relocs.iter().find(|r| r.r_address == field)?;
                if relocation.is_extern() {
                    let index = relocation.symbolnum() as usize;
                    object
                        .symbols
                        .get(index)?
                        .is_defined_sect()
                        .then(|| object.sym_sect[index].index())
                } else {
                    InputSectionId::from_macho_ordinal(relocation.symbolnum())
                        .map(InputSectionId::index)
                }
            };
            for record in 0..(section.size / 32) as i32 {
                if let (Some(function), Some(lsda)) =
                    (target(record * 32), target(record * 32 + 24))
                {
                    edges
                        .entry((object_index, function))
                        .or_default()
                        .push((object_index, lsda));
                }
            }
        }
    }
    edges
}
