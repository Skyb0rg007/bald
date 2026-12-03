use bald_macho_core::{Def, Imports, MachoPlacements, OutSec, Placement};
use bald_macho_ids::{AtomId, DylibOrdinal, OutputSectionId};
use bald_macho_incr_changed::Changed;
use bald_macho_incr_live::match_atoms::{
    ClaimInputs, anchor_atoms, claim_old_selves, literal, literal_index, resolve_names, skipped,
};
use bald_macho_incr_live::placement::{defines_external, extend_tails, raise_alignment, slot};
use bald_macho_incr_live::{atom_keys, atom_symbols, live_atoms};
use bald_macho_incr_refs::implicit_addresses;
use bald_macho_incr_state::{AtomState, GlobalState, StateView};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::{FxHashMap, FxHashSet};

/// How the full link split objects into atoms.
#[derive(Clone, Copy)]
pub struct Split {
    /// Every symbol starts an atom (`-dead_strip` or `-order_file`).
    pub all: bool,
    /// Only atoms something live reaches are kept (`-dead_strip`).
    pub dead_strip: bool,
    /// Public definitions root dylibs and bundles, including newly added names.
    pub keep_all_globals: bool,
    /// The image exports weak names (MH_WEAK_DEFINES), which another
    /// image may have coalesced with: they keep their address.
    pub weak_exports: bool,
    /// The image's own references to weak names go through dyld
    /// (MH_BINDS_TO_WEAK), which a patch does not redo.
    pub binds_to_weak: bool,
    /// The full link moved constant `__DATA` sections to `__DATA_CONST`
    /// and renamed nothing else: changed atoms go where the full link put them.
    pub data_const: bool,
}
/// The changed objects, ready to relocate.
pub struct Mini {
    pub dead_strip: bool,
    pub arch: bald_macho_core::Arch,
    pub objects: Vec<MachoObject<'static>>,
    /// Which recorded object each replaces; one past the state's objects is
    /// new.
    pub old: Vec<usize>,
    /// Recorded objects that are gone, replaced by nothing.
    pub removed: Vec<usize>,
    pub names: NameTable<'static>,
    pub object_names: ObjectNames,
    pub globals: FxHashMap<NameId, Def>,
    pub imports: Imports,
    pub import_ordinal: FxHashMap<NameId, DylibOrdinal>,
    pub weak_imports: FxHashSet<NameId>,
    /// Source declarations, before dead stripping; true means all are weak.
    pub declared_imports: FxHashMap<NameId, bool>,
    /// The weak names a changed object's copy defines, and those of them
    /// the full link made local.
    pub weak_defs: FxHashSet<NameId>,
    pub hidden_weak: FxHashSet<NameId>,
    /// Functions other objects reach at an address their code left.
    pub thunks: Vec<Thunk>,
    /// Names whose new references need their code, not an entry thunk.
    pub interior: FxHashSet<NameId>,
    pub placements: MachoPlacements,
    pub out_secs: Vec<OutSec>,
    pub alignments_changed: bool,
    /// Each placed atom's new state, by (object, atom).
    pub placed: Vec<(usize, usize, AtomState)>,
    /// The old atoms' `[addr, addr + slot)`: what the patch frees.
    pub old_ranges: Vec<(u64, u64)>,
    /// Where each section's free reserve now begins.
    pub cursors: Vec<u64>,
}
/// Reserved bytes for the jump at a moved function's public address.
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
    Fail(bald_relink_reason::Decline),
    /// The changed objects need more: `pull`, recorded objects that define
    /// names the image dropped, to place too; and `imports`, names the image
    /// does not import, whose dylibs to find. Then try again.
    More { pull: Vec<usize>, imports: Vec<String> },
}

impl From<String> for Refusal {
    fn from(message: String) -> Self {
        Self::Fail(message.into())
    }
}

impl From<&str> for Refusal {
    fn from(message: &str) -> Self {
        Self::Fail(message.into())
    }
}

fn fail<T>(message: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Fail(bald_relink_reason::Decline::proof(message)))
}

/// `old_bytes` reads the image; `new_imports` supplies new dylib ordinals.
/// `linker_held` identifies metadata consumers; `required` names must stay defined.
#[expect(clippy::too_many_arguments)]
pub fn prepare(
    arch: bald_macho_core::Arch,
    changed: &[Changed],
    parsed: Vec<MachoObject<'static>>,
    state: &StateView<'_>,
    split: Split,
    old_bytes: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    new_imports: &FxHashMap<String, i64>,
    removed: &[usize],
    linker_held: &(dyn Fn(&str) -> bool + Sync),
    required: &(dyn Fn(&str) -> bool + Sync),
    visibility: (Option<&[BytePattern]>, Option<&[BytePattern]>),
) -> Result<Mini, Refusal> {
    crate::lto::check(state, changed, &parsed, removed).map_err(Refusal::from)?;
    let mut objects = parsed;
    if objects.iter().any(|object| object.cputype != arch.cputype() || object.has_indirect_symbols) {
        return fail("a changed object has a different architecture or indirect aliases");
    }
    if split.data_const {
        for section in objects.iter_mut().flat_map(|object| object.sections.iter_mut()) {
            if section.segname == "__DATA"
                && bald_macho_section_renames::const_data(Some(true), true, &section.segname, &section.sectname)
            {
                section.segname = bald_macho_section_name::SectionName::literal("__DATA_CONST");
            }
        }
    }
    if split.all {
        bald_macho_atoms::split_atoms(&mut objects);
    } else {
        bald_macho_atoms::split_weak_functions(&mut objects, false, true);
    }
    bald_macho_eh_prune::implicit::explicit_frame_pointers(&mut objects);
    let old: Vec<usize> = changed.iter().map(|object| object.index).collect();
    // The recorded objects this patch replaces: the changed ones, then the
    // ones an archive lost, whose slots and names it takes over too.
    let old_all: Vec<usize> = old.iter().chain(removed).copied().collect();
    let old_set: FxHashSet<u32> = old_all.iter().map(|&index| index as u32).collect();
    bald_macho_incr_refs::commons::check(state, &objects, &old, removed).map_err(Refusal::from)?;
    // The globals some object that did not change refers to: those keep
    // their definition and address. Each global counts the objects that
    // refer to it, the changed ones' old selves among them.
    let mut changed_users: FxHashMap<usize, u32> = FxHashMap::default();
    for &index in &old_all {
        for global in state.refs(index) {
            *changed_users.entry(global).or_default() += 1;
        }
    }
    // An unchanged object's losing weak copy refers to the winner too.
    let copies = bald_macho_incr_live::weak::Copies::new(state, &old_all);
    let used = |global: usize| {
        state.users(global) > changed_users.get(&global).copied().unwrap_or(0)
            || copies.outside(state, global).copies != 0
    };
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
        object_names.get(bald_macho_ids::InputSymbolId::from_indices_unchecked(object, symbol))
    };
    let text = |name: NameId| String::from_utf8_lossy(names.get(name)).into_owned();
    // Each name's recorded global, looked up once: every pass below asks.
    let resolved = resolve_names(&names, &objects, &name_of, state);
    let global_index = |name: NameId| resolved[name.index()].map(|index| index as usize);
    let global_of = |name: NameId| global_index(name).map(|index| state.global_at(index));
    // What the changed objects define, which must not take a name from an
    // object that did not change, nor give one up that such an object uses.
    let mut globals: FxHashMap<NameId, Def> = FxHashMap::default();
    let mut weak_copies: FxHashMap<NameId, Vec<(usize, usize)>> = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab()
                || !symbol.is_ext()
                || !(symbol.is_defined_sect() || symbol.is_absolute() || symbol.is_common())
            {
                continue;
            }
            let name = name_of(object_index, symbol_index);
            if symbol.is_common() || (symbol.is_weak_def() && symbol.is_defined_sect()) {
                // A common can satisfy demand before archive search. Weak copies
                // instead need choose_weak's recorded-copy and live-winner proof.
                if symbol.is_common()
                    && let Some(definer) = global_of(name).and_then(|global| global.definer)
                    && definer.index() < state.object_count()
                    && !old_set.contains(&definer.get())
                    && state.object_name(definer.index()).ends_with(')')
                    && state.object_name(definer.index()).contains('(')
                {
                    return fail(format!("{} may preempt an archive member", text(name)));
                }
                if symbol.is_common() {
                    continue;
                }
                if global_of(name).is_none() && state.import(&text(name)).is_some() {
                    return fail(format!("{} becomes a definition instead of an import", text(name)));
                }
                // Existing weak names retain their coalescing slots and
                // exported addresses. A new weak binding needs a full link.
                if split.binds_to_weak && global_of(name).is_none_or(|g| g.flags & GlobalState::WEAK == 0) {
                    return fail(format!("{} defines weak {}", object.name, text(name)));
                }
                weak_copies.entry(name).or_default().push((object_index, symbol_index));
                continue;
            }
            match global_of(name) {
                Some(global) if !global.definer.is_some_and(|d| old_set.contains(&d.get())) => {
                    return fail(format!("{} defines {}, defined elsewhere", object.name, text(name)));
                }
                None if state.import(&text(name)).is_some() => {
                    return fail(format!("{} defines {}, which the image imports", object.name, text(name)));
                }
                _ => {}
            }
            let def = if symbol.is_absolute() {
                Def::Absolute { value: symbol.n_value }
            } else {
                Def::Section {
                    obj: bald_macho_ids::ObjectId::from_usize_unchecked(object_index),
                    sect: object.sym_sect[symbol_index],
                    value: symbol.n_value,
                }
            };
            if globals.insert(name, def).is_some() {
                return fail(format!("{} is defined twice", text(name)));
            }
        }
    }
    copies
        .dropped_keep_visibility(state, &old_set, &|name| {
            names.find(name).is_some_and(|name| weak_copies.contains_key(&name))
        })
        .map_err(Refusal::from)?;
    let weak = bald_macho_incr_live::weak::choose_weak(
        &objects,
        weak_copies,
        &globals,
        &old,
        state,
        &old_set,
        &global_of,
        &|name| global_index(name).map_or_else(Default::default, |global| copies.outside(state, global)),
    )
    .map_err(Refusal::from)?;
    globals.extend(weak.globals.iter().copied());
    let dropped: FxHashSet<(usize, usize)> = weak.dropped.iter().copied().collect();
    let defined: FxHashSet<usize> = globals.keys().filter_map(|&name| global_index(name)).collect();
    let local_got: FxHashMap<&str, u64> = state.local_got().collect();
    // Retained consumers embed both the value and whether dyld slides it.
    // Even equal numeric values need different fixups when binding kind changes.
    for (&name, &def) in &globals {
        let Some(index) = global_index(name) else {
            continue;
        };
        let global = state.global_at(index);
        let was_absolute = global.flags & GlobalState::ABSOLUTE != 0;
        let changed = match def {
            Def::Absolute { value } => !was_absolute || global.addr != value,
            Def::Section { .. } => was_absolute,
            Def::Common { .. } => false,
        };
        if changed && (used(index) || local_got.contains_key(global.name) || linker_held(global.name)) {
            return fail(format!("{} changes its absolute binding, which retained consumers use", global.name));
        }
    }
    for index in old_all.iter().flat_map(|&object| state.defines(object)) {
        let global = state.global_at(index);
        if !defined.contains(&index) && (used(index) || required(global.name)) {
            return fail(format!("{} is no longer defined, and retained consumers require it", global.name));
        }
    }
    // What the changed objects use: a recorded definition or an import.
    let mut pull = Vec::new();
    let mut missing = Vec::new();
    let mut imports = Imports::default();
    let mut import_ordinal = FxHashMap::default();
    let mut weak_imports = FxHashSet::default();
    let mut declared_imports = FxHashMap::<_, bool>::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || symbol.is_defined_sect() {
                continue;
            }
            let name = name_of(object_index, symbol_index);
            if let Some(weak) = declared_imports.get_mut(&name) {
                *weak &= symbol.n_desc & bald_macho_types::N_WEAK_REF != 0;
            }
            if globals.contains_key(&name) || imports.names.contains(&name) {
                continue;
            }
            if let Some(global) = global_of(name) {
                let Some(definer) = global.definer.filter(|d| !old_set.contains(&d.get())) else {
                    return fail(format!("{} needs {}, which the image does not hold", object.name, global.name));
                };
                if global.addr == 0 && global.flags & GlobalState::ABSOLUTE == 0 {
                    // Dead stripping dropped it: its object joins the patch.
                    pull.push(definer.index());
                    continue;
                }
                // An absolute value is not slid, so pointers to it are
                // not rebased; any other is an address in the image.
                let def = if global.flags & GlobalState::ABSOLUTE != 0 {
                    Def::Absolute { value: global.addr }
                } else {
                    Def::Common { addr: global.addr }
                };
                globals.insert(name, def);
                continue;
            }
            // Not a recorded global: an import, old or new.
            declared_imports.insert(name, symbol.n_desc & bald_macho_types::N_WEAK_REF != 0);
            let spelled = text(name);
            if let Some(import) = state.import(&spelled) {
                imports.names.insert(name);
                for (slot, map) in [
                    (import.stub, &mut imports.stub),
                    (import.got, &mut imports.got),
                    (import.tlv, &mut imports.tlv),
                    (import.objc.map(|objc| objc.stub), &mut imports.objc_stub),
                ] {
                    if let Some(slot) = slot {
                        map.insert(name, slot);
                    }
                }
                import_ordinal.insert(name, DylibOrdinal::from_raw(import.ordinal));
                if import.weak {
                    weak_imports.insert(name);
                }
            } else if spelled.starts_with("_objc_msgSend$") && state.import("_objc_msgSend").is_some() {
                imports.names.insert(name);
                import_ordinal.insert(name, DylibOrdinal::from_raw(0));
            } else if let Some(&ordinal) = new_imports.get(&spelled) {
                imports.names.insert(name);
                import_ordinal.insert(name, DylibOrdinal::from_raw(ordinal));
                if symbol.n_desc & bald_macho_types::N_WEAK_REF != 0 {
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
        return Err(Refusal::More { pull, imports: missing });
    }
    // A defined name loaded through the GOT needs the slot the image has.
    // The slot holds the recorded address, which the name keeps or a thunk
    // stands for (below); a slot whose name has no live record holds an
    // address the patch does not know.
    for &name in globals.keys() {
        if let Some(&slot) = local_got.get(text(name).as_str()) {
            if !global_of(name).is_some_and(|global| global.addr != 0) {
                return fail(format!("the GOT entry for {} holds an address the image no longer records", text(name)));
            }
            imports.local_got.insert(name, slot);
        }
        // A weak thread variable defined here is reached through the
        // `__thread_ptrs` cell dyld binds by name to whichever copy it
        // coalesces to. Others are addressed directly: their cell is a
        // rebase to where the descriptor was.
        if global_of(name).is_some_and(|global| global.flags & GlobalState::WEAK != 0)
            && let Some(slot) = state.import(&text(name)).and_then(|import| import.tlv)
        {
            imports.tlv.insert(name, slot);
        }
    }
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
        &names,
        &object_names,
        &symbols_by_atom,
        &keys,
        &dropped,
        &|name| {
            global_of(name).is_some_and(|global| global.addr != 0)
                || std::str::from_utf8(names.get(name)).is_ok_and(required)
        },
        state,
        &old,
        split.dead_strip,
        split.keep_all_globals,
        visibility,
        &weak.chosen,
    );
    // Each object keeps the frames of its live functions, as the full link
    // keeps them; its pruned `__eh_frame` is then live if anything is left.
    bald_macho_eh_prune::prune_eh_frame(&mut objects, |atom| live[atom.object().index()][atom.section().index()]);
    for (object, flags) in objects.iter().zip(&mut live) {
        for (atom, section) in object.sections.iter().enumerate() {
            if section.is_section(bald_macho_types::SectionKind::EhFrame) {
                flags[atom] = !object.section_bytes(section).is_empty();
            }
        }
    }
    if split.dead_strip {
        bald_macho_incr_live::imports::retain_live(&mut imports, &objects, &names, &object_names, &live, required);
        weak_imports.retain(|name| imports.names.contains(name));
    }
    let mut out_secs: Vec<OutSec> = (0..state.section_count())
        .map(|index| {
            let section = state.section(index);
            OutSec {
                zerofill: matches!(section.flags & bald_macho_types::SECTION_TYPE, 0x1 | 0xc | 0x12),
                segname: section.segname,
                sectname: section.sectname,
                flags: section.flags,
                align_pow2: section.align_pow2,
                size: section.size,
                addr: section.addr,
                offset: section.offset as u32,
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            }
        })
        .collect();
    let mut alignments_changed = false;
    let mut cursors: Vec<u64> = (0..state.section_count()).map(|i| state.section(i).cursor).collect();
    let mut placements = MachoPlacements::new(objects.iter().map(|object| object.sections.len()));
    let mut placed = Vec::new();
    let mut old_ranges = Vec::new();
    let mut literals: FxHashMap<usize, FxHashMap<Vec<u8>, u64>> = FxHashMap::default();
    let mut old_atoms: Vec<Vec<AtomState>> = (old_all.iter()).map(|&index| state.atoms(index).collect()).collect();
    if !bald_macho_incr_live::placement::attributes_preserved(&objects, &live, &old_atoms, &out_secs, state, &old_all) {
        return fail("the changed objects change section attributes");
    }
    extend_tails(&objects, &keys, &live, &out_secs, state, &mut old_atoms, &mut cursors);
    for atoms in &old_atoms {
        old_ranges.extend(atoms.iter().map(|atom| (atom.addr, atom.addr + atom.slot)));
    }
    let mut taken: Vec<Vec<bool>> = (old_atoms.iter()).map(|atoms| vec![false; atoms.len()]).collect();
    let anchors = anchor_atoms(
        &objects,
        &symbols_by_atom,
        &|object, symbol| global_index(name_of(object, symbol)),
        &live,
        &old_all,
        &old_atoms,
        &mut taken,
        state,
        &out_secs,
    );
    for (object_index, object) in objects.iter().enumerate() {
        let by_atom = &symbols_by_atom[object_index];
        // Atoms keyed by contents may share a key: each has a list.
        let mut by_key: FxHashMap<u64, Vec<usize>> = FxHashMap::default();
        for (index, atom) in old_atoms[object_index].iter().enumerate() {
            by_key.entry(atom.key).or_default().push(index);
        }
        let claims = claim_old_selves(
            ClaimInputs {
                object,
                object_index,
                out_secs: &out_secs,
                live: &live[object_index],
                keys: &keys[object_index],
                anchors: &anchors,
                by_key: &by_key,
                old_atoms: &old_atoms,
                old_bytes,
            },
            &mut taken,
        );
        // The object's other old slots, by section and size: freed, they
        // take its atoms that found no old self, but for those a name
        // others reach or a shared literal pinned.
        let mut free: FxHashMap<u32, Vec<(u64, usize)>> = FxHashMap::default();
        for (index, old_atom) in old_atoms[object_index].iter().enumerate() {
            if !taken[object_index][index] && !old_atom.pinned {
                free.entry(old_atom.out_sec).or_default().push((old_atom.slot, index));
            }
        }
        for slots in free.values_mut() {
            slots.sort_unstable();
        }
        for (atom_index, atom) in object.sections.iter().enumerate() {
            if !live[object_index][atom_index] || skipped(atom) {
                continue;
            }
            let Some(out) = (out_secs.iter())
                .position(|section| section.segname == atom.segname && section.sectname == atom.sectname)
            else {
                return fail(format!("{} needs a new section {},{}", object.name, atom.segname, atom.sectname));
            };
            // Section types determine file backing and loader interpretation.
            if !atom.compatible_type(out_secs[out].flags) {
                return fail(format!("{} changes section type", object.name));
            }
            alignments_changed |= raise_alignment(atom, &mut out_secs[out])?;
            // Elsewhere an atom may only go back where it was: those sections
            // keep no room, and the runtime reads some of them as arrays.
            let room = bald_macho_core::incremental_section(&atom.segname, &atom.sectname, atom.flags);
            let symbols = &by_atom[atom_index];
            let key = keys[object_index][atom_index];
            let size = atom.size;
            // New frames take slack while compact unwind can still name them.
            let need = slot(atom, bald_macho_incr_live::placement::patch_slack(out_secs[out].size));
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
            // Its old self, else the smallest free old slot it fits.
            let reuse = claims[atom_index].or_else(|| {
                if !room || is_literal {
                    return None;
                }
                let slots = free.get_mut(&(out as u32))?;
                let first = slots.partition_point(|&(slot, _)| slot < size);
                let found = (first..slots.len()).find(|&at| {
                    let index = slots[at].1;
                    !taken[object_index][index] && atom.alignment_padding(old_atoms[object_index][index].addr) == 0
                })?;
                let (_, index) = slots.remove(found);
                taken[object_index][index] = true;
                Some((object_index, index))
            });
            // A new literal shares an identical one the image holds, as the
            // full link merges them.
            let shared = if reuse.is_none() && is_literal {
                literals
                    .entry(out)
                    .or_insert_with(|| literal_index(&out_secs[out], state.section(out).cursor, old_bytes))
                    .get(object.section_bytes(atom))
                    .copied()
                    .filter(|&addr| atom.alignment_padding(addr) == 0)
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
                    return fail(format!("{} changes {},{}", object.name, atom.segname, atom.sectname));
                }
                None => {
                    let section = &out_secs[out];
                    let start = section.addr + cursors[out];
                    let addr =
                        start.checked_add(atom.alignment_padding(start)).ok_or("aligned atom address exceeds u64")?;
                    if addr + need > section.addr + section.size {
                        return Err(Refusal::Fail(bald_relink_reason::Decline::new(
                            bald_relink_reason::Kind::Capacity,
                            format!("{},{} has no room left", section.segname, section.sectname),
                        )));
                    }
                    cursors[out] = addr + need - section.addr;
                    if is_literal && let Some(index) = literals.get_mut(&out) {
                        index.insert(object.section_bytes(atom).to_vec(), addr);
                    }
                    addr
                }
            };
            let section = &out_secs[out];
            let placement =
                Placement { out_sec: OutputSectionId::from_usize_unchecked(out), offset: addr - section.addr };
            placements.set(AtomId::from_indices_unchecked(object_index, atom_index), Some(placement));
            // Runtime fixup collection uses the output parts to distinguish
            // owners of coalesced bytes. Plain byte-only atoms need no rows.
            if !atom.relocs.is_empty() {
                out_secs[out].parts.push((AtomId::from_indices_unchecked(object_index, atom_index), placement.offset));
            }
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
                    section_attrs: atom.flags & !bald_macho_types::SECTION_TYPE,
                    pinned,
                    // The copy folded into its old self still lands here.
                    shared: reuse.is_some_and(|(changed, index)| old_atoms[changed][index].shared),
                },
            ));
        }
    }
    for section in &mut out_secs {
        section.parts.sort_unstable_by_key(|(_, offset)| *offset);
    }
    if bald_macho_incr_live::placement::frees_fixed_entry(&old_atoms, &taken, &out_secs) {
        return fail("a changed object drops an entry of a section that keeps no room");
    }
    // Retained source users and synthetic tables keep public addresses.
    // A moved function normally leaves an entry jump, unless PC captures
    // or displaced references require its physical body instead.
    let interior = bald_macho_incr_refs::displaced(&objects, &object_names, |oi, si| {
        placements.get(AtomId::from_indices_unchecked(oi, si)).is_some()
    });
    for &name in &interior {
        if let Some(global) = global_of(name)
            && global.flags & GlobalState::THUNK != 0
            && !matches!(globals.get(&name), Some(Def::Section { .. }))
        {
            return fail(format!("{} gains a displaced reference to its entry thunk", global.name));
        }
    }
    let mut thunks = Vec::new();
    // What the patch now places, by address: a jump left at a moved name's
    // old address must not land on it (an atom of several names re-placed
    // over its old self moves the later ones within it).
    let mut now_placed: Option<Vec<(u64, u64)>> = None;
    let mut body_users = FxHashSet::default();
    let mut implicit = vec![None; objects.len()];
    for (&name, &def) in &globals {
        let Def::Section { obj, sect, .. } = def else {
            continue;
        };
        let Some(index) = global_index(name) else {
            continue;
        };
        let global = state.global_at(index);
        let exported_weak = split.weak_exports && weak.chosen.contains(&name) && !weak.hidden.contains(&name);
        let held = used(index) || local_got.contains_key(global.name) || exported_weak || linker_held(global.name);
        let addr = bald_macho_reloc_target::final_addr(&out_secs, &placements, &objects, def);
        // A name dead stripping dropped had no live reference to keep.
        if !held || addr == global.addr || global.addr == 0 {
            continue;
        }
        let body_address = global.flags & GlobalState::INTERIOR != 0
            || interior.contains(&name)
            || *implicit[obj.index()]
                .get_or_insert_with(|| implicit_addresses(&objects[obj.index()], obj, &placements, &out_secs));
        if body_address {
            if used(index) {
                body_users.insert(index);
                continue;
            }
            if !exported_weak {
                continue;
            }
            return fail(format!("{} has a displaced address held by image metadata", global.name));
        }
        let code = placements.get(AtomId::new(obj, sect)).is_some_and(|placement| {
            out_secs[placement.out_sec.index()].flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0
        });
        let room = if global.flags & GlobalState::THUNK != 0 {
            THUNK_SIZE
        } else {
            // A linker-made definition has no atom to make room in.
            (global.definer.into_iter())
                .flat_map(|definer| state.atoms(definer.index()))
                .find(|atom| atom.addr <= global.addr && global.addr < atom.addr + atom.slot)
                .map_or(0, |atom| atom.addr + atom.slot - global.addr)
        };
        if !code || room < THUNK_SIZE {
            return fail(format!("{}, which other objects use, would move", global.name));
        }
        let ranges = now_placed.get_or_insert_with(|| {
            let mut ranges: Vec<_> = placed.iter().map(|(_, _, atom)| (atom.addr, atom.addr + atom.size)).collect();
            ranges.sort_unstable();
            ranges
        });
        let before = ranges.partition_point(|&(start, _)| start < global.addr + THUNK_SIZE);
        if before.checked_sub(1).is_some_and(|last| ranges[last].1 > global.addr) {
            return fail(format!("{} moves within code the patch places where its jump would go", global.name));
        }
        thunks.push(Thunk { name, at: global.addr, target: addr });
    }
    if !body_users.is_empty() {
        let pull = bald_macho_incr_refs::consumers(state, &old_set, &body_users);
        if pull.is_empty() {
            return fail("a moved body's consumers are absent from the reference ledger");
        }
        return Err(Refusal::More { pull, imports: Vec::new() });
    }
    // Functions closer than a thunk apart cannot both keep theirs.
    thunks.sort_unstable_by_key(|thunk| thunk.at);
    if thunks.windows(2).any(|pair| pair[0].at + THUNK_SIZE > pair[1].at) {
        return fail("two moved functions are too close for their thunks");
    }
    Ok(Mini {
        dead_strip: split.dead_strip,
        arch,
        objects,
        old,
        removed: removed.to_vec(),
        names,
        object_names,
        globals,
        imports,
        import_ordinal,
        weak_imports,
        declared_imports,
        weak_defs: weak.chosen,
        hidden_weak: weak.hidden,
        thunks,
        interior,
        placements,
        out_secs,
        alignments_changed,
        placed,
        old_ranges,
        cursors,
    })
}
