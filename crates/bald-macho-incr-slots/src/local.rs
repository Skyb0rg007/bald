//! Local GOT/TLV identities include the source object, not just the spelling.
use super::{Got, LocalSlot, LocalSource, NewSlots, take};
use bald_macho_core::{Arch, Def, ImportRef};
use bald_macho_ids::{InputSymbolId, ObjectId, SymbolId};
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use bald_macho_types::{ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, X86_64_RELOC_TLV};
use rustc_hash::{FxHashMap, FxHashSet};

pub(super) fn allocate(mini: &mut Mini, state: &StateView<'_>) -> Result<Vec<NewSlots>, String> {
    let mut needed = Vec::new();
    let mut seen = FxHashSet::default();
    for (oi, object) in mini.objects.iter().enumerate() {
        for (ai, atom) in object.sections.iter().enumerate() {
            if mini.placements.get(bald_macho_ids::AtomId::from_indices_unchecked(oi, ai)).is_none() {
                continue;
            }
            for r in &atom.relocs {
                if !r.is_extern() {
                    continue;
                }
                let tlv = match mini.arch {
                    Arch::Arm64 => matches!(r.r_type(), ARM64_RELOC_TLVP_LOAD_PAGE21 | ARM64_RELOC_TLVP_LOAD_PAGEOFF12),
                    Arch::X86_64 => r.r_type() == X86_64_RELOC_TLV,
                };
                if !tlv && !matches!(bald_macho_core::import_ref_kind(mini.arch, r.r_type()), Some(ImportRef::Got)) {
                    continue;
                }
                let si = r.symbolnum() as usize;
                let Some(symbol) = object.symbols.get(si) else {
                    continue;
                };
                if symbol.is_ext() || !(symbol.is_defined_sect() || symbol.is_absolute()) {
                    continue;
                }
                let relaxes = match mini.arch {
                    Arch::X86_64 => {
                        r.r_type() == bald_macho_types::X86_64_RELOC_GOT_LOAD && can_relax(mini, oi, ai, *r)
                    }
                    Arch::Arm64 => arm64_got_load(r.r_type()),
                };
                if relaxes && !symbol.is_absolute() {
                    continue;
                }
                if seen.insert((oi, si, tlv)) {
                    needed.push((oi, si, tlv));
                }
            }
        }
    }
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let owners: FxHashSet<u32> = needed.iter().map(|&(oi, _, _)| mini.old[oi] as u32).collect();
    let mut old: FxHashMap<u32, Vec<u64>> = FxHashMap::default();
    for slot in state.local_symbol_slots().filter(|slot| owners.contains(&slot.object)) {
        old.entry(slot.object).or_default().push(slot.slot);
    }
    let mut assigned: FxHashMap<(usize, usize), u64> = FxHashMap::default();
    let mut result = Vec::with_capacity(needed.len());
    for (oi, si, tlv) in needed {
        let object = &mini.objects[oi];
        let symbol = &object.symbols[si];
        let owner = mini.old[oi] as u32;
        let rebased = !symbol.is_absolute();
        let def = if symbol.is_absolute() {
            Def::Absolute { value: symbol.n_value }
        } else {
            Def::Section { obj: ObjectId::from_usize_unchecked(oi), sect: object.sym_sect[si], value: symbol.n_value }
        };
        let target = bald_macho_reloc_target::final_addr(&mini.out_secs, &mini.placements, &mini.objects, def);
        let (slot, new_got, local_new) = if let Some(&slot) = assigned.get(&(oi, si)) {
            (slot, false, false)
        } else {
            let (slot, local_new) = match old.get_mut(&owner).and_then(|slots| slots.pop()) {
                Some(slot) => (slot, false),
                None => {
                    let out = mini
                        .out_secs
                        .iter()
                        .position(|out| out.section_kind() == bald_macho_types::SectionKind::Got)
                        .ok_or("the image has no __got")?;
                    (take(mini, out, 8)?, true)
                }
            };
            assigned.insert((oi, si), slot);
            (slot, true, local_new)
        };
        let id = InputSymbolId::new(ObjectId::from_usize_unchecked(oi), SymbolId::from_usize_unchecked(si));
        if tlv {
            mini.imports.tlv_symbol.insert(id, slot);
        } else {
            mini.imports.local_got_symbol.insert(id, slot);
        }
        result.push(NewSlots::Local(LocalSlot {
            got: Got { at: slot, new: new_got },
            target,
            rebased,
            source: LocalSource::Symbol { owner, tlv, new_cell: local_new },
        }));
    }
    Ok(result)
}

/// An arm64 GOT load the relocator rewrites to address a definition with no slot.
pub(super) fn arm64_got_load(r_type: u8) -> bool {
    matches!(r_type, bald_macho_types::ARM64_RELOC_GOT_LOAD_PAGE21 | bald_macho_types::ARM64_RELOC_GOT_LOAD_PAGEOFF12)
}

/// A patch may move a formerly near definition outside the instruction's reach.
pub(super) fn can_relax(mini: &Mini, oi: usize, ai: usize, r: bald_macho_types::RelocationInfo) -> bool {
    let object = &mini.objects[oi];
    let symbol = &object.symbols[r.symbolnum() as usize];
    let id = InputSymbolId::from_indices_unchecked(oi, r.symbolnum() as usize);
    let name = mini.object_names.get(id);
    let own = symbol.is_defined_sect().then(|| Def::Section {
        obj: id.object(),
        sect: object.sym_sect[r.symbolnum() as usize],
        value: symbol.n_value,
    });
    let resolved = mini.globals.get(&name).copied();
    let definition = if symbol.is_weak_def() { resolved.or(own) } else { own.or(resolved) };
    let Some(definition) = definition else { return false };
    let target = bald_macho_reloc_target::final_addr(&mini.out_secs, &mini.placements, &mini.objects, definition);
    let Some(place) = mini.placements.get(bald_macho_ids::AtomId::from_indices_unchecked(oi, ai)) else { return false };
    let next = mini.out_secs[place.out_sec.index()].addr + place.offset + r.r_address as u64 + 4;
    i32::try_from(i128::from(target) - i128::from(next)).is_ok()
}
