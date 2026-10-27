use rustc_hash::FxHashMap;

use bald_macho_core::Arch;
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_types::{ARM64_RELOC_ADDEND, RelocationInfo, S_ATTR_NO_DEAD_STRIP};
use bald_ragged_table::RaggedTable;

const CU_RECORD: u64 = 32;

pub(super) struct Reachability {
    pub dropped: RaggedTable<bool>,
    pub debug_aliases: FxHashMap<AtomId, bald_macho_rel_symbols::DebugAlias>,
    pub carved_records: FxHashMap<AtomId, Vec<bool>>,
}

impl Reachability {
    pub fn kept_size(&self, objects: &[MachoObject], atom: AtomId) -> u64 {
        let object = atom.object().index();
        let section = atom.section().index();
        let input = &objects[object].sections[section];
        match self.carved_records.get(&atom) {
            Some(removed) => {
                input.size - removed.iter().filter(|&&gone| gone).count() as u64 * CU_RECORD
            }
            None => input.size,
        }
    }

    pub fn carved_offset(&self, atom: AtomId, offset: u64) -> Option<u64> {
        let Some(removed) = self.carved_records.get(&atom) else {
            return Some(offset);
        };
        let record = (offset / CU_RECORD) as usize;
        if removed.get(record) == Some(&true) {
            return None;
        }
        let before = removed[..record.min(removed.len())]
            .iter()
            .filter(|&&gone| gone)
            .count() as u64;
        Some(offset - before * CU_RECORD)
    }
}

/// An ARM64_RELOC_ADDEND carries the next relocation's addend, not a target.
fn is_addend(arch: Arch, relocation: &RelocationInfo) -> bool {
    arch == Arch::Arm64 && relocation.r_type() == ARM64_RELOC_ADDEND
}

/// Whether `relocation` sits in a carved-out compact-unwind record.
fn in_removed_record(removed: Option<&Vec<bool>>, relocation: &RelocationInfo) -> bool {
    removed.is_some_and(|removed| {
        removed.get((relocation.r_address as u64 / CU_RECORD) as usize) == Some(&true)
    })
}

pub(super) fn plan(
    objects: &[MachoObject],
    arch: Arch,
    demoted: &[InputSymbolId],
    debug_aliases: FxHashMap<AtomId, bald_macho_rel_symbols::DebugAlias>,
) -> Reachability {
    let mut dropped = initial_dropped(objects, demoted);
    let mut carved_records = carve_unwind_records(objects, arch, &dropped);
    while restore_referenced_atoms(objects, arch, &mut dropped, &carved_records, &debug_aliases) {
        carved_records = carve_unwind_records(objects, arch, &dropped);
    }
    drop_unreferenced_lsdas(objects, arch, &mut dropped, &carved_records);
    Reachability {
        debug_aliases,
        dropped,
        carved_records,
    }
}

fn initial_dropped(objects: &[MachoObject], demoted: &[InputSymbolId]) -> RaggedTable<bool> {
    // An atom is removable only when every definition on it lost the global
    // merge. One surviving alias keeps the shared atom.
    let mut definitions =
        RaggedTable::filled(objects.iter().map(|object| object.sections.len()), 0u32);
    let mut lost = definitions.clone();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab()
                || !symbol.is_defined_sect()
                || (!symbol.is_ext()
                    && matches!(object.sym_name(symbol).first(), Some(b'l' | b'L')))
            {
                continue;
            }
            if let Some(count) = object
                .sym_sect
                .get(symbol_index)
                .and_then(|&section| definitions[object_index].get_mut(section.index()))
            {
                *count += 1;
            }
        }
    }
    for &symbol_id in demoted {
        let object_index = symbol_id.object().index();
        let symbol_index = symbol_id.symbol().index();
        if let Some(count) = objects[object_index]
            .sym_sect
            .get(symbol_index)
            .and_then(|&section| lost[object_index].get_mut(section.index()))
        {
            *count += 1;
        }
    }
    RaggedTable::from_fn(
        objects.iter().map(|object| object.sections.len()),
        |object, section| {
            let definitions = definitions[object][section];
            definitions > 0 && definitions == lost[object][section]
        },
    )
}

fn carve_unwind_records(
    objects: &[MachoObject],
    arch: Arch,
    dropped: &RaggedTable<bool>,
) -> FxHashMap<AtomId, Vec<bool>> {
    let mut carved = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            let atom = AtomId::from_indices_unchecked(object_index, section_index);
            if section.sectname != "__compact_unwind" || dropped[object_index][section_index] {
                continue;
            }
            let mut removed = vec![false; (section.size / CU_RECORD) as usize];
            for relocation in &section.relocs {
                if is_addend(arch, relocation) || relocation.is_extern() {
                    continue;
                }
                let Some(target) = InputSectionId::from_macho_ordinal(relocation.symbolnum())
                else {
                    continue;
                };
                if dropped[object_index].get(target.index()) != Some(&true) {
                    continue;
                }
                let record = (relocation.r_address as u64 / CU_RECORD) as usize;
                if let Some(slot) = removed.get_mut(record) {
                    *slot = true;
                }
            }
            if removed.contains(&true) {
                carved.insert(atom, removed);
            }
        }
    }
    carved
}

fn restore_referenced_atoms(
    objects: &[MachoObject],
    arch: Arch,
    dropped: &mut RaggedTable<bool>,
    carved: &FxHashMap<AtomId, Vec<bool>>,
    debug_aliases: &FxHashMap<AtomId, bald_macho_rel_symbols::DebugAlias>,
) -> bool {
    let mut changed = false;
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            let atom = AtomId::from_indices_unchecked(object_index, section_index);
            if dropped[object_index][section_index] {
                continue;
            }
            let removed = carved.get(&atom);
            for relocation in &section.relocs {
                if is_addend(arch, relocation)
                    || relocation.is_extern()
                    || in_removed_record(removed, relocation)
                {
                    continue;
                }
                let Some(target) = InputSectionId::from_macho_ordinal(relocation.symbolnum())
                else {
                    continue;
                };
                // Debug metadata describes the coalesced definition; it must
                // not resurrect its discarded weak body. Unsplittable inputs
                // without a unique representative retain the conservative path.
                if section.segname == "__DWARF"
                    && debug_aliases.contains_key(&AtomId::from_indices_unchecked(
                        object_index,
                        target.index(),
                    ))
                {
                    continue;
                }
                if dropped[object_index].get(target.index()) == Some(&true) {
                    dropped[object_index][target.index()] = false;
                    changed = true;
                }
            }
        }
    }
    changed
}

fn drop_unreferenced_lsdas(
    objects: &[MachoObject],
    arch: Arch,
    dropped: &mut RaggedTable<bool>,
    carved: &FxHashMap<AtomId, Vec<bool>>,
) {
    let mut referenced =
        RaggedTable::filled(objects.iter().map(|object| object.sections.len()), false);
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            let atom = AtomId::from_indices_unchecked(object_index, section_index);
            if dropped[object_index][section_index] {
                continue;
            }
            let removed = carved.get(&atom);
            for relocation in &section.relocs {
                if is_addend(arch, relocation) || in_removed_record(removed, relocation) {
                    continue;
                }
                let target = if relocation.is_extern() {
                    let symbol_id = SymbolId::from_raw(relocation.symbolnum());
                    object
                        .symbols
                        .get(symbol_id.index())
                        .filter(|symbol| symbol.is_defined_sect())
                        .and_then(|_| object.sym_sect.get(symbol_id.index()).copied())
                } else {
                    InputSectionId::from_macho_ordinal(relocation.symbolnum())
                };
                if let Some(referenced) =
                    target.and_then(|target| referenced[object_index].get_mut(target.index()))
                {
                    *referenced = true;
                }
            }
        }
    }

    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            if section.sectname != "__gcc_except_tab"
                || dropped[object_index][section_index]
                || referenced[object_index][section_index]
                || section.flags & S_ATTR_NO_DEAD_STRIP != 0
            {
                continue;
            }
            let exported = object
                .symbols
                .iter()
                .enumerate()
                .any(|(symbol_index, symbol)| {
                    !symbol.is_stab()
                        && symbol.is_ext()
                        && symbol.is_defined_sect()
                        && object
                            .sym_sect
                            .get(symbol_index)
                            .is_some_and(|section| section.index() == section_index)
                });
            if !exported {
                dropped[object_index][section_index] = true;
            }
        }
    }
}
