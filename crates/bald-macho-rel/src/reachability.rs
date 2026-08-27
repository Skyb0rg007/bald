use rustc_hash::FxHashMap;

use bald_macho::{ARM64_RELOC_ADDEND, S_ATTR_NO_DEAD_STRIP};
use bald_macho_core::Arch;
use bald_macho_input::MachoObject;

const CU_RECORD: u64 = 32;

pub(super) struct Reachability {
    pub dropped: Vec<Vec<bool>>,
    pub carved_records: FxHashMap<(usize, usize), Vec<bool>>,
}

impl Reachability {
    pub fn kept_size(&self, objects: &[MachoObject], object: usize, section: usize) -> u64 {
        let input = &objects[object].sections[section];
        match self.carved_records.get(&(object, section)) {
            Some(removed) => {
                input.size - removed.iter().filter(|&&gone| gone).count() as u64 * CU_RECORD
            }
            None => input.size,
        }
    }

    pub fn carved_offset(&self, object: usize, section: usize, offset: u64) -> Option<u64> {
        let Some(removed) = self.carved_records.get(&(object, section)) else {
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

pub(super) fn plan(
    objects: &[MachoObject],
    arch: Arch,
    demoted: &[(usize, usize)],
) -> Reachability {
    let mut dropped = initial_dropped(objects, demoted);
    let mut carved_records = carve_unwind_records(objects, arch, &dropped);
    while restore_referenced_atoms(objects, arch, &mut dropped, &carved_records) {
        carved_records = carve_unwind_records(objects, arch, &dropped);
    }
    drop_unreferenced_lsdas(objects, arch, &mut dropped, &carved_records);
    Reachability {
        dropped,
        carved_records,
    }
}

fn initial_dropped(objects: &[MachoObject], demoted: &[(usize, usize)]) -> Vec<Vec<bool>> {
    // An atom is removable only when every definition on it lost the global
    // merge. One surviving alias keeps the shared atom.
    let mut definitions: Vec<Vec<u32>> = objects
        .iter()
        .map(|object| vec![0; object.sections.len()])
        .collect();
    let mut lost = definitions.clone();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            if let Some(count) = object
                .sym_sect
                .get(symbol_index)
                .and_then(|&section| definitions[object_index].get_mut(section as usize))
            {
                *count += 1;
            }
        }
    }
    for &(object_index, symbol_index) in demoted {
        if let Some(count) = objects[object_index]
            .sym_sect
            .get(symbol_index)
            .and_then(|&section| lost[object_index].get_mut(section as usize))
        {
            *count += 1;
        }
    }
    definitions
        .iter()
        .zip(lost)
        .map(|(definitions, lost)| {
            definitions
                .iter()
                .zip(lost)
                .map(|(&definitions, lost)| definitions > 0 && definitions == lost)
                .collect()
        })
        .collect()
}

fn carve_unwind_records(
    objects: &[MachoObject],
    arch: Arch,
    dropped: &[Vec<bool>],
) -> FxHashMap<(usize, usize), Vec<bool>> {
    let mut carved = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            if section.sectname != "__compact_unwind" || dropped[object_index][section_index] {
                continue;
            }
            let mut removed = vec![false; (section.size / CU_RECORD) as usize];
            for relocation in &section.relocs {
                if arch == Arch::Arm64 && relocation.r_type() == ARM64_RELOC_ADDEND
                    || relocation.is_extern()
                {
                    continue;
                }
                let Some(target) = (relocation.symbolnum() as usize).checked_sub(1) else {
                    continue;
                };
                if dropped[object_index].get(target) != Some(&true) {
                    continue;
                }
                let record = (relocation.r_address as u64 / CU_RECORD) as usize;
                if let Some(slot) = removed.get_mut(record) {
                    *slot = true;
                }
            }
            if removed.contains(&true) {
                carved.insert((object_index, section_index), removed);
            }
        }
    }
    carved
}

fn restore_referenced_atoms(
    objects: &[MachoObject],
    arch: Arch,
    dropped: &mut [Vec<bool>],
    carved: &FxHashMap<(usize, usize), Vec<bool>>,
) -> bool {
    let mut changed = false;
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            if dropped[object_index][section_index] {
                continue;
            }
            let removed = carved.get(&(object_index, section_index));
            for relocation in &section.relocs {
                if arch == Arch::Arm64 && relocation.r_type() == ARM64_RELOC_ADDEND
                    || relocation.is_extern()
                    || removed.is_some_and(|removed| {
                        removed.get((relocation.r_address as u64 / CU_RECORD) as usize)
                            == Some(&true)
                    })
                {
                    continue;
                }
                let Some(target) = (relocation.symbolnum() as usize).checked_sub(1) else {
                    continue;
                };
                if dropped[object_index].get(target) == Some(&true) {
                    dropped[object_index][target] = false;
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
    dropped: &mut [Vec<bool>],
    carved: &FxHashMap<(usize, usize), Vec<bool>>,
) {
    let mut referenced: Vec<Vec<bool>> = objects
        .iter()
        .map(|object| vec![false; object.sections.len()])
        .collect();
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            if dropped[object_index][section_index] {
                continue;
            }
            let removed = carved.get(&(object_index, section_index));
            for relocation in &section.relocs {
                if arch == Arch::Arm64 && relocation.r_type() == ARM64_RELOC_ADDEND
                    || removed.is_some_and(|removed| {
                        removed.get((relocation.r_address as u64 / CU_RECORD) as usize)
                            == Some(&true)
                    })
                {
                    continue;
                }
                let target = if relocation.is_extern() {
                    let symbol = relocation.symbolnum() as usize;
                    object
                        .symbols
                        .get(symbol)
                        .filter(|symbol| symbol.is_defined_sect())
                        .and_then(|_| object.sym_sect.get(symbol).map(|&section| section as usize))
                } else {
                    (relocation.symbolnum() as usize).checked_sub(1)
                };
                if let Some(referenced) =
                    target.and_then(|target| referenced[object_index].get_mut(target))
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
                        && object.sym_sect.get(symbol_index) == Some(&(section_index as u32))
                });
            if !exported {
                dropped[object_index][section_index] = true;
            }
        }
    }
}
