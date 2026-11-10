//! CFG raises only chunks containing address-taken functions.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_MEM_EXECUTE, align_of_characteristics};
use bald_pe_comdat::Comdat;
use bald_pe_write_plan::Placement;
use bald_pe_write_types::InputSectionRef;
use rustc_hash::FxHashMap;

pub fn aligned<'a>(
    objects: &'a [CoffObject<'_>],
    placements: &[Vec<Placement>],
    roles: &[Vec<Option<Comdat<'_>>>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    roots: &[&'a [u8]],
) -> (Vec<Vec<bool>>, FxHashMap<&'a [u8], bool>) {
    classify(objects, placements, roles, folds, roots, true)
}
pub(super) fn placement(
    objects: &[CoffObject<'_>],
    placements: &[Vec<Placement>],
    roles: &[Vec<Option<Comdat<'_>>>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    roots: &[&[u8]],
) -> Vec<Vec<bool>> {
    classify(objects, placements, roles, folds, roots, false).0
}
fn classify<'a>(
    objects: &'a [CoffObject<'_>],
    placements: &[Vec<Placement>],
    roles: &[Vec<Option<Comdat<'_>>>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    roots: &[&'a [u8]],
    imports: bool,
) -> (Vec<Vec<bool>>, FxHashMap<&'a [u8], bool>) {
    let mut unresolved = FxHashMap::default();
    let mut result: Vec<Vec<bool>> = objects.iter().map(|object| vec![false; object.sections.len()]).collect();
    for (oi, object) in objects.iter().enumerate() {
        let cfg = object.symbols.iter().any(|s| {
            s.value & 0x800 != 0
                && (s.name_raw == *b"@feat.00"
                    || s.name_len == 8 && s.long_name_offset().is_some() && object.symbol_name(s) == b"@feat.00")
        });
        for (si, section) in object.sections.iter().enumerate() {
            if cfg {
                if object.section_name_at(si) != b".gfids$y" {
                    continue;
                }
                let mut owner = si;
                for _ in 0..roles[oi].len() {
                    match roles[oi][owner] {
                        Some(Comdat::Associative { parent } | Comdat::LocalOnlyAssociative { parent }) => {
                            owner = parent.index()
                        }
                        _ => break,
                    }
                }
                if owner != si && placements[oi][owner].dropped {
                    continue;
                }
            } else if placements[oi][si].dropped || placements[oi][si].folded {
                continue;
            }
            let mut mark = |index: usize, explicit: bool| {
                let Some(symbol) = object.symbols.get(index) else {
                    return;
                };
                let target = if symbol.section_number > 0 {
                    Some((
                        InputSectionRef::from_indices_unchecked(oi, symbol.section_number as usize - 1),
                        symbol.sym_type & 0x30 == 0x20,
                    ))
                } else {
                    unresolved.entry(object.symbol_name(symbol)).and_modify(|old| *old |= explicit).or_insert(explicit);
                    None
                };
                if let Some((target, function)) = target
                    && (explicit || function)
                    && !placements[target.object().index()][target.section().index()].dropped
                {
                    let target = folds.get(&target).copied().unwrap_or(target);
                    result[target.object().index()][target.section().index()] = true;
                }
            };
            if cfg {
                for word in object.section_data(section).as_chunks::<4>().0 {
                    mark(u32::from_le_bytes(*word) as usize, true);
                }
            } else {
                for relocation in object.relocs(si) {
                    if object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386
                        && relocation.rtype == bald_coff_types::IMAGE_REL_I386_REL32
                    {
                        continue;
                    }
                    mark(relocation.symbol.index(), false);
                }
            }
        }
    }
    // Placement only consumes marks for retained executable chunks below 16.
    // Once every such chunk is covered, more root names cannot change it.
    // Import classification must instead preserve all unresolved root names.
    let mut remaining: usize = if imports {
        0
    } else {
        objects
            .iter()
            .enumerate()
            .map(|(oi, object)| {
                (0..object.sections.len())
                    .filter(|&si| needs_alignment(object, &placements[oi], &result[oi], si))
                    .count()
            })
            .sum()
    };
    if !imports && remaining == 0 {
        return (result, unresolved);
    }
    unresolved.extend(roots.iter().map(|&name| (name, true)));
    if !unresolved.is_empty() {
        for (oi, object) in objects.iter().enumerate() {
            for symbol in &object.symbols {
                if symbol.section_number <= 0 || symbol.storage_class != 2 {
                    continue;
                }
                let name = object.symbol_name(symbol);
                let Some(&explicit) = unresolved.get(name) else {
                    continue;
                };
                let target = InputSectionRef::from_indices_unchecked(oi, symbol.section_number as usize - 1);
                if placements[oi][target.section().index()].dropped {
                    continue;
                }
                unresolved.remove(name);
                if explicit || symbol.sym_type & 0x30 == 0x20 {
                    let target = folds.get(&target).copied().unwrap_or(target);
                    let (oi, si) = (target.object().index(), target.section().index());
                    let covered = !imports && needs_alignment(&objects[oi], &placements[oi], &result[oi], si);
                    result[oi][si] = true;
                    if covered {
                        remaining -= 1;
                        if remaining == 0 {
                            return (result, unresolved);
                        }
                    }
                }
            }
        }
    }
    (result, unresolved)
}
fn needs_alignment(object: &CoffObject<'_>, placements: &[Placement], aligned: &[bool], index: usize) -> bool {
    let section = &object.sections[index];
    section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
        && !placements[index].dropped
        && !placements[index].folded
        && !aligned[index]
        && align_of_characteristics(section.characteristics) < 16
}
