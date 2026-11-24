//! CFG raises only chunks containing address-taken functions.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_MEM_EXECUTE, align_of_characteristics};
use bald_pe_comdat::Comdat;
use bald_pe_write_plan::Placement;
use bald_pe_write_types::InputSectionRef;
use rayon::iter::{IndexedParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _};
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
/// What one object contributes: the sections it marks (after folding) and
/// the undefined names it references, each with whether it is explicit.
type Marks<'a> = (Vec<(usize, usize)>, Vec<(&'a [u8], bool)>);

fn classify<'a>(
    objects: &'a [CoffObject<'_>],
    placements: &[Vec<Placement>],
    roles: &[Vec<Option<Comdat<'_>>>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
    roots: &[&'a [u8]],
    imports: bool,
) -> (Vec<Vec<bool>>, FxHashMap<&'a [u8], bool>) {
    // Every object's relocations or `.gfids` tables, in parallel (Chromium:
    // half a second serially), merged in input order: the names enter the
    // map in the same order as a serial walk's.
    let marks: Vec<Marks<'a>> = (objects.par_iter().enumerate())
        .map(|(oi, object)| object_marks(oi, object, placements, &roles[oi], folds))
        .collect();
    let mut unresolved = FxHashMap::default();
    let mut result: Vec<Vec<bool>> = objects.iter().map(|object| vec![false; object.sections.len()]).collect();
    for (targets, names) in marks {
        for (oi, si) in targets {
            result[oi][si] = true;
        }
        for (name, explicit) in names {
            unresolved.entry(name).and_modify(|old: &mut bool| *old |= explicit).or_insert(explicit);
        }
    }
    // Placement only consumes marks for retained executable chunks below 16.
    // Once every such chunk is covered, more root names cannot change it.
    // Import classification must instead preserve all unresolved root names.
    let mut remaining: usize = if imports {
        0
    } else {
        (objects.par_iter().enumerate())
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
        // Each object's retained definitions of a still-wanted name, found in
        // parallel; applied in input order, so the first definition of each
        // name wins and the search stops where a serial one would.
        let found: Vec<Vec<usize>> = (objects.par_iter().enumerate())
            .map(|(oi, object)| {
                (object.symbols.iter().enumerate())
                    .filter(|(_, symbol)| {
                        symbol.section_number > 0
                            && symbol.storage_class == 2
                            && !placements[oi][symbol.section_number as usize - 1].dropped
                            && unresolved.contains_key(object.symbol_name(symbol))
                    })
                    .map(|(index, _)| index)
                    .collect()
            })
            .collect();
        for (oi, indexes) in found.into_iter().enumerate() {
            let object = &objects[oi];
            for index in indexes {
                let symbol = &object.symbols[index];
                let name = object.symbol_name(symbol);
                let Some(explicit) = unresolved.remove(name) else {
                    continue;
                };
                if explicit || symbol.sym_type & 0x30 == 0x20 {
                    let target = InputSectionRef::from_indices_unchecked(oi, symbol.section_number as usize - 1);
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

/// One object's [`Marks`]: what its `.gfids$y` tables name (a CFG object) or
/// what its retained sections' relocations reference.
fn object_marks<'a>(
    oi: usize,
    object: &'a CoffObject<'_>,
    placements: &[Vec<Placement>],
    roles: &[Option<Comdat<'_>>],
    folds: &FxHashMap<InputSectionRef, InputSectionRef>,
) -> Marks<'a> {
    let (mut targets, mut names) = (Vec::new(), Vec::new());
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
            for _ in 0..roles.len() {
                match roles[owner] {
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
            if symbol.section_number <= 0 {
                names.push((object.symbol_name(symbol), explicit));
                return;
            }
            let target = InputSectionRef::from_indices_unchecked(oi, symbol.section_number as usize - 1);
            let function = symbol.sym_type & 0x30 == 0x20;
            if (explicit || function) && !placements[target.object().index()][target.section().index()].dropped {
                let target = folds.get(&target).copied().unwrap_or(target);
                targets.push((target.object().index(), target.section().index()));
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
    (targets, names)
}
fn needs_alignment(object: &CoffObject<'_>, placements: &[Placement], aligned: &[bool], index: usize) -> bool {
    let section = &object.sections[index];
    section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
        && !placements[index].dropped
        && !placements[index].folded
        && !aligned[index]
        && align_of_characteristics(section.characteristics) < 16
}
