//! Coalescing of weak copies for Mach-O links that do not dead strip.
use bald_macho_atoms::Folds;

use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_live_state::LiveSections;
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_types::{ARM64_RELOC_ADDEND, CPU_TYPE_X86_64};

/// Each external name's definition as resolution will choose it, with
/// whether it is weak: the first strong one, else the first weak one.
fn chosen_definitions(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    name_count: usize,
) -> Vec<Option<(AtomId, bool)>> {
    let mut chosen: Vec<Option<(AtomId, bool)>> = vec![None; name_count];
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
                continue;
            }
            let name = object_names.get(InputSymbolId::new(
                ObjectId::from_usize_unchecked(object_index),
                SymbolId::from_usize_unchecked(symbol_index),
            ));
            let atom =
                AtomId::from_indices_unchecked(object_index, object.sym_sect[symbol_index].index());
            let weak = symbol.is_weak_def();
            match chosen.get(name.index()).copied().flatten() {
                None => chosen[name.index()] = Some((atom, weak)),
                Some((_, true)) if !weak => chosen[name.index()] = Some((atom, weak)),
                Some(_) => {}
            }
        }
    }
    chosen
}

/// Liveness for a link that does not dead strip: every atom, except the
/// copies of weak functions resolution did not choose, which ld64 discards
/// as it coalesces them. Every reference by name reaches the chosen copy;
/// a copy anything reaches otherwise, through a section or a local label,
/// is kept. `None` when there is nothing to discard.
pub fn coalesce_weak_copies(
    objects: &[MachoObject],
    names: &NameTable,
    object_names: &ObjectNames,
) -> Option<LiveSections> {
    coalesce_with_aliases(objects, names, object_names, &[])
}

pub fn coalesce_with_aliases(
    objects: &[MachoObject],
    names: &NameTable,
    object_names: &ObjectNames,
    aliases: &[(String, String)],
) -> Option<LiveSections> {
    use rayon::prelude::*;
    // Only an external weak definition can lose an atom here. Ordinary
    // objects need neither the global winner table nor per-atom liveness.
    if !objects.iter().any(|object| {
        object.symbols.iter().any(|symbol| {
            symbol.is_weak_def() && symbol.is_ext() && symbol.is_defined_sect() && !symbol.is_stab()
        })
    }) {
        return None;
    }
    let mut definitions = chosen_definitions(objects, object_names, names.len());
    for _ in 0..aliases.len() {
        let mut changed = false;
        for (real, alias) in aliases {
            let Some((real, alias)) = names
                .find(real.as_bytes())
                .zip(names.find(alias.as_bytes()))
            else {
                continue;
            };
            let Some(target) = definitions[real.index()] else {
                continue;
            };
            if definitions[alias.index()] != Some(target) {
                definitions[alias.index()] = Some(target);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let rows: Vec<Vec<bool>> = (objects.par_iter().enumerate())
        .map(|(object_index, object)| {
            coalesced_row(object, object_index, &definitions, object_names)
        })
        .collect();
    rows.iter()
        .any(|row| row.contains(&false))
        .then(|| LiveSections::from_rows(&rows))
}

/// One object's atoms: false for an unchosen weak copy nothing else in
/// the object reaches.
fn coalesced_row(
    object: &MachoObject,
    object_index: usize,
    definitions: &[Option<(AtomId, bool)>],
    object_names: &ObjectNames,
) -> Vec<bool> {
    // 0: unnamed, 1: only unchosen weak copies, 2: kept.
    let mut state = vec![0u8; object.sections.len()];
    for (index, symbol) in object.symbols.iter().enumerate() {
        if symbol.is_stab() || !symbol.is_defined_sect() {
            continue;
        }
        let atom = object.sym_sect[index].index();
        let Some(slot) = state.get_mut(atom) else {
            continue;
        };
        let unchosen = symbol.is_ext() && symbol.is_weak_def() && {
            let name = object_names.get(InputSymbolId::from_indices_unchecked(object_index, index));
            definitions
                .get(name.index())
                .copied()
                .flatten()
                .is_some_and(|(chosen, _)| {
                    chosen != AtomId::from_indices_unchecked(object_index, atom)
                })
        };
        let label = !symbol.is_ext() && object.sym_name(symbol).starts_with(b"l");
        if unchosen {
            *slot = (*slot).max(1);
        } else if !label {
            *slot = 2;
        }
    }
    let mut live: Vec<bool> = state.iter().map(|&state| state != 1).collect();
    if live.iter().all(|&live| live) {
        return live;
    }
    // Keep a copy that a kept atom reaches other than by name. Unwind
    // records describe the copy they sit beside, and go with it; debug
    // sections are not linked, and name every function they describe.
    let arm64 = object.cputype != CPU_TYPE_X86_64;
    let mut pending = Vec::new();
    // Visit initial survivors without putting the ordinary all-live population
    // in a queue. Only copies newly reached by a local edge need another pass.
    let initial = live.clone();
    let mut roots = initial
        .iter()
        .enumerate()
        .filter_map(|(atom, &kept)| kept.then_some(atom));
    while let Some(atom) = pending.pop().or_else(|| roots.next()) {
        let section = &object.sections[atom];
        if section.segname == "__DWARF"
            || matches!(section.sectname.as_str(), "__compact_unwind" | "__eh_frame")
        {
            continue;
        }
        for reloc in &section.relocs {
            if arm64 && reloc.r_type() == ARM64_RELOC_ADDEND {
                continue;
            }
            let target = if reloc.is_extern() {
                let symbol_id = SymbolId::from_raw(reloc.symbolnum());
                object
                    .symbols
                    .get(symbol_id.index())
                    .filter(|symbol| symbol.is_defined_sect() && !symbol.is_ext())
                    .map(|_| object.sym_sect[symbol_id.index()].index())
            } else {
                InputSectionId::from_macho_ordinal(reloc.symbolnum()).map(|id| id.index())
            };
            if let Some(target) = target.filter(|&target| target < live.len() && !live[target]) {
                live[target] = true;
                pending.push(target);
            }
        }
    }
    live
}

/// Merge every input's 8-byte `__objc_imageinfo` record into the first, as
/// ld64.lld does, final link or `-r`: the output has one record whose
/// class-properties flag (0x40) needs every input to set it, and whose
/// Swift ABI version (bits 8-15) is the one the Swift inputs agree on.
pub fn merge_objc_image_info(
    objects: &mut [MachoObject],
    warn: &mut impl FnMut(String),
) -> Result<(), String> {
    const HAS_CATEGORY_CLASS_PROPERTIES: u32 = 1 << 6;
    let mut records = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            if section.sectname == "__objc_imageinfo" && section.segname.starts_with("__DATA") {
                records.push((object_index, section_index));
            }
        }
    }
    if records.is_empty() {
        return Ok(());
    }
    let mut properties = true;
    let mut swift: Option<(u32, usize)> = None;
    for &(object_index, section_index) in &records {
        let object = &objects[object_index];
        let bytes = object.section_bytes(&object.sections[section_index]);
        let flags = if bytes.len() < 8 {
            warn(format!("{}: invalid __objc_imageinfo size", object.name));
            0
        } else if bytes[..4] != [0; 4] {
            warn(format!("{}: invalid __objc_imageinfo version", object.name));
            0
        } else {
            u32::from_le_bytes(bytes[4..8].try_into().unwrap_or_default())
        };
        properties &= flags & HAS_CATEGORY_CLASS_PROPERTIES != 0;
        let version = (flags >> 8) & 0xff;
        match swift {
            _ if version == 0 => {}
            Some((first, first_object)) if first != version => {
                return Err(format!(
                    "Swift version mismatch: {} has version {} but {} has version {}",
                    objects[first_object].name,
                    swift_version_name(first),
                    object.name,
                    swift_version_name(version)
                ));
            }
            Some(_) => {}
            None => swift = Some((version, object_index)),
        }
    }
    let properties = if properties {
        HAS_CATEGORY_CLASS_PROPERTIES
    } else {
        0
    };
    let flags = properties | swift.map_or(0, |(version, _)| version << 8);
    for (position, &(object_index, section_index)) in records.iter().enumerate() {
        let section = &mut objects[object_index].sections[section_index];
        if position == 0 {
            let mut record = vec![0; 8];
            record[4..].copy_from_slice(&flags.to_le_bytes());
            section.size = 8;
            section.rewritten = Some(record);
        } else {
            section.size = 0;
            section.rewritten = Some(Vec::new());
        }
    }
    Ok(())
}

/// A Swift ABI version as lld names it in a mismatch.
fn swift_version_name(version: u32) -> String {
    match version {
        1 => "1.0".into(),
        2 => "1.1".into(),
        3 => "2.0".into(),
        4 => "3.0".into(),
        5 => "4.0".into(),
        _ => format!("0x{version:x}"),
    }
}

/// Losing weak atoms share the selected atom's placement, including local labels.
pub fn weak_folds(
    objects: &[MachoObject],
    names: &NameTable,
    object_names: &ObjectNames,
) -> Vec<(AtomId, AtomId)> {
    if !objects.iter().any(|o| {
        o.symbols
            .iter()
            .any(|s| s.is_ext() && s.is_weak_def() && s.is_defined_sect())
    }) {
        return Vec::new();
    }
    if !objects.iter().any(|object| {
        object.symbols.iter().any(|symbol| {
            !symbol.is_ext()
                && symbol.is_defined_sect()
                && !symbol.is_stab()
                && !object.sym_name(symbol).starts_with(b"l")
        }) || object
            .sections
            .iter()
            .filter(|s| {
                s.segname != "__DWARF"
                    && !matches!(s.sectname.as_str(), "__eh_frame" | "__compact_unwind")
            })
            .any(|section| {
                section.relocs.iter().any(|r| {
                    if object.cputype != CPU_TYPE_X86_64 && r.r_type() == ARM64_RELOC_ADDEND {
                        return false;
                    }
                    !r.is_extern()
                        || object
                            .symbols
                            .get(r.symbolnum() as usize)
                            .is_some_and(|s| !s.is_ext() && s.is_defined_sect())
                })
            })
    }) {
        return Vec::new();
    }
    // Only local references can keep a losing body independently of its name.
    // Ordinary weak-only objects need no placement map or second winner table.
    let needed: Vec<Vec<bool>> = objects
        .iter()
        .map(|object| {
            let mut weak = vec![false; object.sections.len()];
            for (si, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_ext()
                    && symbol.is_weak_def()
                    && symbol.is_defined_sect()
                    && !symbol.is_stab()
                {
                    let section = object.sym_sect[si].index();
                    if object
                        .sections
                        .get(section)
                        .is_some_and(|s| s.addr == symbol.n_value)
                    {
                        weak[section] = true;
                    }
                }
            }
            let mut needed = vec![false; weak.len()];
            for (si, symbol) in object.symbols.iter().enumerate() {
                if !symbol.is_ext()
                    && symbol.is_defined_sect()
                    && !symbol.is_stab()
                    && !object.sym_name(symbol).starts_with(b"l")
                {
                    let section = object.sym_sect[si].index();
                    if weak.get(section) == Some(&true)
                        && object.sections[section].addr == symbol.n_value
                    {
                        needed[section] = true;
                    }
                }
            }
            for section in &object.sections {
                if section.segname == "__DWARF"
                    || matches!(section.sectname.as_str(), "__eh_frame" | "__compact_unwind")
                {
                    continue;
                }
                for relocation in &section.relocs {
                    if object.cputype != CPU_TYPE_X86_64
                        && relocation.r_type() == ARM64_RELOC_ADDEND
                    {
                        continue;
                    }
                    let target = if relocation.is_extern() {
                        let symbol = relocation.symbolnum() as usize;
                        object
                            .symbols
                            .get(symbol)
                            .filter(|s| !s.is_ext() && s.is_defined_sect())
                            .map(|_| object.sym_sect[symbol].index())
                    } else {
                        InputSectionId::from_macho_ordinal(relocation.symbolnum())
                            .map(|s| s.index())
                    };
                    if let Some(target) = target.filter(|&t| weak.get(t) == Some(&true)) {
                        needed[target] = true;
                    }
                }
            }
            needed
        })
        .collect();
    if !needed.iter().any(|row| row.contains(&true)) {
        return Vec::new();
    }
    let definitions = chosen_definitions(objects, object_names, names.len());
    let mut folds = Vec::new();
    for (oi, object) in objects.iter().enumerate() {
        let start = folds.len();
        let mut independent = vec![false; object.sections.len()];
        for (si, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
                continue;
            }
            let atom = AtomId::from_indices_unchecked(oi, object.sym_sect[si].index());
            let name = object_names.get(InputSymbolId::from_indices_unchecked(oi, si));
            if let Some((chosen, _)) = definitions[name.index()] {
                if chosen == atom {
                    independent[atom.section().index()] = true;
                } else if symbol.is_weak_def() && needed[oi][atom.section().index()] {
                    folds.push((atom, chosen));
                }
            }
        }
        let mut write = start;
        for read in start..folds.len() {
            if !independent[folds[read].0.section().index()] {
                folds[write] = folds[read];
                write += 1;
            }
        }
        folds.truncate(write);
    }
    folds.sort_unstable();
    folds.dedup();
    folds
}

/// A folded atom is placed wherever its representative is, so a class
/// whose representative is not live (a discarded weak copy, or a dead
/// stripped atom) needs a live member to stand in for it, or every live
/// member would be left without an address.
pub fn rehome_folds(
    folds: &mut Folds,
    live: Option<&bald_macho_live_state::LiveSections>,
    weak_folds: &[(AtomId, AtomId)],
) {
    let selected = |atom: AtomId| {
        weak_folds
            .binary_search_by_key(&atom, |&(from, _)| from)
            .is_err()
    };
    let is_live =
        |atom: AtomId| live.is_none_or(|live| live.get(atom).unwrap_or(true)) && selected(atom);
    let mut classes: rustc_hash::FxHashMap<AtomId, Vec<AtomId>> = Default::default();
    for (&atom, &representative) in folds.iter() {
        if !is_live(representative) {
            classes.entry(representative).or_default().push(atom);
        }
    }
    for (representative, mut members) in classes {
        members.sort_unstable();
        // Even an entirely stripped class must not fold a selected weak
        // definition back to its loser before weak coalescing redirects it.
        let stand_in = members.iter().find(|&&atom| is_live(atom)).or_else(|| {
            (!selected(representative))
                .then(|| members.iter().find(|&&atom| selected(atom)))
                .flatten()
        });
        let Some(&stand_in) = stand_in else {
            continue;
        };
        folds.remove(&stand_in);
        folds.insert(representative, stand_in);
        for atom in members {
            if atom != stand_in {
                folds.insert(atom, stand_in);
            }
        }
    }
}

#[cfg(test)]
mod tests;
