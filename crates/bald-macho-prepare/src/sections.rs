use anyhow::{Context, Result};
use bald_macho_atoms::Folds;
use bald_macho_core::{MachoPlacements, OutSec, Placement};
use bald_macho_ids::{AtomId, InputSectionId, OutputSectionId};
use bald_macho_input::MachoObject;
use bald_macho_live::LiveSections;
use rustc_hash::FxHashMap;

pub struct Plan {
    pub output: Vec<OutSec>,
    pub placements: MachoPlacements,
}

pub fn merge(
    order_file: Option<&[String]>,
    objects: &[MachoObject],
    folds: &Folds,
    live: Option<&LiveSections>,
) -> Result<Plan> {
    let visit = visit_order(order_file, objects);
    let mut output = Vec::new();
    let mut output_index = FxHashMap::default();
    let mut placements = MachoPlacements::new(objects.iter().map(|object| object.sections.len()));
    for atom in visit {
        let object_index = atom.object().index();
        let section_index = atom.section().index();
        let section = &objects[object_index].sections[section_index];
        if should_skip(section, folds, live, atom) {
            continue;
        }
        let key = (section.segname.clone(), section.sectname.clone());
        let index = *output_index.entry(key).or_insert_with(|| {
            output.push(OutSec {
                segname: section.segname.clone(),
                sectname: section.sectname.clone(),
                flags: section.flags,
                align_pow2: section.align_pow2,
                size: 0,
                addr: 0,
                offset: 0,
                zerofill: section.is_zerofill(),
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
            output.len() - 1
        });
        let out = &mut output[index];
        out.align_pow2 = out.align_pow2.max(section.align_pow2);
        out.flags |= section.flags
            & (bald_macho::S_ATTR_PURE_INSTRUCTIONS | bald_macho::S_ATTR_SOME_INSTRUCTIONS);
        let alignment = 1u64
            .checked_shl(section.align_pow2)
            .context("Mach-O input-section alignment exponent is too large")?;
        out.size = checked_align_up(out.size, alignment)?;
        let offset = out.size;
        out.parts.push((atom, offset));
        out.size = out
            .size
            .checked_add(section.size)
            .context("merged Mach-O output section exceeds u64")?;
        placements.set(
            atom,
            Some(Placement {
                out_sec: OutputSectionId::from_usize_unchecked(index),
                offset,
            }),
        );
    }
    for (&atom, &representative) in folds {
        placements.set(atom, placements.get(representative));
    }
    Ok(Plan { output, placements })
}

fn checked_align_up(value: u64, alignment: u64) -> Result<u64> {
    value
        .checked_add(alignment - 1)
        .map(|value| value & !(alignment - 1))
        .context("merged Mach-O output section overflows while aligning")
}

fn should_skip(
    section: &bald_macho_input::MachoSection,
    folds: &Folds,
    live: Option<&LiveSections>,
    atom: AtomId,
) -> bool {
    section.segname == "__LD"
        || section.sectname == "__compact_unwind"
        || section.segname == "__LLVM"
        || section.segname == "__DWARF"
        || folds.contains_key(&atom)
        || live.is_some_and(|sections| sections.get(atom) != Some(true))
}

fn visit_order(order_file: Option<&[String]>, objects: &[MachoObject]) -> Vec<AtomId> {
    let default = || {
        objects
            .iter()
            .enumerate()
            .flat_map(|(object, input)| {
                (0..input.sections.len())
                    .map(move |section| AtomId::from_indices_unchecked(object, section))
            })
            .collect()
    };
    let Some(order) = order_file else {
        return default();
    };
    let rank: FxHashMap<&[u8], usize> = order
        .iter()
        .enumerate()
        .map(|(index, name)| (name.as_bytes(), index))
        .collect();
    let mut ranked = Vec::new();
    let mut rest = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        let mut best: FxHashMap<InputSectionId, usize> = FxHashMap::default();
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            if let Some(&symbol_rank) = rank.get(object.sym_name(symbol)) {
                let section = object.sym_sect[symbol_index];
                let current = best.entry(section).or_insert(symbol_rank);
                *current = (*current).min(symbol_rank);
            }
        }
        for section in 0..object.sections.len() {
            match best.get(&InputSectionId::from_usize_unchecked(section)) {
                Some(&section_rank) => ranked.push((
                    section_rank,
                    AtomId::from_indices_unchecked(object_index, section),
                )),
                None => rest.push(AtomId::from_indices_unchecked(object_index, section)),
            }
        }
    }
    ranked.sort_unstable();
    ranked
        .into_iter()
        .map(|(_, atom)| atom)
        .chain(rest)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_section_alignment_reports_overflow() {
        assert_eq!(checked_align_up(0x1001, 0x1000).unwrap(), 0x2000);
        assert!(checked_align_up(u64::MAX, 0x1000).is_err());
    }
}
