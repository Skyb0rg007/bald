//! Delete x86-64 tail jumps to the following input section.
use anyhow::Result;
use bald_elf_types::{R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_PC32, R_X86_64_PLT32, SHF_EXECINSTR, SHF_WRITE};
use bald_input_types::{FileRef, InputSectionId, SectionFold};
use bald_layout_placement::{Deletions, SectionDels};
use bald_layout_types::{Layout, X86JumpFlip};
use bald_output_apply_types::RelocationLayout;
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Plan {
    pub deletions: Deletions,
    pub flips: FxHashMap<InputSectionId, X86JumpFlip>,
}

/// The sections that end in a `jmp rel32`, by where the jump starts: what
/// the input files hold, so one list serves every round of a link.
pub struct Candidates(FxHashMap<InputSectionId, u64>);

impl Candidates {
    pub fn of(files: &[FileRef<'_>]) -> Self {
        Self(
            (files.par_iter().enumerate())
                .flat_map_iter(|(fi, file)| {
                    file.sections.iter().enumerate().filter_map(move |(si, section)| {
                        if section.sh_flags & (SHF_EXECINSTR | SHF_WRITE) != SHF_EXECINSTR {
                            return None;
                        }
                        let bytes = file.section_bytes(si).ok()?;
                        let start = bytes.len().checked_sub(5)?;
                        (bytes[start] == 0xe9).then(|| (InputSectionId::from_usize_unchecked(fi, si), start as u64))
                    })
                })
                .collect(),
        )
    }
}

pub fn plan<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution,
    layout: &Layout<'link>,
    (folds, candidates): (&[SectionFold], &Candidates),
) -> Result<Plan> {
    let view = RelocationLayout::from_layout(layout, files);
    let aliases: FxHashMap<_, _> = folds.iter().map(|fold| (fold.removed(), fold.representative())).collect();
    let canonical = |id| aliases.get(&id).copied().unwrap_or(id);
    // Only a section that ends in a `jmp rel32` can lose it, and only what
    // names an offset in its last five bytes, or a symbol past their start,
    // can keep it: every relocation is read for what lands in those tails,
    // each file on its own.
    let candidates = &candidates.0;
    let tail = |id: InputSectionId, offset: u64| candidates.get(&id).is_some_and(|&start| offset >= start);
    type Found = (Vec<(InputSectionId, u64)>, Vec<(InputSectionId, u64)>);
    let found: Vec<Found> = (files.par_iter().enumerate())
        .map(|(fi, file)| -> Result<Found> {
            let (mut symbols, mut references) = (Vec::new(), Vec::new());
            for (index, symbol) in file.symbols.iter().enumerate() {
                if let Some(section) = file.sym_real_section(index)
                    && symbol.st_value < file.sections[section.index()].sh_size
                {
                    // Only whether one is at or past the jump's start is asked.
                    let id = canonical(InputSectionId::from_usize_unchecked(fi, section.index()));
                    if tail(id, symbol.st_value) {
                        symbols.push((id, symbol.st_value));
                    }
                }
            }
            for si in 0..file.sections.len() {
                for rela in file.relas_for(si)? {
                    let bias = match rela.rtype() {
                        R_X86_64_PC32 | R_X86_64_PLT32 => 4,
                        R_X86_64_64 | R_X86_64_32 | R_X86_64_32S => 0,
                        _ => continue,
                    };
                    let index = rela.sym() as usize;
                    if index >= file.symbols.len() {
                        continue;
                    }
                    let (target_file, target_symbol) = if index < file.first_global {
                        (fi, index)
                    } else {
                        let global = resolution.file_globals[fi][index - file.first_global];
                        let Definition::Section(origin) = resolution.globals[global.index()].def else {
                            continue;
                        };
                        (origin.file.index(), origin.sym.index())
                    };
                    let object = &files[target_file];
                    if let Some(section) = object.sym_real_section(target_symbol) {
                        let offset = (object.symbols[target_symbol].st_value)
                            .wrapping_add_signed(rela.r_addend)
                            .wrapping_add(bias);
                        let id = canonical(InputSectionId::from_usize_unchecked(target_file, section.index()));
                        if tail(id, offset) {
                            references.push((id, offset));
                        }
                    }
                }
            }
            Ok((symbols, references))
        })
        .collect::<Result<_>>()?;
    let mut last_symbol = FxHashMap::<InputSectionId, u64>::default();
    let mut references = FxHashSet::default();
    for (symbols, found) in found {
        for (id, offset) in symbols {
            last_symbol.entry(id).and_modify(|old| *old = (*old).max(offset)).or_insert(offset);
        }
        references.extend(found);
    }
    let mut sections: Vec<_> = (files.par_iter().enumerate())
        .flat_map_iter(|(fi, file)| {
            let view = &view;
            file.sections.iter().enumerate().filter_map(move |(si, section)| {
                let id = InputSectionId::from_usize_unchecked(fi, si);
                if section.sh_flags & (SHF_EXECINSTR | SHF_WRITE) != SHF_EXECINSTR
                    || layout.sections.icf_folded.contains(&id)
                {
                    return None;
                }
                let placement = &view.placements[fi][si];
                let out = placement.out_sec.output_section()?;
                (view.outsecs[out].flags & SHF_WRITE == 0).then_some((out, placement.offset, id))
            })
        })
        .collect();
    sections.par_sort_unstable();
    // Each pair is decided alone: whether the first ends in a jump the
    // link deletes, and the condition it inverts if so.
    let decided: Vec<_> = (sections.par_windows(2))
        .map(|pair| -> Result<Option<(InputSectionId, u32, Option<X86JumpFlip>)>> {
            let (out, _, id) = pair[0];
            let (next_out, next_offset, _) = pair[1];
            if out != next_out {
                return Ok(None);
            }
            let file = &files[id.file().index()];
            let bytes = file.section_bytes(id.section().index())?;
            let Some(start) = bytes.len().checked_sub(5) else {
                return Ok(None);
            };
            if bytes[start] != 0xe9 || start > u32::MAX as usize {
                return Ok(None);
            }
            if last_symbol.get(&id).is_some_and(|&offset| offset > start as u64)
                || (start as u64 + 1..bytes.len() as u64).any(|offset| references.contains(&(id, offset)))
            {
                return Ok(None);
            }
            let end = pair[0].1 + bytes.len() as u64 - view.deletions.total(id);
            if next_offset != end && !layout.script.script_writes.is_empty() {
                return Ok(None);
            }
            let relas = file.relas_for(id.section().index())?;
            let direct = |kind| matches!(kind, R_X86_64_PC32 | R_X86_64_PLT32);
            let Some(jump) = relas.iter().find(|r| r.r_offset == (start + 1) as u64 && direct(r.rtype())) else {
                return Ok(None);
            };
            let next_addr = view.outsecs[out].addr + next_offset;
            let target = |sym, addend| {
                bald_branch_chain::resolved_target(files, resolution, &view, id.file().index(), sym, addend)
                    .map(|(value, addend)| value.wrapping_add_signed(addend).wrapping_add(4))
            };
            if target(jump.sym() as usize, jump.r_addend) != Some(next_addr) {
                let Some(cond_start) = start.checked_sub(6) else {
                    return Ok(None);
                };
                if bytes[cond_start] != 0x0f || bytes[cond_start + 1] & 0xf0 != 0x80 {
                    return Ok(None);
                }
                let Some(cond) = relas.iter().find(|r| r.r_offset == (cond_start + 2) as u64 && direct(r.rtype()))
                else {
                    return Ok(None);
                };
                if target(cond.sym() as usize, cond.r_addend) != Some(next_addr) {
                    return Ok(None);
                }
                // An independently named entry into the removed jump must keep
                // its original taken destination after the condition is inverted.
                let tail = start as u64;
                if last_symbol.get(&id).is_some_and(|&offset| offset >= tail)
                    || (tail..tail + 5).any(|address| references.contains(&(id, address)))
                {
                    return Ok(None);
                }
                let flip =
                    X86JumpFlip { offset: cond.r_offset, target_info: jump.r_info, target_addend: jump.r_addend };
                return Ok(Some((id, start as u32, Some(flip))));
            }
            Ok(Some((id, start as u32, None)))
        })
        .collect::<Result<_>>()?;
    let flips = decided.iter().flatten().filter_map(|&(id, _, flip)| Some((id, flip?))).collect();
    let deletions = decided.into_par_iter().flatten().map(|(id, start, _)| (id, SectionDels::new(vec![(start, 5)])));
    let mut plan = Plan { deletions: Deletions::from_files(vec![deletions.collect()]), flips };
    // Folded aliases retain their representative's byte geometry even when
    // deleting a whole jump block makes several placements share one address.
    for fold in folds {
        if let Some(dels) = plan.deletions.section(fold.representative()).cloned() {
            plan.deletions.insert(fold.removed(), dels);
        }
    }
    Ok(plan)
}
