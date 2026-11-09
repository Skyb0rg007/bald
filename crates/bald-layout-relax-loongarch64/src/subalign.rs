//! Recompute mandatory padding when SUBALIGN lets an input's residue change.
use anyhow::{Result, bail};
use bald_elf_loongarch::R_LARCH_ALIGN;
use bald_elf_types::{Arch, R_RISCV_ALIGN, SHF_EXECINSTR};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::{Deletions, SectionDels};
use bald_layout_types::Layout;
use bald_script_sections::{SecCommand, Sections};

/// Optional instruction rewrites stay fixed; only mandatory ALIGN padding changes.
/// Selector-only bodies propagate shrinking inputs in one forward pass. Bodies
/// containing location-counter expressions are settled against replayed addresses.
pub fn refine(
    files: &[FileRef<'_>],
    layout: &Layout<'_>,
    mut deletions: Deletions,
    script: Option<&Sections>,
    arch: Arch,
) -> Result<Deletions> {
    let Some(script) = script else { return Ok(deletions) };
    if !(arch.is_riscv() || arch.is_loongarch()) {
        return Ok(deletions);
    }
    let candidates: Vec<_> = layout
        .sections
        .outsecs
        .iter()
        .enumerate()
        .filter_map(|(index, output)| {
            let alignment = output.script_input_policy.subalign()?;
            (output.flags & SHF_EXECINSTR != 0).then_some((index, alignment.max(1)))
        })
        .collect();
    if candidates.is_empty() {
        return Ok(deletions);
    }
    let mut members = vec![Vec::new(); candidates.len()];
    let mut owners = vec![None; layout.sections.outsecs.len()];
    for (slot, &(index, _)) in candidates.iter().enumerate() {
        owners[index] = Some(slot);
    }
    for (file, placements) in layout.sections.placements.iter().enumerate() {
        for (section, placement) in placements.iter().enumerate() {
            if let Some(index) = placement.out_sec.output_section().and_then(|id| owners[id.index()]) {
                members[index].push((placement.offset, file, section));
            }
        }
    }
    for ((index, alignment), mut inputs) in candidates.into_iter().zip(members) {
        let output = &layout.sections.outsecs[index];
        let simple = script.output(&output.name).is_some_and(|section| {
            section.body.iter().all(|command| match command {
                SecCommand::Input(_) | SecCommand::Fill(_) => true,
                SecCommand::Assign(assign) => !assign.is_dot(),
                SecCommand::Data(_) => false,
            })
        });
        inputs.sort_unstable();
        let (mut old_end, mut new_end) = (output.addr, output.addr);
        for (offset, file, section) in inputs {
            let id = InputSectionId::from_usize_unchecked(file, section);
            let object = files[file];
            let size = object.sections[section].sh_size;
            let old_base = output.addr + offset;
            let new_base = if simple {
                let gap = old_base.saturating_sub(old_end.next_multiple_of(alignment));
                new_end.next_multiple_of(alignment) + gap
            } else {
                old_base
            };
            realign(object, section, id, new_base, arch, &mut deletions)?;
            old_end = old_base + size - layout.relocations.deletions.total(id);
            new_end = new_base + size - deletions.total(id);
        }
    }
    Ok(deletions)
}

fn realign(
    object: FileRef<'_>,
    section: usize,
    id: InputSectionId,
    base: u64,
    arch: Arch,
    deletions: &mut Deletions,
) -> Result<()> {
    let relas = object.relas_for(section)?;
    let mut padding = Vec::new();
    for relocation in relas.iter() {
        let offset = relocation.r_offset;
        let (alignment, count, max_skip) = if arch.is_riscv() && relocation.rtype() == R_RISCV_ALIGN {
            let Some(alignment) =
                bald_riscv_encoding::padding_alignment(relocation.r_addend, offset, object.sections[section].sh_size)
            else {
                bail!("{}: invalid R_RISCV_ALIGN padding", object.name);
            };
            (alignment, relocation.r_addend as u64, 0)
        } else if arch.is_loongarch() && relocation.rtype() == R_LARCH_ALIGN {
            let alignment = if relocation.sym() == 0 {
                (relocation.r_addend as u64) + 4
            } else {
                1u64 << (relocation.r_addend & 0xff)
            };
            (alignment, alignment - 4, if relocation.sym() == 0 { 0 } else { (relocation.r_addend as u64) >> 8 })
        } else {
            continue;
        };
        padding.push((offset, alignment, count, max_skip));
    }
    if padding.is_empty() {
        return Ok(());
    }
    padding.sort_unstable();
    let mut ranges = Vec::new();
    let mut run = 0;
    for &(start, count) in deletions.ranges(id) {
        while run < padding.len() && padding[run].0 + padding[run].2 <= u64::from(start) {
            run += 1;
        }
        let aligned = padding.get(run).is_some_and(|&(offset, _, size, _)| {
            u64::from(start) >= offset && u64::from(start) + u64::from(count) <= offset + size
        });
        if !aligned {
            ranges.push((start, count));
        }
    }
    let fixed = ranges.clone();
    let (mut next, mut removed) = (0, 0u64);
    for (offset, alignment, count, max_skip) in padding {
        while next < fixed.len() && u64::from(fixed[next].0) < offset {
            removed += u64::from(fixed[next].1);
            next += 1;
        }
        let keep = (base + offset - removed).wrapping_neg() & (alignment - 1);
        if keep > count {
            bail!("{}: insufficient ALIGN padding after SUBALIGN", object.name)
        }
        let keep = if max_skip != 0 && keep > max_skip { 0 } else { keep };
        if keep < count {
            let start = offset + if arch.is_riscv() { keep } else { 0 };
            ranges.push((start as u32, (count - keep) as u32));
            removed += count - keep;
        }
    }
    ranges.sort_unstable();
    let rebases = deletions.section(id).map_or_else(Vec::new, |section| section.register_rebases().to_vec());
    let Some(section) = SectionDels::try_with_rebase(ranges, rebases) else {
        bail!("{}: overlapping SUBALIGN relaxation deletions", object.name)
    };
    deletions.insert(id, section);
    Ok(())
}

/// Replaying a complex script may move a later input again. Brent's cycle
/// detector retains one checkpoint rather than a history of whole layouts.
pub fn settle<'link>(
    files: &[FileRef<'link>],
    script: Option<&Sections>,
    arch: Arch,
    mut layout: Layout<'link>,
    mut rebuild: impl FnMut(Deletions) -> Result<Layout<'link>>,
) -> Result<Layout<'link>> {
    if script.is_none()
        || !(arch.is_riscv() || arch.is_loongarch())
        || !layout
            .sections
            .outsecs
            .iter()
            .any(|output| output.flags & SHF_EXECINSTR != 0 && output.script_input_policy.subalign().is_some())
    {
        return Ok(layout);
    }
    let mut checkpoint = layout.relocations.deletions.clone();
    let (mut distance, mut window) = (0usize, 1usize);
    loop {
        let next = refine(files, &layout, layout.relocations.deletions.clone(), script, arch)?;
        if next == layout.relocations.deletions {
            return Ok(layout);
        }
        distance += 1;
        if next == checkpoint {
            bail!("SUBALIGN relaxation does not converge")
        }
        if distance == window {
            checkpoint.clone_from(&next);
            window = window.saturating_mul(2);
            distance = 0;
        }
        drop(layout);
        layout = rebuild(next)?;
    }
}
