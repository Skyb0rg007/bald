//! Preserve inter-input alignment when a later link relaxes a partial object.
use anyhow::{Context, Result};
use bald_elf_types::{Arch, SHF_EXECINSTR};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_types::Bin;
use bald_layout_script_types::ScriptItem;
use rustc_hash::FxHashMap;

#[derive(Clone, Copy)]
pub struct Padding {
    pub input: InputSectionId,
    pub bytes: u64,
    pub relocation: u32,
}

pub fn prepare(
    files: &[FileRef],
    bin: &mut Bin<'_>,
    arch: Arch,
    lld: bool,
) -> Result<Vec<Padding>> {
    if !lld || !(arch.is_riscv() || arch.is_loongarch()) {
        return Ok(Vec::new());
    }
    let riscv = arch.is_riscv();
    let minimum = if riscv && files.iter().any(|f| f.e_flags & 1 != 0) {
        2
    } else {
        4
    };
    let (relax, align) = if riscv { (51, 43) } else { (100, 102) };
    let effective: FxHashMap<_, _> = bin
        .script_plans
        .iter()
        .flat_map(|plan| &plan.items)
        .filter_map(|item| {
            if let ScriptItem::Input { section, align, .. } = item {
                Some((*section, *align))
            } else {
                None
            }
        })
        .collect();
    let mut members = vec![Vec::new(); bin.outsecs.secs.len()];
    for (file, placements) in bin.placements.iter().enumerate() {
        for (section, placement) in placements.iter().enumerate() {
            let Some(out) = placement.out_sec.output_section() else {
                continue;
            };
            if bin.outsecs.secs[out.index()].flags & SHF_EXECINSTR != 0 {
                members[out.index()].push((placement.offset, file, section));
            }
        }
    }
    let mut pads = Vec::new();
    for (out, mut members) in members.into_iter().enumerate() {
        if members.len() < 2 {
            continue;
        }
        members.sort_by_key(|&(offset, file, section)| (offset, file, section));
        let (mut cursor, mut relaxable) = (0u64, false);
        for (_, file, section) in members {
            let object = files[file];
            let input = InputSectionId::from_usize_unchecked(file, section);
            let alignment = effective
                .get(&input)
                .copied()
                .unwrap_or(object.section_geometry(section).1)
                .max(1);
            let relas = object.relas_for(section)?;
            let own_alignment = relas.iter().any(|r| r.rtype() == align && r.r_offset == 0);
            let padding = relaxable && alignment > minimum && !own_alignment;
            let offset = if padding {
                let bytes = alignment - minimum;
                pads.push(Padding {
                    input: InputSectionId::from_usize_unchecked(file, section),
                    bytes,
                    relocation: align,
                });
                cursor
                    .checked_add(bytes)
                    .context("partial-link alignment padding overflows u64")?
            } else {
                bald_arithmetic::checked_align_up_pow2(cursor, alignment)
                    .context("partial-link section alignment overflows u64")?
            };
            bin.placements[file][section].offset = offset;
            cursor = offset
                .checked_add(object.section_geometry(section).0)
                .context("partial-link section extent overflows u64")?;
            relaxable |= relas.iter().any(|r| r.rtype() == relax);
        }
        bin.outsecs.secs[out].size = cursor;
    }
    // Script replay must include the same padding before placing/evaluating
    // its input and symbol assignments. The final placement locates each pad.
    let padding: FxHashMap<_, _> = pads.iter().map(|pad| (pad.input, pad.bytes)).collect();
    for plan in &mut bin.script_plans {
        let mut items = Vec::with_capacity(plan.items.len());
        for mut item in std::mem::take(&mut plan.items) {
            if let ScriptItem::Input { section, align, .. } = &mut item
                && let Some(&bytes) = padding.get(section)
            {
                items.push(ScriptItem::Advance(bytes));
                *align = minimum;
            }
            items.push(item);
        }
        plan.items = items;
    }
    Ok(pads)
}

/// A synthesized ALIGN covers real instructions, not the ordinary zero fill.
pub fn fill(
    pads: &[Padding],
    arch: Arch,
    bin: &Bin<'_>,
    offsets: &[u64],
    out: &mut bald_output_rel_copy::image::Image,
) -> Result<()> {
    for pad in pads {
        let placement = bin.placements[pad.input.file().index()][pad.input.section().index()];
        let mut at = offsets[placement.out_sec.output_index()] + placement.offset - pad.bytes;
        let mut left = pad.bytes;
        let instruction: &[u8] = if arch.is_loongarch() {
            &[0, 0, 0x40, 3]
        } else if pad.bytes % 4 == 2 {
            &[1, 0]
        } else {
            &[0x13, 0, 0, 0]
        };
        let mut block = [0u8; 256];
        for bytes in block.chunks_exact_mut(instruction.len()) {
            bytes.copy_from_slice(instruction);
        }
        while left != 0 {
            let size = left.min(block.len() as u64) as usize;
            let start = usize::try_from(at)?;
            out.copy(start..start + size, &block[..size], false);
            at += size as u64;
            left -= size as u64;
        }
    }
    Ok(())
}

/// GNU partial links retain explicitly requested section VMAs.
pub fn addresses(bin: &mut Bin<'_>, starts: &[(String, u64)], lld: bool) {
    if lld || starts.is_empty() {
        return;
    }
    for section in &mut bin.outsecs.secs {
        if let Some((_, address)) = starts
            .iter()
            .find(|(name, _)| name.as_bytes() == section.name.as_ref())
        {
            section.addr = *address;
        }
    }
}
