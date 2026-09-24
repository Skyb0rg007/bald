//! Write the addends of a `-r` output's REL relocations back into the
//! sections they patch.
//!
//! REL carries its addend in the relocated field. Section concatenation may
//! have rebased a section-symbol addend, so the final value is written back
//! before the planned RELA-shaped records are narrowed. On i386 the field is
//! a plain integer; on ARM it is often an instruction's scattered immediate,
//! which is re-encoded around the opcode bits. SH-4 is RELA in form but keeps
//! its addends here too.

use anyhow::{Context, Result, bail};
use bald_elf::Arch;
use bald_elf_abi::Rela;
use bald_elf_i386::i386_rel_addend_width;
use bald_layout_merge_types::OutputSection;

fn field_width(arch: Arch, rtype: u32) -> Option<usize> {
    if arch == Arch::Arm {
        bald_elf_arm::field(rtype)
            .map(bald_elf_arm::Field::width)
            .filter(|&width| width != 0)
    } else if arch == Arch::Sh4 {
        bald_elf_sh4::addend_in_place(rtype).then_some(4)
    } else {
        i386_rel_addend_width(rtype)
    }
}

/// Store every relocation's addend in `out`. `section_offsets[i]` is where
/// output section `i` starts in the file.
pub fn write_rel_addends(
    arch: Arch,
    outsecs: &[OutputSection],
    out_relas: &[Vec<Rela>],
    section_offsets: &[u64],
    out: &mut [u8],
) -> Result<()> {
    for (section_index, relocations) in out_relas.iter().enumerate() {
        let output_section = outsecs
            .get(section_index)
            .context("REL relocation plan references a missing output section")?;
        let name = || String::from_utf8_lossy(&output_section.name).into_owned();
        if output_section.is_nobits() {
            if relocations.iter().any(|relocation| {
                field_width(arch, relocation.rtype()).is_some() && relocation.r_addend != 0
            }) {
                bail!(
                    "cannot encode a nonzero REL addend in NOBITS section {}",
                    name()
                );
            }
            continue;
        }
        let section_offset = *section_offsets
            .get(section_index)
            .context("REL relocation layout is missing an output section")?;
        for relocation in relocations {
            let Some(width) = field_width(arch, relocation.rtype()) else {
                continue;
            };
            let offset = relocation.r_offset;
            if offset
                .checked_add(width as u64)
                .is_none_or(|end| end > output_section.size)
            {
                bail!(
                    "REL relocation at {offset:#x} is outside section {}",
                    name()
                );
            }
            let at = section_offset
                .checked_add(offset)
                .and_then(|at| usize::try_from(at).ok())
                .filter(|&at| at.checked_add(width).is_some_and(|end| end <= out.len()))
                .context("REL relocation field is outside the relocatable output")?;
            let field = &mut out[at..at + width];
            let addend = relocation.r_addend;
            match (arch, width) {
                (Arch::Arm, _) => {
                    let kind = bald_elf_arm::field(relocation.rtype())
                        .context("ARM relocation without a field")?;
                    let mut word = [0u8; 4];
                    word[..width].copy_from_slice(field);
                    let new =
                        bald_elf_arm::encode::write(kind, u32::from_le_bytes(word), addend as u32);
                    field.copy_from_slice(&new.to_le_bytes()[..width]);
                }
                (_, 1) => field[0] = addend as u8,
                (_, 2) => field.copy_from_slice(&(addend as u16).to_le_bytes()),
                (_, 4) => field.copy_from_slice(&(addend as u32).to_le_bytes()),
                _ => unreachable!(),
            }
        }
    }
    Ok(())
}
