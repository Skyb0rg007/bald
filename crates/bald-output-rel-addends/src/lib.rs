//! Write the addends of a `-r` output's REL relocations back into the
//! sections they patch.
//!
//! REL carries its addend in the relocated field. Section concatenation may
//! have rebased a section-symbol addend, so the final value is written back
//! before the planned RELA-shaped records are narrowed. On i386 the field is
//! a plain integer; on ARM it is often an instruction's scattered immediate,
//! which is re-encoded around the opcode bits. SH-4 is RELA in form but keeps
//! its addends here too. Fields are in the target's byte order.

use anyhow::{Context, Result, bail};
use bald_elf_abi::Rela;
use bald_elf_i386::i386_rel_addend_width;
use bald_elf_types::Arch;
use bald_layout_merge_types::OutputSection;

fn field_width(arch: Arch, rtype: u32) -> Option<usize> {
    if arch.is_arm() {
        bald_elf_arm::field(rtype)
            .map(bald_elf_arm::Field::width)
            .filter(|&width| width != 0)
    } else if arch.is_sh4() {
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
            if arch.is_arm() {
                let rtype = relocation.rtype();
                let kind = bald_elf_arm::field(rtype).context("ARM relocation without a field")?;
                let kept = if arch.big_endian() {
                    rewrite_arm::<true>(field, kind, rtype, addend)
                } else {
                    rewrite_arm::<false>(field, kind, rtype, addend)
                };
                if !kept {
                    bail!(
                        "{} at {offset:#x} in section {}: addend {addend:#x} does not fit the \
                         field a REL relocation keeps it in",
                        bald_elf_arm::names::rtype_name(rtype),
                        name()
                    );
                }
            } else {
                bald_elf_byteorder::write(field, 0, width, arch.big_endian(), addend as u64);
            }
        }
    }
    Ok(())
}

/// Re-encode an ARM field around its instruction bits. False when the
/// field cannot hold `addend`, so the final link would read another one: a
/// MOVT or branch rebased past its immediate's range. Data words, a MOVW and
/// the Thumb-1 address bytes keep only low bits of the result, which the
/// truncated addend still gives.
fn rewrite_arm<const BE: bool>(
    field: &mut [u8],
    kind: bald_elf_arm::Field,
    rtype: u32,
    addend: i64,
) -> bool {
    use bald_elf_arm::{
        Field, R_ARM_MOVW_ABS_NC, R_ARM_MOVW_PREL_NC, R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVW_PREL_NC,
    };
    let word = bald_elf_arm::load::<BE>(field, kind);
    let new = bald_elf_arm::encode::write(kind, word, addend as u32);
    bald_elf_arm::store::<BE>(field, kind, new);
    matches!(
        kind,
        Field::Word | Field::Half | Field::Byte | Field::ThumbImm8
    ) || matches!(
        rtype,
        R_ARM_MOVW_ABS_NC | R_ARM_MOVW_PREL_NC | R_ARM_THM_MOVW_ABS_NC | R_ARM_THM_MOVW_PREL_NC
    ) || bald_elf_arm::rel_addend::<BE>(rtype, field, 0) == addend
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_movt_addend_past_its_immediate_is_refused() {
        // movw r0, #0; movt r0, #0
        let mut code = [0x00, 0x00, 0x00, 0xe3, 0x00, 0x00, 0x40, 0xe3];
        let field = bald_elf_arm::Field::ArmMov;
        let (movw, movt) = code.split_at_mut(4);
        assert!(rewrite_arm::<false>(
            movw,
            field,
            bald_elf_arm::R_ARM_MOVW_ABS_NC,
            0x1_3888
        ));
        assert!(!rewrite_arm::<false>(
            movt,
            field,
            bald_elf_arm::R_ARM_MOVT_ABS,
            0x1_3888
        ));
        assert!(rewrite_arm::<false>(
            movt,
            field,
            bald_elf_arm::R_ARM_MOVT_ABS,
            0x7ff8
        ));
        assert!(rewrite_arm::<false>(
            movt,
            field,
            bald_elf_arm::R_ARM_MOVT_ABS,
            -8
        ));
    }
}
