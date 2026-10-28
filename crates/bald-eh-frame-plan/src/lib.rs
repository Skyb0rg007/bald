//! Header sizing and conservative, per-output-section PC coordinates.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_eh_frame_policy::{Location, Policy};
use bald_elf_arm::R_ARM_REL32;
use bald_elf_types::{
    EM_386, EM_AARCH64, EM_ARM, EM_X86_64, R_386_32, R_386_PC32, R_386_PLT32, R_AARCH64_ABS64,
    R_AARCH64_PREL32, R_AARCH64_PREL64, R_ARM_ABS32, R_X86_64_64, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_PLT32, STT_GNU_IFUNC,
};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_types::{EhFrames, Frag, FragKind};
use bald_resolve_types::Resolution;

fn direct(machine: u16, relocation: u32, encoding: u8, converted: bool) -> usize {
    match (machine, relocation, encoding) {
        (EM_X86_64, R_X86_64_PC32 | R_X86_64_PLT32, 0x1b)
        | (EM_AARCH64, R_AARCH64_PREL32, 0x1b) => 4,
        (EM_X86_64, R_X86_64_PC64, 0x1c) | (EM_AARCH64, R_AARCH64_PREL64, 0x1c) => 8,
        (EM_386, R_386_PC32 | R_386_PLT32, 0x10 | 0x13 | 0x18 | 0x1b)
        | (EM_ARM, R_ARM_REL32, 0x10 | 0x13 | 0x18 | 0x1b) => 4,
        (EM_X86_64, R_X86_64_64, 0) | (EM_AARCH64, R_AARCH64_ABS64, 0) => 8,
        (EM_386, R_386_32, 0) | (EM_ARM, R_ARM_ABS32, 0) => 4,
        (EM_X86_64, R_X86_64_64, 0x1c) | (EM_AARCH64, R_AARCH64_ABS64, 0x1c) if converted => 8,
        (EM_386, R_386_32, 0x1b) | (EM_ARM, R_ARM_ABS32, 0x1b) if converted => 4,
        _ => 0,
    }
}
fn needs_exact(
    object: &bald_input_types::ObjectFile<'_>,
    frag: &Frag,
    relocation: bald_elf_abi::Rela,
    next: Option<bald_elf_abi::Rela>,
    eh: &EhFrames,
    unsorted: bool,
    data: &[u8],
) -> bool {
    let symbol = relocation.sym() as usize;
    if unsorted
        || symbol >= object.first_global
        || object.symbols[symbol].sym_type() == STT_GNU_IFUNC
    {
        return true;
    }
    let FragKind::Fde { pc_enc, cie } = frag.kind else {
        return true;
    };
    let converted = matches!(
        eh.frags[cie.index()].kind,
        FragKind::Cie { relative_at: 1.. }
    );
    let width = direct(object.e_machine, relocation.rtype(), pc_enc, converted);
    if width == 0 {
        return true;
    }
    let range = u64::from(frag.in_off) + 8 + width as u64;
    if next.is_some_and(|r| r.r_offset < range + width as u64) {
        return true;
    }
    match width {
        4 => bald_binary_read::read_u32_le(data, range as usize).is_none_or(|value| value == 0),
        8 => bald_binary_read::read_u64_le(data, range as usize).is_none_or(|value| value == 0),
        _ => true,
    }
}

pub fn plan<'link>(
    diagnostics: &Diagnostics,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&mut [Placement]],
    eh: &mut EhFrames,
    policy: Policy,
) -> Result<()> {
    let mut cursor = (None, 0usize);
    let mut section_bytes = None;
    let frames = &*eh;
    let unsorted = &eh.unsorted;
    let locations = eh
        .frags
        .iter()
        .filter(|f| matches!(f.kind, FragKind::Fde { .. }))
        .map(move |frag| {
            let object = &files[frag.section.file().index()];
            let relocations = object.relas_for(frag.section.section().index())?;
            let offset = u64::from(frag.in_off) + 8;
            let relocation = if unsorted.binary_search(&frag.section).is_ok() {
                relocations.iter().find(|r| r.r_offset == offset)
            } else {
                if cursor.0 != Some(frag.section) {
                    cursor = (Some(frag.section), 0);
                }
                while relocations
                    .get(cursor.1)
                    .is_some_and(|r| r.r_offset < offset)
                {
                    cursor.1 += 1;
                }
                relocations.get(cursor.1).filter(|r| r.r_offset == offset)
            };
            let Some(relocation) = relocation else {
                return Ok(if policy.lld {
                    Location::Unknown
                } else {
                    Location::Omit
                });
            };
            if !policy.lld && object.symbols[relocation.sym() as usize].is_undef() {
                return Ok(if policy.lld {
                    Location::Unknown
                } else {
                    Location::Omit
                });
            }
            let symbol = relocation.sym() as usize;
            let target = if symbol < object.first_global {
                object.sym_real_section(symbol).map(|section| {
                    (
                        InputSectionId::new(frag.section.file(), section),
                        object.symbols[symbol].st_value,
                    )
                })
            } else {
                bald_eh_frame_policy::section_target(
                    files,
                    resolution,
                    frag.section.file(),
                    relocation.sym(),
                )
            };
            let Some((target, value)) = target else {
                return Ok(if policy.lld {
                    Location::Unknown
                } else {
                    Location::Omit
                });
            };
            if section_bytes
                .as_ref()
                .is_none_or(|(section, _)| *section != frag.section)
            {
                section_bytes = Some((
                    frag.section,
                    object.section_bytes(frag.section.section().index())?,
                ));
            }
            let exact = needs_exact(
                object,
                frag,
                relocation,
                relocations.get(cursor.1 + 1),
                frames,
                unsorted.binary_search(&frag.section).is_ok(),
                section_bytes.as_ref().unwrap().1,
            );
            let placement = placements[target.file().index()][target.section().index()];
            let source = &files[target.file().index()].sections[target.section().index()];
            let offset = value.checked_add_signed(relocation.r_addend);
            let exact = exact
                || source.sh_flags & (bald_elf_types::SHF_TLS | bald_elf_types::SHF_LINK_ORDER)
                    != 0
                || offset.is_none_or(|offset| {
                    offset >= source.sh_size || placement.offset.checked_add(offset).is_none()
                });
            Ok(match placement.out_sec.output_section() {
                Some(section) => Location::Known(
                    section.index(),
                    placement
                        .offset
                        .wrapping_add(value)
                        .wrapping_add_signed(relocation.r_addend),
                    exact,
                ),
                None => Location::Unknown,
            })
        });
    let plan = bald_eh_frame_policy::header_plan(locations)?;
    eh.table = plan.table;
    eh.fde_count = plan.count;
    eh.header_proof = Some(Box::new(bald_eh_frame_policy::HeaderProof {
        spans: plan.spans,
        exact: plan.exact,
    }));
    if eh.table == bald_eh_frame_policy::Table::Omit {
        diagnostics.warn(format_args!(
            "error in .eh_frame; no .eh_frame_hdr table will be created"
        ));
    }
    Ok(())
}
