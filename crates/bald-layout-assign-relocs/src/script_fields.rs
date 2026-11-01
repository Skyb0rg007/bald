//! PIC narrow script fields can only be validated after expression evaluation.
use anyhow::Result;
use bald_elf_types::{Arch, R_AARCH64_ABS32, R_RISCV_32, SHF_ALLOC};
use bald_input_types::{FileRef, SymbolId};
use bald_layout_assign_state::PreparedLayout;
use bald_resolve_types::{Definition, Resolution};
use bald_script_expr::eval::SymbolSection;
use rustc_hash::FxHashMap;

#[cold]
pub fn validate(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    layout: &PreparedLayout<'_>,
    owners: &FxHashMap<Vec<u8>, SymbolSection>,
    (arch, lld): (Arch, bool),
) -> Result<()> {
    let primary = if matches!(arch, Arch::Aarch64 | Arch::Aarch64Be) {
        R_AARCH64_ABS32
    } else if matches!(arch, Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be) {
        R_RISCV_32
    } else if arch == Arch::X86 && !lld {
        bald_elf_types::R_386_16
    } else {
        return Ok(());
    };
    for (fi, object) in files.iter().enumerate() {
        for (si, header) in object.sections.iter().enumerate() {
            if header.sh_flags & SHF_ALLOC == 0
                || layout.sections.placements[fi][si]
                    .out_sec
                    .output_section()
                    .is_none()
            {
                continue;
            }
            for rela in object.relas_for(si)? {
                let rtype = rela.rtype();
                let riscv_low12 = matches!(
                    arch,
                    Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be
                ) && !lld
                    && matches!(
                        rtype,
                        bald_elf_types::R_RISCV_LO12_I | bald_elf_types::R_RISCV_LO12_S
                    );
                let low12 = arch.is_aarch64()
                    && !lld
                    && matches!(
                        rtype,
                        bald_elf_types::R_AARCH64_ADD_ABS_LO12_NC
                            | bald_elf_types::R_AARCH64_LDST8_ABS_LO12_NC
                            | bald_elf_types::R_AARCH64_LDST16_ABS_LO12_NC
                            | bald_elf_types::R_AARCH64_LDST32_ABS_LO12_NC
                            | bald_elf_types::R_AARCH64_LDST64_ABS_LO12_NC
                            | bald_elf_types::R_AARCH64_LDST128_ABS_LO12_NC
                    );
                if !low12
                    && !riscv_low12
                    && rtype != primary
                    && !(arch == Arch::X86 && rtype == bald_elf_types::R_386_8)
                    && !(arch.is_aarch64()
                        && !lld
                        && matches!(
                            rtype,
                            bald_elf_types::R_AARCH64_ABS16
                                | bald_elf_types::R_AARCH64_MOVW_UABS_G0
                                | bald_elf_types::R_AARCH64_MOVW_UABS_G1
                                | bald_elf_types::R_AARCH64_MOVW_UABS_G2
                                | bald_elf_types::R_AARCH64_MOVW_SABS_G0
                                ..=bald_elf_types::R_AARCH64_MOVW_SABS_G2
                        ))
                {
                    continue;
                }
                let symbol = SymbolId::from_u32(rela.sym()).index();
                let Some(global) = symbol
                    .checked_sub(object.first_global)
                    .and_then(|i| resolution.file_globals[fi].get(i))
                    .copied()
                else {
                    continue;
                };
                let definition = &resolution.globals[global.index()];
                if !matches!(definition.def, Definition::LinkerDefined) {
                    continue;
                }
                let absolute = matches!(owners.get(definition.name), Some(SymbolSection::Absolute));
                let preemptible = lld
                    && layout
                        .synthetic
                        .dyn_info
                        .as_ref()
                        .is_some_and(|info| info.metadata.preemptible.contains(&global));
                if low12
                    && !layout
                        .synthetic
                        .dyn_info
                        .as_ref()
                        .is_some_and(|info| info.metadata.preemptible.contains(&global))
                {
                    continue;
                }
                if !absolute || preemptible {
                    return Err(bald_reloc_scan::pic_error(
                        if arch.is_aarch64() {
                            |rtype| bald_elf_reloc_names::rtype_name(Arch::Aarch64, rtype)
                        } else if arch == Arch::X86 {
                            |rtype| bald_elf_reloc_names::rtype_name(Arch::X86, rtype)
                        } else {
                            |rtype| bald_elf_reloc_names::rtype_name(Arch::Riscv64, rtype)
                        },
                        object,
                        rtype,
                        symbol,
                        "cannot be used in a position-independent output",
                    ));
                }
            }
        }
    }
    Ok(())
}
