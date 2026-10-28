//! The per-file relocation scan's dispatch to each target's scanner: the
//! one place that needs every architecture's scan crate.

use anyhow::Result;
use bald_elf_types::Arch;
use bald_input_types::{FileId, ObjectFile};
use bald_layout_placement::Placement;
use bald_reloc_scan::{ScanContext, ScanResult};
use bald_reloc_scan_i386::scan_file_i386;
use bald_reloc_scan_riscv64::scan_file_riscv64;
use bald_reloc_scan_sh4::scan_file_sh4;
use bald_reloc_scan_x86_64::scan_file_x86_64;

pub fn scan_file(
    context: &ScanContext<'_>,
    file_idx: FileId,
    obj: &ObjectFile,
    placements: &[Placement],
) -> Result<ScanResult> {
    match context.arch {
        Arch::X86_64 => scan_file_x86_64(
            &context.inputs.common,
            context.x86,
            file_idx,
            obj,
            placements,
        ),
        Arch::Aarch64 | Arch::Aarch64Be => bald_reloc_scan_aarch64::scan_file_aarch64(
            &context.inputs,
            (context.x86.pie, context.lld),
            (context.x86.relax, context.x86.far_got),
            file_idx,
            obj,
            placements,
        ),
        Arch::Riscv64 | Arch::Riscv64Be => scan_file_riscv64::<false>(
            &context.inputs,
            (context.x86.pie, context.diagnostics),
            file_idx,
            obj,
            placements,
        ),
        Arch::Riscv32 | Arch::Riscv32Be => scan_file_riscv64::<true>(
            &context.inputs,
            (context.x86.pie, context.diagnostics),
            file_idx,
            obj,
            placements,
        ),
        Arch::X86 => scan_file_i386(&context.inputs, file_idx, obj, placements),
        Arch::Sh4 | Arch::Sh4Be => {
            scan_file_sh4(&context.inputs, context.x86.pie, file_idx, obj, placements)
        }
        Arch::Arm | Arch::ArmBe => bald_reloc_scan_arm::scan_file_arm(
            &context.inputs,
            context.x86.pie,
            context.arm,
            file_idx,
            obj,
            placements,
        ),
        Arch::S390x => bald_reloc_scan_s390x::scan_file_s390x(
            &context.inputs,
            context.x86.pie,
            file_idx,
            obj,
            placements,
        ),
        Arch::Ppc32 => bald_reloc_scan_ppc32::scan_file_ppc32(
            &context.inputs,
            context.x86.pie,
            file_idx,
            obj,
            placements,
        ),
        Arch::Ppc64 => bald_reloc_scan_ppc64::scan_file_ppc64::<bald_elf_ppc64::V2>(
            &context.inputs,
            file_idx,
            obj,
            placements,
        ),
        Arch::Ppc64Be => bald_reloc_scan_ppc64::scan_file_ppc64::<bald_elf_ppc64::V2Be>(
            &context.inputs,
            file_idx,
            obj,
            placements,
        ),
        Arch::Ppc64V1 => bald_reloc_scan_ppc64::scan_file_ppc64::<bald_elf_ppc64::V1>(
            &context.inputs,
            file_idx,
            obj,
            placements,
        ),
        Arch::Sparc64 => bald_reloc_scan_sparc64::scan_file_sparc64(
            &context.inputs,
            context.x86.pie,
            file_idx,
            obj,
            placements,
        ),
        Arch::M68k => bald_reloc_scan_m68k::scan_file_m68k(
            &context.inputs,
            context.x86.pie,
            file_idx,
            obj,
            placements,
        ),
        Arch::LoongArch64 | Arch::LoongArch32 => {
            bald_reloc_scan_loongarch64::scan_file_loongarch64(
                &context.inputs,
                file_idx,
                obj,
                placements,
            )
        }
    }
}
