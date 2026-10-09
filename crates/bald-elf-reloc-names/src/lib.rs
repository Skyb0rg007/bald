//! Relocation names for diagnostics on every ELF target.

use bald_elf::Arch;

/// `rtype`'s name on `arch`. Targets reuse the same numbers for unrelated
/// relocations, so naming one with another target's table misleads.
pub fn rtype_name(arch: Arch, rtype: u32) -> String {
    match arch {
        Arch::X86_64 => bald_elf_x86_64::rtype_name(rtype),
        Arch::X86 => bald_elf_i386::rtype_name(rtype),
        Arch::Arm | Arch::ArmBe => bald_elf_arm::rtype_name(rtype),
        Arch::Sh4 | Arch::Sh4Be => bald_elf_sh4::rtype_name(rtype),
        Arch::S390x => bald_elf_s390x::rtype_name(rtype),
        Arch::M68k => bald_elf_m68k::rtype_name(rtype),
        Arch::Sparc64 => bald_elf_sparc64::rtype_name(rtype),
        Arch::LoongArch64 | Arch::LoongArch32 => match bald_elf_loongarch::rtype_name(rtype) {
            name if name.starts_with("R_") => name.to_owned(),
            _ => format!("R_LARCH_<{rtype}>"),
        },
        Arch::Ppc64 | Arch::Ppc64V1 => bald_elf_ppc64::rtype_name(rtype)
            .map_or_else(|| format!("R_PPC64_<{rtype}>"), str::to_owned),
        Arch::Ppc32 => bald_elf_ppc32::rtype_name(rtype)
            .map_or_else(|| format!("R_PPC_<{rtype}>"), str::to_owned),
        Arch::Aarch64 | Arch::Aarch64Be => match rtype {
            bald_elf::R_AARCH64_ABS64 => "R_AARCH64_ABS64".to_owned(),
            bald_elf::R_AARCH64_ABS32 => "R_AARCH64_ABS32".to_owned(),
            _ => format!("R_AARCH64_<{rtype}>"),
        },
        Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => match rtype {
            bald_elf::R_RISCV_32 => "R_RISCV_32".to_owned(),
            bald_elf::R_RISCV_64 => "R_RISCV_64".to_owned(),
            _ => format!("R_RISCV_<{rtype}>"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_the_target_table() {
        // Type 1 is R_X86_64_64 but R_386_32 and R_AARCH64_<1> elsewhere.
        assert_eq!(rtype_name(Arch::X86_64, 1), "R_X86_64_64");
        assert_eq!(rtype_name(Arch::X86, 1), "R_386_32");
        assert_eq!(rtype_name(Arch::Aarch64, 1), "R_AARCH64_<1>");
        assert_eq!(rtype_name(Arch::Aarch64, 257), "R_AARCH64_ABS64");
        assert_eq!(rtype_name(Arch::Riscv64, 2), "R_RISCV_64");
        assert_eq!(rtype_name(Arch::LoongArch64, 2), "R_LARCH_64");
        assert_eq!(rtype_name(Arch::LoongArch64, 9999), "R_LARCH_<9999>");
        assert_eq!(rtype_name(Arch::Ppc32, 9999), "R_PPC_<9999>");
    }
}
