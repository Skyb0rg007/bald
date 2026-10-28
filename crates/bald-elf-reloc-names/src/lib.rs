//! Relocation names for diagnostics on every ELF target.

use bald_elf_types::Arch;

/// `rtype`'s name on `arch`. Targets reuse the same numbers for unrelated
/// relocations, so naming one with another target's table misleads.
pub fn rtype_name(arch: Arch, rtype: u32) -> String {
    match arch {
        Arch::X86_64 => bald_elf_x86_64::rtype_name(rtype),
        Arch::X86 => bald_elf_i386::rtype_name(rtype),
        Arch::Arm | Arch::ArmBe => bald_elf_arm::names::rtype_name(rtype),
        Arch::Sh4 | Arch::Sh4Be => bald_elf_sh4::rtype_name(rtype),
        Arch::S390x => bald_elf_s390x::rtype_name(rtype),
        Arch::M68k => bald_elf_m68k::rtype_name(rtype),
        Arch::Sparc64 => bald_elf_sparc64::rtype_name(rtype),
        Arch::LoongArch64 | Arch::LoongArch32 => match bald_elf_loongarch::rtype_name(rtype) {
            name if name.starts_with("R_") => name.to_owned(),
            _ => format!("R_LARCH_<{rtype}>"),
        },
        Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 => bald_elf_ppc64::rtype_name(rtype)
            .map_or_else(|| format!("R_PPC64_<{rtype}>"), str::to_owned),
        Arch::Ppc32 => bald_elf_ppc32::rtype_name(rtype)
            .map_or_else(|| format!("R_PPC_<{rtype}>"), str::to_owned),
        Arch::Aarch64 | Arch::Aarch64Be => {
            aarch64_name(rtype).map_or_else(|| format!("R_AARCH64_<{rtype}>"), str::to_owned)
        }
        Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => match rtype {
            bald_elf_types::R_RISCV_32 => "R_RISCV_32".to_owned(),
            bald_elf_types::R_RISCV_64 => "R_RISCV_64".to_owned(),
            _ => format!("R_RISCV_<{rtype}>"),
        },
    }
}

/// The AArch64 relocations bald knows by name.
fn aarch64_name(rtype: u32) -> Option<&'static str> {
    if let Some(name) = bald_aarch64_pauth::relocation_name(rtype) {
        return Some(name);
    }
    macro_rules! names {
        ($($name:ident),* $(,)?) => {
            match rtype {
                $(bald_elf_types::$name => Some(stringify!($name)),)*
                _ => None,
            }
        };
    }
    names!(
        R_AARCH64_NONE,
        R_AARCH64_ABS64,
        R_AARCH64_ABS32,
        R_AARCH64_ABS16,
        R_AARCH64_PREL64,
        R_AARCH64_PREL32,
        R_AARCH64_PREL16,
        R_AARCH64_MOVW_UABS_G0,
        R_AARCH64_MOVW_UABS_G0_NC,
        R_AARCH64_MOVW_UABS_G1,
        R_AARCH64_MOVW_UABS_G1_NC,
        R_AARCH64_MOVW_UABS_G2,
        R_AARCH64_MOVW_UABS_G2_NC,
        R_AARCH64_MOVW_UABS_G3,
        R_AARCH64_MOVW_SABS_G0,
        R_AARCH64_MOVW_SABS_G1,
        R_AARCH64_MOVW_SABS_G2,
        R_AARCH64_LD_PREL_LO19,
        R_AARCH64_ADR_PREL_LO21,
        R_AARCH64_ADR_PREL_PG_HI21,
        R_AARCH64_ADR_PREL_PG_HI21_NC,
        R_AARCH64_ADD_ABS_LO12_NC,
        R_AARCH64_LDST8_ABS_LO12_NC,
        R_AARCH64_TSTBR14,
        R_AARCH64_CONDBR19,
        R_AARCH64_JUMP26,
        R_AARCH64_CALL26,
        R_AARCH64_PLT32,
        R_AARCH64_LDST16_ABS_LO12_NC,
        R_AARCH64_LDST32_ABS_LO12_NC,
        R_AARCH64_LDST64_ABS_LO12_NC,
        R_AARCH64_MOVW_PREL_G0,
        R_AARCH64_MOVW_PREL_G0_NC,
        R_AARCH64_MOVW_PREL_G1,
        R_AARCH64_MOVW_PREL_G1_NC,
        R_AARCH64_MOVW_PREL_G2,
        R_AARCH64_MOVW_PREL_G2_NC,
        R_AARCH64_MOVW_PREL_G3,
        R_AARCH64_LDST128_ABS_LO12_NC,
        R_AARCH64_GOT_LD_PREL19,
        R_AARCH64_GOTPCREL32,
        R_AARCH64_ADR_GOT_PAGE,
        R_AARCH64_LD64_GOT_LO12_NC,
        R_AARCH64_LD64_GOTPAGE_LO15,
        R_AARCH64_TLSGD_ADR_PREL21,
        R_AARCH64_TLSGD_ADR_PAGE21,
        R_AARCH64_TLSGD_ADD_LO12_NC,
        R_AARCH64_TLSGD_MOVW_G1,
        R_AARCH64_TLSGD_MOVW_G0_NC,
        R_AARCH64_TLSLD_ADR_PREL21,
        R_AARCH64_TLSLD_ADR_PAGE21,
        R_AARCH64_TLSLD_ADD_LO12_NC,
        R_AARCH64_TLSLD_MOVW_G1,
        R_AARCH64_TLSLD_MOVW_G0_NC,
        R_AARCH64_TLSLD_MOVW_DTPREL_G2,
        R_AARCH64_TLSLD_MOVW_DTPREL_G1,
        R_AARCH64_TLSLD_MOVW_DTPREL_G1_NC,
        R_AARCH64_TLSLD_MOVW_DTPREL_G0,
        R_AARCH64_TLSLD_MOVW_DTPREL_G0_NC,
        R_AARCH64_TLSLD_ADD_DTPREL_HI12,
        R_AARCH64_TLSLD_ADD_DTPREL_LO12,
        R_AARCH64_TLSLD_ADD_DTPREL_LO12_NC,
        R_AARCH64_TLSLD_LDST8_DTPREL_LO12,
        R_AARCH64_TLSLD_LDST8_DTPREL_LO12_NC,
        R_AARCH64_TLSLD_LDST16_DTPREL_LO12,
        R_AARCH64_TLSLD_LDST16_DTPREL_LO12_NC,
        R_AARCH64_TLSLD_LDST32_DTPREL_LO12,
        R_AARCH64_TLSLD_LDST32_DTPREL_LO12_NC,
        R_AARCH64_TLSLD_LDST64_DTPREL_LO12,
        R_AARCH64_TLSLD_LDST64_DTPREL_LO12_NC,
        R_AARCH64_TLSLD_LDST128_DTPREL_LO12,
        R_AARCH64_TLSLD_LDST128_DTPREL_LO12_NC,
        R_AARCH64_TLSIE_MOVW_GOTTPREL_G1,
        R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC,
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
        R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
        R_AARCH64_TLSIE_LD_GOTTPREL_PREL19,
        R_AARCH64_TLSLE_MOVW_TPREL_G2,
        R_AARCH64_TLSLE_MOVW_TPREL_G1,
        R_AARCH64_TLSLE_MOVW_TPREL_G1_NC,
        R_AARCH64_TLSLE_MOVW_TPREL_G0,
        R_AARCH64_TLSLE_MOVW_TPREL_G0_NC,
        R_AARCH64_TLSLE_ADD_TPREL_HI12,
        R_AARCH64_TLSLE_ADD_TPREL_LO12,
        R_AARCH64_TLSLE_ADD_TPREL_LO12_NC,
        R_AARCH64_TLSLE_LDST8_TPREL_LO12,
        R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC,
        R_AARCH64_TLSLE_LDST16_TPREL_LO12,
        R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC,
        R_AARCH64_TLSLE_LDST32_TPREL_LO12,
        R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC,
        R_AARCH64_TLSLE_LDST64_TPREL_LO12,
        R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC,
        R_AARCH64_TLSLE_LDST128_TPREL_LO12,
        R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC,
        R_AARCH64_TLSDESC_ADR_PAGE21,
        R_AARCH64_TLSDESC_LD64_LO12,
        R_AARCH64_TLSDESC_ADD_LO12,
        R_AARCH64_TLSDESC_CALL,
        R_AARCH64_COPY,
        R_AARCH64_GLOB_DAT,
        R_AARCH64_JUMP_SLOT,
        R_AARCH64_RELATIVE,
        R_AARCH64_TLS_DTPMOD64,
        R_AARCH64_TLS_DTPREL64,
        R_AARCH64_TLS_TPREL64,
        R_AARCH64_TLSDESC,
        R_AARCH64_IRELATIVE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_the_target_table() {
        // Type 1 is R_X86_64_64 but R_386_32 and R_AARCH64_<1> elsewhere.
        assert_eq!(rtype_name(Arch::X86_64, 1), "R_X86_64_64");
        assert_eq!(rtype_name(Arch::X86, 1), "R_386_32");
        assert_eq!(
            rtype_name(Arch::Aarch64, 549),
            "R_AARCH64_TLSLE_ADD_TPREL_HI12"
        );
        assert_eq!(rtype_name(Arch::Aarch64, 1), "R_AARCH64_<1>");
        assert_eq!(rtype_name(Arch::Aarch64, 257), "R_AARCH64_ABS64");
        assert_eq!(rtype_name(Arch::Riscv64, 2), "R_RISCV_64");
        assert_eq!(rtype_name(Arch::LoongArch64, 2), "R_LARCH_64");
        assert_eq!(rtype_name(Arch::LoongArch64, 9999), "R_LARCH_<9999>");
        assert_eq!(rtype_name(Arch::Ppc32, 9999), "R_PPC_<9999>");
    }
}
