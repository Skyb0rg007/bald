//! Relocation kinds that require one canonical IFUNC address.
/// Direct addresses of locally bound IFUNCs use a canonical IPLT in LLD.
pub fn is_direct(machine: u16, kind: u32) -> bool {
    use bald_elf_types::{
        EM_X86_64, R_X86_64_8, R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_GOTOFF64, R_X86_64_PC8,
        R_X86_64_PC16, R_X86_64_PC32, R_X86_64_PC64,
    };
    if machine == bald_elf_types::EM_ARM {
        // Absolute, PC/base-relative, MOVW/MOVT and Thumb immediate addresses.
        // Calls and GOT loads alone retain the resolver's IFUNC identity.
        return matches!(kind, 2..=5 | 8 | 9 | 11 | 24 | 38 | 42..=50 | 53 | 54 | 57..=66 | 84..=89 | 132..=135);
    }
    if machine == bald_elf_types::EM_PPC64 {
        // Absolute and TOC/PC-relative addresses; branch and ordinary GOT
        // relocations alone do not make an ELFv2 IFUNC canonical.
        return matches!(kind, 1..=9 | 26 | 38..=42 | 44 | 47..=50 | 56 | 57 | 63 | 64 | 110 | 111 | 132 | 249..=252);
    }
    if machine == bald_elf_types::EM_386 {
        return matches!(
            kind,
            bald_elf_types::R_386_32
                | bald_elf_types::R_386_PC32
                | bald_elf_types::R_386_GOTOFF
                | bald_elf_types::R_386_PC16
                | bald_elf_types::R_386_PC8
        );
    }
    if machine == bald_elf_types::EM_RISCV {
        const R_RISCV_RVC_LUI: u32 = 46;
        return matches!(
            kind,
            bald_elf_types::R_RISCV_HI20
                | R_RISCV_RVC_LUI
                | bald_elf_types::R_RISCV_LO12_I
                | bald_elf_types::R_RISCV_LO12_S
                | bald_elf_types::R_RISCV_PCREL_HI20
                | bald_elf_types::R_RISCV_32_PCREL
                | bald_elf_types::R_RISCV_32
                | bald_elf_types::R_RISCV_64
        );
    }
    if machine == bald_elf_types::EM_AARCH64 {
        // Direct ABS/PREL, ADR, MOVW and low-address fields; CALL26/JUMP26
        // alone keep the resolver's IFUNC symbol.
        return matches!(kind, 257..=280 | 284..=293 | 299);
    }
    machine == EM_X86_64
        && matches!(
            kind,
            R_X86_64_64
                | R_X86_64_PC32
                | R_X86_64_PC64
                | R_X86_64_GOTOFF64
                | R_X86_64_32
                | R_X86_64_32S
                | R_X86_64_16
                | R_X86_64_8
                | R_X86_64_PC16
                | R_X86_64_PC8
        )
}
