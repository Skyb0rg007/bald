//! The per-architecture numbers of dynamic linking: dynamic relocation
//! types, PLT sizes and the DTV bias, for every target.
//!
//! These answers need every architecture's constants crate, so they live
//! apart from `bald_elf::Arch`: an edit to one architecture's definitions
//! rebuilds the crates that write dynamic sections, not everything that
//! reads ELF.

use bald_elf::{
    Arch, R_386_32, R_386_COPY, R_386_GLOB_DAT, R_386_IRELATIVE, R_386_JMP_SLOT, R_386_RELATIVE,
    R_386_TLS_DESC, R_386_TLS_DTPMOD32, R_386_TLS_DTPOFF32, R_386_TLS_TPOFF, R_390_64, R_390_COPY,
    R_390_GLOB_DAT, R_390_IRELATIVE, R_390_JMP_SLOT, R_390_RELATIVE, R_390_TLS_DTPMOD,
    R_390_TLS_DTPOFF, R_390_TLS_TPOFF, R_AARCH64_ABS64, R_AARCH64_COPY, R_AARCH64_GLOB_DAT,
    R_AARCH64_IRELATIVE, R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE, R_AARCH64_TLS_DTPMOD64,
    R_AARCH64_TLS_DTPREL64, R_AARCH64_TLS_TPREL64, R_AARCH64_TLSDESC, R_ARM_ABS32, R_ARM_COPY,
    R_ARM_GLOB_DAT, R_ARM_IRELATIVE, R_ARM_JUMP_SLOT, R_ARM_RELATIVE, R_ARM_TLS_DESC,
    R_ARM_TLS_DTPMOD32, R_ARM_TLS_DTPOFF32, R_ARM_TLS_TPOFF32, R_RISCV_32, R_RISCV_64,
    R_RISCV_COPY, R_RISCV_IRELATIVE, R_RISCV_JUMP_SLOT, R_RISCV_RELATIVE, R_RISCV_TLS_DTPMOD32,
    R_RISCV_TLS_DTPMOD64, R_RISCV_TLS_DTPREL32, R_RISCV_TLS_DTPREL64, R_RISCV_TLS_TPREL32,
    R_RISCV_TLS_TPREL64, R_RISCV_TLSDESC, R_X86_64_64, R_X86_64_COPY, R_X86_64_DTPMOD64,
    R_X86_64_DTPOFF64, R_X86_64_GLOB_DAT, R_X86_64_IRELATIVE, R_X86_64_JUMP_SLOT,
    R_X86_64_RELATIVE, R_X86_64_TLSDESC, R_X86_64_TPOFF64,
};
use bald_elf_loongarch as la;
use bald_elf_m68k as m68k;
use bald_elf_ppc32 as ppc32;
use bald_elf_ppc64 as ppc64;
use bald_elf_sh4 as sh4;
use bald_elf_sparc64 as sparc;
use bald_elf_sparc64_plt as sparc_plt;

// Dynamic relocation type numbers, per architecture. The link-time
// machinery is otherwise arch-neutral; only these values differ.
pub fn r_relative(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_RELATIVE,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_RELATIVE,
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_RELATIVE,
        Arch::X86 => R_386_RELATIVE,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_RELATIVE,
        Arch::Arm | Arch::ArmBe => R_ARM_RELATIVE,
        Arch::S390x => R_390_RELATIVE,
        Arch::LoongArch64 | Arch::LoongArch32 => la::R_LARCH_RELATIVE,
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_RELATIVE,
        Arch::Sparc64 => sparc::R_SPARC_RELATIVE,
        Arch::M68k => m68k::R_68K_RELATIVE,
        Arch::Ppc32 => ppc32::R_PPC_RELATIVE,
    }
}
pub fn r_glob_dat(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_GLOB_DAT,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_GLOB_DAT,
        // riscv64 has no GLOB_DAT: a GOT entry for an imported symbol is
        // filled by a symbolic R_RISCV_64 dynamic relocation.
        Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_64,
        Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_32,
        Arch::X86 => R_386_GLOB_DAT,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_GLOB_DAT,
        Arch::Arm | Arch::ArmBe => R_ARM_GLOB_DAT,
        Arch::S390x => R_390_GLOB_DAT,
        // LoongArch, like riscv64, fills an imported GOT slot with a
        // symbolic word relocation.
        Arch::LoongArch64 | Arch::LoongArch32 => la::r_word(arch.is_32bit()),
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_GLOB_DAT,
        Arch::Sparc64 => sparc::R_SPARC_GLOB_DAT,
        Arch::M68k => m68k::R_68K_GLOB_DAT,
        Arch::Ppc32 => ppc32::R_PPC_GLOB_DAT,
    }
}
pub fn r_jump_slot(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_JUMP_SLOT,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_JUMP_SLOT,
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_JUMP_SLOT,
        Arch::X86 => R_386_JMP_SLOT,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_JMP_SLOT,
        Arch::Arm | Arch::ArmBe => R_ARM_JUMP_SLOT,
        Arch::S390x => R_390_JMP_SLOT,
        Arch::LoongArch64 | Arch::LoongArch32 => la::R_LARCH_JUMP_SLOT,
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_JMP_SLOT,
        Arch::Sparc64 => sparc::R_SPARC_JMP_SLOT,
        Arch::M68k => m68k::R_68K_JMP_SLOT,
        Arch::Ppc32 => ppc32::R_PPC_JMP_SLOT,
    }
}
pub fn r_abs64(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_64,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_ABS64,
        Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_64,
        Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_32,
        Arch::X86 => R_386_32,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_DIR32,
        Arch::Arm | Arch::ArmBe => R_ARM_ABS32,
        Arch::S390x => R_390_64,
        Arch::LoongArch64 | Arch::LoongArch32 => la::r_word(arch.is_32bit()),
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_ADDR64,
        Arch::Sparc64 => sparc::R_SPARC_64,
        Arch::M68k => m68k::R_68K_32,
        Arch::Ppc32 => ppc32::R_PPC_ADDR32,
    }
}
pub fn r_copy(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_COPY,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_COPY,
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_COPY,
        Arch::X86 => R_386_COPY,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_COPY,
        Arch::Arm | Arch::ArmBe => R_ARM_COPY,
        Arch::S390x => R_390_COPY,
        Arch::LoongArch64 | Arch::LoongArch32 => la::R_LARCH_COPY,
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_COPY,
        Arch::Sparc64 => sparc::R_SPARC_COPY,
        Arch::M68k => m68k::R_68K_COPY,
        Arch::Ppc32 => ppc32::R_PPC_COPY,
    }
}
pub fn r_irelative(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_IRELATIVE,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_IRELATIVE,
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_IRELATIVE,
        Arch::X86 => R_386_IRELATIVE,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_NONE, // no IFUNC: the scan refuses it
        Arch::Arm | Arch::ArmBe => R_ARM_IRELATIVE,
        Arch::S390x => R_390_IRELATIVE,
        Arch::LoongArch64 | Arch::LoongArch32 => la::R_LARCH_IRELATIVE,
        Arch::Ppc64 => ppc64::R_PPC64_IRELATIVE,
        Arch::Ppc64V1 => ppc64::R_PPC64_JMP_IREL, // descriptor slots
        Arch::Sparc64 => sparc::R_SPARC_IRELATIVE,
        Arch::M68k => m68k::R_68K_NONE, // no IFUNC: the scan refuses it
        Arch::Ppc32 => ppc32::R_PPC_IRELATIVE,
    }
}
/// Dynamic relocation writing a symbol's thread-pointer-relative offset
/// into a GOT slot (initial-exec against an imported thread-local).
pub fn r_tpoff64(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_TPOFF64,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLS_TPREL64,
        Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_TLS_TPREL64,
        Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLS_TPREL32,
        Arch::X86 => R_386_TLS_TPOFF,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_TLS_TPOFF32,
        Arch::Arm | Arch::ArmBe => R_ARM_TLS_TPOFF32,
        Arch::S390x => R_390_TLS_TPOFF,
        Arch::LoongArch64 | Arch::LoongArch32 => la::r_tpoff(arch.is_32bit()),
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_TPREL64,
        Arch::Sparc64 => sparc::R_SPARC_TLS_TPOFF64,
        Arch::M68k => m68k::R_68K_TLS_TPREL32,
        Arch::Ppc32 => ppc32::R_PPC_TPREL32,
    }
}
/// Dynamic relocation that resolves a 16-byte TLS descriptor (the loader
/// installs a resolver returning the TP-relative offset). riscv64 has no
/// TLSDESC in the base ABI; this is unused there. Nor has ppc64, whose
/// scan never asks for a descriptor.
pub fn r_tlsdesc(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_TLSDESC,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLSDESC,
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLSDESC,
        Arch::X86 => R_386_TLS_DESC,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_NONE, // no TLS descriptors
        Arch::Arm | Arch::ArmBe => R_ARM_TLS_DESC,
        // s390x and m68k have no TLS descriptors; nothing asks for one.
        Arch::S390x | Arch::M68k => 0,
        Arch::LoongArch64 | Arch::LoongArch32 => la::r_tlsdesc(arch.is_32bit()),
        Arch::Ppc64 | Arch::Ppc64V1 | Arch::Sparc64 => ppc64::R_PPC64_NONE,
        Arch::Ppc32 => ppc32::R_PPC_NONE,
    }
}
/// Dynamic relocation writing the module id half of a general-dynamic
/// tls_index GOT entry.
pub fn r_dtpmod(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_DTPMOD64,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLS_DTPMOD64,
        Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_TLS_DTPMOD64,
        Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLS_DTPMOD32,
        Arch::X86 => R_386_TLS_DTPMOD32,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_TLS_DTPMOD32,
        Arch::Arm | Arch::ArmBe => R_ARM_TLS_DTPMOD32,
        Arch::S390x => R_390_TLS_DTPMOD,
        Arch::LoongArch64 | Arch::LoongArch32 => la::r_dtpmod(arch.is_32bit()),
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_DTPMOD64,
        Arch::Sparc64 => sparc::R_SPARC_TLS_DTPMOD64,
        Arch::M68k => m68k::R_68K_TLS_DTPMOD32,
        Arch::Ppc32 => ppc32::R_PPC_DTPMOD32,
    }
}
/// Dynamic relocation writing the in-block-offset half of a tls_index.
pub fn r_dtpoff(arch: Arch) -> u32 {
    match arch {
        Arch::X86_64 => R_X86_64_DTPOFF64,
        Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLS_DTPREL64,
        Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_TLS_DTPREL64,
        Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLS_DTPREL32,
        Arch::X86 => R_386_TLS_DTPOFF32,
        Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_TLS_DTPOFF32,
        Arch::Arm | Arch::ArmBe => R_ARM_TLS_DTPOFF32,
        Arch::S390x => R_390_TLS_DTPOFF,
        Arch::LoongArch64 | Arch::LoongArch32 => la::r_dtpoff(arch.is_32bit()),
        Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_DTPREL64,
        Arch::Sparc64 => sparc::R_SPARC_TLS_DTPOFF64,
        Arch::M68k => m68k::R_68K_TLS_DTPREL32,
        Arch::Ppc32 => ppc32::R_PPC_DTPREL32,
    }
}
/// Bias applied to a DTV-relative TLS offset.
///
/// RISC-V stores in-block offsets biased by 0x800 (the psABI's
/// TLS_DTV_OFFSET), and its `__tls_get_addr` adds the bias back, so an
/// unbiased offset lands 2 KiB past the variable. GNU ld writes -0x800
/// for the first variable in a block; x86-64 and aarch64 have no bias.
pub fn dtv_bias(arch: Arch) -> u64 {
    match arch {
        _ if arch.is_riscv() => 0x800,
        // PowerPC's and m68k's bias is 0x8000, for 16-bit displacements.
        Arch::Ppc64 | Arch::Ppc64V1 | Arch::Ppc32 | Arch::M68k => ppc64::DTP_OFFSET,
        _ => 0,
    }
}
/// Size of the PLT header: PLT0, the lazy-binding resolver trampoline.
pub fn plt0_size(arch: Arch) -> u64 {
    match arch {
        Arch::X86_64 | Arch::X86 | Arch::Sh4 | Arch::Sh4Be => 16,
        Arch::Aarch64
        | Arch::Aarch64Be
        | Arch::Riscv64
        | Arch::Riscv64Be
        | Arch::Riscv32
        | Arch::Riscv32Be => 32,
        // PLT0's five words, then each entry's 4-byte Thumb stub in
        // front of its ARM code; see `write_plt_arm`.
        Arch::Arm | Arch::ArmBe => 20,
        // mold's s390x PLT0; see `write_plt_s390x`.
        Arch::S390x => 48,
        Arch::LoongArch64 | Arch::LoongArch32 => 32,
        // ppc64's tail and resolver; its lazy-binding stubs grow with the
        // PLT, so the section is sized by `plt_header_size` instead.
        Arch::Ppc64 | Arch::Ppc64V1 => 60,
        Arch::Sparc64 => sparc_plt::PLT_HEADER_SIZE,
        Arch::M68k => 18,
        Arch::Ppc32 => ppc32::PLT_HEADER_SIZE,
    }
}
/// Size of one lazy PLT entry: SH-4's 16-bit instructions cannot hold an
/// address, so its entries carry two literal words after six insns.
pub const fn plt_entry_size(arch: Arch) -> u64 {
    match arch {
        Arch::Sh4 | Arch::Sh4Be => 20,
        Arch::Sparc64 => sparc_plt::PLT_ENTRY_SIZE,
        Arch::M68k => 14,
        Arch::Ppc32 => ppc32::PLT_ENTRY_SIZE,
        _ => 16,
    }
}
