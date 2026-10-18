//! The per-architecture numbers of dynamic linking: dynamic relocation
//! types, PLT sizes and the DTV bias, for every target.
//!
//! These answers need every architecture's constants crate, so they live
//! apart from `bald_elf_types::Arch`: an edit to one architecture's definitions
//! rebuilds the crates that write dynamic sections, not everything that
//! reads ELF.
//!
//! Each target's numbers are one [`Dynamic`] row, and [`dynamic`] is the
//! one place that matches on the architecture; the accessors below read a
//! field of the row.

use bald_elf_loongarch as la;
use bald_elf_m68k as m68k;
use bald_elf_ppc32 as ppc32;
use bald_elf_ppc64 as ppc64;
use bald_elf_sh4 as sh4;
use bald_elf_sparc64 as sparc;
use bald_elf_sparc64_plt as sparc_plt;
use bald_elf_types::{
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

/// Targets whose loaders require IFUNC IRELATIVE records in `.rel[a].dyn`,
/// rather than after the JUMP_SLOTs in JMPREL.
pub fn irelative_in_rela_dyn(arch: Arch) -> bool {
    matches!(arch, Arch::Arm | Arch::ArmBe | Arch::Sparc64 | Arch::Ppc32)
        || arch.is_ppc64()
        || arch.is_loongarch()
}

/// One target's dynamic-linking numbers.
#[derive(Clone, Copy, Debug)]
pub struct Dynamic {
    /// Dynamic relocation types: base-relative, GOT slot, PLT slot,
    /// symbolic word, copy, IFUNC resolver result.
    pub relative: u32,
    pub glob_dat: u32,
    pub jump_slot: u32,
    pub abs64: u32,
    pub copy: u32,
    pub irelative: u32,
    /// A symbol's thread-pointer-relative offset in a GOT slot
    /// (initial-exec against an imported thread-local).
    pub tpoff: u32,
    /// A 16-byte TLS descriptor (the loader installs a resolver returning
    /// the TP-relative offset); 0 or NONE where no scan asks for one.
    pub tlsdesc: u32,
    /// The module id and in-block offset halves of a tls_index.
    pub dtpmod: u32,
    pub dtpoff: u32,
    /// Bias applied to a DTV-relative TLS offset.
    pub dtv_bias: u64,
    /// Size of the PLT header (PLT0, the lazy-binding resolver trampoline)
    /// and of one lazy PLT entry.
    pub plt0_size: u64,
    pub plt_entry_size: u64,
}

/// What most rows share: no DTV bias and 16-byte PLT entries.
const BASE: Dynamic = Dynamic {
    relative: 0,
    glob_dat: 0,
    jump_slot: 0,
    abs64: 0,
    copy: 0,
    irelative: 0,
    tpoff: 0,
    tlsdesc: 0,
    dtpmod: 0,
    dtpoff: 0,
    dtv_bias: 0,
    plt0_size: 0,
    plt_entry_size: 16,
};

const X86_64: Dynamic = Dynamic {
    relative: R_X86_64_RELATIVE,
    glob_dat: R_X86_64_GLOB_DAT,
    jump_slot: R_X86_64_JUMP_SLOT,
    abs64: R_X86_64_64,
    copy: R_X86_64_COPY,
    irelative: R_X86_64_IRELATIVE,
    tpoff: R_X86_64_TPOFF64,
    tlsdesc: R_X86_64_TLSDESC,
    dtpmod: R_X86_64_DTPMOD64,
    dtpoff: R_X86_64_DTPOFF64,
    plt0_size: 16,
    ..BASE
};

const I386: Dynamic = Dynamic {
    relative: R_386_RELATIVE,
    glob_dat: R_386_GLOB_DAT,
    jump_slot: R_386_JMP_SLOT,
    abs64: R_386_32,
    copy: R_386_COPY,
    irelative: R_386_IRELATIVE,
    tpoff: R_386_TLS_TPOFF,
    tlsdesc: R_386_TLS_DESC,
    dtpmod: R_386_TLS_DTPMOD32,
    dtpoff: R_386_TLS_DTPOFF32,
    plt0_size: 16,
    ..BASE
};

const AARCH64: Dynamic = Dynamic {
    relative: R_AARCH64_RELATIVE,
    glob_dat: R_AARCH64_GLOB_DAT,
    jump_slot: R_AARCH64_JUMP_SLOT,
    abs64: R_AARCH64_ABS64,
    copy: R_AARCH64_COPY,
    irelative: R_AARCH64_IRELATIVE,
    tpoff: R_AARCH64_TLS_TPREL64,
    tlsdesc: R_AARCH64_TLSDESC,
    dtpmod: R_AARCH64_TLS_DTPMOD64,
    dtpoff: R_AARCH64_TLS_DTPREL64,
    plt0_size: 32,
    ..BASE
};

/// RISC-V stores in-block offsets biased by 0x800 (the psABI's
/// TLS_DTV_OFFSET), and its `__tls_get_addr` adds the bias back, so an
/// unbiased offset lands 2 KiB past the variable. GNU ld writes -0x800 for
/// the first variable in a block. riscv64 has no GLOB_DAT: a GOT entry for
/// an imported symbol is filled by a symbolic word relocation. Nor has it
/// TLSDESC in the base ABI; that number is unused.
const RISCV64: Dynamic = Dynamic {
    relative: R_RISCV_RELATIVE,
    glob_dat: R_RISCV_64,
    jump_slot: R_RISCV_JUMP_SLOT,
    abs64: R_RISCV_64,
    copy: R_RISCV_COPY,
    irelative: R_RISCV_IRELATIVE,
    tpoff: R_RISCV_TLS_TPREL64,
    tlsdesc: R_RISCV_TLSDESC,
    dtpmod: R_RISCV_TLS_DTPMOD64,
    dtpoff: R_RISCV_TLS_DTPREL64,
    dtv_bias: 0x800,
    plt0_size: 32,
    ..BASE
};

const RISCV32: Dynamic = Dynamic {
    glob_dat: R_RISCV_32,
    abs64: R_RISCV_32,
    tpoff: R_RISCV_TLS_TPREL32,
    dtpmod: R_RISCV_TLS_DTPMOD32,
    dtpoff: R_RISCV_TLS_DTPREL32,
    ..RISCV64
};

/// SH-4's 16-bit instructions cannot hold an address, so its PLT entries
/// carry two literal words after six instructions. It has no IFUNC (the
/// scan refuses one) and no TLS descriptors. PLT0 is the PIC form's; an
/// executable's is [`SH4_ABSOLUTE_PLT0_SIZE`].
const SH4: Dynamic = Dynamic {
    relative: sh4::R_SH_RELATIVE,
    glob_dat: sh4::R_SH_GLOB_DAT,
    jump_slot: sh4::R_SH_JMP_SLOT,
    abs64: sh4::R_SH_DIR32,
    copy: sh4::R_SH_COPY,
    irelative: sh4::R_SH_NONE,
    tpoff: sh4::R_SH_TLS_TPOFF32,
    tlsdesc: sh4::R_SH_NONE,
    dtpmod: sh4::R_SH_TLS_DTPMOD32,
    dtpoff: sh4::R_SH_TLS_DTPOFF32,
    plt0_size: 20,
    plt_entry_size: 20,
    ..BASE
};

/// PLT0's five words, then each entry's 4-byte Thumb stub in front of its
/// ARM code; see `write_plt_arm`.
const ARM: Dynamic = Dynamic {
    relative: R_ARM_RELATIVE,
    glob_dat: R_ARM_GLOB_DAT,
    jump_slot: R_ARM_JUMP_SLOT,
    abs64: R_ARM_ABS32,
    copy: R_ARM_COPY,
    irelative: R_ARM_IRELATIVE,
    tpoff: R_ARM_TLS_TPOFF32,
    tlsdesc: R_ARM_TLS_DESC,
    dtpmod: R_ARM_TLS_DTPMOD32,
    dtpoff: R_ARM_TLS_DTPOFF32,
    plt0_size: 20,
    ..BASE
};

/// mold's s390x PLT0; see `write_plt_s390x`. No TLS descriptors: nothing
/// asks for one.
const S390X: Dynamic = Dynamic {
    relative: R_390_RELATIVE,
    glob_dat: R_390_GLOB_DAT,
    jump_slot: R_390_JMP_SLOT,
    abs64: R_390_64,
    copy: R_390_COPY,
    irelative: R_390_IRELATIVE,
    tpoff: R_390_TLS_TPOFF,
    tlsdesc: 0,
    dtpmod: R_390_TLS_DTPMOD,
    dtpoff: R_390_TLS_DTPOFF,
    plt0_size: 48,
    ..BASE
};

/// LoongArch, like riscv64, fills an imported GOT slot with a symbolic word
/// relocation.
const fn loongarch(elf32: bool) -> Dynamic {
    Dynamic {
        relative: la::R_LARCH_RELATIVE,
        glob_dat: la::r_word(elf32),
        jump_slot: la::R_LARCH_JUMP_SLOT,
        abs64: la::r_word(elf32),
        copy: la::R_LARCH_COPY,
        irelative: la::R_LARCH_IRELATIVE,
        tpoff: la::r_tpoff(elf32),
        tlsdesc: la::r_tlsdesc(elf32),
        dtpmod: la::r_dtpmod(elf32),
        dtpoff: la::r_dtpoff(elf32),
        plt0_size: 32,
        ..BASE
    }
}
const LOONGARCH64: Dynamic = loongarch(false);
const LOONGARCH32: Dynamic = loongarch(true);

/// PowerPC's and m68k's DTV bias is 0x8000, for 16-bit displacements.
/// ppc64's PLT header is its tail and resolver; its lazy-binding stubs grow
/// with the PLT, so the section is sized by `plt_header_size` instead. Its
/// scan never asks for a TLS descriptor.
const PPC64: Dynamic = Dynamic {
    relative: ppc64::R_PPC64_RELATIVE,
    glob_dat: ppc64::R_PPC64_GLOB_DAT,
    jump_slot: ppc64::R_PPC64_JMP_SLOT,
    abs64: bald_elf_ppc64_abi::R_PPC64_ADDR64,
    copy: ppc64::R_PPC64_COPY,
    irelative: ppc64::R_PPC64_IRELATIVE,
    tpoff: ppc64::R_PPC64_TPREL64,
    tlsdesc: ppc64::R_PPC64_NONE,
    dtpmod: ppc64::R_PPC64_DTPMOD64,
    dtpoff: ppc64::R_PPC64_DTPREL64,
    dtv_bias: ppc64::DTP_OFFSET,
    plt0_size: 60,
    ..BASE
};

/// ELFv1's IFUNC slots are function descriptors.
const PPC64_V1: Dynamic = Dynamic {
    irelative: ppc64::R_PPC64_JMP_IREL,
    ..PPC64
};

const SPARC64: Dynamic = Dynamic {
    relative: sparc::R_SPARC_RELATIVE,
    glob_dat: sparc::R_SPARC_GLOB_DAT,
    jump_slot: sparc::R_SPARC_JMP_SLOT,
    abs64: sparc::R_SPARC_64,
    copy: sparc::R_SPARC_COPY,
    irelative: sparc::R_SPARC_IRELATIVE,
    tpoff: sparc::R_SPARC_TLS_TPOFF64,
    tlsdesc: ppc64::R_PPC64_NONE,
    dtpmod: sparc::R_SPARC_TLS_DTPMOD64,
    dtpoff: sparc::R_SPARC_TLS_DTPOFF64,
    plt0_size: sparc_plt::PLT_HEADER_SIZE,
    plt_entry_size: sparc_plt::PLT_ENTRY_SIZE,
    ..BASE
};

/// m68k has no IFUNC (the scan refuses one) and no TLS descriptors.
const M68K: Dynamic = Dynamic {
    relative: m68k::R_68K_RELATIVE,
    glob_dat: m68k::R_68K_GLOB_DAT,
    jump_slot: m68k::R_68K_JMP_SLOT,
    abs64: m68k::R_68K_32,
    copy: m68k::R_68K_COPY,
    irelative: m68k::R_68K_NONE,
    tpoff: m68k::R_68K_TLS_TPREL32,
    tlsdesc: 0,
    dtpmod: m68k::R_68K_TLS_DTPMOD32,
    dtpoff: m68k::R_68K_TLS_DTPREL32,
    dtv_bias: ppc64::DTP_OFFSET,
    plt0_size: 18,
    plt_entry_size: 14,
};

const PPC32: Dynamic = Dynamic {
    relative: ppc32::R_PPC_RELATIVE,
    glob_dat: ppc32::R_PPC_GLOB_DAT,
    jump_slot: ppc32::R_PPC_JMP_SLOT,
    abs64: ppc32::R_PPC_ADDR32,
    copy: ppc32::R_PPC_COPY,
    irelative: ppc32::R_PPC_IRELATIVE,
    tpoff: ppc32::R_PPC_TPREL32,
    tlsdesc: ppc32::R_PPC_NONE,
    dtpmod: ppc32::R_PPC_DTPMOD32,
    dtpoff: ppc32::R_PPC_DTPREL32,
    dtv_bias: ppc64::DTP_OFFSET,
    plt0_size: ppc32::PLT_HEADER_SIZE,
    plt_entry_size: ppc32::PLT_ENTRY_SIZE,
};

/// The target's dynamic-linking numbers.
#[inline]
pub const fn dynamic(arch: Arch) -> &'static Dynamic {
    match arch {
        Arch::X86_64 => &X86_64,
        Arch::X86 => &I386,
        Arch::Aarch64 | Arch::Aarch64Be => &AARCH64,
        Arch::Riscv64 | Arch::Riscv64Be => &RISCV64,
        Arch::Riscv32 | Arch::Riscv32Be => &RISCV32,
        Arch::Sh4 | Arch::Sh4Be => &SH4,
        Arch::Arm | Arch::ArmBe => &ARM,
        Arch::S390x => &S390X,
        Arch::LoongArch64 => &LOONGARCH64,
        Arch::LoongArch32 => &LOONGARCH32,
        Arch::Ppc64 | Arch::Ppc64Be => &PPC64,
        Arch::Ppc64V1 => &PPC64_V1,
        Arch::Sparc64 => &SPARC64,
        Arch::M68k => &M68K,
        Arch::Ppc32 => &PPC32,
    }
}

// The link-time machinery is otherwise arch-neutral; only these values
// differ.
pub fn r_relative(arch: Arch) -> u32 {
    dynamic(arch).relative
}
pub fn r_glob_dat(arch: Arch) -> u32 {
    dynamic(arch).glob_dat
}
pub fn r_jump_slot(arch: Arch) -> u32 {
    dynamic(arch).jump_slot
}
pub fn r_abs64(arch: Arch) -> u32 {
    dynamic(arch).abs64
}
pub fn r_copy(arch: Arch) -> u32 {
    dynamic(arch).copy
}
pub fn r_irelative(arch: Arch) -> u32 {
    dynamic(arch).irelative
}
/// Dynamic relocation writing a symbol's thread-pointer-relative offset
/// into a GOT slot (initial-exec against an imported thread-local).
pub fn r_tpoff64(arch: Arch) -> u32 {
    dynamic(arch).tpoff
}
/// Dynamic relocation that resolves a 16-byte TLS descriptor.
pub fn r_tlsdesc(arch: Arch) -> u32 {
    dynamic(arch).tlsdesc
}
/// Dynamic relocation writing the module id half of a general-dynamic
/// tls_index GOT entry.
pub fn r_dtpmod(arch: Arch) -> u32 {
    dynamic(arch).dtpmod
}
/// Dynamic relocation writing the in-block-offset half of a tls_index.
pub fn r_dtpoff(arch: Arch) -> u32 {
    dynamic(arch).dtpoff
}
/// Bias applied to a DTV-relative TLS offset.
pub fn dtv_bias(arch: Arch) -> u64 {
    dynamic(arch).dtv_bias
}
/// Size of the PLT header: PLT0, the lazy-binding resolver trampoline.
pub fn plt0_size(arch: Arch) -> u64 {
    dynamic(arch).plt0_size
}
/// SH-4's PLT0 in an executable, mold's: its literal is `.got.plt`'s
/// absolute address, so it needs none of the PIC form's address arithmetic.
pub const SH4_ABSOLUTE_PLT0_SIZE: u64 = 16;
/// Size of one lazy PLT entry.
pub const fn plt_entry_size(arch: Arch) -> u64 {
    dynamic(arch).plt_entry_size
}
