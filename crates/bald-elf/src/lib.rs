//! Zero-copy ELF64 little-endian definitions.
//!
//! Input files are mmapped and these `Pod` structs are cast directly onto the
//! mapped bytes — no parsing into intermediate representations, no copies.
//! A big-endian or 32-bit input is transcoded into this form first; see
//! `bald-input-elf32`.

use bald_elf_loongarch as la;
use bald_elf_m68k as m68k;
use bald_elf_ppc32 as ppc32;
use bald_elf_ppc64 as ppc64;
use bald_elf_sh4 as sh4;
use bald_elf_sparc64 as sparc;

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const ELFCLASS32: u8 = 1;
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const ELFDATA2MSB: u8 = 2;
/// Index of EI_DATA (the byte order) in e_ident.
pub const EI_DATA: usize = 5;
pub const EV_CURRENT: u8 = 1;

pub const ET_REL: u16 = 1;
pub const ET_DYN: u16 = 3;
pub const ET_EXEC: u16 = 2;

pub const EM_386: u16 = 3;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;
pub const EM_LOONGARCH: u16 = bald_elf_loongarch::EM_LOONGARCH;
pub const EM_ARM: u16 = 40;
pub const EM_S390: u16 = 22;

/// Target architecture of the link, inferred from the input objects.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86_64,
    Aarch64,
    Riscv64,
    /// 32-bit x86 (EM_386): ELFCLASS32 with REL relocations, which is why so
    /// many of the answers below are asked of the architecture at all.
    X86,
    /// RV32 (EM_RISCV in an ELFCLASS32 file): riscv64's instruction set and
    /// relocations at half the word, and — unlike i386 — RELA.
    Riscv32,
    /// SuperH SH-4, little-endian (EM_SH): ELFCLASS32 and RELA, though its
    /// objects keep addends in the relocated words (`bald_elf_sh4`).
    Sh4,
    /// 32-bit ARM, little-endian EABI5 (ELFCLASS32, REL): ARM and Thumb code.
    Arm,
    /// IBM z/Architecture (EM_S390 in an ELFCLASS64 file): RELA, and the
    /// first big-endian target — everything bald writes is byte-swapped.
    S390x,
    /// LoongArch LA64 (EM_LOONGARCH, ELFCLASS64, LP64D).
    LoongArch64,
    /// LoongArch LA32: the same machine number and relocations in ELFCLASS32.
    LoongArch32,
    /// 64-bit PowerPC, little-endian ELFv2 (EM_PPC64).
    Ppc64,
    /// 64-bit PowerPC, big-endian ELFv1: functions have descriptors (`.opd`).
    Ppc64V1,
    /// SPARC V9 (EM_SPARCV9, ELFCLASS64, big-endian, RELA).
    Sparc64,
    /// Motorola 68000 family (EM_68K): big-endian ELFCLASS32, RELA.
    M68k,
    // The big-endian forms of targets above: their machine numbers, ABIs
    // and relocations, in the other byte order (see `from_ident`).
    /// aarch64_be: data big-endian, instructions little-endian as always.
    Aarch64Be,
    /// armeb: BE32 objects, linked into a BE8 image (code little-endian).
    ArmBe,
    /// RISC-V big-endian: data big-endian, instructions little-endian.
    Riscv64Be,
    Riscv32Be,
    /// SH-4 big-endian: code and data.
    Sh4Be,
    /// 32-bit PowerPC (EM_PPC): big-endian, ELFCLASS32, RELA, secure PLT.
    Ppc32,
}

impl Arch {
    pub fn from_machine(m: u16) -> Option<Arch> {
        match m {
            EM_X86_64 => Some(Arch::X86_64),
            EM_AARCH64 => Some(Arch::Aarch64),
            EM_RISCV => Some(Arch::Riscv64),
            EM_386 => Some(Arch::X86),
            sh4::EM_SH => Some(Arch::Sh4),
            EM_ARM => Some(Arch::Arm),
            EM_S390 => Some(Arch::S390x),
            EM_LOONGARCH => Some(Arch::LoongArch64),
            ppc64::EM_PPC64 => Some(Arch::Ppc64),
            sparc::EM_SPARCV9 => Some(Arch::Sparc64),
            m68k::EM_68K => Some(Arch::M68k),
            ppc32::EM_PPC => Some(Arch::Ppc32),
            _ => None,
        }
    }
    /// The target an input names. RISC-V has one machine number for both
    /// widths, so the ELF class the file arrived in decides between them.
    pub fn from_machine_class(m: u16, elf32: bool) -> Option<Arch> {
        match (m, elf32) {
            (EM_RISCV, true) => Some(Arch::Riscv32),
            (EM_LOONGARCH, true) => Some(Arch::LoongArch32),
            _ => Self::from_machine(m),
        }
    }
    /// The target an input names, byte order included: a machine bald links
    /// in both orders has a variant for each (ppc64's big-endian one is
    /// ELFv1).
    pub fn from_ident(m: u16, elf32: bool, big_endian: bool) -> Option<Arch> {
        let arch = Self::from_machine_class(m, elf32)?;
        let twin = match arch {
            Arch::Aarch64 => Arch::Aarch64Be,
            Arch::Arm => Arch::ArmBe,
            Arch::Riscv64 => Arch::Riscv64Be,
            Arch::Riscv32 => Arch::Riscv32Be,
            Arch::Sh4 => Arch::Sh4Be,
            Arch::Ppc64 => Arch::Ppc64V1,
            other => other,
        };
        [arch, twin]
            .into_iter()
            .find(|arch| arch.big_endian() == big_endian)
    }
    /// Whether the target is big-endian: inputs arrive transcoded into
    /// little-endian tables, and writers byte-swap what they synthesize.
    pub const fn big_endian(self) -> bool {
        matches!(
            self,
            Arch::S390x | Arch::Sparc64 | Arch::M68k | Arch::Ppc64V1 | Arch::Ppc32
        ) || matches!(self, Arch::Aarch64Be | Arch::ArmBe | Arch::Sh4Be)
            || matches!(self, Arch::Riscv64Be | Arch::Riscv32Be)
    }
    /// Either 64-bit PowerPC ABI, which share the TOC, relocations and stubs.
    pub const fn is_ppc64(self) -> bool {
        matches!(self, Arch::Ppc64 | Arch::Ppc64V1)
    }
    pub fn e_machine(self) -> u16 {
        match self {
            Arch::X86_64 => EM_X86_64,
            Arch::Aarch64 | Arch::Aarch64Be => EM_AARCH64,
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => EM_RISCV,
            Arch::X86 => EM_386,
            Arch::Sh4 | Arch::Sh4Be => sh4::EM_SH,
            Arch::Arm | Arch::ArmBe => EM_ARM,
            Arch::S390x => EM_S390,
            Arch::LoongArch64 | Arch::LoongArch32 => EM_LOONGARCH,
            Arch::Ppc64 | Arch::Ppc64V1 => ppc64::EM_PPC64,
            Arch::Sparc64 => sparc::EM_SPARCV9,
            Arch::M68k => m68k::EM_68K,
            Arch::Ppc32 => ppc32::EM_PPC,
        }
    }
    /// Either LoongArch width.
    pub const fn is_loongarch(self) -> bool {
        matches!(self, Arch::LoongArch64 | Arch::LoongArch32)
    }
    /// Either RISC-V width: the relocations, relaxation and PLT shape the two
    /// share.
    pub const fn is_riscv(self) -> bool {
        matches!(
            self,
            Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be
        )
    }
    /// aarch64 in either byte order.
    pub const fn is_aarch64(self) -> bool {
        matches!(self, Arch::Aarch64 | Arch::Aarch64Be)
    }
    /// 32-bit ARM in either byte order.
    pub const fn is_arm(self) -> bool {
        matches!(self, Arch::Arm | Arch::ArmBe)
    }
    /// SH-4 in either byte order.
    pub const fn is_sh4(self) -> bool {
        matches!(self, Arch::Sh4 | Arch::Sh4Be)
    }
    /// Whether the target's ELF is ELFCLASS32: half-width addresses, and a
    /// different size for every structure the linker writes.
    pub const fn is_32bit(self) -> bool {
        matches!(
            self,
            Arch::X86 | Arch::Riscv32 | Arch::Arm | Arch::Sh4 | Arch::LoongArch32 | Arch::M68k
        ) || matches!(
            self,
            Arch::Riscv32Be | Arch::ArmBe | Arch::Sh4Be | Arch::Ppc32
        )
    }
    /// Whether relocation records carry their addend (RELA). i386 and ARM
    /// keep it in the bytes being relocated (REL); a 32-bit class says nothing.
    pub const fn uses_rela(self) -> bool {
        !matches!(self, Arch::X86 | Arch::Arm | Arch::ArmBe)
    }
    /// Bytes in one relocation record the linker writes: Elf32_Rel,
    /// Elf32_Rela or Elf64_Rela.
    pub const fn reloc_entry_size(self) -> u64 {
        match self {
            Arch::Riscv32 | Arch::Riscv32Be | Arch::Sh4 | Arch::Sh4Be | Arch::M68k => 12,
            Arch::X86 | Arch::Arm | Arch::ArmBe => 8,
            Arch::LoongArch32 | Arch::Ppc32 => 12,
            _ => 24,
        }
    }
    /// The width of a machine word in the output: what a GOT slot holds, and
    /// what an absolute relocation writes.
    pub const fn word_size(self) -> u64 {
        if self.is_32bit() { 4 } else { 8 }
    }
    /// Where a non-PIE executable is loaded when nothing says otherwise.
    /// i386 has its own historical base, and ld still uses it.
    pub fn default_image_base(self) -> u64 {
        match self {
            Arch::X86 => 0x0804_8000,
            Arch::Arm | Arch::ArmBe => 0x1_0000,
            // GNU ld's s390x text-segment start.
            Arch::S390x => 0x100_0000,
            // GNU ld's elf64loongarch and elf32loongarch text-segment starts.
            Arch::LoongArch64 => 0x1_2000_0000,
            Arch::LoongArch32 => 0x1_0000,
            Arch::Ppc64 | Arch::Ppc64V1 | Arch::Ppc32 => 0x1000_0000,
            Arch::Sparc64 => 0x10_0000,
            Arch::M68k => 0x8000_0000,
            _ => 0x40_0000,
        }
    }
    /// Default maximum page size (segment alignment). aarch64 images use
    /// 64 KiB so they load on kernels with any of the 4/16/64 KiB page sizes;
    /// riscv64 uses 4 KiB like x86-64. LoongArch kernels run 4, 16 or 64 KiB
    /// pages, so mold aligns its segments for the largest; SPARC's are 8 KiB.
    pub fn default_max_page_size(self) -> u64 {
        match self {
            Arch::X86_64 | Arch::X86 | Arch::S390x => 0x1000,
            _ if self.is_riscv() => 0x1000,
            Arch::Sparc64 | Arch::M68k => 0x2000,
            // aarch64, ARM, SH-4 (GNU ld's shlelf_linux too), LoongArch and
            // PowerPC.
            _ => 0x1_0000,
        }
    }

    // Dynamic relocation type numbers, per architecture. The link-time
    // machinery is otherwise arch-neutral; only these values differ.
    pub fn r_relative(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_RELATIVE,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_RELATIVE,
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_RELATIVE,
            Arch::X86 => R_386_RELATIVE,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_RELATIVE,
            Arch::Arm | Arch::ArmBe => R_ARM_RELATIVE,
            Arch::S390x => R_390_RELATIVE,
            Arch::LoongArch64 | Arch::LoongArch32 => bald_elf_loongarch::R_LARCH_RELATIVE,
            Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_RELATIVE,
            Arch::Sparc64 => sparc::R_SPARC_RELATIVE,
            Arch::M68k => m68k::R_68K_RELATIVE,
            Arch::Ppc32 => ppc32::R_PPC_RELATIVE,
        }
    }
    pub fn r_glob_dat(self) -> u32 {
        match self {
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
            Arch::LoongArch64 | Arch::LoongArch32 => la::r_word(self.is_32bit()),
            Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_GLOB_DAT,
            Arch::Sparc64 => sparc::R_SPARC_GLOB_DAT,
            Arch::M68k => m68k::R_68K_GLOB_DAT,
            Arch::Ppc32 => ppc32::R_PPC_GLOB_DAT,
        }
    }
    pub fn r_jump_slot(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_JUMP_SLOT,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_JUMP_SLOT,
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_JUMP_SLOT,
            Arch::X86 => R_386_JMP_SLOT,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_JMP_SLOT,
            Arch::Arm | Arch::ArmBe => R_ARM_JUMP_SLOT,
            Arch::S390x => R_390_JMP_SLOT,
            Arch::LoongArch64 | Arch::LoongArch32 => bald_elf_loongarch::R_LARCH_JUMP_SLOT,
            Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_JMP_SLOT,
            Arch::Sparc64 => sparc::R_SPARC_JMP_SLOT,
            Arch::M68k => m68k::R_68K_JMP_SLOT,
            Arch::Ppc32 => ppc32::R_PPC_JMP_SLOT,
        }
    }
    pub fn r_abs64(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_64,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_ABS64,
            Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_64,
            Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_32,
            Arch::X86 => R_386_32,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_DIR32,
            Arch::Arm | Arch::ArmBe => R_ARM_ABS32,
            Arch::S390x => R_390_64,
            Arch::LoongArch64 | Arch::LoongArch32 => la::r_word(self.is_32bit()),
            Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_ADDR64,
            Arch::Sparc64 => sparc::R_SPARC_64,
            Arch::M68k => m68k::R_68K_32,
            Arch::Ppc32 => ppc32::R_PPC_ADDR32,
        }
    }
    pub fn r_copy(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_COPY,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_COPY,
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_COPY,
            Arch::X86 => R_386_COPY,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_COPY,
            Arch::Arm | Arch::ArmBe => R_ARM_COPY,
            Arch::S390x => R_390_COPY,
            Arch::LoongArch64 | Arch::LoongArch32 => bald_elf_loongarch::R_LARCH_COPY,
            Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_COPY,
            Arch::Sparc64 => sparc::R_SPARC_COPY,
            Arch::M68k => m68k::R_68K_COPY,
            Arch::Ppc32 => ppc32::R_PPC_COPY,
        }
    }
    pub fn r_irelative(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_IRELATIVE,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_IRELATIVE,
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_IRELATIVE,
            Arch::X86 => R_386_IRELATIVE,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_NONE, // no IFUNC: the scan refuses it
            Arch::Arm | Arch::ArmBe => R_ARM_IRELATIVE,
            Arch::S390x => R_390_IRELATIVE,
            Arch::LoongArch64 | Arch::LoongArch32 => bald_elf_loongarch::R_LARCH_IRELATIVE,
            Arch::Ppc64 => ppc64::R_PPC64_IRELATIVE,
            Arch::Ppc64V1 => ppc64::R_PPC64_JMP_IREL, // descriptor slots
            Arch::Sparc64 => sparc::R_SPARC_IRELATIVE,
            Arch::M68k => m68k::R_68K_NONE, // no IFUNC: the scan refuses it
            Arch::Ppc32 => ppc32::R_PPC_IRELATIVE,
        }
    }
    /// Dynamic relocation writing a symbol's thread-pointer-relative offset
    /// into a GOT slot (initial-exec against an imported thread-local).
    pub fn r_tpoff64(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_TPOFF64,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLS_TPREL64,
            Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_TLS_TPREL64,
            Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLS_TPREL32,
            Arch::X86 => R_386_TLS_TPOFF,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_TLS_TPOFF32,
            Arch::Arm | Arch::ArmBe => R_ARM_TLS_TPOFF32,
            Arch::S390x => R_390_TLS_TPOFF,
            Arch::LoongArch64 | Arch::LoongArch32 => la::r_tpoff(self.is_32bit()),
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
    pub fn r_tlsdesc(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_TLSDESC,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLSDESC,
            Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLSDESC,
            Arch::X86 => R_386_TLS_DESC,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_NONE, // no TLS descriptors
            Arch::Arm | Arch::ArmBe => R_ARM_TLS_DESC,
            // s390x and m68k have no TLS descriptors; nothing asks for one.
            Arch::S390x | Arch::M68k => 0,
            Arch::LoongArch64 | Arch::LoongArch32 => la::r_tlsdesc(self.is_32bit()),
            Arch::Ppc64 | Arch::Ppc64V1 | Arch::Sparc64 => ppc64::R_PPC64_NONE,
            Arch::Ppc32 => ppc32::R_PPC_NONE,
        }
    }
    /// Dynamic relocation writing the module id half of a general-dynamic
    /// tls_index GOT entry.
    pub fn r_dtpmod(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_DTPMOD64,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLS_DTPMOD64,
            Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_TLS_DTPMOD64,
            Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLS_DTPMOD32,
            Arch::X86 => R_386_TLS_DTPMOD32,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_TLS_DTPMOD32,
            Arch::Arm | Arch::ArmBe => R_ARM_TLS_DTPMOD32,
            Arch::S390x => R_390_TLS_DTPMOD,
            Arch::LoongArch64 | Arch::LoongArch32 => la::r_dtpmod(self.is_32bit()),
            Arch::Ppc64 | Arch::Ppc64V1 => ppc64::R_PPC64_DTPMOD64,
            Arch::Sparc64 => sparc::R_SPARC_TLS_DTPMOD64,
            Arch::M68k => m68k::R_68K_TLS_DTPMOD32,
            Arch::Ppc32 => ppc32::R_PPC_DTPMOD32,
        }
    }
    /// Dynamic relocation writing the in-block-offset half of a tls_index.
    pub fn r_dtpoff(self) -> u32 {
        match self {
            Arch::X86_64 => R_X86_64_DTPOFF64,
            Arch::Aarch64 | Arch::Aarch64Be => R_AARCH64_TLS_DTPREL64,
            Arch::Riscv64 | Arch::Riscv64Be => R_RISCV_TLS_DTPREL64,
            Arch::Riscv32 | Arch::Riscv32Be => R_RISCV_TLS_DTPREL32,
            Arch::X86 => R_386_TLS_DTPOFF32,
            Arch::Sh4 | Arch::Sh4Be => sh4::R_SH_TLS_DTPOFF32,
            Arch::Arm | Arch::ArmBe => R_ARM_TLS_DTPOFF32,
            Arch::S390x => R_390_TLS_DTPOFF,
            Arch::LoongArch64 | Arch::LoongArch32 => la::r_dtpoff(self.is_32bit()),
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
    pub fn dtv_bias(self) -> u64 {
        match self {
            _ if self.is_riscv() => 0x800,
            // PowerPC's and m68k's bias is 0x8000, for 16-bit displacements.
            Arch::Ppc64 | Arch::Ppc64V1 | Arch::Ppc32 | Arch::M68k => ppc64::DTP_OFFSET,
            _ => 0,
        }
    }
    /// Size of the PLT header: PLT0, the lazy-binding resolver trampoline.
    pub fn plt0_size(self) -> u64 {
        match self {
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
            Arch::Sparc64 => sparc::PLT_HEADER_SIZE,
            Arch::M68k => 18,
            Arch::Ppc32 => ppc32::PLT_HEADER_SIZE,
        }
    }
    /// Size of one lazy PLT entry: SH-4's 16-bit instructions cannot hold an
    /// address, so its entries carry two literal words after six insns.
    pub const fn plt_entry_size(self) -> u64 {
        match self {
            Arch::Sh4 | Arch::Sh4Be => 20,
            Arch::Sparc64 => sparc::PLT_ENTRY_SIZE,
            Arch::M68k => 14,
            Arch::Ppc32 => ppc32::PLT_ENTRY_SIZE,
            _ => 16,
        }
    }
    /// Words reserved at the head of `.got`: ppc64's TOC pointer, SPARC's
    /// and ppc32's `_DYNAMIC` (glibc's static-PIE start-up reads it), and the
    /// three the s390x psABI keeps (`_DYNAMIC` first).
    pub const fn got_reserved(self) -> u64 {
        match self {
            Arch::Ppc64 | Arch::Ppc64V1 | Arch::Ppc32 | Arch::Sparc64 => 1,
            Arch::S390x => 3,
            _ => 0,
        }
    }
    /// Bytes in a SysV `.hash` word: eight on s390x, as glibc reads it there.
    pub const fn sysv_hash_word(self) -> u64 {
        if matches!(self, Arch::S390x) { 8 } else { 4 }
    }
    /// Number of reserved leading .got.plt entries. x86-64/aarch64/ppc32 reserve 3
    /// (&_DYNAMIC, link_map, resolver); riscv64 reserves 2 (resolver,
    /// link_map — both loader-filled, so its .got.plt[0] is not &_DYNAMIC).
    pub fn got_plt_reserved(self) -> u64 {
        match self {
            Arch::Sparc64 => 0,
            // ppc64 (ELFv2) reserves 2 as well: resolver and link_map.
            _ if self.is_riscv() || self.is_loongarch() || self == Arch::Ppc64 => 2,
            _ => 3,
        }
    }
}

// Section types
pub const SHT_NULL: u32 = 0;
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_SYMTAB: u32 = 2;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
/// LLVM compact relocation tables (experimental ELF section type).
pub const SHT_CREL: u32 = 0x4000_0014;
/// Relocations without addends. None of bald's architectures use these for
/// code, but LLVM's call-graph profile section names its symbols with one.
pub const SHT_REL: u32 = 9;
pub const SHT_NOBITS: u32 = 8;
pub const SHT_NOTE: u32 = 7;
pub const SHT_GROUP: u32 = 17;
/// Tables of function pointers the runtime walks before and after main.
pub const SHT_INIT_ARRAY: u32 = 14;
pub const SHT_FINI_ARRAY: u32 = 15;
pub const SHT_PREINIT_ARRAY: u32 = 16;
/// Extended section indices: a u32 per symtab entry, consulted when a
/// symbol's st_shndx is SHN_XINDEX (objects with more than ~65k sections).
pub const SHT_SYMTAB_SHNDX: u32 = 18;
pub const SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;
/// A list of libraries the object asks the link to include, from
/// `#pragma comment(lib, ...)`. bald resolves against the link line, so it
/// reports these rather than obeying them.
pub const SHT_LLVM_DEPENDENT_LIBRARIES: u32 = 0x6fff_4c04;
/// RISC-V psABI object attributes (`.riscv.attributes`).
pub const SHT_RISCV_ATTRIBUTES: u32 = 0x7000_0003;

// Section flags
pub const SHF_WRITE: u64 = 1 << 0;
pub const SHF_ALLOC: u64 = 1 << 1;
pub const SHF_EXECINSTR: u64 = 1 << 2;
pub const SHF_MERGE: u64 = 1 << 4;
pub const SHF_STRINGS: u64 = 1 << 5;
pub const SHF_INFO_LINK: u64 = 1 << 6;
pub const SHF_GROUP: u64 = 1 << 9;
pub const SHF_TLS: u64 = 1 << 10;
/// The section's output order must follow the order of the sections its
/// `sh_link` points at — how `-fpatchable-function-entry` keeps its table
/// parallel to the functions it describes.
pub const SHF_LINK_ORDER: u64 = 1 << 7;
/// Excluded from a final link — the section exists for a tool that reads
/// the object, not for the image.
pub const SHF_EXCLUDE: u64 = 0x8000_0000;
pub const SHF_COMPRESSED: u64 = 1 << 11;

// Compression header (Elf64_Chdr) ch_type values.
pub const ELFCOMPRESS_ZLIB: u32 = 1;
pub const ELFCOMPRESS_ZSTD: u32 = 2;

// Section group flags
pub const GRP_COMDAT: u32 = 1;

// Special section indexes
pub const SHN_UNDEF: u16 = 0;
pub const SHN_LORESERVE: u16 = 0xff00;
pub const SHN_ABS: u16 = 0xfff1;
pub const SHN_COMMON: u16 = 0xfff2;
pub const SHN_XINDEX: u16 = 0xffff;

// Symbol binding
pub const STB_LOCAL: u8 = 0;
pub const STB_GLOBAL: u8 = 1;
pub const STB_WEAK: u8 = 2;

// Symbol types
pub const STT_NOTYPE: u8 = 0;
pub const STT_OBJECT: u8 = 1;
pub const STT_FUNC: u8 = 2;
pub const STT_SECTION: u8 = 3;
pub const STT_TLS: u8 = 6;
pub const STT_GNU_IFUNC: u8 = 10;
/// Index of EI_OSABI in e_ident, and the value GNU's tools stamp on any
/// object that uses a GNU extension (STT_GNU_IFUNC, STB_GNU_UNIQUE). Readers
/// decode those OS-specific values only when the object claims this ABI.
pub const EI_OSABI: usize = 7;
/// An e_ident padding byte, set to ELFCLASS32 in the ELFCLASS64 image bald
/// widens a 32-bit input into: RISC-V's machine number alone does not say
/// which width the file was.
pub const EI_WIDENED_ELF32: usize = 15;
/// Another padding byte, set to ELFDATA2MSB in the little-endian image a
/// big-endian input is transcoded into: its section contents keep the
/// target's byte order, and the machine number alone may not say which.
pub const EI_TRANSCODED_MSB: usize = 14;
pub const ELFOSABI_GNU: u8 = 3;

// Dynamic section types
pub const SHT_HASH: u32 = 5;
pub const SHT_DYNAMIC: u32 = 6;
pub const SHT_DYNSYM: u32 = 11;
pub const SHT_GNU_HASH: u32 = 0x6fff_fff6;
pub const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
pub const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
pub const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

// Version index sentinels for .gnu.version entries.
pub const VER_NDX_LOCAL: u16 = 0;
pub const VER_NDX_GLOBAL: u16 = 1;
pub const VERSYM_HIDDEN: u16 = 0x8000;
pub const VER_FLG_BASE: u16 = 1;
pub const DT_VERDEF: i64 = 0x6fff_fffc;
pub const DT_VERDEFNUM: i64 = 0x6fff_fffd;

// Dynamic tags
pub const DT_NULL: i64 = 0;
pub const DT_NEEDED: i64 = 1;
pub const DT_PLTRELSZ: i64 = 2;
pub const DT_PLTGOT: i64 = 3;
pub const DT_HASH: i64 = 4;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
// RELR compact relative relocations (DT_RELR / .relr.dyn).
/// The REL family, which is what a 32-bit image's dynamic relocations are.
pub const DT_REL: i64 = 17;
pub const DT_RELSZ: i64 = 18;
pub const DT_RELENT: i64 = 19;
pub const DT_RELCOUNT: i64 = 0x6fff_fffa;

pub const DT_RELR: i64 = 0x24;
pub const DT_RELRSZ: i64 = 0x23;
pub const DT_RELRENT: i64 = 0x25;
pub const SHT_RELR: u32 = 19;
/// Android's spellings of the same thing, from before the generic ABI
/// adopted RELR. `--use-android-relr-tags` asks for these instead.
pub const SHT_ANDROID_RELR: u32 = 0x6fff_ff00;
pub const DT_ANDROID_RELR: i64 = 0x6fff_e000;
pub const DT_ANDROID_RELRSZ: i64 = 0x6fff_e001;
pub const DT_ANDROID_RELRENT: i64 = 0x6fff_e003;
/// The note Android's loader reads to decide whether to run a program with
/// memory tagging, and how.
pub const NT_ANDROID_TYPE_MEMTAG: u32 = 4;

/// STB_GNU_UNIQUE: a definition the loader must keep unique across every
/// object in the process, however many times it is defined.
pub const STB_GNU_UNIQUE: u8 = 10;

/// `--no-gnu-unique`: write such a symbol as an ordinary global. The
/// once-only rule is what keeps a `dlclose`d library's static data alive, so
/// dropping it is a request, never a default.
#[inline]
pub fn plain_binding(st_info: u8, gnu_unique: bool) -> u8 {
    if !gnu_unique && (st_info >> 4) == STB_GNU_UNIQUE {
        (STB_GLOBAL << 4) | (st_info & 0xf)
    } else {
        st_info
    }
}
/// LLVM's call-graph profile: 8-byte call counts whose caller and callee are
/// named by a pair of relocations against the section.
pub const SHT_LLVM_CALL_GRAPH_PROFILE: u32 = 0x6fff_4c09;
pub const DT_RELASZ: i64 = 8;
pub const DT_RELAENT: i64 = 9;
pub const DT_STRSZ: i64 = 10;
pub const DT_SYMENT: i64 = 11;
pub const DT_INIT: i64 = 12;
pub const DT_FINI: i64 = 13;
pub const DT_SONAME: i64 = 14;
pub const DT_RUNPATH: i64 = 29;
/// Filtee/auxiliary-filtee libraries (`--filter`, `--auxiliary`): the loader
/// looks in the named object for a symbol before (auxiliary) or instead of
/// (filter) this one's own definition.
pub const DT_FILTER: i64 = 0x7fff_ffff;
pub const DT_AUXILIARY: i64 = 0x7fff_fffd;
/// Audit libraries the loader must load for this object (`--audit`) and for
/// its dependencies (`--depaudit`).
pub const DT_AUDIT: i64 = 0x6fff_fefc;
pub const DT_DEPAUDIT: i64 = 0x6fff_fefb;
pub const DT_RPATH: i64 = 15;
pub const DT_INIT_ARRAY: i64 = 25;
pub const DT_FINI_ARRAY: i64 = 26;
pub const DT_INIT_ARRAYSZ: i64 = 27;
pub const DT_FINI_ARRAYSZ: i64 = 28;
pub const DT_PLTREL: i64 = 20;
pub const DT_DEBUG: i64 = 21;
/// Relocations write to a non-writable segment; the loader must make it
/// writable while it relocates.
pub const DT_TEXTREL: i64 = 22;
pub const DT_JMPREL: i64 = 23;
pub const DT_FLAGS: i64 = 30;
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
pub const DT_VERSYM: i64 = 0x6fff_fff0;
pub const DT_VERNEED: i64 = 0x6fff_fffe;
pub const DT_VERNEEDNUM: i64 = 0x6fff_ffff;
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;
pub const DF_SYMBOLIC: u64 = 0x2;
pub const DT_RELACOUNT: i64 = 0x6fff_fff9;
pub const DF_BIND_NOW: u64 = 0x8;
pub const DF_STATIC_TLS: u64 = 0x10;
/// DF_1_NOW duplicates DF_BIND_NOW in the DT_FLAGS_1 word. glibc honours
/// either, but hardening scanners read this one, so a binary that resolves
/// eagerly and says so only in DT_FLAGS reads as lazy-binding to them.
pub const DF_1_NOW: u64 = 0x0000_0001;
pub const DF_1_PIE: u64 = 0x0800_0000;
/// The DT_FLAGS_1 bits a link line can ask for by name (`-z nodelete` and
/// friends). Each is a promise to the loader about this object's lifetime or
/// binding, so the linker's only job is to carry the request through.
pub const DF_1_GLOBAL: u64 = 0x0000_0002;
pub const DF_1_GROUP: u64 = 0x0000_0004;
pub const DF_1_NODELETE: u64 = 0x0000_0008;
pub const DF_1_LOADFLTR: u64 = 0x0000_0010;
pub const DF_1_INITFIRST: u64 = 0x0000_0020;
pub const DF_1_NOOPEN: u64 = 0x0000_0040;
pub const DF_1_ORIGIN: u64 = 0x0000_0080;
pub const DF_1_INTERPOSE: u64 = 0x0000_0400;
pub const DF_1_NODEFLIB: u64 = 0x0000_0800;
pub const DF_1_NODUMP: u64 = 0x0000_1000;
/// DT_FLAGS: `$ORIGIN` processing is required for this object.
pub const DF_ORIGIN: u64 = 0x0000_0001;
/// DT_FLAGS twin of DT_TEXTREL.
pub const DF_TEXTREL: u64 = 0x0000_0004;

// Program header types
pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_NOTE: u32 = 4;
pub const NT_GNU_BUILD_ID: u32 = 3;
/// `.note.package`, the freedesktop.org packaging-metadata note: owner
/// "FDO", descriptor the distribution's JSON.
pub const NT_FDO_PACKAGING_METADATA: u32 = 0xcafe_1a7e;
pub const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub const PT_GNU_STACK: u32 = 0x6474_e551;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const PT_GNU_PROPERTY: u32 = 0x6474_e553;

// .note.gnu.property program properties.
pub const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
pub const GNU_PROPERTY_UINT32_AND_LO: u32 = 0xb000_0000;
pub const GNU_PROPERTY_UINT32_AND_HI: u32 = 0xb000_7fff;
pub const GNU_PROPERTY_UINT32_OR_LO: u32 = 0xb000_8000;
pub const GNU_PROPERTY_UINT32_OR_HI: u32 = 0xb000_ffff;
/// x86 processor-specific AND properties (GNU_PROPERTY_X86_FEATURE_1_AND =
/// 0xc0000002 carries the CET bits: IBT, SHSTK).
pub const GNU_PROPERTY_X86_AND_LO: u32 = 0xc000_0000;
pub const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
pub const GNU_PROPERTY_X86_FEATURE_1_IBT: u32 = 1;
pub const GNU_PROPERTY_X86_FEATURE_1_SHSTK: u32 = 2;
pub const GNU_PROPERTY_X86_ISA_1_NEEDED: u32 = 0xc000_8002;
pub const GNU_PROPERTY_X86_ISA_1_BASELINE: u32 = 1;
pub const GNU_PROPERTY_X86_ISA_1_V2: u32 = 2;
pub const GNU_PROPERTY_X86_ISA_1_V3: u32 = 4;
pub const GNU_PROPERTY_X86_ISA_1_V4: u32 = 8;
pub const GNU_PROPERTY_X86_AND_HI: u32 = 0xc000_7fff;
/// x86 NEEDED (0xc0008000..) and USED (0xc0010000..) properties both merge
/// with OR.
pub const GNU_PROPERTY_X86_OR_LO: u32 = 0xc000_8000;
pub const GNU_PROPERTY_X86_OR_HI: u32 = 0xc001_ffff;

// Program header flags
pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
pub const PF_R: u32 = 1 << 2;

// x86-64 relocation types
pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_PC32: u32 = 2;
pub const R_X86_64_GOT32: u32 = 3;
pub const R_X86_64_PLT32: u32 = 4;
pub const R_X86_64_COPY: u32 = 5;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_GOTPCREL: u32 = 9;
pub const R_X86_64_DTPMOD64: u32 = 16;
pub const R_X86_64_DTPOFF64: u32 = 17;
pub const R_X86_64_TPOFF64: u32 = 18;
pub const R_X86_64_TLSGD: u32 = 19;
pub const R_X86_64_TLSLD: u32 = 20;
pub const R_X86_64_DTPOFF32: u32 = 21;
pub const R_X86_64_GOTTPOFF: u32 = 22;
pub const R_X86_64_TPOFF32: u32 = 23;
pub const R_X86_64_GOTPC32_TLSDESC: u32 = 34;
pub const R_X86_64_TLSDESC_CALL: u32 = 35;
pub const R_X86_64_TLSDESC: u32 = 36;
pub const R_X86_64_32: u32 = 10;
pub const R_X86_64_32S: u32 = 11;
pub const R_X86_64_16: u32 = 12;
pub const R_X86_64_PC16: u32 = 13;
pub const R_X86_64_8: u32 = 14;
pub const R_X86_64_PC8: u32 = 15;
pub const R_X86_64_PC64: u32 = 24;
// i386 relocations (the psABI's numbering). The 32-bit target uses REL —
// relocations with the addend in the section content — so every one of these
// reads its addend from the bytes it is about to overwrite.
pub const R_386_NONE: u32 = 0;
pub const R_386_32: u32 = 1;
pub const R_386_PC32: u32 = 2;
pub const R_386_GOT32: u32 = 3;
pub const R_386_PLT32: u32 = 4;
pub const R_386_COPY: u32 = 5;
pub const R_386_GLOB_DAT: u32 = 6;
pub const R_386_JMP_SLOT: u32 = 7;
pub const R_386_RELATIVE: u32 = 8;
pub const R_386_GOTOFF: u32 = 9;
pub const R_386_GOTPC: u32 = 10;
pub const R_386_32PLT: u32 = 11;
pub const R_386_TLS_TPOFF: u32 = 14;
pub const R_386_TLS_IE: u32 = 15;
pub const R_386_TLS_GOTIE: u32 = 16;
pub const R_386_TLS_LE: u32 = 17;
pub const R_386_TLS_GD: u32 = 18;
pub const R_386_TLS_LDM: u32 = 19;
pub const R_386_16: u32 = 20;
pub const R_386_PC16: u32 = 21;
pub const R_386_8: u32 = 22;
pub const R_386_PC8: u32 = 23;
pub const R_386_TLS_GD_32: u32 = 24;
pub const R_386_TLS_GD_PUSH: u32 = 25;
pub const R_386_TLS_GD_CALL: u32 = 26;
pub const R_386_TLS_GD_POP: u32 = 27;
pub const R_386_TLS_LDM_32: u32 = 28;
pub const R_386_TLS_LDM_PUSH: u32 = 29;
pub const R_386_TLS_LDM_CALL: u32 = 30;
pub const R_386_TLS_LDM_POP: u32 = 31;
pub const R_386_TLS_LDO_32: u32 = 32;
pub const R_386_TLS_IE_32: u32 = 33;
pub const R_386_TLS_LE_32: u32 = 34;
pub const R_386_TLS_DTPMOD32: u32 = 35;
pub const R_386_TLS_DTPOFF32: u32 = 36;
pub const R_386_TLS_TPOFF32: u32 = 37;
pub const R_386_SIZE32: u32 = 38;
pub const R_386_TLS_GOTDESC: u32 = 39;
pub const R_386_TLS_DESC_CALL: u32 = 40;
pub const R_386_TLS_DESC: u32 = 41;
pub const R_386_IRELATIVE: u32 = 42;
pub const R_386_GOT32X: u32 = 43;
// The 32-bit ARM relocations the target-neutral dynamic machinery names;
// the rest live in `bald-elf-arm`.
pub const R_ARM_ABS32: u32 = 2;
pub const R_ARM_TLS_DESC: u32 = 13;
pub const R_ARM_TLS_DTPMOD32: u32 = 17;
pub const R_ARM_TLS_DTPOFF32: u32 = 18;
pub const R_ARM_TLS_TPOFF32: u32 = 19;
pub const R_ARM_COPY: u32 = 20;
pub const R_ARM_GLOB_DAT: u32 = 21;
pub const R_ARM_JUMP_SLOT: u32 = 22;
pub const R_ARM_RELATIVE: u32 = 23;
pub const R_ARM_IRELATIVE: u32 = 160;
// The s390x dynamic relocations; the rest live in `bald-elf-s390x`.
pub const R_390_COPY: u32 = 9;
pub const R_390_GLOB_DAT: u32 = 10;
pub const R_390_JMP_SLOT: u32 = 11;
pub const R_390_RELATIVE: u32 = 12;
pub const R_390_64: u32 = 22;
pub const R_390_TLS_DTPMOD: u32 = 54;
pub const R_390_TLS_DTPOFF: u32 = 55;
pub const R_390_TLS_TPOFF: u32 = 56;
pub const R_390_IRELATIVE: u32 = 61;

pub const R_X86_64_RELATIVE: u32 = 8;
pub const R_X86_64_IRELATIVE: u32 = 37;
pub const R_X86_64_GOTPC32: u32 = 26;
// Large code model (-mcmodel=large): 64-bit GOT-relative forms.
pub const R_X86_64_GOTOFF64: u32 = 25; // S + A - GOT
pub const R_X86_64_GOT64: u32 = 27; // G + A (64-bit GOT slot offset)
pub const R_X86_64_GOTPC64: u32 = 29; // GOT + A - P
pub const R_X86_64_PLTOFF64: u32 = 31; // L + A - GOT
pub const R_X86_64_GOTPCRELX: u32 = 41;
pub const R_X86_64_REX_GOTPCRELX: u32 = 42;
// APX: the same GOT and TLS references behind a 4-byte REX2 (CODE_4) or a
// 5/6-byte EVEX (CODE_5/CODE_6) prefix-opcode-modrm run.
pub const R_X86_64_CODE_4_GOTPCRELX: u32 = 43;
pub const R_X86_64_CODE_4_GOTTPOFF: u32 = 44;
pub const R_X86_64_CODE_4_GOTPC32_TLSDESC: u32 = 45;
pub const R_X86_64_CODE_5_GOTPCRELX: u32 = 46;
pub const R_X86_64_CODE_5_GOTTPOFF: u32 = 47;
pub const R_X86_64_CODE_5_GOTPC32_TLSDESC: u32 = 48;
pub const R_X86_64_CODE_6_GOTPCRELX: u32 = 49;
pub const R_X86_64_CODE_6_GOTTPOFF: u32 = 50;
pub const R_X86_64_CODE_6_GOTPC32_TLSDESC: u32 = 51;

// aarch64 relocation types (static subset — dynamic/GOT/TLS arrive later).
pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ABS32: u32 = 258;
pub const R_AARCH64_ABS16: u32 = 259;
pub const R_AARCH64_PREL64: u32 = 260;
pub const R_AARCH64_PREL32: u32 = 261;
pub const R_AARCH64_PREL16: u32 = 262;
pub const R_AARCH64_MOVW_UABS_G0: u32 = 263;
pub const R_AARCH64_MOVW_UABS_G0_NC: u32 = 264;
pub const R_AARCH64_MOVW_UABS_G1: u32 = 265;
pub const R_AARCH64_MOVW_UABS_G1_NC: u32 = 266;
pub const R_AARCH64_MOVW_UABS_G2: u32 = 267;
pub const R_AARCH64_MOVW_UABS_G2_NC: u32 = 268;
pub const R_AARCH64_MOVW_UABS_G3: u32 = 269;
pub const R_AARCH64_ADR_PREL_LO21: u32 = 274;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADR_PREL_PG_HI21_NC: u32 = 276;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
pub const R_AARCH64_TSTBR14: u32 = 279;
pub const R_AARCH64_CONDBR19: u32 = 280;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_CALL26: u32 = 283;
pub const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
pub const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
pub const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
pub const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;
// GOT-relative (position-independent code loads addresses from the GOT).
pub const R_AARCH64_ADR_GOT_PAGE: u32 = 311;
pub const R_AARCH64_LD64_GOT_LO12_NC: u32 = 312;
/// GOT slot offset from the GOT's *page*, 15 bits, scaled by 8: the second
/// half of an `adrp`/`ldr` pair that addresses the GOT itself rather than the
/// symbol. GCC emits it for ordinary GOT access, so refusing it rejects
/// perfectly normal aarch64 objects.
pub const R_AARCH64_LD64_GOTPAGE_LO15: u32 = 313;
// TLS initial-exec: load the symbol's TP-relative offset from a GOT slot.
pub const R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21: u32 = 541;
pub const R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC: u32 = 542;
// TLS local-exec: the TP-relative offset is a link-time constant patched
// directly into ADD immediates (hi/lo 12-bit halves).
pub const R_AARCH64_TLSLE_ADD_TPREL_HI12: u32 = 549;
pub const R_AARCH64_TLSLE_ADD_TPREL_LO12: u32 = 550;
pub const R_AARCH64_TLSLE_ADD_TPREL_LO12_NC: u32 = 551;
// TLS general-dynamic via TLSDESC: an adrp/ldr/add/blr sequence that loads
// a 16-byte descriptor's address, kept in shared objects and relaxed to
// initial- or local-exec in executables.
pub const R_AARCH64_TLSDESC_ADR_PAGE21: u32 = 562;
pub const R_AARCH64_TLSDESC_LD64_LO12: u32 = 563;
pub const R_AARCH64_TLSDESC_ADD_LO12: u32 = 564;
pub const R_AARCH64_TLSDESC_CALL: u32 = 569;
// Dynamic relocation types (loader-applied).
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_TLS_DTPMOD64: u32 = 1028;
pub const R_AARCH64_TLS_DTPREL64: u32 = 1029;
pub const R_AARCH64_TLS_TPREL64: u32 = 1030;
pub const R_AARCH64_TLSDESC: u32 = 1031;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// riscv64 relocations (github.com/riscv-non-isa/riscv-elf-psabi-doc).
pub const R_RISCV_NONE: u32 = 0;
pub const R_RISCV_32: u32 = 1;
pub const R_RISCV_64: u32 = 2;
pub const R_RISCV_RELATIVE: u32 = 3;
pub const R_RISCV_COPY: u32 = 4;
pub const R_RISCV_JUMP_SLOT: u32 = 5;
pub const R_RISCV_TLS_DTPMOD32: u32 = 6;
pub const R_RISCV_TLS_DTPMOD64: u32 = 7;
pub const R_RISCV_TLS_DTPREL32: u32 = 8;
pub const R_RISCV_TLS_DTPREL64: u32 = 9;
pub const R_RISCV_TLS_TPREL32: u32 = 10;
pub const R_RISCV_TLS_TPREL64: u32 = 11;
pub const R_RISCV_TLSDESC: u32 = 12;
pub const R_RISCV_BRANCH: u32 = 16;
pub const R_RISCV_JAL: u32 = 17;
pub const R_RISCV_CALL: u32 = 18;
pub const R_RISCV_CALL_PLT: u32 = 19;
pub const R_RISCV_GOT_HI20: u32 = 20;
pub const R_RISCV_TLS_GOT_HI20: u32 = 21;
pub const R_RISCV_TLS_GD_HI20: u32 = 22;
pub const R_RISCV_PCREL_HI20: u32 = 23;
pub const R_RISCV_PCREL_LO12_I: u32 = 24;
pub const R_RISCV_PCREL_LO12_S: u32 = 25;
pub const R_RISCV_HI20: u32 = 26;
pub const R_RISCV_LO12_I: u32 = 27;
pub const R_RISCV_LO12_S: u32 = 28;
pub const R_RISCV_TPREL_HI20: u32 = 29;
pub const R_RISCV_TPREL_LO12_I: u32 = 30;
pub const R_RISCV_TPREL_LO12_S: u32 = 31;
pub const R_RISCV_TPREL_ADD: u32 = 32;
pub const R_RISCV_ADD8: u32 = 33;
pub const R_RISCV_ADD16: u32 = 34;
pub const R_RISCV_ADD32: u32 = 35;
pub const R_RISCV_ADD64: u32 = 36;
pub const R_RISCV_SUB8: u32 = 37;
pub const R_RISCV_SUB16: u32 = 38;
pub const R_RISCV_SUB32: u32 = 39;
pub const R_RISCV_SUB64: u32 = 40;
pub const R_RISCV_ALIGN: u32 = 43;
pub const R_RISCV_RVC_BRANCH: u32 = 44;
pub const R_RISCV_RVC_JUMP: u32 = 45;
pub const R_RISCV_RELAX: u32 = 51;
pub const R_RISCV_SUB6: u32 = 52;
pub const R_RISCV_SET6: u32 = 53;
// TLS descriptors (`-mtls-dialect=desc`): auipc/load/addi/jalr against a
// 16-byte GOT descriptor; the three low parts name the auipc's label.
pub const R_RISCV_TLSDESC_HI20: u32 = 62;
pub const R_RISCV_TLSDESC_LOAD_LO12: u32 = 63;
pub const R_RISCV_TLSDESC_ADD_LO12: u32 = 64;
pub const R_RISCV_TLSDESC_CALL: u32 = 65;
pub const R_RISCV_SET8: u32 = 54;
pub const R_RISCV_SET16: u32 = 55;
pub const R_RISCV_SET32: u32 = 56;
pub const R_RISCV_32_PCREL: u32 = 57;
pub const R_RISCV_IRELATIVE: u32 = 58;
pub const R_RISCV_SET_ULEB128: u32 = 60;
pub const R_RISCV_SUB_ULEB128: u32 = 61;
