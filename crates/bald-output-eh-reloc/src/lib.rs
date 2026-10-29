//! Relocation effects supported by the ELF unwind-section writer.
use bald_elf_types::{
    Arch, R_386_32, R_386_PC32, R_386_PLT32, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_PREL32,
    R_AARCH64_PREL64, R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16,
    R_RISCV_ADD32, R_RISCV_ADD64, R_RISCV_SET6, R_RISCV_SET8, R_RISCV_SET16, R_RISCV_SET32,
    R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32, R_RISCV_SUB64, R_X86_64_16,
    R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_GOTPCREL, R_X86_64_PC16, R_X86_64_PC32,
    R_X86_64_PC64, R_X86_64_PLT32,
};

/// riscv in-place label-difference arithmetic used in `.eh_frame` CFI.
#[derive(Clone, Copy)]
pub enum RvKind {
    Add,
    Sub,
    Set,
    Set6,
    Sub6,
    /// LoongArch's low-6-bit add (DW_CFA_advance_loc deltas).
    Add6,
}

/// The relocations that appear in `.eh_frame`, classified by effect so the
/// per-arch type numbers collapse to one apply path.
#[derive(Clone, Copy)]
pub enum EhReloc {
    Abs64,
    Pc64,
    Pc32,
    Unsigned32,
    Abs32S,
    /// An absolute 32-bit field read either way, signed or unsigned.
    Abs32,
    Wrap32,
    /// x86-64's `R_X86_64_16`: a udata2/sdata2 pointer, checked as either.
    Abs16,
    /// A 32-bit PC-relative field taken modulo 2^32, on the 32-bit targets
    /// whose GNU ld and lld relocation checks no range.
    PcWrap32,
    /// riscv read-modify-write of `w` bytes (Set6/Sub6 use the low 6 bits of 1).
    Rv(RvKind, usize),
    /// x86-64 PC-relative two-byte field.
    Pc16,
    /// GNU x86-64 PC-relative address of a plain GOT slot.
    GotPc32,
}

impl EhReloc {
    /// An absolute address, which a PIC image would have to relocate.
    #[inline]
    pub fn absolute(self) -> bool {
        matches!(
            self,
            EhReloc::Abs64
                | EhReloc::Unsigned32
                | EhReloc::Abs32S
                | EhReloc::Abs32
                | EhReloc::Wrap32
                | EhReloc::Abs16
        )
    }

    #[inline]
    pub fn width(self) -> usize {
        match self {
            EhReloc::Abs64 | EhReloc::Pc64 => 8,
            EhReloc::Pc32
            | EhReloc::GotPc32
            | EhReloc::PcWrap32
            | EhReloc::Unsigned32
            | EhReloc::Abs32S
            | EhReloc::Abs32
            | EhReloc::Wrap32 => 4,
            EhReloc::Abs16 | EhReloc::Pc16 => 2,
            EhReloc::Rv(_, w) => w,
        }
    }
}

/// Map a target's `.eh_frame` relocation type to its effect. Returns `None` for
/// anything that should not appear there.
#[inline]
pub fn kind<const EXTENDED: bool>(arch: Arch, rt: u32, lld: bool) -> Option<EhReloc> {
    Some(match arch {
        Arch::X86_64 => match rt {
            R_X86_64_64 => EhReloc::Abs64,
            R_X86_64_GOTPCREL if EXTENDED && !lld => EhReloc::GotPc32,
            R_X86_64_PC16 if EXTENDED => EhReloc::Pc16,
            R_X86_64_PC64 => EhReloc::Pc64,
            R_X86_64_PC32 | R_X86_64_PLT32 => EhReloc::Pc32,
            R_X86_64_32 => EhReloc::Unsigned32,
            R_X86_64_32S => EhReloc::Abs32S,
            R_X86_64_16 => EhReloc::Abs16,
            _ => return None,
        },
        // i386's .eh_frame is PC-relative 32-bit throughout, and an absolute
        // pointer where the CIE says so.
        Arch::X86 => match rt {
            R_386_32 => EhReloc::Wrap32,
            R_386_PC32 | R_386_PLT32 => EhReloc::PcWrap32,
            _ => return None,
        },
        // SH-4, as mold: DIR32 and REL32 (addends were read out of place).
        Arch::Sh4 | Arch::Sh4Be => match rt {
            bald_elf_sh4::R_SH_DIR32 => EhReloc::Wrap32,
            bald_elf_sh4::R_SH_REL32 => EhReloc::PcWrap32,
            _ => return None,
        },
        // m68k, as mold: PC32 throughout, R_68K_32 for an absolute pointer.
        Arch::M68k => match rt {
            bald_elf_m68k::R_68K_32 => EhReloc::Wrap32,
            bald_elf_m68k::R_68K_PC32 => EhReloc::PcWrap32,
            _ => return None,
        },
        Arch::Arm | Arch::ArmBe => match rt {
            bald_elf_types::R_ARM_ABS32 => EhReloc::Wrap32,
            bald_elf_arm::R_ARM_REL32 => EhReloc::PcWrap32,
            _ => return None,
        },
        Arch::Aarch64 | Arch::Aarch64Be => match rt {
            R_AARCH64_ABS64 => EhReloc::Abs64,
            R_AARCH64_PREL64 => EhReloc::Pc64,
            R_AARCH64_PREL32 => EhReloc::Pc32,
            // [-2^31, 2^32), as the section writer and lld check it.
            R_AARCH64_ABS32 => EhReloc::Abs32,
            _ => return None,
        },
        Arch::S390x => match rt {
            bald_elf_types::R_390_64 => EhReloc::Abs64,
            bald_elf_s390x::R_390_PC64 => EhReloc::Pc64,
            bald_elf_s390x::R_390_PC32 => EhReloc::Pc32,
            bald_elf_s390x::R_390_32 => EhReloc::Unsigned32,
            _ => return None,
        },
        // GCC's SPARC CFI is PC-relative 32-bit; the word forms come
        // aligned or not.
        Arch::Sparc64 => match bald_elf_sparc64::r_type(rt) {
            bald_elf_sparc64::R_SPARC_64 | bald_elf_sparc64::R_SPARC_UA64 => EhReloc::Abs64,
            bald_elf_sparc64::R_SPARC_DISP64 => EhReloc::Pc64,
            bald_elf_sparc64::R_SPARC_DISP32 => EhReloc::Pc32,
            bald_elf_sparc64::R_SPARC_32 | bald_elf_sparc64::R_SPARC_UA32 => EhReloc::Unsigned32,
            _ => return None,
        },
        Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => match rt {
            R_RISCV_64 if !arch.is_32bit() => EhReloc::Abs64,
            R_RISCV_32 => EhReloc::Wrap32,
            R_RISCV_32_PCREL => EhReloc::Pc32,
            R_RISCV_ADD8 => EhReloc::Rv(RvKind::Add, 1),
            R_RISCV_SUB8 => EhReloc::Rv(RvKind::Sub, 1),
            R_RISCV_SET8 => EhReloc::Rv(RvKind::Set, 1),
            R_RISCV_SET6 => EhReloc::Rv(RvKind::Set6, 1),
            R_RISCV_SUB6 => EhReloc::Rv(RvKind::Sub6, 1),
            R_RISCV_ADD16 => EhReloc::Rv(RvKind::Add, 2),
            R_RISCV_SUB16 => EhReloc::Rv(RvKind::Sub, 2),
            R_RISCV_SET16 => EhReloc::Rv(RvKind::Set, 2),
            R_RISCV_ADD32 => EhReloc::Rv(RvKind::Add, 4),
            R_RISCV_SUB32 => EhReloc::Rv(RvKind::Sub, 4),
            R_RISCV_SET32 => EhReloc::Rv(RvKind::Set, 4),
            R_RISCV_ADD64 => EhReloc::Rv(RvKind::Add, 8),
            R_RISCV_SUB64 => EhReloc::Rv(RvKind::Sub, 8),
            _ => return None,
        },
        // LoongArch's CFI label differences are ADD/SUB pairs like riscv's,
        // which relaxation keeps honest by moving the labels.
        Arch::LoongArch64 | Arch::LoongArch32 => {
            use bald_elf_loongarch::{
                R_LARCH_32, R_LARCH_32_PCREL, R_LARCH_64, R_LARCH_64_PCREL, R_LARCH_ADD6,
                R_LARCH_ADD8, R_LARCH_ADD16, R_LARCH_ADD32, R_LARCH_ADD64, R_LARCH_SUB6,
                R_LARCH_SUB8, R_LARCH_SUB16, R_LARCH_SUB32, R_LARCH_SUB64,
            };
            match rt {
                R_LARCH_64 => EhReloc::Abs64,
                R_LARCH_32 => EhReloc::Wrap32,
                R_LARCH_32_PCREL => EhReloc::Pc32,
                R_LARCH_64_PCREL => EhReloc::Pc64,
                R_LARCH_ADD6 => EhReloc::Rv(RvKind::Add6, 1),
                R_LARCH_SUB6 => EhReloc::Rv(RvKind::Sub6, 1),
                R_LARCH_ADD8 => EhReloc::Rv(RvKind::Add, 1),
                R_LARCH_SUB8 => EhReloc::Rv(RvKind::Sub, 1),
                R_LARCH_ADD16 => EhReloc::Rv(RvKind::Add, 2),
                R_LARCH_SUB16 => EhReloc::Rv(RvKind::Sub, 2),
                R_LARCH_ADD32 => EhReloc::Rv(RvKind::Add, 4),
                R_LARCH_SUB32 => EhReloc::Rv(RvKind::Sub, 4),
                R_LARCH_ADD64 => EhReloc::Rv(RvKind::Add, 8),
                R_LARCH_SUB64 => EhReloc::Rv(RvKind::Sub, 8),
                _ => return None,
            }
        }
        Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 => match rt {
            bald_elf_ppc64_abi::R_PPC64_ADDR64 => EhReloc::Abs64,
            bald_elf_ppc64::R_PPC64_REL64 => EhReloc::Pc64,
            bald_elf_ppc64::R_PPC64_REL32 => EhReloc::Pc32,
            bald_elf_ppc64::R_PPC64_ADDR32 => EhReloc::Unsigned32,
            _ => return None,
        },
        Arch::Ppc32 => match rt {
            bald_elf_ppc32::R_PPC_ADDR32 => EhReloc::Wrap32,
            bald_elf_ppc32::R_PPC_REL32 => EhReloc::PcWrap32,
            _ => return None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_modulo_width_architectures_use_wrapping_abs32() {
        assert!(matches!(
            kind::<false>(Arch::X86, R_386_32, false),
            Some(EhReloc::Wrap32)
        ));
        assert!(matches!(
            kind::<false>(Arch::Riscv64, R_RISCV_32, false),
            Some(EhReloc::Wrap32)
        ));
        assert!(matches!(
            kind::<false>(Arch::X86_64, R_X86_64_32, false),
            Some(EhReloc::Unsigned32)
        ));
        // AAELF64 checks ABS32 as -2^31 <= X < 2^32.
        assert!(matches!(
            kind::<false>(Arch::Aarch64, R_AARCH64_ABS32, false),
            Some(EhReloc::Abs32)
        ));
    }
}
