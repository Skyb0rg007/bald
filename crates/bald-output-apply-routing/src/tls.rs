//! Thread-local values that GNU ld and lld write differently from an
//! ordinary S + A: tombstoned DTP-relative fields, and lld's TLS-segment
//! offsets for absolute references.
use bald_elf_types::{
    Arch, R_386_32, R_386_TLS_LDO_32, R_390_64, R_AARCH64_ABS32, R_AARCH64_ABS64, R_ARM_ABS32,
    R_RISCV_TLS_DTPREL32, R_RISCV_TLS_DTPREL64, R_X86_64_32, R_X86_64_32S, R_X86_64_64,
    R_X86_64_DTPOFF32, R_X86_64_DTPOFF64,
};
use bald_input_types::symbol_flags::{DISCARDED, TLS};
use bald_output_apply_types::RelocationLayout;
/// No module contributes storage for an unresolved weak TLS symbol. Its
/// DTP-relative value is zero even when another symbol creates a TLS segment.
#[inline]
pub fn weak_dtp_base(
    obj: &bald_input_types::ObjectFile<'_>,
    resolution: &bald_resolve_types::Resolution<'_>,
    file: bald_input_types::FileId,
    sym: usize,
    base: i64,
) -> i64 {
    if sym >= obj.first_global {
        let global = resolution.file_globals[file.index()][sym - obj.first_global];
        let definition = resolution.globals[global.index()].def;
        if matches!(definition, bald_resolve_types::Definition::WeakUndef)
            || matches!(definition, bald_resolve_types::Definition::Dynamic { source, weak: true, .. }
                if source.dso().is_none())
        {
            return 0;
        }
    }
    base
}
/// Word/dword DTP-relative relocation types for a module's TLS offsets.
#[inline]
fn dtp_types(arch: Arch) -> Option<(u32, u32)> {
    Some(match arch {
        Arch::X86_64 => (R_X86_64_DTPOFF32, R_X86_64_DTPOFF64),
        Arch::X86 => (R_386_TLS_LDO_32, u32::MAX),
        Arch::Arm | Arch::ArmBe => (bald_elf_arm::R_ARM_TLS_LDO32, u32::MAX),
        Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be => {
            (R_RISCV_TLS_DTPREL32, R_RISCV_TLS_DTPREL64)
        }
        Arch::LoongArch64 | Arch::LoongArch32 => (
            bald_elf_loongarch::R_LARCH_TLS_DTPREL32,
            bald_elf_loongarch::R_LARCH_TLS_DTPREL64,
        ),
        Arch::S390x => (
            bald_elf_s390x::R_390_TLS_LDO32,
            bald_elf_s390x::R_390_TLS_LDO64,
        ),
        Arch::Ppc32 => (bald_elf_ppc32::R_PPC_DTPREL32, u32::MAX),
        Arch::Ppc64 | Arch::Ppc64V1 | Arch::Ppc64Be => (u32::MAX, bald_elf_ppc64::R_PPC64_DTPREL64),
        Arch::Sparc64 => (
            bald_elf_sparc64::R_SPARC_TLS_DTPOFF32,
            bald_elf_sparc64::R_SPARC_TLS_DTPOFF64,
        ),
        Arch::Sh4 | Arch::Sh4Be => (bald_elf_sh4::R_SH_TLS_DTPOFF32, u32::MAX),
        Arch::M68k => (bald_elf_m68k::R_68K_TLS_LDO32, u32::MAX),
        Arch::Aarch64 | Arch::Aarch64Be => return None,
    })
}
/// Architecture-dependent DTP relocation facts, prepared once per section.
pub struct DtpRelocations {
    types: Option<(u32, u32)>,
    big_endian: bool,
}

impl DtpRelocations {
    #[inline]
    pub fn new(arch: Arch) -> Self {
        Self {
            types: dtp_types(arch),
            big_endian: arch.big_endian(),
        }
    }

    #[inline(always)]
    pub fn write_tombstone(&self, rtype: u32, dst: &mut [u8], offset: usize, value: i64) -> bool {
        let Some((word, dword)) = self.types else {
            return false;
        };
        let width = if rtype == word {
            4
        } else if rtype == dword {
            8
        } else {
            return false;
        };
        write_dtp_tombstone(self.big_endian, dst, offset, width, value)
    }
}

/// A non-allocated section's DTP-relative reference to a discarded TLS
/// variable, in the architectures the generic applier serves (none of
/// which biases DTP): write the tombstone itself, as ld and lld do, rather
/// than the tombstone less the module's TLS base. Returns whether it was
/// written.
#[inline(always)]
pub fn dtp_tombstone(arch: Arch, rtype: u32, dst: &mut [u8], offset: usize, value: i64) -> bool {
    // Ordinary discarded relocations leave here, outside the cold writer.
    DtpRelocations::new(arch).write_tombstone(rtype, dst, offset, value)
}

#[cold]
#[inline(never)]
fn write_dtp_tombstone(
    big_endian: bool,
    dst: &mut [u8],
    offset: usize,
    width: usize,
    value: i64,
) -> bool {
    let Some(field) = dst.get_mut(offset..offset.saturating_add(width)) else {
        return false;
    };
    if big_endian {
        field.copy_from_slice(&(value as u64).to_be_bytes()[8 - width..]);
    } else {
        field.copy_from_slice(&(value as u64).to_le_bytes()[..width]);
    }
    true
}

/// What a DTP-relative field subtracts from S + A, given the symbol's
/// `symbol_flags`: the module's DTP `base`, or for a discarded variable,
/// whose S + A is the tombstone, nothing in GNU mode (ld writes the
/// tombstone as is) and in lld mode the `bias` lld's own relocate step
/// subtracts after it (ppc's 0x8000).
#[inline]
pub fn dtp_base(layout: &RelocationLayout<'_, '_>, flags: u8, base: i64, bias: i64) -> i64 {
    if flags & DISCARDED == 0 {
        base
    } else if layout.lld {
        bias
    } else {
        0
    }
}

/// What an absolute relocation subtracts from a symbol's address. lld
/// (`getSymVA`) takes a TLS symbol's value as its offset in the TLS
/// segment, which clang's DWARF locations (`DW_OP_const8u` with an
/// absolute relocation, then `DW_OP_GNU_push_tls_address`) rely on; GNU ld
/// writes the address. lld does so in every section, but bald follows it
/// in non-allocated ones only: an allocated reference would also have to
/// lose the dynamic relocation planned for it.
#[inline]
pub fn tls_base(layout: &RelocationLayout<'_, '_>, unallocated: bool, flags: u8) -> u64 {
    if unallocated && layout.lld && flags & (TLS | DISCARDED) == TLS {
        layout.tls_vaddr
    } else {
        0
    }
}

/// Whether `rtype` is one of the absolute address relocations of the
/// architectures the generic applier serves.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn absolute(arch: Arch, rtype: u32) -> bool {
    match arch {
        Arch::X86_64 => matches!(
            rtype,
            R_X86_64_64
                | R_X86_64_32
                | R_X86_64_32S
                | bald_elf_types::R_X86_64_8
                | bald_elf_types::R_X86_64_16
        ),
        Arch::X86 => rtype == R_386_32,
        Arch::Aarch64 | Arch::Aarch64Be => matches!(rtype, R_AARCH64_ABS64 | R_AARCH64_ABS32),
        Arch::Arm | Arch::ArmBe => rtype == R_ARM_ABS32,
        Arch::S390x => matches!(rtype, R_390_64 | bald_elf_s390x::R_390_32),
        Arch::Sh4 | Arch::Sh4Be => rtype == bald_elf_sh4::R_SH_DIR32,
        Arch::M68k => rtype == bald_elf_m68k::R_68K_32,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{absolute, dtp_tombstone};
    use bald_elf_types::{Arch, R_390_64, R_X86_64_64, R_X86_64_DTPOFF32, R_X86_64_DTPOFF64};

    #[test]
    fn dtp_tombstone_is_written_verbatim() {
        let mut dst = [0xaa; 12];
        assert!(dtp_tombstone(
            Arch::X86_64,
            R_X86_64_DTPOFF64,
            &mut dst,
            0,
            0
        ));
        assert!(dtp_tombstone(
            Arch::X86_64,
            R_X86_64_DTPOFF32,
            &mut dst,
            8,
            1
        ));
        assert_eq!(dst, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        assert!(!dtp_tombstone(Arch::X86_64, R_X86_64_64, &mut dst, 0, 0));
        let mut be = [0xaa; 8];
        let ldo64 = bald_elf_s390x::R_390_TLS_LDO64;
        assert!(dtp_tombstone(Arch::S390x, ldo64, &mut be, 0, 1));
        assert_eq!(be, [0, 0, 0, 0, 0, 0, 0, 1]);
        let mut short = [0xaa; 4];
        assert!(!dtp_tombstone(
            Arch::X86_64,
            R_X86_64_DTPOFF64,
            &mut short,
            0,
            0
        ));
    }

    #[test]
    fn absolute_types() {
        assert!(absolute(Arch::X86_64, R_X86_64_64));
        assert!(!absolute(Arch::X86_64, R_X86_64_DTPOFF64));
        assert!(absolute(Arch::S390x, R_390_64));
        assert!(!absolute(Arch::Riscv64, R_X86_64_64));
    }
}
