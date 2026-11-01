//! Low-level stores, range checks, and relocation widths.

pub mod riscv;
use bald_elf_types::{
    R_X86_64_8, R_X86_64_16, R_X86_64_64, R_X86_64_DTPOFF64, R_X86_64_GOT64, R_X86_64_GOTOFF64, R_X86_64_GOTPC64,
    R_X86_64_GOTPCREL64, R_X86_64_GOTPLT64, R_X86_64_PC8, R_X86_64_PC16, R_X86_64_PC64, R_X86_64_PLTOFF64,
    R_X86_64_SIZE64, R_X86_64_TLSDESC_CALL, R_X86_64_TPOFF64,
};

/// Write width per relocation type, as a table so the apply loop's bounds
/// check costs one byte load rather than a second `match`. Types >= 256 (the
/// aarch64 range) are 4.
static RELOC_WIDTH: [u8; 256] = {
    let mut w = [4u8; 256];
    // Must match the write width the apply pass uses for each type: the
    // bounds check reserves reloc_width(rtype) bytes, so any 8-byte writer
    // (including the 64-bit TLS offsets) must report 8 or a relocation
    // near a section's end writes out of bounds.
    w[R_X86_64_64 as usize] = 8;
    w[R_X86_64_PC64 as usize] = 8;
    w[R_X86_64_TPOFF64 as usize] = 8;
    w[R_X86_64_DTPOFF64 as usize] = 8;
    w[R_X86_64_SIZE64 as usize] = 8;
    // The large code model's GOT-relative words.
    w[R_X86_64_GOTOFF64 as usize] = 8;
    w[R_X86_64_GOT64 as usize] = 8;
    w[R_X86_64_GOTPCREL64 as usize] = 8;
    w[R_X86_64_GOTPLT64 as usize] = 8;
    w[R_X86_64_GOTPC64 as usize] = 8;
    w[R_X86_64_PLTOFF64 as usize] = 8;
    // The 2-byte `call *(%rax)` rewrite; a call at a section's very end
    // must not be rejected by the 4-byte default.
    w[R_X86_64_TLSDESC_CALL as usize] = 2;
    w[R_X86_64_16 as usize] = 2;
    w[R_X86_64_PC16 as usize] = 2;
    w[R_X86_64_8 as usize] = 1;
    w[R_X86_64_PC8 as usize] = 1;
    w
};

#[inline]
pub fn reloc_width(rtype: u32) -> usize {
    if rtype < 256 { RELOC_WIDTH[rtype as usize] as usize } else { 4 }
}

/// A PC32 field of an x86 call/jump instruction, whose target has a
/// four-byte end-of-field bias. PLT32 data records do not imply that bias.
#[inline]
pub fn x86_branch_field(bytes: &[u8], offset: usize) -> bool {
    matches!(bytes.get(offset.wrapping_sub(1)), Some(0xe8 | 0xe9))
        || bytes.get(offset.wrapping_sub(2)) == Some(&0x0f)
            && bytes.get(offset.wrapping_sub(1)).is_some_and(|byte| byte & 0xf0 == 0x80)
}

#[inline]
pub fn read32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
pub fn read32_be(src: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
pub fn write32_be(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

#[inline]
pub fn write16_be(dst: &mut [u8], off: usize, v: u16) {
    dst[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

/// Unchecked store for `apply_relocations`' match arms that write exactly at
/// `off`: the loop's guard proved `off + reloc_width(rtype) <= dst.len()`
/// before dispatch (a unit test pins every 8-byte writer's width to 8).
///
/// # Safety
/// `off` must start a complete four-byte field within `dst`.
/// ```compile_fail,E0133
/// bald_output_apply_util::write32_at_off(&mut [], 0, 0);
/// ```
///
/// Relaxation rewrites that store at `off + N` must use the checked helpers:
/// their own range checks cover less than the written span.
#[inline(always)]
pub unsafe fn write32_at_off(dst: &mut [u8], off: usize, v: u32) {
    debug_assert!(off + 4 <= dst.len());
    // SAFETY: `off + 4 <= dst.len()` per apply_relocations' width guard.
    unsafe { dst.as_mut_ptr().add(off).cast::<u32>().write_unaligned(v.to_le()) }
}

/// Store an eight-byte relocation field without another bounds check.
///
/// # Safety
/// `off` must start a complete eight-byte field within `dst`.
/// ```compile_fail,E0133
/// bald_output_apply_util::write64_at_off(&mut [], 0, 0);
/// ```
#[inline(always)]
pub unsafe fn write64_at_off(dst: &mut [u8], off: usize, v: u64) {
    debug_assert!(off + 8 <= dst.len());
    // SAFETY: `off + 8 <= dst.len()` per apply_relocations' width guard.
    unsafe { dst.as_mut_ptr().add(off).cast::<u64>().write_unaligned(v.to_le()) }
}

/// A relocation value cannot be represented by a signed 32-bit field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct I32Overflow;

#[inline]
pub fn check_i32(v: i64) -> std::result::Result<(), I32Overflow> {
    if v < i32::MIN as i64 || v > i32::MAX as i64 { Err(I32Overflow) } else { Ok(()) }
}

/// Check a 32-bit signed or unsigned field without truncating the value.
#[inline]
pub fn check_word32(value: i64, signed: bool) -> std::result::Result<(), I32Overflow> {
    if signed {
        check_i32(value)
    } else if u32::try_from(value).is_ok() {
        Ok(())
    } else {
        Err(I32Overflow)
    }
}

/// Field bits for S + A - P in the target's wrapping 64-bit arithmetic.
#[inline(always)]
pub fn pc32_value(symbol: i64, addend: i64, place: i64) -> std::result::Result<u32, I32Overflow> {
    let value = symbol.wrapping_add(addend).wrapping_sub(place);
    check_i32(value)?;
    Ok(value as u32)
}

/// Whether the relocation field fits without wrapping its offset.
#[inline(always)]
pub fn field_fits(dst: &[u8], off: usize, rtype: u32) -> bool {
    // A slice's length is at most isize::MAX. Once off is bounded by it,
    // adding either write width cannot wrap; retain the hot loop's additions.
    off <= dst.len() && (off + 8 <= dst.len() || off + reloc_width(rtype) <= dst.len())
}

#[cfg(test)]
mod tests {
    use super::reloc_width;
    use bald_elf_types::{
        R_X86_64_64, R_X86_64_DTPOFF64, R_X86_64_GOT64, R_X86_64_GOTOFF64, R_X86_64_GOTPC64, R_X86_64_GOTPCREL64,
        R_X86_64_GOTPLT64, R_X86_64_PC64, R_X86_64_PLTOFF64, R_X86_64_SIZE64, R_X86_64_TPOFF64,
    };

    #[test]
    fn reloc_width_matches_8byte_writers() {
        // Every relocation type whose apply arm calls write64 must report width
        // 8, or the bounds check in apply_relocations under-reserves and an
        // 8-byte write near a section's end goes out of bounds. Keep this list
        // in sync with the write64 call sites in apply_relocations.
        for rt in [
            R_X86_64_64,
            R_X86_64_PC64,
            R_X86_64_TPOFF64,
            R_X86_64_DTPOFF64,
            R_X86_64_SIZE64,
            R_X86_64_GOTOFF64,
            R_X86_64_GOT64,
            R_X86_64_GOTPCREL64,
            R_X86_64_GOTPLT64,
            R_X86_64_GOTPC64,
            R_X86_64_PLTOFF64,
        ] {
            assert_eq!(reloc_width(rt), 8, "reloc {rt} writes 8 bytes but width says otherwise");
        }
    }
}

#[cfg(test)]
mod bounds;
#[cfg(test)]
mod pc32_tests;

pub mod ppc64;

/// A `-z dead-reloc-in-nonalloc` value as a 32-bit word holds it: lld
/// writes the value truncated to the field, which a range check would
/// otherwise refuse.
#[cold]
pub fn narrow_tombstone(arch: bald_elf_types::Arch, rtype: u32, tombstone: i64) -> i64 {
    use bald_elf_types::{Arch, R_X86_64_32};
    let word = arch.is_32bit()
        || arch == Arch::X86_64 && rtype == R_X86_64_32
        || arch.is_aarch64() && rtype == bald_elf_types::R_AARCH64_ABS32
        || arch.is_riscv() && rtype == bald_elf_types::R_RISCV_32;
    if word { i64::from(tombstone as u32) } else { tombstone }
}

/// GNU clears discarded fields without evaluating the relocation expression.
#[cold]
pub fn discarded_field(
    arch: bald_elf_types::Arch,
    lld: bool,
    rtype: u32,
    dst: &mut [u8],
    off: usize,
    value: i64,
) -> anyhow::Result<bool> {
    if lld {
        return Ok(false);
    }
    if arch == bald_elf_types::Arch::X86_64 && rtype == R_X86_64_TLSDESC_CALL {
        return Ok(true); // No relocation field in the call marker.
    }
    use bald_elf_types::Arch;
    let width = match arch {
        Arch::X86_64 => reloc_width(rtype),
        Arch::X86 => match rtype {
            20 | 21 => 2,
            22 | 23 => 1,
            _ => 4,
        },
        Arch::Aarch64 | Arch::Aarch64Be => match rtype {
            257 | 260 => 8,
            259 | 262 => 2,
            _ => 4,
        },
        Arch::Riscv64
        | Arch::Riscv32
        | Arch::Sh4
        | Arch::Arm
        | Arch::S390x
        | Arch::LoongArch64
        | Arch::LoongArch32
        | Arch::Ppc64
        | Arch::Ppc64V1
        | Arch::Sparc64
        | Arch::M68k
        | Arch::ArmBe
        | Arch::Riscv64Be
        | Arch::Riscv32Be
        | Arch::Sh4Be
        | Arch::Ppc32
        | Arch::Ppc64Be => return Ok(false),
    };
    let field = dst.get_mut(off..off + width).ok_or_else(|| anyhow::anyhow!("discarded relocation outside section"))?;
    if arch.big_endian() {
        field.copy_from_slice(&value.to_be_bytes()[8 - width..]);
    } else {
        field.copy_from_slice(&value.to_le_bytes()[..width]);
    }
    Ok(true)
}

#[cfg(test)]
mod discarded_tests {
    use super::discarded_field;
    use bald_elf_types::Arch;
    #[test]
    fn target_width_and_byte_order() {
        for (arch, rtype, width) in
            [(Arch::X86, 2, 4), (Arch::Aarch64, 260, 8), (Arch::Aarch64Be, 260, 8), (Arch::Aarch64, 262, 2)]
        {
            let mut bytes = [0xaa; 12];
            assert!(discarded_field(arch, false, rtype, &mut bytes, 2, 1).unwrap());
            let mut expected = [0xaa; 12];
            expected[2..2 + width].fill(0);
            expected[if arch.big_endian() { 1 + width } else { 2 }] = 1;
            assert_eq!(bytes, expected);
            assert!(!discarded_field(arch, true, rtype, &mut bytes, 2, 1).unwrap());
        }
    }
}
