//! RISC-V instruction fields shared by relocation and PLT writers, and the
//! relocation pairing relaxation and application agree on.
//! Callers own displacement arithmetic and range validation.
#![no_std]
#![forbid(unsafe_code)]

use bald_elf_types::{
    R_RISCV_GOT_HI20, R_RISCV_PCREL_HI20, R_RISCV_TLS_GD_HI20, R_RISCV_TLS_GOT_HI20,
};

/// Set a U-type immediate, including the carry for a signed low 12-bit part.
#[inline(always)]
pub const fn patch_hi20(instruction: u32, value: i64) -> u32 {
    let hi = ((value + 0x800) >> 12) as u32 & 0xf_ffff;
    (instruction & 0xfff) | (hi << 12)
}

/// Set the low 12 bits of `value` in an I-type instruction.
#[inline(always)]
pub const fn patch_lo12_i(instruction: u32, value: i64) -> u32 {
    (instruction & 0x000f_ffff) | ((value as u32 & 0xfff) << 20)
}

/// Whether `rtype` is the high part of a PC-relative pair: an `auipc`
/// whose label a `PCREL_LO12` relocation names to find it.
#[inline]
pub const fn is_pcrel_hi20(rtype: u32) -> bool {
    matches!(
        rtype,
        R_RISCV_PCREL_HI20 | R_RISCV_GOT_HI20 | R_RISCV_TLS_GOT_HI20 | R_RISCV_TLS_GD_HI20
    )
}

/// Alignment requested by a whole, in-section R_RISCV_ALIGN NOP run.
/// Deletion offsets and lengths use u32; bound the original end before
/// rounding the padding up, so negative addends cannot wrap the alignment.
#[inline]
pub fn padding_alignment(addend: i64, offset: u64, size: u64) -> Option<u64> {
    let padding = addend as u64;
    let limit = size.min(u32::MAX as u64);
    let end = offset.wrapping_add(padding);
    if end > limit || end < offset || (offset | padding) & 1 != 0 {
        return None;
    }
    Some((padding + 1).next_power_of_two())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_bounds_cover_signed_addends_and_deletion_width() {
        for addend in [i64::MIN, -4, -1, 1, 3, i64::MAX] {
            assert_eq!(padding_alignment(addend, 0, u64::MAX), None);
        }
        assert_eq!(padding_alignment(6, 2, 8), Some(8));
        assert_eq!(padding_alignment(6, 2, 7), None);
        assert_eq!(padding_alignment(0, 8, 8), Some(1));
        assert_eq!(padding_alignment(0, 10, 8), None);
        assert_eq!(padding_alignment(2, 1, 8), None);
        assert_eq!(padding_alignment(2, u32::MAX as u64 - 1, u64::MAX), None);
        assert_eq!(
            padding_alignment(u32::MAX as i64 - 1, 0, u64::MAX),
            Some(1 << 32)
        );
    }

    #[test]
    fn paired_immediates_preserve_signed_low_part_carries() {
        for value in [
            -0x8000_0000,
            -4097,
            -2049,
            -2048,
            -1,
            0,
            2047,
            2048,
            4095,
            0x7fff_f7ff,
        ] {
            // AUIPC t2 and LD t3, disp(t2), with stale immediate bits set.
            let hi = patch_hi20(0xffff_f397, value);
            let lo = patch_lo12_i(0xfff3_be03, value);
            assert_eq!(hi & 0xfff, 0x397);
            assert_eq!(lo & 0x000f_ffff, 0x3be03);
            let decoded_hi = (hi & 0xffff_f000) as i32 as i64;
            let decoded_lo = (lo as i32 >> 20) as i64;
            assert_eq!(decoded_hi + decoded_lo, value);
        }
        assert_eq!(patch_hi20(0x397, 2048), 0x1397);
        assert_eq!(patch_lo12_i(0x3be03, 2048), 0x8003_be03);
    }
}
