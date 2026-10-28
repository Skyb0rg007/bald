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

/// CB-type compressed branch (c.beqz/c.bnez): 9-bit signed, even.
pub fn set_rvc_branch(insn: u32, v: i64) -> u32 {
    let i = v as u32;
    let b8 = (i >> 8) & 1;
    let b7_6 = (i >> 6) & 3;
    let b5 = (i >> 5) & 1;
    let b4_3 = (i >> 3) & 3;
    let b2_1 = (i >> 1) & 3;
    let imm_hi = (b8 << 2) | b4_3; // bits 12:10
    let imm_lo = (b7_6 << 3) | (b2_1 << 1) | b5; // bits 6:2
    (insn & 0xe383) | (imm_hi << 10) | (imm_lo << 2)
}
/// CJ-type compressed jump (c.j): 12-bit signed, even.
pub fn set_rvc_jump(insn: u32, v: i64) -> u32 {
    let i = v as u32;
    let b11 = (i >> 11) & 1;
    let b10 = (i >> 10) & 1;
    let b9_8 = (i >> 8) & 3;
    let b7 = (i >> 7) & 1;
    let b6 = (i >> 6) & 1;
    let b5 = (i >> 5) & 1;
    let b4 = (i >> 4) & 1;
    let b3_1 = (i >> 1) & 7;
    let field = (b11 << 10)
        | (b4 << 9)
        | (b9_8 << 7)
        | (b10 << 6)
        | (b6 << 5)
        | (b7 << 4)
        | (b3_1 << 1)
        | b5;
    (insn & 0xe003) | (field << 2)
}

/// Relocations belonging to absolute or thread-pointer address sequences.
#[inline]
pub fn absolute_or_tls(kind: u32) -> bool {
    matches!(
        kind,
        bald_elf_types::R_RISCV_HI20
            | bald_elf_types::R_RISCV_LO12_I
            | bald_elf_types::R_RISCV_LO12_S
            | bald_elf_types::R_RISCV_TPREL_HI20
            | bald_elf_types::R_RISCV_TPREL_ADD
            | bald_elf_types::R_RISCV_TPREL_LO12_I
            | bald_elf_types::R_RISCV_TPREL_LO12_S
    )
}

/// A signed displacement in [-2^bits, 2^bits), with its low bit implicit.
/// Biasing the signed interval lets one mask check both overflow and alignment.
#[inline(always)]
pub fn fits_branch(value: i64, bits: u32) -> bool {
    (value.wrapping_add(1 << bits) as u64) & !((1u64 << (bits + 1)) - 2) == 0
}

/// B-type conditional branch: 13-bit signed, even, split across the word.
pub fn set_branch(insn: u32, v: i64) -> u32 {
    let i = v as u32;
    let b12 = (i >> 12) & 1;
    let b11 = (i >> 11) & 1;
    let b10_5 = (i >> 5) & 0x3f;
    let b4_1 = (i >> 1) & 0xf;
    (insn & 0x01ff_f07f) | (b12 << 31) | (b10_5 << 25) | (b4_1 << 8) | (b11 << 7)
}
/// J-type jump (jal): 21-bit signed, even.
pub fn set_jal(insn: u32, v: i64) -> u32 {
    let i = v as u32;
    let b20 = (i >> 20) & 1;
    let b19_12 = (i >> 12) & 0xff;
    let b11 = (i >> 11) & 1;
    let b10_1 = (i >> 1) & 0x3ff;
    (insn & 0x0000_0fff) | (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12)
}

/// Put the 12-bit low part of `v` into an S-type instruction (store).
#[inline(always)]
pub const fn patch_lo12_s(insn: u32, v: i64) -> u32 {
    let lo = (v as u32) & 0xfff;
    let imm11_5 = (lo >> 5) & 0x7f;
    let imm4_0 = lo & 0x1f;
    (insn & 0x01ff_f07f) | (imm11_5 << 25) | (imm4_0 << 7)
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
