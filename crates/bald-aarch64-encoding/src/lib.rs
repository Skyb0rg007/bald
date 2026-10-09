//! Instruction fields shared by ELF, Mach-O and COFF, and the ELF branch
//! protection (BTI/PAC/GCS) markings. Callers own relocation arithmetic,
//! range checks, opcode selection and implicit-addend semantics.
#![no_std]
#![forbid(unsafe_code)]

/// Replace one contiguous instruction field with the low `width` bits of
/// `value`. Callers validate relocation ranges and scale immediates first.
#[inline(always)]
pub const fn patch_field(instruction: u32, lsb: u32, width: u32, value: u32) -> u32 {
    debug_assert!(width > 0 && width <= 32 && lsb <= 32 - width);
    let mask = ((1u64 << width) - 1) as u32;
    (instruction & !(mask << lsb)) | ((value & mask) << lsb)
}

/// Replace the split ADR/ADRP immediate with the low 21 bits of `immediate`.
/// ADR uses byte units; ADRP uses page units. Other instruction bits survive.
#[inline(always)]
pub const fn patch_adr(instruction: u32, immediate: i64) -> u32 {
    let immediate = immediate as u32;
    (instruction & 0x9f00_001f) | ((immediate & 3) << 29) | (((immediate >> 2) & 0x7ffff) << 5)
}

/// Decode the signed 21-bit ADR/ADRP immediate, without opcode validation.
#[inline(always)]
pub const fn adr_immediate(instruction: u32) -> i64 {
    let encoded = (((instruction >> 5) & 0x7ffff) << 2) | ((instruction >> 29) & 3);
    ((encoded as i64) << 43) >> 43
}

/// The log2 access size an unsigned-offset load or store scales its imm12
/// by, or 0 for anything else (an ADD immediate counts bytes).
///
/// For the integer forms the shift is the size field alone. The SIMD&FP
/// forms (V, bit 26) extend it with opc<1> (bit 23): a 128-bit `ldr q`
/// encodes size = 00 with opc<1> = 1.
#[inline(always)]
pub const fn imm12_scale(instruction: u32) -> u32 {
    if instruction & 0x3b00_0000 != 0x3900_0000 {
        return 0;
    }
    let size = (instruction >> 30) & 3;
    if (instruction >> 26) & 1 == 1 {
        (((instruction >> 23) & 1) << 2) | size
    } else {
        size
    }
}

/// `bti c`: a landing pad for calls and for `br x16`/`br x17`.
pub const BTI_C: u32 = 0xd503_245f;
/// `autia1716`: authenticate x17 with modifier x16 (a `-z pac-plt` entry).
pub const AUTIA1716: u32 = 0xd503_219f;
pub const NOP: u32 = 0xd503_201f;

/// Whether a `br x16` may land on `instruction` in a BTI-guarded page:
/// `bti c`, `bti j`, `bti jc`, or `paciasp`/`pacibsp`, which Linux runs as
/// implicit `bti c` (SCTLR_EL1.BT0 clear).
pub const fn is_landing_pad(instruction: u32) -> bool {
    matches!(
        instruction,
        BTI_C | 0xd503_249f | 0xd503_24df | 0xd503_233f | 0xd503_237f
    )
}

// AArch64 `.note.gnu.property` feature bits and the PLT's dynamic tags.
pub const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
pub const GNU_PROPERTY_AARCH64_FEATURE_1_BTI: u32 = 1;
pub const GNU_PROPERTY_AARCH64_FEATURE_1_PAC: u32 = 2;
pub const GNU_PROPERTY_AARCH64_FEATURE_1_GCS: u32 = 4;
pub const DT_AARCH64_BTI_PLT: i64 = 0x7000_0001;
pub const DT_AARCH64_PAC_PLT: i64 = 0x7000_0003;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_and_load_fields_preserve_other_instruction_bits() {
        // B/BL #-4, B.eq #-4, and LDR x1, [x2, #24].
        assert_eq!(patch_field(0x1400_0000, 0, 26, u32::MAX), 0x17ff_ffff);
        assert_eq!(patch_field(0x9400_0000, 0, 26, u32::MAX), 0x97ff_ffff);
        assert_eq!(patch_field(0x5400_0000, 5, 19, u32::MAX), 0x54ff_ffe0);
        assert_eq!(patch_field(0xf940_0041, 10, 12, 3), 0xf940_0c41);
        assert_eq!(patch_field(0xf940_0c41, 10, 12, 0), 0xf940_0041);
        assert_eq!(patch_field(0, 0, 32, u32::MAX), u32::MAX);
    }

    #[test]
    fn imm12_scales_by_access_size() {
        // ADD x0, x1, #0; LDRB; LDR w; LDR x; LDR d; LDR q.
        let scales = [0x9100_0020, 0x3940_0020, 0xb940_0020, 0xf940_0020];
        assert_eq!(scales.map(imm12_scale), [0, 0, 2, 3]);
        assert_eq!(imm12_scale(0xfd40_0020), 3);
        assert_eq!(imm12_scale(0x3dc0_0020), 4);
    }

    #[test]
    fn signed_boundaries_preserve_opcode_and_register() {
        for opcode in [0x1000_0000, 0x9000_0000] {
            for register in 0..32 {
                for immediate in [-(1 << 20), -1, 0, 1, (1 << 20) - 1] {
                    let instruction = patch_adr(opcode | register, immediate);
                    assert_eq!(adr_immediate(instruction), immediate);
                    assert_eq!(instruction & 0x9f00_001f, opcode | register);
                    assert_eq!(patch_adr(instruction, 0), opcode | register);
                }
            }
        }
        // Known encodings: ADR x0, #1 and ADRP x16, one page forward.
        assert_eq!(patch_adr(0x1000_0000, 1), 0x3000_0000);
        assert_eq!(patch_adr(0x9000_0010, 1), 0xb000_0010);
    }
}
