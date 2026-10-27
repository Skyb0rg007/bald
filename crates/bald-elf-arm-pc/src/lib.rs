//! 32-bit ARM PC-relative address and literal-load fields: the ADR, LDR and
//! LDRD immediates `R_ARM_ALU_PC_G*`, `R_ARM_LDR_PC_G*`, `R_ARM_LDRS_PC_G*`,
//! `R_ARM_THM_PC8`, `R_ARM_THM_ALU_PREL_11_0` and `R_ARM_THM_PC12` patch,
//! read and written as lld's `ARM::getImplicitAddend` and `ARM::relocate`
//! do. Most hold a magnitude, with the sign in the opcode (ADD or SUB) or
//! the U bit. A 32-bit Thumb-2 instruction is two halfwords, the first in
//! the low half of the word these functions take.

/// The shape of the field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PcField {
    /// ARM ADD/SUB immediate: a rotated imm8, ADD (bit 23) or SUB (bit 22).
    ArmAlu,
    /// ARM LDR (literal): U:imm12.
    ArmLdr,
    /// ARM LDRD/LDRH/LDRSB/LDRSH (literal): U:imm4H:imm4L.
    ArmLdrs,
    /// Thumb ADR/LDR (literal), 16-bit: imm8 words, positive only.
    ThumbPc8,
    /// Thumb-2 ADR (ADDW/SUBW from PC): i:imm3:imm8.
    ThumbAdr,
    /// Thumb-2 LDR (literal): U:imm12.
    ThumbLdr,
}

impl PcField {
    /// Bytes the field occupies.
    pub const fn width(self) -> usize {
        match self {
            PcField::ThumbPc8 => 2,
            PcField::ArmAlu
            | PcField::ArmLdr
            | PcField::ArmLdrs
            | PcField::ThumbAdr
            | PcField::ThumbLdr => 4,
        }
    }

    /// A 32-bit Thumb-2 instruction: two halfwords, not one word.
    pub const fn is_thumb32(self) -> bool {
        matches!(self, PcField::ThumbAdr | PcField::ThumbLdr)
    }

    /// The instruction bits outside the field (and its sign).
    pub const fn keep(self) -> u32 {
        match self {
            PcField::ArmAlu => 0xff3f_f000,
            PcField::ArmLdr => 0xff7f_f000,
            PcField::ArmLdrs => 0xff7f_f0f0,
            PcField::ThumbPc8 => 0xff00,
            PcField::ThumbAdr => 0xfb0f | (0x8f00 << 16),
            PcField::ThumbLdr => 0xff7f | (0xf000 << 16),
        }
    }

    /// Decode the value the field holds (the REL addend).
    pub fn read(self, word: u32) -> i64 {
        let (lo, hi) = (word & 0xffff, word >> 16);
        match self {
            PcField::ArmAlu => signed(
                word & 0x0040_0000 != 0,
                (word & 0xff).rotate_right(((word >> 8) & 0xf) * 2),
            ),
            PcField::ArmLdr => signed(word & 0x0080_0000 == 0, word & 0xfff),
            PcField::ArmLdrs => {
                signed(word & 0x0080_0000 == 0, ((word >> 4) & 0xf0) | (word & 0xf))
            }
            // ((imm8:00 + 4) & 0x3ff) - 4: imm8 0xff is the pipeline bias -4.
            PcField::ThumbPc8 => i64::from((((lo & 0xff) << 2) + 4) & 0x3ff) - 4,
            PcField::ThumbAdr => signed(
                lo & 0xf0 != 0,
                ((lo & 0x400) << 1) | ((hi & 0x7000) >> 4) | (hi & 0xff),
            ),
            PcField::ThumbLdr => signed(lo & 0x80 == 0, hi & 0xfff),
        }
    }

    /// Store `val` (a signed 32-bit value) in the field of `word`, keeping
    /// every other bit. A magnitude too wide for the field is truncated:
    /// the caller checks the range.
    pub fn write(self, word: u32, val: u32) -> u32 {
        if self == PcField::ThumbPc8 {
            // Unsigned: -4 is imm8 0xff, as `read` takes it.
            return (word & self.keep()) | ((val & 0x3fc) >> 2);
        }
        self.encode(word, (val as i32) < 0, (val as i32).unsigned_abs())
    }

    /// Store a sign and magnitude: a group relocation's remainder may be
    /// zero and still name SUB, or U clear, as lld writes it.
    pub fn encode(self, word: u32, negative: bool, m: u32) -> u32 {
        let up = u32::from(!negative);
        let field = match self {
            PcField::ArmAlu => (if negative { 0x0040_0000 } else { 0x0080_0000 }) | rotated_imm(m),
            PcField::ArmLdr => (up << 23) | (m & 0xfff),
            PcField::ArmLdrs => (up << 23) | ((m & 0xf0) << 4) | (m & 0xf),
            PcField::ThumbPc8 => (m & 0x3fc) >> 2,
            PcField::ThumbAdr => {
                let sub = if negative { 0xa0 } else { 0 };
                sub | ((m & 0x800) >> 1) | (((m & 0x700) << 4) | (m & 0xff)) << 16
            }
            PcField::ThumbLdr => (up << 7) | ((m & 0xfff) << 16),
        };
        (word & self.keep()) | field
    }
}

fn signed(negative: bool, magnitude: u32) -> i64 {
    if negative {
        -i64::from(magnitude)
    } else {
        i64::from(magnitude)
    }
}

/// An ARM modified immediate for `v`'s top eight significant bits (from an
/// even position), as the rotation field and imm8 make it.
fn rotated_imm(v: u32) -> u32 {
    let lz = v.leading_zeros() & !1;
    if lz < 24 {
        ((lz + 8) << 7) | (v.rotate_right(24 - lz) & 0xff)
    } else {
        v
    }
}

/// What group `group` of a group relocation's magnitude leaves to its
/// instruction, as lld's `getRemAndLZForGroup`: each earlier group took the
/// top eight significant bits (from an even position) of what remained.
pub fn group_residual(group: u32, mut v: u32) -> u32 {
    let mut rem;
    let mut group = group;
    loop {
        let lz = v.leading_zeros() & !1;
        rem = v;
        if lz == 32 {
            break;
        }
        v &= 0x00ff_ffff >> lz;
        if group == 0 {
            break;
        }
        group -= 1;
    }
    rem
}

#[cfg(test)]
mod tests {
    use super::{PcField, group_residual};

    #[test]
    fn fields_round_trip() {
        let cases: &[(PcField, u32, &[i64])] = &[
            (
                PcField::ArmAlu,
                0xe28f_0000,
                &[0, 8, -8, 0xff00, -0x3fc0_0000],
            ),
            (PcField::ArmLdr, 0xe59f_1000, &[0, 4, -8, 0xfff, -0xfff]),
            (PcField::ArmLdrs, 0xe1cf_20d0, &[0, 4, -8, 0xff, -0xff]),
            (PcField::ThumbPc8, 0x4a00, &[-4, 0, 0x3f8]),
            (PcField::ThumbAdr, 0x0000_f20f, &[0, 4, -4, 0xfff, -0xfff]),
            (PcField::ThumbLdr, 0x1000_f8df, &[0, 4, -4, 0xfff, -0xfff]),
        ];
        for &(field, base, values) in cases {
            for &v in values {
                let w = field.write(base, v as u32);
                assert_eq!(field.read(w), v, "{field:?} {v:#x}");
                assert_eq!(w & field.keep(), base & field.keep(), "{field:?} {v:#x}");
            }
        }
        // `sub r0, pc, #8`, `ldr r1, [pc, #-8]` and Thumb `adr.w r0, .-4`
        // as clang assembles them for a label.
        assert_eq!(PcField::ArmAlu.read(0xe24f_0008), -8);
        assert_eq!(PcField::ArmLdr.read(0xe51f_1008), -8);
        assert_eq!(PcField::ThumbAdr.read(0x0004_f2af), -4);
        assert_eq!(PcField::ThumbPc8.read(0x4aff), -4);
    }

    #[test]
    fn groups_take_eight_bits_each() {
        // 0x12345678: G0 takes bits 29..22, G1 bits 21..14, G2 the rest.
        let v = 0x1234_5678;
        assert_eq!(group_residual(0, v), v);
        assert_eq!(group_residual(1, v), 0x34_5678);
        assert_eq!(group_residual(2, v), 0x1678);
        assert_eq!(group_residual(1, 0x0000_0123), 0x3);
        assert_eq!(group_residual(2, 0xff), 0);
    }
}
