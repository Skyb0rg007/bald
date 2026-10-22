//! The immediate fields relocations patch, read and written.
//!
//! A 32-bit Thumb-2 instruction is two little-endian halfwords, the first in
//! the low half of the word these functions take. Every writer keeps the
//! bits outside its field, so opcode, condition and registers survive.

use crate::Field;

#[inline]
fn bit(v: u32, n: u32) -> u32 {
    (v >> n) & 1
}

#[inline]
fn bits(v: u32, hi: u32, lo: u32) -> u32 {
    (v >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}

#[inline]
fn sign_extend(v: u32, width: u32) -> i64 {
    let shift = 64 - width;
    ((v as u64) << shift) as i64 >> shift
}

/// Decode the value a field holds (the REL addend).
pub(crate) fn read(field: Field, word: u32) -> i64 {
    let (lo, hi) = (word & 0xffff, word >> 16);
    match field {
        Field::None => 0,
        Field::Word => word as i32 as i64,
        Field::Prel31 => sign_extend(word, 31),
        Field::ArmBranch => sign_extend(word & 0x00ff_ffff, 24) << 2,
        Field::ArmMov => sign_extend((bits(word, 19, 16) << 12) | bits(word, 11, 0), 16),
        Field::ThumbBranch25 => {
            let s = bit(lo, 10);
            let i1 = 1 ^ bit(hi, 13) ^ s;
            let i2 = 1 ^ bit(hi, 11) ^ s;
            let v = (s << 24)
                | (i1 << 23)
                | (i2 << 22)
                | (bits(lo, 9, 0) << 12)
                | (bits(hi, 10, 0) << 1);
            sign_extend(v, 25)
        }
        Field::ThumbBranch21 => {
            let v = (bit(lo, 10) << 20)
                | (bit(hi, 11) << 19)
                | (bit(hi, 13) << 18)
                | (bits(lo, 5, 0) << 12)
                | (bits(hi, 10, 0) << 1);
            sign_extend(v, 21)
        }
        Field::ThumbMov => {
            let v = (bits(lo, 3, 0) << 12)
                | (bit(lo, 10) << 11)
                | (bits(hi, 14, 12) << 8)
                | bits(hi, 7, 0);
            sign_extend(v, 16)
        }
        Field::ThumbBranch12 => sign_extend(lo & 0x7ff, 11) << 1,
        Field::ThumbBranch9 => sign_extend(lo & 0xff, 8) << 1,
        // An address byte: the addend is the byte the assembler left, as
        // lld reads it.
        Field::ThumbImm8 => i64::from(lo & 0xff),
        Field::Half => sign_extend(lo, 16),
        Field::Byte => sign_extend(word & 0xff, 8),
        Field::Pc(pc) => pc.read(word),
    }
}

/// Store `val` in the field of `word`, keeping every other bit.
pub fn write(field: Field, word: u32, val: u32) -> u32 {
    let (lo, hi) = (word & 0xffff, word >> 16);
    let thumb = |lo: u32, hi: u32| (lo & 0xffff) | (hi << 16);
    match field {
        Field::None => word,
        Field::Word => val,
        Field::Prel31 => (word & 0x8000_0000) | (val & 0x7fff_ffff),
        Field::ArmBranch => (word & 0xff00_0000) | bits(val, 25, 2),
        Field::ArmMov => (word & 0xfff0_f000) | (bits(val, 15, 12) << 16) | bits(val, 11, 0),
        Field::ThumbBranch25 => {
            let s = bit(val, 24);
            let j1 = (1 ^ bit(val, 23)) ^ s;
            let j2 = (1 ^ bit(val, 22)) ^ s;
            thumb(
                (lo & 0xf800) | (s << 10) | bits(val, 21, 12),
                (hi & 0xd000) | (j1 << 13) | (j2 << 11) | bits(val, 11, 1),
            )
        }
        Field::ThumbBranch21 => thumb(
            (lo & 0xfbc0) | (bit(val, 20) << 10) | bits(val, 17, 12),
            (hi & 0xd000) | (bit(val, 18) << 13) | (bit(val, 19) << 11) | bits(val, 11, 1),
        ),
        Field::ThumbMov => thumb(
            (lo & 0xfbf0) | (bit(val, 11) << 10) | bits(val, 15, 12),
            (hi & 0x8f00) | (bits(val, 10, 8) << 12) | bits(val, 7, 0),
        ),
        Field::ThumbBranch12 => (word & 0xffff_f800) | bits(val, 11, 1),
        Field::ThumbBranch9 => (word & 0xffff_ff00) | bits(val, 8, 1),
        Field::ThumbImm8 => (word & 0xffff_ff00) | (val & 0xff),
        Field::Half => val & 0xffff,
        Field::Byte => val & 0xff,
        Field::Pc(pc) => pc.write(word, val),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_round_trip() {
        let cases: &[(Field, u32, &[i64])] = &[
            (
                Field::ArmBranch,
                0xeb00_0000,
                &[-8, 0, 0x1ff_fffc, -0x200_0000],
            ),
            (Field::ArmMov, 0xe300_0000, &[0, 0x1234, -1, -0x8000]),
            (
                Field::ThumbBranch25,
                0xd000_f000,
                &[-4, 2, 0xff_fffe, -0x100_0000],
            ),
            (
                Field::ThumbBranch21,
                0x8000_f000,
                &[-4, 2, 0xf_fffe, -0x10_0000],
            ),
            (Field::ThumbMov, 0x0000_f240, &[0, 0x1234, -1, 0x7fff]),
            (Field::Prel31, 0x8000_0000, &[0, -4, 0x3fff_fffc]),
            (Field::ThumbBranch12, 0xe000, &[-4, 0x7fe]),
            (Field::ThumbBranch9, 0xd000, &[-4, 0xfe]),
            (Field::ThumbImm8, 0x2000, &[0, 0x7f, 0xff]),
            (Field::Half, 0, &[0, -1, 0x7fff, -0x8000]),
            (Field::Byte, 0, &[0, -1, 0x7f, -0x80]),
        ];
        for &(field, base, values) in cases {
            for &v in values {
                let w = write(field, base, v as u32);
                assert_eq!(read(field, w), v, "{field:?} {v:#x}");
            }
        }
        // `bl .` as gas assembles it: an addend of -4 in both encodings.
        assert_eq!(read(Field::ThumbBranch25, 0xfffe_f7ff), -4);
        assert_eq!(read(Field::ArmBranch, 0xebff_fffe), -8);
    }
}
