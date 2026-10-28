//! Format-neutral binary encoding. Callers own record layout and validation.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

/// Write a little-endian four-byte field, including at unaligned offsets.
/// Panics if the field does not fit in `out`.
#[inline]
pub fn write_u32_le(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Write a little-endian eight-byte field, including at unaligned offsets.
/// Panics if the field does not fit in `out`.
#[inline]
pub fn write_u64_le(out: &mut [u8], offset: usize, value: u64) {
    out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Append the shortest unsigned LEB128 encoding of `value`.
#[inline]
pub fn write_uleb128(out: &mut Vec<u8>, mut value: u64) {
    // At least three bytes remain: both bytes appended here continue.
    // One fixed-size append halves capacity checks and length updates.
    while value >= 1 << 14 {
        out.extend_from_slice(&[value as u8 | 0x80, (value >> 7) as u8 | 0x80]);
        value >>= 14;
    }
    if value >= 0x80 {
        out.extend_from_slice(&[value as u8 | 0x80, (value >> 7) as u8]);
    } else {
        out.push(value as u8);
    }
}

/// Append the shortest signed LEB128 encoding of `value`.
#[inline]
pub fn write_sleb128(out: &mut Vec<u8>, mut v: i64) {
    while !(-8192..8192).contains(&v) {
        out.extend_from_slice(&[v as u8 | 0x80, (v >> 7) as u8 | 0x80]);
        v >>= 14;
    }
    if (-64..64).contains(&v) {
        out.push((v as u8) & 0x7f);
    } else {
        out.extend_from_slice(&[v as u8 | 0x80, ((v >> 7) as u8) & 0x7f]);
    }
}

/// Encode `value` as unsigned LEB128 across all of `field`, padding with
/// continuation bytes, as binutils rewrites a relocated ULEB128 in place.
/// Bits beyond the field's `7 * len` are dropped; returns whether none were.
#[inline]
pub fn write_uleb128_fixed(field: &mut [u8], mut value: u64) -> bool {
    let len = field.len();
    let fits = 7 * len >= 64 || value >> (7 * len) == 0;
    for (i, byte) in field.iter_mut().enumerate() {
        *byte = (value & 0x7f) as u8;
        value >>= 7;
        if i + 1 < len {
            *byte |= 0x80;
        }
    }
    fits
}

#[inline]
pub fn signed32(value: i64) -> Option<u32> {
    i32::try_from(value).ok().map(|value| value as u32)
}

#[inline]
pub fn unsigned32(value: u64) -> Option<u32> {
    u32::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_width_encoders_reject_truncation() {
        assert_eq!(unsigned32(u64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(unsigned32(u64::from(u32::MAX) + 1), None);

        assert_eq!(signed32(i64::from(i32::MIN)), Some(i32::MIN as u32));
        assert_eq!(signed32(i64::from(i32::MAX)), Some(i32::MAX as u32));
        assert_eq!(signed32(i64::from(i32::MAX) + 1), None);
    }

    #[test]
    fn signed_encodings_preserve_sign_and_extremes() {
        for (value, expected) in [
            (0, &[0][..]),
            (-1, &[0x7f][..]),
            (63, &[0x3f][..]),
            (64, &[0xc0, 0][..]),
            (-64, &[0x40][..]),
            (-65, &[0xbf, 0x7f][..]),
            (-624485, &[0x9b, 0xf1, 0x59][..]),
            (
                i64::MIN,
                &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f][..],
            ),
            (
                i64::MAX,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0][..],
            ),
        ] {
            let mut bytes = alloc::vec![0xaa];
            write_sleb128(&mut bytes, value);
            assert_eq!(bytes[0], 0xaa);
            assert_eq!(&bytes[1..], expected);
        }
    }

    #[test]
    fn canonical_encodings_append_without_changing_existing_bytes() {
        for (value, expected) in [
            (0, &[0][..]),
            (127, &[0x7f][..]),
            (128, &[0x80, 1][..]),
            (624485, &[0xe5, 0x8e, 0x26][..]),
            (
                u64::MAX,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1][..],
            ),
        ] {
            let mut bytes = alloc::vec![0xaa];
            write_uleb128(&mut bytes, value);
            assert_eq!(bytes[0], 0xaa);
            assert_eq!(&bytes[1..], expected);
        }
    }
}
