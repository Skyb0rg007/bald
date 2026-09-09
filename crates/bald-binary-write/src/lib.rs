//! Format-neutral binary encoding. Callers own record layout and validation.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

/// Append the shortest unsigned LEB128 encoding of `value`.
#[inline]
pub fn write_uleb128(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
