//! Allocation-free checked reads from untrusted binary input.
//!
//! Format parsers attach their own diagnostics; this crate owns the common
//! overflow, bounds, unaligned-Pod, and endian-decoding contracts. All helpers
//! are inline so using them at hot input boundaries has the same shape as the
//! hand-written checks they replace.

#![no_std]
#![forbid(unsafe_code)]

/// Return the exclusive end of a byte range when it fits in `bytes`.
#[inline]
pub fn range_end(bytes: &[u8], offset: usize, size: usize) -> Option<usize> {
    offset.checked_add(size).filter(|&end| end <= bytes.len())
}

/// Return the exclusive end of a fixed-width array when it fits in `bytes`.
#[inline]
pub fn array_end(bytes: &[u8], offset: usize, count: usize, element_size: usize) -> Option<usize> {
    let size = count.checked_mul(element_size)?;
    range_end(bytes, offset, size)
}

/// Borrow a checked byte range.
#[inline]
pub fn slice(bytes: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    let end = range_end(bytes, offset, size)?;
    Some(&bytes[offset..end])
}

/// Borrow a range whose offset and size came from a 64-bit file format.
#[inline]
pub fn slice_u64(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    slice(
        bytes,
        usize::try_from(offset).ok()?,
        usize::try_from(size).ok()?,
    )
}

/// Read an unaligned fixed-layout record.
#[inline]
pub fn pod<T: bytemuck::Pod>(bytes: &[u8], offset: usize) -> Option<T> {
    Some(bytemuck::pod_read_unaligned(slice(
        bytes,
        offset,
        core::mem::size_of::<T>(),
    )?))
}

macro_rules! endian_readers {
    ($($name:ident, $ty:ty, $order:ident);+ $(;)?) => {
        $(
            #[inline]
            pub fn $name(bytes: &[u8], offset: usize) -> Option<$ty> {
                let raw = slice(bytes, offset, core::mem::size_of::<$ty>())?
                    .try_into()
                    .ok()?;
                Some(<$ty>::$order(raw))
            }
        )+
    };
}

endian_readers! {
    read_u16_le, u16, from_le_bytes;
    read_i16_le, i16, from_le_bytes;
    read_u32_le, u32, from_le_bytes;
    read_i32_le, i32, from_le_bytes;
    read_u64_le, u64, from_le_bytes;
    read_i64_le, i64, from_le_bytes;
    read_u16_be, u16, from_be_bytes;
    read_i16_be, i16, from_be_bytes;
    read_u32_be, u32, from_be_bytes;
    read_i32_be, i32, from_be_bytes;
    read_u64_be, u64, from_be_bytes;
    read_i64_be, i64, from_be_bytes;
}

/// A checked cursor for sequential binary formats. Format-specific readers
/// keep ownership of diagnostics and variable-length encodings; this type
/// centralizes position arithmetic and fixed-width reads.
#[derive(Clone, Copy)]
pub struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

macro_rules! cursor_readers {
    ($($name:ident, $reader:ident, $ty:ty);+ $(;)?) => {
        $(
            #[inline]
            pub fn $name(&mut self) -> Option<$ty> {
                let value = $reader(self.bytes, self.position)?;
                self.position += core::mem::size_of::<$ty>();
                Some(value)
            }
        )+
    };
}

impl<'a> Cursor<'a> {
    #[inline]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    #[inline]
    pub fn at(bytes: &'a [u8], position: usize) -> Option<Self> {
        (position <= bytes.len()).then_some(Self { bytes, position })
    }

    #[inline]
    pub const fn position(&self) -> usize {
        self.position
    }

    #[inline]
    pub fn remaining_len(&self) -> usize {
        self.bytes.len() - self.position
    }

    #[inline]
    pub fn is_done(&self) -> bool {
        self.position == self.bytes.len()
    }

    #[inline]
    pub fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }

    #[inline]
    pub fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let bytes = slice(self.bytes, self.position, size)?;
        self.position += size;
        Some(bytes)
    }

    #[inline]
    pub fn skip(&mut self, size: usize) -> Option<()> {
        self.take(size).map(|_| ())
    }

    #[inline]
    pub fn read_u8(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }

    cursor_readers! {
        read_u16_le, read_u16_le, u16;
        read_i16_le, read_i16_le, i16;
        read_u32_le, read_u32_le, u32;
        read_i32_le, read_i32_le, i32;
        read_u64_le, read_u64_le, u64;
        read_i64_le, read_i64_le, i64;
        read_u16_be, read_u16_be, u16;
        read_i16_be, read_i16_be, i16;
        read_u32_be, read_u32_be, u32;
        read_i32_be, read_i32_be, i32;
        read_u64_be, read_u64_be, u64;
        read_i64_be, read_i64_be, i64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_reject_truncation_and_arithmetic_overflow() {
        let bytes = [0; 8];
        assert_eq!(range_end(&bytes, 3, 5), Some(8));
        assert_eq!(range_end(&bytes, 4, 5), None);
        assert_eq!(range_end(&bytes, usize::MAX, 1), None);
        assert_eq!(array_end(&bytes, 0, 2, 4), Some(8));
        assert_eq!(array_end(&bytes, 0, usize::MAX, 2), None);
        assert_eq!(slice_u64(&bytes, 2, 6), Some(&bytes[2..]));
        assert_eq!(slice_u64(&bytes, u64::MAX, 1), None);
    }

    #[test]
    fn pod_reads_are_unaligned_and_checked() {
        let bytes = [0xff, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(pod::<[u8; 4]>(&bytes, 1), Some([1, 2, 3, 4]));
        assert_eq!(pod::<[u8; 4]>(&bytes, 6), None);
    }

    #[test]
    fn integer_reads_obey_endianness() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(read_u16_le(&bytes, 0), Some(0x0201));
        assert_eq!(read_u32_be(&bytes, 0), Some(0x0102_0304));
        assert_eq!(read_u64_le(&bytes, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(read_u64_be(&bytes, 1), None);
    }

    #[test]
    fn cursor_advances_only_after_complete_reads() {
        let bytes = [1, 2, 3, 4, 5];
        let mut cursor = Cursor::at(&bytes, 1).unwrap();
        assert_eq!(cursor.read_u16_le(), Some(0x0302));
        assert_eq!(cursor.position(), 3);
        assert_eq!(cursor.read_u32_le(), None);
        assert_eq!(cursor.position(), 3);
        assert_eq!(cursor.take(2), Some(&bytes[3..]));
        assert!(cursor.is_done());
    }
}
