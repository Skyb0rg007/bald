//! Allocation-free checked reads from untrusted binary input.
//!
//! Format parsers attach their own diagnostics; this crate owns the common
//! overflow, bounds, unaligned-Pod, and endian-decoding contracts. All helpers
//! are inline so using them at hot input boundaries has the same shape as the
//! hand-written checks they replace.

#![no_std]
#![forbid(unsafe_code)]

mod nul_strings;
pub use nul_strings::NulStrings;

mod leb128;
pub use leb128::{Leb128Error, read_sleb128, read_uleb128};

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

/// A borrowed fixed-width record whose complete byte range has already been
/// checked. Format-specific views can make their field accessors infallible:
/// malformed input is rejected here, instead of relying on a distant bounds
/// check to justify `unwrap()` at every field read.
#[derive(Clone, Copy)]
pub struct FixedRecord<'a, const N: usize> {
    bytes: &'a [u8; N],
}

impl<'a, const N: usize> FixedRecord<'a, N> {
    /// Interpret an exact-size slice as one record.
    #[inline(always)]
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        Some(Self {
            bytes: bytes.try_into().ok()?,
        })
    }

    /// Borrow one record at `offset` after checking its complete range.
    #[inline(always)]
    pub fn at(bytes: &'a [u8], offset: usize) -> Option<Self> {
        Self::new(slice(bytes, offset, N)?)
    }

    #[inline(always)]
    pub const fn bytes(self) -> &'a [u8; N] {
        self.bytes
    }

    #[inline(always)]
    pub fn copied(self) -> [u8; N] {
        *self.bytes
    }

    #[inline(always)]
    pub const fn u8<const OFFSET: usize>(self) -> u8 {
        self.bytes[OFFSET]
    }

    #[inline(always)]
    pub const fn u16_le<const OFFSET: usize>(self) -> u16 {
        u16::from_le_bytes([self.bytes[OFFSET], self.bytes[OFFSET + 1]])
    }

    #[inline(always)]
    pub const fn i16_le<const OFFSET: usize>(self) -> i16 {
        i16::from_le_bytes([self.bytes[OFFSET], self.bytes[OFFSET + 1]])
    }

    #[inline(always)]
    pub const fn u32_le<const OFFSET: usize>(self) -> u32 {
        u32::from_le_bytes([
            self.bytes[OFFSET],
            self.bytes[OFFSET + 1],
            self.bytes[OFFSET + 2],
            self.bytes[OFFSET + 3],
        ])
    }

    #[inline(always)]
    pub const fn u64_le<const OFFSET: usize>(self) -> u64 {
        u64::from_le_bytes([
            self.bytes[OFFSET],
            self.bytes[OFFSET + 1],
            self.bytes[OFFSET + 2],
            self.bytes[OFFSET + 3],
            self.bytes[OFFSET + 4],
            self.bytes[OFFSET + 5],
            self.bytes[OFFSET + 6],
            self.bytes[OFFSET + 7],
        ])
    }

    #[inline(always)]
    pub const fn i64_le<const OFFSET: usize>(self) -> i64 {
        i64::from_le_bytes([
            self.bytes[OFFSET],
            self.bytes[OFFSET + 1],
            self.bytes[OFFSET + 2],
            self.bytes[OFFSET + 3],
            self.bytes[OFFSET + 4],
            self.bytes[OFFSET + 5],
            self.bytes[OFFSET + 6],
            self.bytes[OFFSET + 7],
        ])
    }

    #[inline(always)]
    pub const fn u32_be<const OFFSET: usize>(self) -> u32 {
        u32::from_be_bytes([
            self.bytes[OFFSET],
            self.bytes[OFFSET + 1],
            self.bytes[OFFSET + 2],
            self.bytes[OFFSET + 3],
        ])
    }

    #[inline(always)]
    pub const fn u64_be<const OFFSET: usize>(self) -> u64 {
        u64::from_be_bytes([
            self.bytes[OFFSET],
            self.bytes[OFFSET + 1],
            self.bytes[OFFSET + 2],
            self.bytes[OFFSET + 3],
            self.bytes[OFFSET + 4],
            self.bytes[OFFSET + 5],
            self.bytes[OFFSET + 6],
            self.bytes[OFFSET + 7],
        ])
    }
}

/// A checked, zero-copy table of complete fixed-width records.
#[derive(Clone, Copy)]
pub struct FixedRecordTable<'a, const N: usize> {
    bytes: &'a [u8],
    len: usize,
}

impl<'a, const N: usize> FixedRecordTable<'a, N> {
    /// Borrow `count` records at `offset`, rejecting arithmetic overflow and
    /// truncated final records once at the table boundary.
    #[inline]
    pub fn new(bytes: &'a [u8], offset: usize, count: usize) -> Option<Self> {
        if N == 0 {
            return None;
        }
        let end = array_end(bytes, offset, count, N)?;
        Some(Self {
            bytes: &bytes[offset..end],
            len: count,
        })
    }

    /// Interpret a whole slice as a table, rejecting a partial final record.
    #[inline]
    pub fn from_bytes(bytes: &'a [u8]) -> Option<Self> {
        if N == 0 || !bytes.len().is_multiple_of(N) {
            return None;
        }
        Some(Self {
            bytes,
            len: bytes.len() / N,
        })
    }

    #[inline(always)]
    pub const fn len(self) -> usize {
        self.len
    }

    #[inline(always)]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    #[inline(always)]
    pub fn get(self, index: usize) -> Option<FixedRecord<'a, N>> {
        if index >= self.len {
            return None;
        }
        FixedRecord::at(self.bytes, index * N)
    }

    #[inline(always)]
    pub fn iter(self) -> FixedRecordIter<'a, N> {
        FixedRecordIter {
            chunks: self.bytes.chunks_exact(N),
        }
    }
}

pub struct FixedRecordIter<'a, const N: usize> {
    chunks: core::slice::ChunksExact<'a, u8>,
}

impl<'a, const N: usize> Iterator for FixedRecordIter<'a, N> {
    type Item = FixedRecord<'a, N>;

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        FixedRecord::new(self.chunks.next()?)
    }

    #[inline(always)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.chunks.size_hint()
    }
}

impl<const N: usize> ExactSizeIterator for FixedRecordIter<'_, N> {}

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
/// keep ownership of diagnostics; this type centralizes position arithmetic
/// and binary decoding.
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

    /// On error, consumed bytes remain consumed, as in the slice decoder.
    #[inline]
    pub fn read_uleb128(&mut self) -> Result<u64, Leb128Error> {
        read_uleb128(self.bytes, &mut self.position)
    }

    #[inline]
    pub fn read_sleb128(&mut self) -> Result<i64, Leb128Error> {
        read_sleb128(self.bytes, &mut self.position)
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
    fn fixed_records_validate_once_and_decode_fields() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        let record = FixedRecord::<8>::at(&bytes, 1).unwrap();
        assert_eq!(record.u16_le::<0>(), 0x0302);
        assert_eq!(record.u32_be::<2>(), 0x0405_0607);
        assert_eq!(record.i64_le::<0>(), 0x0908_0706_0504_0302);
        assert_eq!(record.u8::<7>(), 9);

        let table = FixedRecordTable::<4>::new(&bytes, 1, 2).unwrap();
        assert_eq!(table.len(), 2);
        let mut records = table.iter();
        assert_eq!(records.next().map(|r| r.u32_le::<0>()), Some(0x0504_0302));
        assert_eq!(records.next().map(|r| r.u32_le::<0>()), Some(0x0908_0706));
        assert!(records.next().is_none());
        assert!(FixedRecordTable::<4>::from_bytes(&bytes).is_none());
        assert!(FixedRecordTable::<0>::from_bytes(&[]).is_none());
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
