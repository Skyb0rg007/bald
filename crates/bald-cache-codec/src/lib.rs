//! Small wire primitives for linker snapshots. Counts use little-endian u64;
//! blobs use a count followed by raw bytes. Executable identity, checksums and
//! semantic validation belong to each snapshot format.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

#[inline]
pub fn write_usize(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u64).to_le_bytes());
}

#[inline]
pub fn write_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    write_usize(out, bytes.len());
    out.extend_from_slice(bytes);
}

pub struct Cursor<'a>(bald_binary_read::Cursor<'a>);

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bald_binary_read::Cursor::new(bytes))
    }

    #[inline]
    pub fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        self.0.take(size)
    }

    #[inline]
    pub fn num(&mut self) -> Option<usize> {
        usize::try_from(self.0.read_u64_le()?).ok()
    }

    #[inline]
    pub fn blob(&mut self) -> Option<&'a [u8]> {
        let size = self.num()?;
        self.take(size)
    }

    #[inline]
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    #[inline]
    pub fn remaining(&self) -> &'a [u8] {
        self.0.remaining()
    }

    #[inline]
    pub fn remaining_len(&self) -> usize {
        self.0.remaining_len()
    }

    #[inline]
    pub fn is_done(&self) -> bool {
        self.0.is_done()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_bytes_and_borrowed_reads_remain_compatible() {
        let mut bytes = Vec::new();
        write_usize(&mut bytes, 0x0102);
        write_blob(&mut bytes, b"abc");
        write_blob(&mut bytes, b"");
        assert_eq!(
            bytes,
            [
                2, 1, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, b'a', b'b', b'c', 0, 0, 0, 0, 0, 0,
                0, 0
            ]
        );
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(cursor.num(), Some(0x0102));
        let blob = cursor.blob().unwrap();
        assert_eq!(blob, b"abc");
        assert_eq!(blob.as_ptr(), bytes[16..].as_ptr());
        assert_eq!(cursor.blob(), Some(b"".as_slice()));
        assert!(cursor.is_done());
        assert_eq!(cursor.array::<16>(), None);
    }

    #[test]
    fn truncated_and_oversized_fields_do_not_overread() {
        for size in 0..8 {
            let bytes = [0; 8];
            let mut cursor = Cursor::new(&bytes[..size]);
            assert_eq!(cursor.num(), None);
            assert_eq!(cursor.remaining_len(), size);
        }
        for length in [1, u64::MAX] {
            let bytes = length.to_le_bytes();
            let mut cursor = Cursor::new(&bytes);
            assert_eq!(cursor.blob(), None);
            assert!(cursor.is_done());
        }
        let mut cursor = Cursor::new(b"123");
        assert_eq!(cursor.array::<4>(), None);
        assert_eq!(cursor.remaining(), b"123");
        assert_eq!(cursor.array::<3>(), Some(*b"123"));
    }
}
