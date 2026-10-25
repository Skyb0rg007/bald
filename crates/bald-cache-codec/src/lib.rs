//! Small wire primitives for linker snapshots. Counts use little-endian u64;
//! blobs use a count followed by raw bytes. Executable identity, checksums and
//! semantic validation belong to each snapshot format.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
pub mod indices;
use alloc::string::String;
use alloc::vec::Vec;

#[inline]
pub fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
pub fn write_usize(out: &mut Vec<u8>, value: usize) {
    write_u64(out, value as u64);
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
        usize::try_from(self.word()?).ok()
    }

    /// Read a full-width value independently of the host's pointer width.
    #[inline]
    pub fn word(&mut self) -> Option<u64> {
        self.0.read_u64_le()
    }

    /// Reads a record count, rejecting counts the remaining bytes cannot hold
    /// at `min_record_len` bytes each so callers may preallocate safely.
    #[inline]
    pub fn count(&mut self, min_record_len: usize) -> Option<usize> {
        let n = self.num()?;
        (n <= self.remaining_len() / min_record_len).then_some(n)
    }

    /// Decode a counted collection after bounding its allocation by the
    /// remaining input. Each record must use at least `min_record_len` bytes.
    #[inline]
    pub fn list<T>(
        &mut self,
        min_record_len: usize,
        mut read: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let count = self.count(min_record_len)?;
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            records.push(read(self)?);
        }
        Some(records)
    }

    /// Reads a boolean stored as a count of exactly 0 or 1.
    #[inline]
    pub fn flag(&mut self) -> Option<bool> {
        match self.num()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// Reads a counted list of `(start, end)` pairs, each ordered and ending
    /// at or before `limit`.
    pub fn ranges(&mut self, limit: usize) -> Option<Vec<(usize, usize)>> {
        let count = self.count(16)?;
        if count == 0 {
            return Some(Vec::new());
        }
        if count == 1 {
            let start = self.num()?;
            let end = self.num()?;
            return (start <= end && end <= limit).then(|| Vec::from([(start, end)]));
        }
        // count() proves this complete block fits, including on 32-bit hosts.
        let bytes = &self.remaining()[..count * 16];
        let mut records = Vec::with_capacity(count);
        for (index, pair) in bytes.as_chunks::<16>().0.iter().enumerate() {
            let Ok(start) = usize::try_from(u64::from_le_bytes(pair[..8].try_into().unwrap()))
            else {
                self.take(index * 16 + 8)?;
                return None;
            };
            let Ok(end) = usize::try_from(u64::from_le_bytes(pair[8..].try_into().unwrap())) else {
                self.take((index + 1) * 16)?;
                return None;
            };
            if start > end || end > limit {
                // Match the scalar decoder's cursor on malformed records too.
                self.take((index + 1) * 16)?;
                return None;
            }
            records.push((start, end));
        }
        self.take(count * 16)?;
        Some(records)
    }

    #[inline]
    pub fn blob(&mut self) -> Option<&'a [u8]> {
        let size = self.num()?;
        self.take(size)
    }

    /// Read a counted UTF-8 string, allocating only after validation.
    #[inline]
    pub fn string(&mut self) -> Option<String> {
        Some(core::str::from_utf8(self.blob()?).ok()?.into())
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
    fn counted_records_preserve_full_width_values_and_reject_bad_counts() {
        let mut bytes = Vec::new();
        write_usize(&mut bytes, 2);
        write_u64(&mut bytes, 0);
        write_u64(&mut bytes, u64::MAX);
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(cursor.list(8, Cursor::word), Some(Vec::from([0, u64::MAX])));
        assert!(cursor.is_done());
        for count in [3, u64::MAX] {
            bytes[..8].copy_from_slice(&count.to_le_bytes());
            let mut called = false;
            assert_eq!(
                Cursor::new(&bytes).list(8, |_| {
                    called = true;
                    Some(0u64)
                }),
                None
            );
            assert!(!called);
        }
        bytes[..8].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            Cursor::new(&bytes).list(8, |c| u32::try_from(c.word()?).ok()),
            None
        );
    }

    #[test]
    fn strings_validate_utf8_and_lengths() {
        let mut bytes = Vec::new();
        write_blob(&mut bytes, "résumé".as_bytes());
        write_blob(&mut bytes, b"");
        write_blob(&mut bytes, &[0xff]);
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(cursor.string().as_deref(), Some("résumé"));
        assert_eq!(cursor.string().as_deref(), Some(""));
        assert_eq!(cursor.string(), None);
        assert!(cursor.is_done());
        assert_eq!(Cursor::new(&u64::MAX.to_le_bytes()).string(), None);
    }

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

    #[test]
    fn counts_and_flags_reject_impossible_values() {
        let mut bytes = Vec::new();
        for value in [2, 1, 0, 2] {
            write_usize(&mut bytes, value);
        }
        let mut cursor = Cursor::new(&bytes);
        // Two records of 12 bytes fit in the 24 bytes that follow the count;
        // two of 13 do not.
        assert_eq!(cursor.count(12), Some(2));
        assert_eq!(cursor.flag(), Some(true));
        assert_eq!(cursor.flag(), Some(false));
        assert_eq!(cursor.flag(), None);
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(cursor.count(13), None);

        let mut bytes = Vec::new();
        for value in [2, 0, 3, 3, 4] {
            write_usize(&mut bytes, value);
        }
        assert_eq!(
            Cursor::new(&bytes).ranges(4),
            Some(Vec::from([(0, 3), (3, 4)]))
        );
        assert_eq!(Cursor::new(&bytes).ranges(3), None);
        bytes[8] = 4;
        assert_eq!(Cursor::new(&bytes).ranges(4), None);
    }
}
