//! Checked, zero-copy framing for `.eh_frame` records.

use bald_binary_read::{read_u32_le, read_u64_le};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Dwarf32,
    Dwarf64,
}

impl Format {
    #[inline]
    const fn id_size(self) -> usize {
        match self {
            Self::Dwarf32 => 4,
            Self::Dwarf64 => 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    offset: usize,
    bytes: &'a [u8],
    id: u64,
    format: Format,
    id_offset: usize,
}

impl<'a> Record<'a> {
    #[inline]
    pub const fn offset(self) -> usize {
        self.offset
    }

    #[inline]
    pub const fn end(self) -> usize {
        self.offset + self.bytes.len()
    }

    #[inline]
    pub const fn total_len(self) -> usize {
        self.bytes.len()
    }

    #[inline]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    #[inline]
    pub const fn id(self) -> u64 {
        self.id
    }

    #[inline]
    pub const fn is_cie(self) -> bool {
        self.id == 0
    }

    #[inline]
    pub const fn is_fde(self) -> bool {
        self.id != 0
    }

    #[inline]
    pub const fn format(self) -> Format {
        self.format
    }

    /// Offset of the CIE-id/FDE-pointer field within the section.
    #[inline]
    pub const fn id_offset(self) -> usize {
        self.id_offset
    }

    /// Bytes after the CIE-id/FDE-pointer field.
    #[inline]
    pub fn body(self) -> &'a [u8] {
        &self.bytes[self.id_offset - self.offset + self.format.id_size()..]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry<'a> {
    Record(Record<'a>),
    Terminator { offset: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    offset: usize,
    kind: ErrorKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    TruncatedLength,
    TruncatedExtendedLength,
    ReservedInitialLength(u32),
    RecordTooShort { length: u64, id_size: usize },
    RecordOverrun { length: u64 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, ".eh_frame record at offset {}: ", self.offset)?;
        match self.kind {
            ErrorKind::TruncatedLength => f.write_str("truncated initial length"),
            ErrorKind::TruncatedExtendedLength => f.write_str("truncated extended length"),
            ErrorKind::ReservedInitialLength(length) => {
                write!(f, "reserved initial length 0x{length:08x}")
            }
            ErrorKind::RecordTooShort { length, id_size } => {
                write!(f, "length {length} is shorter than the {id_size}-byte id")
            }
            ErrorKind::RecordOverrun { length } => {
                write!(f, "length {length} overruns the section")
            }
        }
    }
}

impl std::error::Error for Error {}

pub struct Records<'a> {
    bytes: &'a [u8],
    offset: usize,
    failed: bool,
    /// The section is a big-endian target's: its lengths and ids are too.
    big: bool,
}

#[inline]
pub const fn records(bytes: &[u8]) -> Records<'_> {
    records_in(bytes, false)
}

/// Records of a section in the given byte order. The order only selects a
/// byte swap of the two framing fields; nothing else here reads content.
#[inline]
pub const fn records_in(bytes: &[u8], big: bool) -> Records<'_> {
    Records {
        bytes,
        offset: 0,
        failed: false,
        big,
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Entry<'a>, Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.offset == self.bytes.len() {
            return None;
        }
        let start = self.offset;
        let Some(initial) = self.u32(start) else {
            // A short zero tail is alignment padding, not a record.
            if self.bytes[start..].iter().all(|&byte| byte == 0) {
                self.failed = true;
                return None;
            }
            return Some(self.fail(start, ErrorKind::TruncatedLength));
        };
        if initial == 0 {
            self.offset += 4;
            return Some(Ok(Entry::Terminator { offset: start }));
        }

        let (format, length, id_offset) = if initial == u32::MAX {
            let length_offset = start + 4;
            let Some(length) = self.u64(length_offset) else {
                return Some(self.fail(start, ErrorKind::TruncatedExtendedLength));
            };
            (Format::Dwarf64, length, length_offset + 8)
        } else if initial >= 0xffff_fff0 {
            return Some(self.fail(start, ErrorKind::ReservedInitialLength(initial)));
        } else {
            (Format::Dwarf32, initial as u64, start + 4)
        };
        let id_size = format.id_size();
        if length < id_size as u64 {
            return Some(self.fail(start, ErrorKind::RecordTooShort { length, id_size }));
        }
        let prefix_size = id_offset - start;
        let Some(total) = usize::try_from(length)
            .ok()
            .and_then(|length| prefix_size.checked_add(length))
        else {
            return Some(self.fail(start, ErrorKind::RecordOverrun { length }));
        };
        let Some(end) = start.checked_add(total) else {
            return Some(self.fail(start, ErrorKind::RecordOverrun { length }));
        };
        let Some(bytes) = self.bytes.get(start..end) else {
            return Some(self.fail(start, ErrorKind::RecordOverrun { length }));
        };
        let id = match format {
            Format::Dwarf32 => self.u32(id_offset).map(u64::from),
            Format::Dwarf64 => self.u64(id_offset),
        };
        let Some(id) = id else {
            return Some(self.fail(start, ErrorKind::RecordOverrun { length }));
        };
        self.offset = end;
        Some(Ok(Entry::Record(Record {
            offset: start,
            bytes,
            id,
            format,
            id_offset,
        })))
    }
}

impl Records<'_> {
    #[inline]
    fn u32(&self, at: usize) -> Option<u32> {
        read_u32_le(self.bytes, at).map(|v| if self.big { v.swap_bytes() } else { v })
    }

    #[inline]
    fn u64(&self, at: usize) -> Option<u64> {
        read_u64_le(self.bytes, at).map(|v| if self.big { v.swap_bytes() } else { v })
    }

    #[inline]
    fn fail<'a>(&mut self, offset: usize, kind: ErrorKind) -> Result<Entry<'a>, Error> {
        self.failed = true;
        Err(Error { offset, kind })
    }
}

/// Framing needed when folding inter-input padding into the last record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSpan {
    pub offset: usize,
    pub end: usize,
    pub format: Format,
}

/// Find the last record without decoding every CIE/FDE identifier or copying
/// complete records. Exceptional encodings keep the checked iterator's errors.
pub fn last_record_span(bytes: &[u8], big: bool) -> Result<Option<RecordSpan>, Error> {
    let mut tail = bytes;
    let mut last = None;
    loop {
        let before = tail.len();
        let mut last_before = before;
        while let Some(prefix) = tail.first_chunk::<4>() {
            let length = if big {
                u32::from_be_bytes(*prefix)
            } else {
                u32::from_le_bytes(*prefix)
            };
            let total = u64::from(length) + 4;
            if !(4..0xffff_fff0).contains(&length) || total > tail.len() as u64 {
                break;
            }
            // The remaining-slice bound proves total fits usize and the slice.
            last_before = tail.len();
            tail = &tail[total as usize..];
        }
        if tail.len() != before {
            last = Some(RecordSpan {
                offset: bytes.len() - last_before,
                end: bytes.len() - tail.len(),
                format: Format::Dwarf32,
            });
        }
        if tail.is_empty() {
            return Ok(last);
        }
        let mut reader = records_in(bytes, big);
        reader.offset = bytes.len() - tail.len();
        match reader.next() {
            Some(Ok(Entry::Record(record))) => {
                last = Some(RecordSpan {
                    offset: record.offset(),
                    end: record.end(),
                    format: record.format(),
                })
            }
            Some(Ok(Entry::Terminator { .. })) => {}
            Some(Err(error)) => return Err(error),
            None => return Ok(last),
        }
        tail = &bytes[reader.offset..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_dwarf32_records_without_copying() {
        let bytes = [4, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 4, 0, 0, 0, 1, 2, 3, 4];
        let entries: Vec<_> = records(&bytes).collect::<Result<_, _>>().unwrap();
        let Entry::Record(cie) = entries[0] else {
            panic!("expected CIE")
        };
        let Entry::Record(fde) = entries[1] else {
            panic!("expected FDE")
        };
        assert!(cie.is_cie());
        assert!(fde.is_fde());
        assert_eq!(fde.offset(), 8);
        assert_eq!(fde.end(), 20);
        assert_eq!(fde.body(), &[1, 2, 3, 4]);
        assert_eq!(fde.bytes().as_ptr(), bytes[8..].as_ptr());
    }

    #[test]
    fn reads_dwarf64_record() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&12u64.to_le_bytes());
        bytes.extend_from_slice(&7u64.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        let Entry::Record(record) = records(&bytes).next().unwrap().unwrap() else {
            panic!("expected record")
        };
        assert_eq!(record.format(), Format::Dwarf64);
        assert_eq!(record.id(), 7);
        assert_eq!(record.body(), &[1, 2, 3, 4]);
    }

    #[test]
    fn continues_after_terminators() {
        let bytes = [0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0];
        let mut entries = records(&bytes);
        assert_eq!(
            entries.next().unwrap().unwrap(),
            Entry::Terminator { offset: 0 }
        );
        assert!(matches!(
            entries.next().unwrap().unwrap(),
            Entry::Record(record) if record.is_cie()
        ));
    }

    #[test]
    fn rejects_reserved_and_truncated_lengths() {
        let reserved = 0xffff_fff0u32.to_le_bytes();
        assert!(matches!(
            records(&reserved).next().unwrap(),
            Err(Error {
                kind: ErrorKind::ReservedInitialLength(_),
                ..
            })
        ));
        assert!(matches!(
            records(&[1, 2, 3]).next().unwrap(),
            Err(Error {
                kind: ErrorKind::TruncatedLength,
                ..
            })
        ));
        let truncated_extended = u32::MAX.to_le_bytes();
        assert!(matches!(
            records(&truncated_extended).next().unwrap(),
            Err(Error {
                kind: ErrorKind::TruncatedExtendedLength,
                ..
            })
        ));
        let too_short = [2, 0, 0, 0, 0, 0];
        assert!(matches!(
            records(&too_short).next().unwrap(),
            Err(Error {
                kind: ErrorKind::RecordTooShort { .. },
                ..
            })
        ));
        let overrun = [8, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            records(&overrun).next().unwrap(),
            Err(Error {
                kind: ErrorKind::RecordOverrun { .. },
                ..
            })
        ));
    }

    #[test]
    fn ignores_short_zero_alignment_tail() {
        let bytes = [4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(records(&bytes).count(), 1);
    }
    #[test]
    fn last_span_preserves_framing_errors_and_terminal_padding() {
        for big in [false, true] {
            let mut stream = Vec::new();
            for i in 0u32..96 {
                let length = 4 + i % 19;
                stream.extend_from_slice(&if big {
                    length.to_be_bytes()
                } else {
                    length.to_le_bytes()
                });
                stream.extend_from_slice(&[0, 0, 0, 0]);
                stream.extend(std::iter::repeat_n(i as u8, length as usize - 4));
                if i % 11 == 0 {
                    stream.extend_from_slice(&[0; 4]);
                }
            }
            stream.extend_from_slice(&u32::MAX.to_le_bytes());
            stream.extend_from_slice(&if big {
                8u64.to_be_bytes()
            } else {
                8u64.to_le_bytes()
            });
            stream.extend_from_slice(&[0; 8]);
            stream.extend_from_slice(&[0; 7]);
            let expected = |bytes: &[u8]| -> Result<Option<RecordSpan>, Error> {
                let mut last = None;
                for entry in records_in(bytes, big) {
                    if let Entry::Record(r) = entry? {
                        last = Some(RecordSpan {
                            offset: r.offset(),
                            end: r.end(),
                            format: r.format(),
                        });
                    }
                }
                Ok(last)
            };
            for end in 0..=stream.len() {
                assert_eq!(
                    last_record_span(&stream[..end], big),
                    expected(&stream[..end]),
                    "{big}/{end}"
                );
            }
            for malformed in [
                vec![1, 2, 3],
                0xffff_fff0u32.to_le_bytes().to_vec(),
                u32::MAX.to_le_bytes().to_vec(),
            ] {
                assert_eq!(last_record_span(&malformed, big), expected(&malformed));
            }
        }
    }
}

pub mod augmentation;
pub mod relative;

/// Find a zero terminator using only checked record lengths. Partial links
/// need no CIE id, pointer encoding or record-body decoding on this pass.
pub fn terminator_offset(bytes: &[u8], big: bool) -> Option<usize> {
    let mut at = 0usize;
    loop {
        let raw: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        let size = if big {
            u32::from_be_bytes(raw)
        } else {
            u32::from_le_bytes(raw)
        };
        if size == 0 {
            return Some(at);
        }
        let (header, size, minimum) = if size == u32::MAX {
            let raw: [u8; 8] = bytes
                .get(at.checked_add(4)?..at.checked_add(12)?)?
                .try_into()
                .ok()?;
            (
                12,
                usize::try_from(if big {
                    u64::from_be_bytes(raw)
                } else {
                    u64::from_le_bytes(raw)
                })
                .ok()?,
                8,
            )
        } else {
            if size >= 0xfffffff0 {
                return None;
            }
            (4, size as usize, 4)
        };
        if size < minimum {
            return None;
        }
        at = at.checked_add(header)?.checked_add(size)?;
        if at > bytes.len() {
            return None;
        }
    }
}
