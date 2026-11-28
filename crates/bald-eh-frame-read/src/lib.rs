//! Checked, zero-copy framing of `.eh_frame` sections: each record's
//! length, CIE id or CIE pointer, and bytes. Record contents are left to the
//! caller, except for the FDE pointer encoding a CIE's augmentation
//! declares, which [`augmentation::fde_encoding`] reads.

use bald_binary_read::{read_u32_le, read_u64_le};
use std::fmt;

/// A record's length encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// A four-byte length and a four-byte CIE id or pointer.
    Dwarf32,
    /// The escape `0xffffffff`, an eight-byte length, and an eight-byte CIE
    /// id or pointer.
    Dwarf64,
}

/// The byte order of a section's lengths and ids: its target's.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Endian {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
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

/// One CIE or FDE: its bytes, from its length field to its end, and its
/// framing fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    offset: usize,
    bytes: &'a [u8],
    id: u64,
    format: Format,
    id_offset: usize,
}

impl<'a> Record<'a> {
    /// Offset of the record's length field within the section.
    #[inline]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Offset just past the record within the section.
    #[inline]
    pub const fn end(self) -> usize {
        self.offset + self.bytes.len()
    }

    /// The record's whole length, its length field included.
    #[inline]
    pub const fn total_len(self) -> usize {
        self.bytes.len()
    }

    /// The record's whole bytes, its length field included.
    #[inline]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// The CIE id or FDE pointer field: zero for a CIE, otherwise the
    /// distance back from that field to the FDE's CIE.
    #[inline]
    pub const fn id(self) -> u64 {
        self.id
    }

    /// Whether the record is a CIE: its id is zero.
    #[inline]
    pub const fn is_cie(self) -> bool {
        self.id == 0
    }

    /// Whether the record is an FDE: its id is not zero.
    #[inline]
    pub const fn is_fde(self) -> bool {
        self.id != 0
    }

    /// The record's length encoding.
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

/// What [`Records`] yields at each position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry<'a> {
    /// A CIE or FDE.
    Record(Record<'a>),
    /// A zero length field, which ends a section's records for an unwinder.
    /// Records may follow it, as in a linked section.
    Terminator {
        /// Offset of the zero length field within the section.
        offset: usize,
    },
}

/// Why a record cannot be framed, and the section offset of that record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    offset: usize,
    kind: ErrorKind,
}

impl Error {
    /// Offset of the failing record in the section.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// What went wrong.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

/// What is wrong with a record's framing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// Fewer than four bytes remain for the initial length.
    TruncatedLength,
    /// Fewer than eight bytes remain for a DWARF64 extended length.
    TruncatedExtendedLength,
    /// The initial length is one of DWARF's reserved values.
    ReservedInitialLength(u32),
    /// The record is too short to hold its CIE id or CIE pointer.
    RecordTooShort {
        /// The length the record declares.
        length: u64,
        /// The bytes its CIE id or CIE pointer needs: 4, or 8 for DWARF64.
        id_size: usize,
    },
    /// The record runs past the end of the section.
    RecordOverrun {
        /// The length the record declares.
        length: u64,
    },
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

/// The iterator [`records`] returns. It stops at the end of the section, at
/// a short all-zero tail (alignment padding), or after yielding an error.
pub struct Records<'a> {
    bytes: &'a [u8],
    offset: usize,
    failed: bool,
    /// The section is a big-endian target's: its lengths and ids are too.
    big: bool,
}

/// The records of a section, in order. The byte order only selects a byte
/// swap of the two framing fields; nothing else here reads content.
#[inline]
pub const fn records(bytes: &[u8], endian: Endian) -> Records<'_> {
    Records { bytes, offset: 0, failed: false, big: matches!(endian, Endian::Big) }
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
        let Some(total) = usize::try_from(length).ok().and_then(|length| prefix_size.checked_add(length)) else {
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
        Some(Ok(Entry::Record(Record { offset: start, bytes, id, format, id_offset })))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_dwarf32_records_without_copying() {
        let bytes = [4, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 4, 0, 0, 0, 1, 2, 3, 4];
        let entries: Vec<_> = records(&bytes, Endian::Little).collect::<Result<_, _>>().unwrap();
        let Entry::Record(cie) = entries[0] else { panic!("expected CIE") };
        let Entry::Record(fde) = entries[1] else { panic!("expected FDE") };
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
        let Entry::Record(record) = records(&bytes, Endian::Little).next().unwrap().unwrap() else {
            panic!("expected record")
        };
        assert_eq!(record.format(), Format::Dwarf64);
        assert_eq!(record.id(), 7);
        assert_eq!(record.body(), &[1, 2, 3, 4]);
    }

    #[test]
    fn continues_after_terminators() {
        let bytes = [0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0];
        let mut entries = records(&bytes, Endian::Little);
        assert_eq!(entries.next().unwrap().unwrap(), Entry::Terminator { offset: 0 });
        assert!(matches!(
            entries.next().unwrap().unwrap(),
            Entry::Record(record) if record.is_cie()
        ));
    }

    #[test]
    fn rejects_reserved_and_truncated_lengths() {
        let reserved = 0xffff_fff0u32.to_le_bytes();
        assert!(matches!(
            records(&reserved, Endian::Little).next().unwrap(),
            Err(Error { kind: ErrorKind::ReservedInitialLength(_), .. })
        ));
        assert!(matches!(
            records(&[1, 2, 3], Endian::Little).next().unwrap(),
            Err(Error { kind: ErrorKind::TruncatedLength, .. })
        ));
        let truncated_extended = u32::MAX.to_le_bytes();
        assert!(matches!(
            records(&truncated_extended, Endian::Little).next().unwrap(),
            Err(Error { kind: ErrorKind::TruncatedExtendedLength, .. })
        ));
        let too_short = [2, 0, 0, 0, 0, 0];
        assert!(matches!(
            records(&too_short, Endian::Little).next().unwrap(),
            Err(Error { kind: ErrorKind::RecordTooShort { .. }, .. })
        ));
        let overrun = [8, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            records(&overrun, Endian::Little).next().unwrap(),
            Err(Error { kind: ErrorKind::RecordOverrun { .. }, .. })
        ));
    }

    #[test]
    fn ignores_short_zero_alignment_tail() {
        let bytes = [4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(records(&bytes, Endian::Little).count(), 1);
    }
}

/// CIE augmentation strings and the FDE pointer encoding they declare.
pub mod augmentation;
