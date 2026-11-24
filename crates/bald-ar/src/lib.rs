//! Shared ar container primitives. Dialect adapters retain symbol-index policy,
//! thin-member loading, text conversion and tolerance of incomplete padding.
#![no_std]
#![forbid(unsafe_code)]

pub const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";
pub const THIN_MAGIC: &[u8] = b"!<thin>\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    Truncated,
    InvalidTrailer,
}

pub struct Header<'a> {
    bytes: &'a [u8],
    body_start: usize,
}

/// A regular archive entry. GNU index and name-table entries have no name;
/// BSD symbol-index names are left to the caller's policy.
pub struct Member<'a> {
    pub name: Option<&'a [u8]>,
    pub data: &'a [u8],
    /// Payload offset, excluding an inline BSD name.
    pub offset: usize,
    /// Aligned next header position; a missing final pad is not checked.
    pub next: usize,
}

impl<'a> Header<'a> {
    #[inline]
    pub fn at(data: &'a [u8], offset: usize) -> Result<Self, HeaderError> {
        let bytes = bald_binary_read::slice(data, offset, 60).ok_or(HeaderError::Truncated)?;
        if &bytes[58..60] != b"`\n" {
            return Err(HeaderError::InvalidTrailer);
        }
        Ok(Self { bytes, body_start: offset + 60 })
    }
    #[inline]
    pub fn name_field(&self) -> &'a [u8] {
        &self.bytes[..16]
    }
    #[inline]
    pub fn size_field(&self) -> &'a [u8] {
        &self.bytes[48..58]
    }
    #[inline]
    pub fn body_start(&self) -> usize {
        self.body_start
    }

    /// Decode an inline GNU/BSD member, updating GNU long names when needed.
    /// Names stay bytes so adapters retain UTF-8 and empty-name policies.
    pub fn regular_member(&self, archive: &'a [u8], long_names: &mut &'a [u8]) -> Option<Member<'a>> {
        let size = decimal_field(self.size_field())?;
        let mut offset = self.body_start;
        let mut data = member_body(archive, offset, size)?;
        let field = self.name_field();
        let name = if let Some(length) = field.strip_prefix(b"#1/") {
            let length = decimal_field(length)?;
            let raw = data.get(..length)?;
            let end = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            data = data.get(length..)?;
            offset = offset.checked_add(length)?;
            Some(&raw[..end])
        } else if field.starts_with(b"//") {
            *long_names = data;
            None
        } else if field.starts_with(b"/ ") || field.starts_with(b"/SYM64/") {
            None
        } else {
            Some(gnu_member_name(field, long_names)?)
        };
        Some(Member { name, data, offset, next: next_member(self.body_start, size)? })
    }
}

#[inline]
pub fn member_body(data: &[u8], start: usize, size: usize) -> Option<&[u8]> {
    bald_binary_read::slice(data, start, size)
}

#[inline]
pub fn align2(value: usize) -> Option<usize> {
    value.checked_add(1).map(|next| next & !1)
}

/// Return the two-byte-aligned next header position. The adapter decides
/// whether a missing final padding byte is acceptable.
#[inline]
pub fn next_member(body_start: usize, stored_size: usize) -> Option<usize> {
    align2(body_start.checked_add(stored_size)?)
}

/// Prefer the GNU /newline terminator, then the caller's dialect fallback.
#[inline]
pub fn long_name_end(entry: &[u8], fallback: u8) -> Option<usize> {
    if fallback == 0 {
        // Stop at the first GNU terminator or NUL. Looking for NUL first
        // would rescan the remaining GNU name table for every member.
        return memchr::memchr2_iter(0, b'\n', entry).find_map(|at| {
            if entry[at] == 0 {
                Some(at)
            } else if at > 0 && entry[at - 1] == b'/' {
                Some(at - 1)
            } else {
                None
            }
        });
    }
    // Search newline candidates directly: constructing a substring finder
    // costs more than scanning short GNU names. A bare newline retains the
    // dialect's fallback precedence only after all /newline candidates fail.
    memchr::memchr_iter(b'\n', entry)
        .find(|&at| at > 0 && entry[at - 1] == b'/')
        .map(|at| at - 1)
        .or_else(|| memchr::memchr(fallback, entry))
}

/// A GNU member's name: "/<digits>" indexes the long-name table, whose
/// entries end in "/\n" (a thin member's name is a path, so the first '/'
/// does not end it); a short name ends at its '/' or before its padding.
/// `None` when the long-name reference is malformed or out of range.
pub fn gnu_member_name<'a>(field: &'a [u8], long_names: &'a [u8]) -> Option<&'a [u8]> {
    if let Some(rest) = field.strip_prefix(b"/") {
        // Only the digits are the offset, as with bfd's `strtol`: GNU ar pads
        // some thin-archive references with a trailing '/' after the spaces.
        let entry = long_names.get(leading_decimal(rest)?..)?;
        let end = long_name_end(entry, b'\n').unwrap_or(entry.len());
        return Some(&entry[..end]);
    }
    let end = field
        .iter()
        .position(|&b| b == b'/')
        .unwrap_or_else(|| field.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1));
    Some(&field[..end])
}

#[inline]
fn decimal_prefix(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0usize;
    let mut count = 0;
    while count < bytes.len() && bytes[count].is_ascii_digit() {
        value = value.checked_mul(10)?.checked_add((bytes[count] - b'0') as usize)?;
        count += 1;
    }
    (count != 0).then_some((value, count))
}

/// GNU long-name references permit suffixes after the initial digits.
#[inline]
pub(crate) fn leading_decimal(bytes: &[u8]) -> Option<usize> {
    decimal_prefix(bytes).map(|(value, _)| value)
}

/// Strict space-padded decimal used by GNU/BSD member sizes and BSD names.
#[inline]
pub fn decimal_field(bytes: &[u8]) -> Option<usize> {
    let (value, count) = decimal_prefix(bytes)?;
    bytes[count..].iter().all(|&b| b == b' ').then_some(value)
}

/// The names a GNU archive's symbol map (`/` or `/SYM64/`, its first
/// member) lists, with each defining member's header offset; `None` when
/// the archive has no such map.
pub fn gnu_symbols(archive: &[u8]) -> Option<impl Iterator<Item = (&[u8], usize)>> {
    let header = Header::at(archive, ARCHIVE_MAGIC.len()).ok()?;
    let width = match header.name_field() {
        f if f.starts_with(b"/ ") => 4,
        f if f.starts_with(b"/SYM64/") => 8,
        _ => return None,
    };
    let table = member_body(archive, header.body_start(), decimal_field(header.size_field())?)?;
    let word = move |at: usize| -> Option<usize> {
        table.get(at..at + width)?.iter().try_fold(0usize, |value, &b| Some(value.checked_mul(256)? | b as usize))
    };
    let count = word(0)?;
    let names = table.get(width.checked_mul(count.checked_add(1)?)?..)?;
    let mut rest = names;
    Some((0..count).map_while(move |slot| {
        let end = memchr::memchr(0, rest)?;
        let name = &rest[..end];
        rest = &rest[end + 1..];
        Some((name, word(width * (slot + 1))?))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_headers_bodies_and_padding() {
        let mut bytes = [b' '; 63];
        bytes[58..60].copy_from_slice(b"`\n");
        let header = Header::at(&bytes, 0).unwrap();
        assert_eq!(header.body_start(), 60);
        assert_eq!(member_body(&bytes, 60, 3), Some(&bytes[60..]));
        assert_eq!(member_body(&bytes, 60, 4), None);
        assert_eq!(next_member(60, 3), Some(64));
        assert_eq!(next_member(60, 0), Some(60));
        assert_eq!(next_member(usize::MAX, 1), None);
        assert!(matches!(Header::at(&bytes, usize::MAX), Err(HeaderError::Truncated)));
        assert!(matches!(Header::at(&bytes[..59], 0), Err(HeaderError::Truncated)));
        bytes[59] = 0;
        assert!(matches!(Header::at(&bytes, 0), Err(HeaderError::InvalidTrailer)));
    }

    #[test]
    fn decimal_and_long_name_dialects_stay_distinct() {
        assert_eq!(decimal_field(b"123   "), Some(123));
        assert_eq!(decimal_field(b"123 /"), None);
        assert_eq!(decimal_field(b" 123"), None);
        assert_eq!(leading_decimal(b"123 /"), Some(123));
        assert_eq!(leading_decimal(b"999999999999999999999999999999999"), None);
        assert_eq!(long_name_end(b"dir/a.o/\n", 0), Some(7));
        assert_eq!(long_name_end(b"dir/a.o\0", 0), Some(7));
        assert_eq!(long_name_end(b"dir/a.o\0", b'\n'), None);
        assert_eq!(long_name_end(b"dir/a.o\n", b'\n'), Some(7));
    }
    #[test]
    fn nul_terminated_names_do_not_consume_later_gnu_entries() {
        assert_eq!(long_name_end(b"first.o\0second.o/\n", 0), Some(7));
        assert_eq!(long_name_end(b"dir/new\nline.o/\n", b'\n'), Some(14));
    }
}

#[cfg(test)]
mod symbol_map_tests {
    extern crate std;
    use super::{ARCHIVE_MAGIC, gnu_symbols};
    use std::string::ToString;
    use std::vec::Vec;

    #[test]
    fn gnu_symbol_maps_name_their_members() {
        let mut table = 2u32.to_be_bytes().to_vec();
        table.extend(100u32.to_be_bytes());
        table.extend(200u32.to_be_bytes());
        table.extend(b"foo\0bar\0");
        let mut archive = ARCHIVE_MAGIC.to_vec();
        let mut header = [b' '; 60];
        header[0] = b'/';
        let size = table.len().to_string();
        header[48..48 + size.len()].copy_from_slice(size.as_bytes());
        header[58..].copy_from_slice(b"`\n");
        archive.extend(header);
        archive.extend(&table);
        let names: Vec<_> = gnu_symbols(&archive).unwrap().collect();
        assert_eq!(names, [(&b"foo"[..], 100), (&b"bar"[..], 200)]);
        assert!(gnu_symbols(ARCHIVE_MAGIC).is_none());
    }
}
