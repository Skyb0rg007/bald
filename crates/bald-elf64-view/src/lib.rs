//! Checked, allocation-free access to an ELF64 little-endian section table.
//!
//! This deliberately stops short of interpreting symbols or relocations. It
//! owns the shared outer-container contract so full object parsing, archive
//! summaries, and fast-relink fingerprints cannot disagree about malformed
//! headers, extended section indexes, or section-name-table bounds.

#![forbid(unsafe_code)]

use std::fmt;
use std::ops::Range;

use bald_elf::{ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, SHN_XINDEX, SHT_STRTAB};
use bald_elf_abi::Shdr;

const ELF64_HEADER_SIZE: usize = 64;
const ELF64_SECTION_HEADER_SIZE: usize = std::mem::size_of::<Shdr>();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    HeaderTooSmall,
    NotElf,
    UnsupportedClass(u8),
    UnsupportedEncoding(u8),
    SectionTableOffsetTooLarge,
    InvalidSectionHeaderSize(u16),
    ExtendedSectionCountMissing,
    SectionCountTooLarge,
    SectionHeadersOutOfBounds,
    SectionNameIndexOutOfBounds { index: usize, count: usize },
    SectionNameTableNotStringTable(u32),
    SectionNameTableOutOfBounds,
    InvalidSectionNameTable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::HeaderTooSmall => f.write_str("file too small to be an ELF file"),
            Self::NotElf => f.write_str("not an ELF file"),
            Self::UnsupportedClass(class) => write!(f, "unsupported ELF class {class}"),
            Self::UnsupportedEncoding(encoding) => {
                write!(f, "unsupported ELF data encoding {encoding}")
            }
            Self::SectionTableOffsetTooLarge => f.write_str("section table offset is too large"),
            Self::InvalidSectionHeaderSize(actual) => write!(
                f,
                "invalid ELF64 section header entry size {actual} (expected {ELF64_SECTION_HEADER_SIZE})"
            ),
            Self::ExtendedSectionCountMissing => {
                f.write_str("extended section count is missing section header 0")
            }
            Self::SectionCountTooLarge => f.write_str("section count is too large"),
            Self::SectionHeadersOutOfBounds => f.write_str("section headers out of bounds"),
            Self::SectionNameIndexOutOfBounds { index, count } => write!(
                f,
                "section-name string-table index {index} is outside {count} sections"
            ),
            Self::SectionNameTableNotStringTable(actual) => write!(
                f,
                "section-name string table has type {actual} (expected SHT_STRTAB)"
            ),
            Self::SectionNameTableOutOfBounds => {
                f.write_str("section-name string table is out of bounds")
            }
            Self::InvalidSectionNameTable => {
                f.write_str("section-name string table must begin and end with a NUL byte")
            }
        }
    }
}

impl std::error::Error for Error {}

/// A fixed-size section header borrowed from a table already proven in-bounds.
#[derive(Clone, Copy)]
pub struct SectionHeader<'a> {
    bytes: &'a [u8; ELF64_SECTION_HEADER_SIZE],
}

macro_rules! field {
    ($name:ident, $type:ty, $start:literal, $end:literal) => {
        #[inline(always)]
        pub fn $name(self) -> $type {
            <$type>::from_le_bytes(self.bytes[$start..$end].try_into().unwrap())
        }
    };
}

impl<'a> SectionHeader<'a> {
    field!(name_offset, u32, 0, 4);
    field!(section_type, u32, 4, 8);
    field!(flags, u64, 8, 16);
    field!(offset, u64, 24, 32);
    field!(size, u64, 32, 40);
    field!(link, u32, 40, 44);
    field!(info, u32, 44, 48);
    field!(entry_size, u64, 56, 64);

    #[inline]
    pub fn file_range(self, file_len: usize) -> Option<Range<usize>> {
        let start = usize::try_from(self.offset()).ok()?;
        let size = usize::try_from(self.size()).ok()?;
        let end = start.checked_add(size).filter(|&end| end <= file_len)?;
        Some(start..end)
    }
}

/// A checked ELF64 little-endian header and its section-name table.
#[derive(Clone, Copy)]
pub struct Elf64View<'a> {
    section_headers: &'a [u8],
    section_names: &'a [u8],
    section_table_offset: usize,
    object_type: u16,
    machine: u16,
}

impl<'a> Elf64View<'a> {
    #[inline(always)]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if data.len() < ELF64_HEADER_SIZE {
            return Err(Error::HeaderTooSmall);
        }
        if data[..4] != ELF_MAGIC {
            return Err(Error::NotElf);
        }
        if data[4] != ELFCLASS64 {
            return Err(Error::UnsupportedClass(data[4]));
        }
        if data[5] != ELFDATA2LSB {
            return Err(Error::UnsupportedEncoding(data[5]));
        }

        let shoff = bald_binary_read::read_u64_le(data, 0x28).unwrap();
        let shoff = usize::try_from(shoff).map_err(|_| Error::SectionTableOffsetTooLarge)?;
        let shentsize = bald_binary_read::read_u16_le(data, 0x3a).unwrap();
        if shoff != 0 && shentsize as usize != ELF64_SECTION_HEADER_SIZE {
            return Err(Error::InvalidSectionHeaderSize(shentsize));
        }

        let encoded_count = bald_binary_read::read_u16_le(data, 0x3c).unwrap();
        let section_count = if encoded_count == 0 && shoff != 0 {
            let first = bald_binary_read::slice(data, shoff, ELF64_SECTION_HEADER_SIZE)
                .ok_or(Error::ExtendedSectionCountMissing)?;
            let count = bald_binary_read::read_u64_le(first, 32).unwrap();
            usize::try_from(count).map_err(|_| Error::SectionCountTooLarge)?
        } else {
            encoded_count as usize
        };
        let section_end =
            bald_binary_read::array_end(data, shoff, section_count, ELF64_SECTION_HEADER_SIZE)
                .ok_or(Error::SectionHeadersOutOfBounds)?;
        let section_headers = &data[shoff..section_end];

        let encoded_name_index = bald_binary_read::read_u16_le(data, 0x3e).unwrap();
        let section_name_index = if encoded_name_index == SHN_XINDEX {
            section_headers
                .get(..ELF64_SECTION_HEADER_SIZE)
                .map(|first| bald_binary_read::read_u32_le(first, 40).unwrap() as usize)
                .unwrap_or(0)
        } else {
            encoded_name_index as usize
        };
        if section_name_index >= section_count {
            return Err(Error::SectionNameIndexOutOfBounds {
                index: section_name_index,
                count: section_count,
            });
        }

        let name_header_offset = section_name_index * ELF64_SECTION_HEADER_SIZE;
        let name_header: &[u8; ELF64_SECTION_HEADER_SIZE] = section_headers
            [name_header_offset..name_header_offset + ELF64_SECTION_HEADER_SIZE]
            .try_into()
            .unwrap();
        let name_header = SectionHeader { bytes: name_header };
        if name_header.section_type() != SHT_STRTAB {
            return Err(Error::SectionNameTableNotStringTable(
                name_header.section_type(),
            ));
        }
        let section_names = name_header
            .file_range(data.len())
            .map(|range| &data[range])
            .ok_or(Error::SectionNameTableOutOfBounds)?;
        if section_names.first() != Some(&0) || section_names.last() != Some(&0) {
            return Err(Error::InvalidSectionNameTable);
        }

        Ok(Self {
            section_headers,
            section_names,
            section_table_offset: shoff,
            object_type: bald_binary_read::read_u16_le(data, 16).unwrap(),
            machine: bald_binary_read::read_u16_le(data, 18).unwrap(),
        })
    }

    #[inline(always)]
    pub fn object_type(self) -> u16 {
        self.object_type
    }

    #[inline(always)]
    pub fn machine(self) -> u16 {
        self.machine
    }

    #[inline(always)]
    pub fn section_table_offset(self) -> usize {
        self.section_table_offset
    }

    #[inline(always)]
    pub fn section_count(self) -> usize {
        self.section_headers.len() / ELF64_SECTION_HEADER_SIZE
    }

    #[inline(always)]
    pub fn section_name_table(self) -> &'a [u8] {
        self.section_names
    }

    #[inline(always)]
    pub fn section_table_bytes(self) -> &'a [u8] {
        self.section_headers
    }

    #[inline(always)]
    pub fn section(self, index: usize) -> Option<SectionHeader<'a>> {
        if index >= self.section_count() {
            return None;
        }
        Some(self.section_at(index))
    }

    /// Access a section after the caller has bounded the index against
    /// `section_count`. Keeping this safe (and retaining a debug assertion)
    /// centralizes the table arithmetic without charging hot whole-table
    /// walks for a redundant release-mode bounds branch.
    #[inline(always)]
    pub fn section_at(self, index: usize) -> SectionHeader<'a> {
        debug_assert!(index < self.section_count());
        // The complete table was checked by `parse`; this fixed-width slice
        // therefore cannot fail or observe a partial header.
        let offset = index * ELF64_SECTION_HEADER_SIZE;
        let bytes = self.section_headers[offset..offset + ELF64_SECTION_HEADER_SIZE]
            .try_into()
            .unwrap();
        SectionHeader { bytes }
    }

    #[inline]
    pub fn section_name(self, section: SectionHeader<'a>) -> Option<&'a [u8]> {
        let rest = self.section_names.get(section.name_offset() as usize..)?;
        let len = rest.iter().position(|&byte| byte == 0)?;
        Some(&rest[..len])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOFF: usize = ELF64_HEADER_SIZE;

    fn elf(section_count: u16, name_index: u16) -> Vec<u8> {
        let names = b"\0.text\0.shstrtab\0";
        let count = usize::from(section_count);
        let name_offset = SHOFF + count * ELF64_SECTION_HEADER_SIZE;
        let mut data = vec![0; name_offset + names.len()];
        data[..6].copy_from_slice(b"\x7fELF\x02\x01");
        data[16..18].copy_from_slice(&1u16.to_le_bytes());
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&(ELF64_SECTION_HEADER_SIZE as u16).to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&section_count.to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&name_index.to_le_bytes());
        let names_header = SHOFF + usize::from(name_index) * ELF64_SECTION_HEADER_SIZE;
        data[names_header..names_header + 4].copy_from_slice(&7u32.to_le_bytes());
        data[names_header + 4..names_header + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        data[names_header + 24..names_header + 32]
            .copy_from_slice(&(name_offset as u64).to_le_bytes());
        data[names_header + 32..names_header + 40]
            .copy_from_slice(&(names.len() as u64).to_le_bytes());
        data[name_offset..].copy_from_slice(names);
        data
    }

    #[test]
    fn exposes_checked_headers_and_names() {
        let mut data = elf(3, 2);
        let text = SHOFF + ELF64_SECTION_HEADER_SIZE;
        data[text..text + 4].copy_from_slice(&1u32.to_le_bytes());
        data[text + 4..text + 8].copy_from_slice(&1u32.to_le_bytes());
        let view = Elf64View::parse(&data).unwrap();
        assert_eq!(view.object_type(), 1);
        assert_eq!(view.machine(), 62);
        assert_eq!(view.section_count(), 3);
        assert_eq!(
            view.section_name(view.section(1).unwrap()),
            Some(&b".text"[..])
        );
    }

    #[test]
    fn follows_extended_count_and_name_index() {
        let mut data = elf(3, 2);
        data[0x3c..0x3e].copy_from_slice(&0u16.to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&SHN_XINDEX.to_le_bytes());
        data[SHOFF + 32..SHOFF + 40].copy_from_slice(&3u64.to_le_bytes());
        data[SHOFF + 40..SHOFF + 44].copy_from_slice(&2u32.to_le_bytes());
        let view = Elf64View::parse(&data).unwrap();
        assert_eq!(view.section_count(), 3);
        assert_eq!(view.section_name_table(), b"\0.text\0.shstrtab\0");
    }

    #[test]
    fn rejects_partial_tables_and_bad_name_ranges() {
        let mut data = elf(2, 1);
        data.truncate(SHOFF + ELF64_SECTION_HEADER_SIZE + 7);
        assert_eq!(
            Elf64View::parse(&data).err(),
            Some(Error::SectionHeadersOutOfBounds)
        );

        let mut data = elf(2, 1);
        let names_header = SHOFF + ELF64_SECTION_HEADER_SIZE;
        data[names_header + 32..names_header + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            Elf64View::parse(&data).err(),
            Some(Error::SectionNameTableOutOfBounds)
        );
    }
}
