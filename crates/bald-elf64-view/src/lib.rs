//! Checked, allocation-free access to an ELF64 little-endian section table.
//!
//! This deliberately stops short of interpreting symbols or relocations. It
//! owns the shared outer-container contract so full object parsing, archive
//! summaries, and fast-relink fingerprints cannot disagree about malformed
//! headers, extended section indexes, or section-name-table bounds.

#![forbid(unsafe_code)]

use std::fmt;
use std::ops::Range;

use bald_binary_read::{FixedRecord, FixedRecordTable};
use bald_elf_abi::{Shdr, Sym};
use bald_elf_types::{ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, SHN_XINDEX, SHT_STRTAB};

const ELF64_HEADER_SIZE: usize = 64;
const ELF64_SECTION_HEADER_SIZE: usize = std::mem::size_of::<Shdr>();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    HeaderTooSmall,
    NotElf,
    InvalidVersion,
    InvalidHeaderSize(u16),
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
            Self::InvalidVersion => f.write_str("invalid ELF version"),
            Self::InvalidHeaderSize(size) => {
                write!(f, "invalid ELF64 header size {size} (expected 64)")
            }
            Self::UnsupportedClass(class) => write!(f, "unsupported ELF class {class}"),
            Self::UnsupportedEncoding(encoding) => {
                write!(f, "unsupported ELF data encoding {encoding}")
            }
            Self::SectionTableOffsetTooLarge => f.write_str("section table offset is too large"),
            Self::InvalidSectionHeaderSize(actual) => {
                write!(f, "invalid ELF64 section header entry size {actual} (expected {ELF64_SECTION_HEADER_SIZE})")
            }
            Self::ExtendedSectionCountMissing => f.write_str("extended section count is missing section header 0"),
            Self::SectionCountTooLarge => f.write_str("section count is too large"),
            Self::SectionHeadersOutOfBounds => f.write_str("section headers out of bounds"),
            Self::SectionNameIndexOutOfBounds { index, count } => {
                write!(f, "section-name string-table index {index} is outside {count} sections")
            }
            Self::SectionNameTableNotStringTable(actual) => {
                write!(f, "section-name string table has type {actual} (expected SHT_STRTAB)")
            }
            Self::SectionNameTableOutOfBounds => f.write_str("section-name string table is out of bounds"),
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
    record: FixedRecord<'a, ELF64_SECTION_HEADER_SIZE>,
}

impl<'a> SectionHeader<'a> {
    #[inline(always)]
    fn new(record: FixedRecord<'a, ELF64_SECTION_HEADER_SIZE>) -> Self {
        Self { record }
    }

    #[inline(always)]
    pub fn name_offset(self) -> u32 {
        self.record.u32_le::<0>()
    }

    #[inline(always)]
    pub fn section_type(self) -> u32 {
        self.record.u32_le::<4>()
    }

    #[inline(always)]
    pub fn flags(self) -> u64 {
        self.record.u64_le::<8>()
    }

    #[inline(always)]
    fn offset(self) -> u64 {
        self.record.u64_le::<24>()
    }

    #[inline(always)]
    pub fn size(self) -> u64 {
        self.record.u64_le::<32>()
    }

    #[inline(always)]
    pub fn link(self) -> u32 {
        self.record.u32_le::<40>()
    }

    #[inline(always)]
    pub fn info(self) -> u32 {
        self.record.u32_le::<44>()
    }

    #[inline(always)]
    fn entry_size(self) -> u64 {
        self.record.u64_le::<56>()
    }

    #[inline]
    pub fn file_range(self, file_len: usize) -> Option<Range<usize>> {
        let start = usize::try_from(self.offset()).ok()?;
        let size = usize::try_from(self.size()).ok()?;
        let end = start.checked_add(size).filter(|&end| end <= file_len)?;
        Some(start..end)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SymbolTableError {
    OffsetTooLarge,
    SizeTooLarge,
    InvalidEntrySize(u64),
    PartialEntry,
    FirstGlobalOutOfRange,
    OutOfBounds,
}

impl fmt::Display for SymbolTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OffsetTooLarge => f.write_str("symbol table offset is too large"),
            Self::SizeTooLarge => f.write_str("symbol table size is too large"),
            Self::InvalidEntrySize(actual) => {
                write!(f, "invalid symbol table entry size {actual} (expected {})", std::mem::size_of::<Sym>())
            }
            Self::PartialEntry => f.write_str("symbol table is not a whole number of entries"),
            Self::FirstGlobalOutOfRange => f.write_str("symbol table first-global index out of range"),
            Self::OutOfBounds => f.write_str("symbol table out of bounds"),
        }
    }
}

impl std::error::Error for SymbolTableError {}

/// One ELF64 symbol borrowed from a validated symbol table.
#[derive(Clone, Copy)]
pub struct Symbol<'a> {
    record: FixedRecord<'a, { std::mem::size_of::<Sym>() }>,
}

impl Symbol<'_> {
    #[inline(always)]
    pub fn name_offset(self) -> u32 {
        self.record.u32_le::<0>()
    }

    #[inline(always)]
    pub fn info(self) -> u8 {
        self.record.u8::<4>()
    }

    #[inline(always)]
    pub fn other(self) -> u8 {
        self.record.u8::<5>()
    }

    #[inline(always)]
    pub fn size(self) -> u64 {
        self.record.u64_le::<16>()
    }

    #[inline(always)]
    pub fn section_index(self) -> u16 {
        self.record.u16_le::<6>()
    }
}

/// A zero-copy symbol table whose range, entry width, and first-global split
/// were validated together. Consumers cannot accidentally decode a table
/// using a check performed against different bytes.
#[derive(Clone, Copy)]
pub struct SymbolTable<'a> {
    records: FixedRecordTable<'a, { std::mem::size_of::<Sym>() }>,
    first_global: usize,
}

impl<'a> SymbolTable<'a> {
    pub fn parse(data: &'a [u8], section: SectionHeader<'_>) -> Result<Self, SymbolTableError> {
        let offset = usize::try_from(section.offset()).map_err(|_| SymbolTableError::OffsetTooLarge)?;
        let size = usize::try_from(section.size()).map_err(|_| SymbolTableError::SizeTooLarge)?;
        let entry_size = section.entry_size();
        if entry_size != std::mem::size_of::<Sym>() as u64 {
            return Err(SymbolTableError::InvalidEntrySize(entry_size));
        }
        if !size.is_multiple_of(std::mem::size_of::<Sym>()) {
            return Err(SymbolTableError::PartialEntry);
        }
        let count = size / std::mem::size_of::<Sym>();
        let first_global = section.info() as usize;
        if first_global > count {
            return Err(SymbolTableError::FirstGlobalOutOfRange);
        }
        let records = FixedRecordTable::new(data, offset, count).ok_or(SymbolTableError::OutOfBounds)?;
        Ok(Self { records, first_global })
    }

    #[inline(always)]
    pub fn global_count(self) -> usize {
        self.records.len() - self.first_global
    }

    #[inline(always)]
    pub fn symbols(self) -> impl ExactSizeIterator<Item = Symbol<'a>> {
        self.records.iter().map(|record| Symbol { record })
    }

    #[inline(always)]
    pub fn globals(self) -> impl ExactSizeIterator<Item = Symbol<'a>> {
        self.records.iter().skip(self.first_global).map(|record| Symbol { record })
    }
}

/// A checked ELF64 little-endian header and its section-name table.
#[derive(Clone, Copy)]
pub struct Elf64View<'a> {
    section_headers: FixedRecordTable<'a, ELF64_SECTION_HEADER_SIZE>,
    section_names: &'a [u8],
    section_table_offset: usize,
    object_type: u16,
    machine: u16,
}

impl<'a> Elf64View<'a> {
    #[inline(always)]
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let header = FixedRecord::<ELF64_HEADER_SIZE>::at(data, 0).ok_or(Error::HeaderTooSmall)?;
        if header.bytes()[..4] != ELF_MAGIC {
            return Err(Error::NotElf);
        }
        if header.u8::<4>() != ELFCLASS64 {
            return Err(Error::UnsupportedClass(header.u8::<4>()));
        }
        if header.u8::<5>() != ELFDATA2LSB {
            return Err(Error::UnsupportedEncoding(header.u8::<5>()));
        }

        if header.u8::<6>() != 1 || header.u32_le::<20>() != 1 {
            return Err(Error::InvalidVersion);
        }
        if header.u16_le::<52>() != 64 {
            return Err(Error::InvalidHeaderSize(header.u16_le::<52>()));
        }
        let shoff = header.u64_le::<0x28>();
        let shoff = usize::try_from(shoff).map_err(|_| Error::SectionTableOffsetTooLarge)?;
        let shentsize = header.u16_le::<0x3a>();
        if shoff != 0 && shentsize as usize != ELF64_SECTION_HEADER_SIZE {
            return Err(Error::InvalidSectionHeaderSize(shentsize));
        }

        let encoded_count = header.u16_le::<0x3c>();
        if (shoff == 0 && encoded_count != 0) || (shoff != 0 && shoff < 64) {
            return Err(Error::SectionHeadersOutOfBounds);
        }
        let section_count = if encoded_count == 0 && shoff != 0 {
            let first =
                FixedRecord::<ELF64_SECTION_HEADER_SIZE>::at(data, shoff).ok_or(Error::ExtendedSectionCountMissing)?;
            let count = first.u64_le::<32>();
            usize::try_from(count).map_err(|_| Error::SectionCountTooLarge)?
        } else {
            encoded_count as usize
        };
        let section_headers =
            FixedRecordTable::new(data, shoff, section_count).ok_or(Error::SectionHeadersOutOfBounds)?;

        let encoded_name_index = header.u16_le::<0x3e>();
        let section_name_index = if encoded_name_index == SHN_XINDEX {
            section_headers.get(0).map(|first| first.u32_le::<40>() as usize).unwrap_or(0)
        } else {
            encoded_name_index as usize
        };
        let section_names = if section_name_index == 0 {
            &b"\0"[..]
        } else {
            let name_header = SectionHeader::new(
                section_headers
                    .get(section_name_index)
                    .ok_or(Error::SectionNameIndexOutOfBounds { index: section_name_index, count: section_count })?,
            );
            if name_header.section_type() != SHT_STRTAB {
                return Err(Error::SectionNameTableNotStringTable(name_header.section_type()));
            }
            let section_names = name_header
                .file_range(data.len())
                .map(|range| &data[range])
                .ok_or(Error::SectionNameTableOutOfBounds)?;
            if section_names.first() != Some(&0) || section_names.last() != Some(&0) {
                return Err(Error::InvalidSectionNameTable);
            }
            section_names
        };

        Ok(Self {
            section_headers,
            section_names,
            section_table_offset: shoff,
            object_type: header.u16_le::<16>(),
            machine: header.u16_le::<18>(),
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
        self.section_headers.len()
    }

    #[inline(always)]
    pub fn section_name_table(self) -> &'a [u8] {
        self.section_names
    }

    #[inline(always)]
    pub fn section_table_bytes(self) -> &'a [u8] {
        self.section_headers.bytes()
    }

    #[inline(always)]
    pub fn section(self, index: usize) -> Option<SectionHeader<'a>> {
        self.section_headers.get(index).map(SectionHeader::new)
    }

    #[inline(always)]
    pub fn sections(self) -> impl ExactSizeIterator<Item = SectionHeader<'a>> {
        self.section_headers.iter().map(SectionHeader::new)
    }

    #[inline]
    pub fn section_name(self, section: SectionHeader<'a>) -> Option<&'a [u8]> {
        let rest = self.section_names.get(section.name_offset() as usize..)?;
        let len = rest.iter().position(|&byte| byte == 0)?;
        Some(&rest[..len])
    }

    /// Compare one complete section name without scanning an unrelated name.
    #[inline]
    pub fn section_name_eq(self, section: SectionHeader<'a>, name: &[u8]) -> bool {
        let start = section.name_offset() as usize;
        let Some(end) = start.checked_add(name.len()) else { return false };
        !name.contains(&0)
            && self.section_names.get(start..end) == Some(name)
            && self.section_names.get(end) == Some(&0)
    }
}

/// Choose the companion linked to the first symbol table, even if companions
/// precede their tables. Once the primary table is known, other owners lose.
#[inline]
pub fn select_symtab_companion(primary: Option<usize>, current: Option<usize>, candidate: usize) -> bool {
    match primary {
        Some(index) => candidate == index && current != Some(index),
        None => current.is_none_or(|index| candidate < index),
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
        data[6] = 1;
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&(ELF64_SECTION_HEADER_SIZE as u16).to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&section_count.to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&name_index.to_le_bytes());
        let names_header = SHOFF + usize::from(name_index) * ELF64_SECTION_HEADER_SIZE;
        data[names_header..names_header + 4].copy_from_slice(&7u32.to_le_bytes());
        data[names_header + 4..names_header + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        data[names_header + 24..names_header + 32].copy_from_slice(&(name_offset as u64).to_le_bytes());
        data[names_header + 32..names_header + 40].copy_from_slice(&(names.len() as u64).to_le_bytes());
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
        assert_eq!(view.section_name(view.section(1).unwrap()), Some(&b".text"[..]));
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
        assert_eq!(Elf64View::parse(&data).err(), Some(Error::SectionHeadersOutOfBounds));

        let mut data = elf(2, 1);
        let names_header = SHOFF + ELF64_SECTION_HEADER_SIZE;
        data[names_header + 32..names_header + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(Elf64View::parse(&data).err(), Some(Error::SectionNameTableOutOfBounds));
    }
}
