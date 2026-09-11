//! Zero-copy COFF (Windows object) definitions and reader.
//!
//! Input `.obj` files are mmapped and the fixed-layout headers are cast
//! directly onto the bytes as `Pod`. The two packed records COFF defines —
//! the 18-byte symbol and the 10-byte relocation, neither naturally aligned —
//! are read field-by-field instead of cast, so no `repr(packed)` references
//! are ever formed.

use anyhow::{Context, Result, bail};
use bald_binary_read::{FixedRecord, FixedRecordTable};
pub use bald_coff_archive::is_bigobj;
use bald_error::{ErrorKind, ResultExt as _};
use bytemuck::{Pod, Zeroable};

bald_id::define_u32_id! {
    /// Index of one entry in a COFF object's symbol table.
    pub struct SymbolId;
}

// --- Machine types ---------------------------------------------------------
pub const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

/// Embedded CodeView types, including the precompiled-header provider stream.
pub fn is_codeview_type_section(name: &[u8]) -> bool {
    matches!(name, b".debug$T" | b".debug$P")
}

// --- Section characteristics (flags) --------------------------------------
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_LNK_COMDAT: u32 = 0x0000_1000;
pub const IMAGE_SCN_LNK_REMOVE: u32 = 0x0000_0800;
pub const IMAGE_SCN_LNK_INFO: u32 = 0x0000_0200;
pub const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
pub const IMAGE_SCN_ALIGN_MASK: u32 = 0x00F0_0000;
pub const IMAGE_SCN_ALIGN_1BYTES: u32 = 0x0010_0000;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Decode the ALIGN_*BYTES nibble in the section characteristics to a byte
/// alignment. 0 means "unspecified"; COFF's default is 16 for code, but we
/// treat a missing value as 1 and let the writer raise per-section minimums.
pub fn align_of_characteristics(ch: u32) -> u64 {
    let nibble = (ch & IMAGE_SCN_ALIGN_MASK) >> 20;
    if nibble == 0 { 1 } else { 1u64 << (nibble - 1) }
}

// --- Symbol storage classes -----------------------------------------------
pub const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
pub const IMAGE_SYM_CLASS_STATIC: u8 = 3;
pub const IMAGE_SYM_CLASS_LABEL: u8 = 6;
pub const IMAGE_SYM_CLASS_FUNCTION: u8 = 101;
pub const IMAGE_SYM_CLASS_FILE: u8 = 103;
pub const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;

// --- Special section numbers (normalized to i32 for bigobj) ---------------
pub const IMAGE_SYM_UNDEFINED: i32 = 0;
pub const IMAGE_SYM_ABSOLUTE: i32 = -1;
pub const IMAGE_SYM_DEBUG: i32 = -2;

// --- COMDAT selection (in the aux section-definition record) ---------------
pub const IMAGE_COMDAT_SELECT_NODUPLICATES: u8 = 1;
pub const IMAGE_COMDAT_SELECT_ANY: u8 = 2;
pub const IMAGE_COMDAT_SELECT_SAME_SIZE: u8 = 3;
pub const IMAGE_COMDAT_SELECT_EXACT_MATCH: u8 = 4;
pub const IMAGE_COMDAT_SELECT_ASSOCIATIVE: u8 = 5;
pub const IMAGE_COMDAT_SELECT_LARGEST: u8 = 6;

// --- x86-64 relocation types ----------------------------------------------
pub const IMAGE_REL_AMD64_ABSOLUTE: u16 = 0x0000;
pub const IMAGE_REL_AMD64_ADDR64: u16 = 0x0001; // 64-bit VA
pub const IMAGE_REL_AMD64_ADDR32: u16 = 0x0002; // 32-bit VA
pub const IMAGE_REL_AMD64_ADDR32NB: u16 = 0x0003; // 32-bit RVA (image-relative)
pub const IMAGE_REL_AMD64_REL32: u16 = 0x0004; // PC-relative, disp from next insn
pub const IMAGE_REL_AMD64_REL32_1: u16 = 0x0005; // PC-rel, -1
pub const IMAGE_REL_AMD64_REL32_2: u16 = 0x0006;
pub const IMAGE_REL_AMD64_REL32_3: u16 = 0x0007;
pub const IMAGE_REL_AMD64_REL32_4: u16 = 0x0008;
pub const IMAGE_REL_AMD64_REL32_5: u16 = 0x0009;
pub const IMAGE_REL_AMD64_SECTION: u16 = 0x000A;
pub const IMAGE_REL_AMD64_SECREL: u16 = 0x000B;

// --- ARM64 relocation types ------------------------------------------------
pub const IMAGE_REL_ARM64_ABSOLUTE: u16 = 0x0000;
pub const IMAGE_REL_ARM64_ADDR32: u16 = 0x0001; // 32-bit VA
pub const IMAGE_REL_ARM64_ADDR32NB: u16 = 0x0002; // 32-bit RVA
pub const IMAGE_REL_ARM64_BRANCH26: u16 = 0x0003; // B/BL ±128 MB
pub const IMAGE_REL_ARM64_PAGEBASE_REL21: u16 = 0x0004; // ADRP page
pub const IMAGE_REL_ARM64_REL21: u16 = 0x0005; // ADR
pub const IMAGE_REL_ARM64_PAGEOFFSET_12A: u16 = 0x0006; // ADD/SUB imm12
pub const IMAGE_REL_ARM64_PAGEOFFSET_12L: u16 = 0x0007; // LDR/STR imm12
pub const IMAGE_REL_ARM64_SECREL: u16 = 0x0008;
pub const IMAGE_REL_ARM64_SECREL_LOW12A: u16 = 0x0009;
pub const IMAGE_REL_ARM64_SECREL_HIGH12A: u16 = 0x000A;
pub const IMAGE_REL_ARM64_SECREL_LOW12L: u16 = 0x000B;
pub const IMAGE_REL_ARM64_TOKEN: u16 = 0x000C;
pub const IMAGE_REL_ARM64_SECTION: u16 = 0x000D;
pub const IMAGE_REL_ARM64_ADDR64: u16 = 0x000E; // 64-bit VA
pub const IMAGE_REL_ARM64_BRANCH19: u16 = 0x000F; // B.cond
pub const IMAGE_REL_ARM64_BRANCH14: u16 = 0x0010; // TBZ/TBNZ
pub const IMAGE_REL_ARM64_REL32: u16 = 0x0011;

/// COFF file header — 20 bytes, naturally sized (no interior padding).
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct FileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

/// Normalized object header, retaining bigobj's 32-bit section count.
pub struct ObjectHeader {
    pub machine: u16,
    pub number_of_sections: u32,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

impl From<FileHeader> for ObjectHeader {
    fn from(h: FileHeader) -> Self {
        Self {
            machine: h.machine,
            number_of_sections: h.number_of_sections.into(),
            time_date_stamp: h.time_date_stamp,
            pointer_to_symbol_table: h.pointer_to_symbol_table,
            number_of_symbols: h.number_of_symbols,
            size_of_optional_header: h.size_of_optional_header,
            characteristics: h.characteristics,
        }
    }
}

/// Section header — 40 bytes, naturally sized.
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct SectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_line_numbers: u32,
    pub number_of_relocations: u16,
    pub number_of_line_numbers: u16,
    pub characteristics: u32,
}

pub const SYMBOL_SIZE: usize = 18;
pub const RELOC_SIZE: usize = 10;

/// One COFF relocation, decoded from its 10 packed bytes.
#[derive(Clone, Copy, Debug)]
pub struct Reloc {
    pub virtual_address: u32,
    pub symbol: SymbolId,
    pub rtype: u16,
}

#[derive(Clone, Copy)]
struct RelocationRecord<'a>(FixedRecord<'a, RELOC_SIZE>);

impl RelocationRecord<'_> {
    #[inline(always)]
    fn decode(self) -> Reloc {
        Reloc {
            virtual_address: self.0.u32_le::<0>(),
            symbol: SymbolId::from_u32(self.0.u32_le::<4>()),
            rtype: self.0.u16_le::<8>(),
        }
    }
}

#[derive(Clone, Copy)]
struct RelocationTable<'a> {
    bytes: &'a [u8],
    first_real: u8,
}

const _: [(); 24] = [(); std::mem::size_of::<RelocationTable>()];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RelocationTableError {
    MissingPointer,
    InvalidExtendedSentinel(u16),
    TruncatedExtendedCount,
    ExtendedCountTooSmall(usize),
    OutOfBounds,
}

impl<'a> RelocationTable<'a> {
    fn parse(data: &'a [u8], section: &SectionHeader) -> Result<Self, RelocationTableError> {
        let extended = section.characteristics & IMAGE_SCN_LNK_NRELOC_OVFL != 0;
        if extended && section.number_of_relocations != u16::MAX {
            return Err(RelocationTableError::InvalidExtendedSentinel(
                section.number_of_relocations,
            ));
        }
        if section.number_of_relocations == 0 && !extended {
            return Ok(Self {
                // An empty table has no file location, so do not let an
                // ignored relocation pointer affect validation.
                bytes: &[],
                first_real: 0,
            });
        }
        if section.pointer_to_relocations == 0 {
            return Err(RelocationTableError::MissingPointer);
        }

        let offset = section.pointer_to_relocations;
        let (count, first_real) = if extended {
            let first = FixedRecord::<RELOC_SIZE>::at(data, offset as usize)
                .ok_or(RelocationTableError::TruncatedExtendedCount)?;
            let count = first.u32_le::<0>();
            if count <= u16::MAX as u32 {
                return Err(RelocationTableError::ExtendedCountTooSmall(count as usize));
            }
            (count, 1)
        } else {
            (u32::from(section.number_of_relocations), 0)
        };
        let records = FixedRecordTable::<RELOC_SIZE>::new(data, offset as usize, count as usize)
            .ok_or(RelocationTableError::OutOfBounds)?;
        Ok(Self {
            bytes: records.bytes(),
            first_real,
        })
    }

    #[inline(always)]
    fn iter(self) -> impl ExactSizeIterator<Item = Reloc> + 'a {
        self.bytes
            .chunks_exact(RELOC_SIZE)
            .skip(self.first_real as usize)
            .map(|bytes| {
                let record = FixedRecord::new(bytes).expect("fixed-size relocation chunk");
                RelocationRecord(record).decode()
            })
    }
}

#[derive(Clone, Copy)]
struct SymbolRecord<'a>(FixedRecord<'a, SYMBOL_SIZE>);

impl SymbolRecord<'_> {
    #[inline(always)]
    fn decode(self) -> Symbol {
        let bytes = self.0.bytes();
        Symbol {
            name_raw: [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ],
            name_len: 0,
            value: self.0.u32_le::<8>(),
            section_number: match self.0.u16_le::<12>() {
                section @ 0..=0xfeff => i32::from(section),
                section => i32::from(section as i16),
            },
            sym_type: self.0.u16_le::<14>(),
            storage_class: self.0.u8::<16>(),
            aux_count: self.0.u8::<17>(),
        }
    }
}

/// One COFF symbol-table entry, decoded from 18-byte COFF or 20-byte bigobj
/// records. Auxiliary records remain borrowed via `CoffObject::first_aux_record`.
#[derive(Clone, Copy, Debug)]
pub struct Symbol {
    /// Either an inline 8-byte name (`Inline`) or a string-table offset.
    pub name_raw: [u8; 8],
    name_len: u32,
    pub value: u32,
    pub section_number: i32,
    pub sym_type: u16,
    pub storage_class: u8,
    pub aux_count: u8,
}

impl Symbol {
    fn placeholder() -> Symbol {
        Symbol {
            name_raw: [0; 8],
            name_len: 0,
            value: 0,
            section_number: 0,
            sym_type: 0,
            storage_class: 0,
            aux_count: 0,
        }
    }

    #[inline(always)]
    fn long_name_offset(&self) -> Option<usize> {
        (self.name_raw[..4] == [0; 4]).then(|| {
            u32::from_le_bytes([
                self.name_raw[4],
                self.name_raw[5],
                self.name_raw[6],
                self.name_raw[7],
            ]) as usize
        })
    }

    /// Is this an undefined (external, section 0) reference?
    pub fn is_undefined(&self) -> bool {
        self.section_number == IMAGE_SYM_UNDEFINED && self.storage_class == IMAGE_SYM_CLASS_EXTERNAL
    }

    /// Common-block size for an undefined external whose value is non-zero
    /// (COFF encodes tentative definitions this way), else None.
    pub fn common_size(&self) -> Option<u32> {
        (self.section_number == IMAGE_SYM_UNDEFINED
            && self.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && self.value != 0)
            .then_some(self.value)
    }
}

/// A parsed COFF object: borrowed views over the mmapped file.
pub struct CoffObject<'a> {
    pub name: String,
    pub data: &'a [u8],
    pub header: ObjectHeader,
    pub sections: Vec<SectionHeader>,
    pub symbols: Vec<Symbol>,
    // Retain the validated raw table so rarely used auxiliary records remain
    // zero-copy and need no per-symbol storage.
    symbol_records: &'a [u8],
    symbol_size: usize,
    defined_external_count: usize,
    string_table_off: usize,
    section_names: Vec<SectionName>,
    droppable_sections: Vec<u8>,
    directives: Vec<Directive<'a>>,
    relocations: Vec<RelocationTable<'a>>,
}

type Directive<'a> = (&'a [u8], Option<&'a [u8]>);

#[derive(Clone, Copy)]
struct SectionName {
    start: usize,
    end: usize,
}

impl<'a> CoffObject<'a> {
    pub fn parse(name: impl Into<String>, data: &'a [u8]) -> bald_error::Result<CoffObject<'a>> {
        Self::parse_impl(name.into(), data).with_kind(ErrorKind::MalformedInput)
    }

    fn parse_impl(name: String, data: &'a [u8]) -> Result<CoffObject<'a>> {
        if data.len() < std::mem::size_of::<FileHeader>() {
            bail!("{name}: too small for a COFF header");
        }
        // pod_read_unaligned, not from_bytes: `from_bytes` panics unless the
        // slice is aligned for the type, and this one need not be — a COFF
        // object inside an archive starts at whatever offset the member header
        // left it at, not a 4-byte boundary.
        let bigobj = bald_coff_archive::is_bigobj(data);
        let (header, sec_off, symbol_size) = if bigobj {
            let h = FixedRecord::<56>::at(data, 0).context("truncated bigobj header")?;
            if h.u16_le::<4>() != 2 {
                bail!("{name}: unsupported bigobj version {}", h.u16_le::<4>());
            }
            (
                ObjectHeader {
                    machine: h.u16_le::<6>(),
                    number_of_sections: h.u32_le::<44>(),
                    time_date_stamp: h.u32_le::<8>(),
                    pointer_to_symbol_table: h.u32_le::<48>(),
                    number_of_symbols: h.u32_le::<52>(),
                    size_of_optional_header: 0,
                    characteristics: 0,
                },
                56,
                20,
            )
        } else {
            let h: FileHeader = bald_binary_read::pod(data, 0)
                .with_context(|| format!("{name}: too small for a COFF header"))?;
            let off = 20usize
                .checked_add(h.size_of_optional_header as usize)
                .context("COFF section-header offset overflow")?;
            (ObjectHeader::from(h), off, SYMBOL_SIZE)
        };
        if !matches!(
            header.machine,
            IMAGE_FILE_MACHINE_UNKNOWN | IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64
        ) {
            return Err(bald_error::unsupported(format!(
                "{name}: unsupported COFF machine {:#06x}",
                header.machine
            )));
        }
        // Section headers follow the (optional-header-less for objects) file
        // header immediately.
        let nsec = header.number_of_sections as usize;
        let Some(section_headers_end) =
            bald_binary_read::array_end(data, sec_off, nsec, std::mem::size_of::<SectionHeader>())
        else {
            bail!(
                "{name}: {} section headers at {sec_off:#x} exceed the {:#x}-byte object",
                nsec,
                data.len()
            );
        };
        let mut sections = Vec::with_capacity(nsec);
        let mut relocations = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let o = sec_off + i * 40;
            // Unaligned read: `sec_off` carries the object's own
            // size_of_optional_header, so `o` lands wherever that field says —
            // an odd value made `from_bytes` panic on alignment rather than
            // report a bad object.
            let sh: SectionHeader = bald_binary_read::pod(data, o)
                .with_context(|| format!("{name}: truncated section header {i}"))?;
            // A section that claims raw data must actually have it in the file.
            // `section_data` already fails soft (an out-of-range slice yields
            // &[]), but LAYOUT reserves size_of_raw_data whether the bytes
            // exist or not — so a garbage size silently became image size, and
            // a mutated header produced a ~13 GB output written to disk. That
            // is a bad object, and the honest answer is to say so.
            // Uninitialised (.bss-style) sections are exempt: their
            // virtual_size legitimately exceeds anything stored in the file.
            if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                && sh.size_of_raw_data != 0
            {
                if sh.pointer_to_raw_data == 0 {
                    bail!(
                        "{name}: initialized section {i} has {} bytes but no raw-data pointer",
                        sh.size_of_raw_data
                    );
                }
                if bald_binary_read::range_end(
                    data,
                    sh.pointer_to_raw_data as usize,
                    sh.size_of_raw_data as usize,
                )
                .is_none()
                {
                    bail!(
                        "{name}: section {i} claims {} bytes of raw data at {:#x}, past the {:#x}-byte object",
                        sh.size_of_raw_data,
                        sh.pointer_to_raw_data,
                        data.len()
                    );
                }
            }
            let relocation_table = match RelocationTable::parse(data, &sh) {
                Ok(table) => table,
                Err(RelocationTableError::MissingPointer) => {
                    bail!(
                        "{name}: section {i} has {} relocations but no relocation-table pointer",
                        sh.number_of_relocations
                    );
                }
                Err(RelocationTableError::InvalidExtendedSentinel(actual)) => {
                    bail!(
                        "{name}: section {i} sets IMAGE_SCN_LNK_NRELOC_OVFL but its relocation count is {actual:#x}, not 0xffff"
                    );
                }
                Err(RelocationTableError::TruncatedExtendedCount) => {
                    bail!("{name}: section {i} has a truncated extended relocation count");
                }
                Err(RelocationTableError::ExtendedCountTooSmall(count)) => {
                    bail!(
                        "{name}: section {i} extended relocation count {count:#x} represents fewer than 0xffff relocations"
                    );
                }
                Err(RelocationTableError::OutOfBounds) => {
                    bail!(
                        "{name}: section {i} relocation table extends past the end of the {:#x}-byte object",
                        data.len()
                    );
                }
            };
            sections.push(sh);
            relocations.push(relocation_table);
        }
        // Symbol table + the string table immediately after it.
        let symtab = header.pointer_to_symbol_table as usize;
        let nsym = header.number_of_symbols as usize;
        if nsym != 0 && (symtab == 0 || symtab < section_headers_end) {
            bail!("{name}: invalid COFF symbol-table offset {symtab:#x}");
        }
        let Some(symbol_end) = bald_binary_read::array_end(data, symtab, nsym, symbol_size) else {
            bail!(
                "{name}: symbol table is out of bounds in the {:#x}-byte object",
                data.len()
            );
        };
        let symbol_records = &data[symtab..symbol_end];
        let string_table_off = symbol_end;
        let has_long_section_name = sections.iter().any(|section| section.name[0] == b'/');
        let string_table_end = if nsym != 0 || symtab != 0 || has_long_section_name {
            let size = bald_binary_read::read_u32_le(data, string_table_off)
                .with_context(|| format!("{name}: missing COFF string-table header"))?
                as usize;
            // cvtres emits zero for an empty string table. Long-name offsets
            // are still validated against the resulting empty range below.
            if size != 0 && size < 4 {
                bail!("{name}: invalid COFF string-table size {size}");
            }
            let Some(end) = bald_binary_read::range_end(data, string_table_off, size) else {
                bail!(
                    "{name}: string table is out of bounds in the {:#x}-byte object",
                    data.len()
                );
            };
            end
        } else {
            string_table_off
        };
        let last_string_nul = if string_table_end > string_table_off {
            let payload_start = string_table_off + 4;
            memchr::memrchr(0, &data[payload_start..string_table_end])
                .map(|relative| payload_start + relative)
        } else {
            None
        };
        let mut symbols = vec![Symbol::placeholder(); nsym];
        let mut defined_external_count = 0usize;
        let mut i = 0;
        while i < nsym {
            let mut sym = if bigobj {
                let r = FixedRecord::<20>::at(symbol_records, i * symbol_size)
                    .context("truncated bigobj symbol")?;
                let mut name_raw = [0; 8];
                name_raw.copy_from_slice(&r.bytes()[..8]);
                Symbol {
                    name_raw,
                    name_len: 0,
                    value: r.u32_le::<8>(),
                    section_number: r.u32_le::<12>() as i32,
                    sym_type: r.u16_le::<16>(),
                    storage_class: r.u8::<18>(),
                    aux_count: r.u8::<19>(),
                }
            } else {
                SymbolRecord(
                    FixedRecord::<SYMBOL_SIZE>::at(symbol_records, i * symbol_size)
                        .context("truncated COFF symbol")?,
                )
                .decode()
            };
            let naux = sym.aux_count as usize;
            let next = i
                .checked_add(1 + naux)
                .context("COFF auxiliary-symbol count overflow")?;
            if next > nsym {
                bail!(
                    "{name}: symbol {i} has {naux} auxiliary records but only {} symbol-table slots remain",
                    nsym - i - 1
                );
            }
            if let Some(offset) = sym.long_name_offset() {
                validate_string_offset(
                    &name,
                    string_table_off,
                    string_table_end,
                    last_string_nul,
                    offset,
                    "symbol",
                    i,
                )?;
                sym.name_len = u32::try_from(
                    memchr::memchr(0, &data[string_table_off + offset..string_table_end])
                        .expect("validated string terminator"),
                )
                .context("COFF symbol name exceeds u32")?;
            } else {
                sym.name_len = sym.name_raw.iter().position(|&byte| byte == 0).unwrap_or(8) as u32;
            }
            if sym.storage_class == IMAGE_SYM_CLASS_EXTERNAL && sym.section_number > 0 {
                defined_external_count += 1;
            }
            symbols[i] = sym;
            // The array was initialized with empty placeholders, so auxiliary
            // slots already line up with their raw symbol-table indices.
            i = next;
        }
        let mut section_names = Vec::with_capacity(sections.len());
        let mut droppable_sections = Vec::with_capacity(sections.len());
        let mut directives = Vec::new();
        for (i, section) in sections.iter().enumerate() {
            if section.name[0] != b'/' {
                let end = section
                    .name
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(section.name.len());
                let section_name = &section.name[..end];
                if section_name == b".drectve" {
                    append_directives(section_bytes(data, section), &mut directives);
                }
                droppable_sections.push(u8::from(section_is_droppable(section, section_name)));
                section_names.push(SectionName {
                    start: usize::MAX,
                    end,
                });
                continue;
            }
            let digits = &section.name[1..];
            let end = digits
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(digits.len());
            let text = std::str::from_utf8(&digits[..end])
                .with_context(|| format!("{name}: section {i} has a non-ASCII long-name offset"))?;
            let offset = text.parse::<usize>().with_context(|| {
                format!("{name}: section {i} has invalid long-name offset `{text}`")
            })?;
            validate_string_offset(
                &name,
                string_table_off,
                string_table_end,
                last_string_nul,
                offset,
                "section",
                i,
            )?;
            let start = string_table_off + offset;
            let string = &data[start..string_table_end];
            let end = memchr::memchr(0, string).expect("validated COFF section name");
            let section_name = &string[..end];
            if section_name == b".drectve" {
                append_directives(section_bytes(data, section), &mut directives);
            }
            droppable_sections.push(u8::from(section_is_droppable(section, section_name)));
            section_names.push(SectionName {
                start,
                end: start + end,
            });
        }
        Ok(CoffObject {
            name,
            data,
            header,
            sections,
            symbols,
            symbol_records,
            symbol_size,
            defined_external_count,
            string_table_off,
            section_names,
            droppable_sections,
            directives,
            relocations,
        })
    }

    /// Resolve a symbol's name: inline 8 bytes (NUL-padded) or, when the first
    /// four bytes are zero, an offset into the string table. Inline names are
    /// borrowed from the symbol itself, so the result is tied to `sym`.
    pub fn symbol_name<'s>(&'s self, sym: &'s Symbol) -> &'s [u8] {
        let raw = &sym.name_raw;
        if let Some(off) = sym.long_name_offset() {
            &self.data
                [self.string_table_off + off..self.string_table_off + off + sym.name_len as usize]
        } else {
            &raw[..sym.name_len as usize]
        }
    }

    /// Borrow a validated symbol name directly from the input bytes. Unlike
    /// `symbol_name`, inline names also survive the decoded object's lifetime.
    pub fn symbol_name_at(&self, index: SymbolId) -> &'a [u8] {
        let sym = &self.symbols[index.index()];
        let at = if let Some(off) = sym.long_name_offset() {
            self.string_table_off + off
        } else {
            self.header.pointer_to_symbol_table as usize + index.index() * self.symbol_size
        };
        &self.data[at..at + sym.name_len as usize]
    }

    /// Symbol-table identity named by a weak external's auxiliary record.
    /// COFF uses this for aliases such as clang's `__attribute__((weak))`:
    /// resolve the public name normally first, then use the linked symbol when
    /// no strong definition exists.
    pub fn weak_fallback_index(&self, index: SymbolId) -> Option<SymbolId> {
        let sym = self.symbols.get(index.index())?;
        if sym.storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            return None;
        }
        let aux = self.first_aux_record(index.index())?;
        Some(SymbolId::from_u32(u32::from_le_bytes([
            aux[0], aux[1], aux[2], aux[3],
        ])))
    }

    /// Borrow the first auxiliary record following a decoded primary symbol.
    pub fn first_aux_record(&self, index: usize) -> Option<&[u8]> {
        let symbol = self.symbols.get(index)?;
        if symbol.aux_count == 0 {
            return None;
        }
        let start = index.checked_add(1)?.checked_mul(self.symbol_size)?;
        self.symbol_records
            .get(start..start.checked_add(self.symbol_size)?)
    }

    /// Number of primary external symbols defined in an input section.
    pub fn defined_external_count(&self) -> usize {
        self.defined_external_count
    }

    /// A section's name (same encoding: inline, or `/<decimal>` string offset).
    pub fn section_name<'s>(&'s self, sh: &'s SectionHeader) -> &'s [u8] {
        if sh.name[0] == b'/' {
            // "/<decimal offset>" into the string table (long section names).
            let s = &sh.name[1..];
            let end = memchr::memchr(0, s).unwrap_or(s.len());
            if let Ok(txt) = std::str::from_utf8(&s[..end])
                && let Ok(off) = txt.parse::<usize>()
            {
                return self.string_at(self.string_table_off + off);
            }
        }
        let end = sh.name.iter().position(|&c| c == 0).unwrap_or(8);
        &sh.name[..end]
    }

    /// Resolve a section name from metadata cached while parsing the object.
    #[inline]
    pub fn section_name_at(&self, index: usize) -> &[u8] {
        let name = self.section_names[index];
        if name.start == usize::MAX {
            &self.sections[index].name[..name.end]
        } else {
            &self.data[name.start..name.end]
        }
    }

    /// Whether a section contains metadata that is not laid out in the image.
    #[inline]
    pub fn is_droppable_section(&self, index: usize) -> bool {
        self.droppable_sections[index] != 0
    }

    fn string_at(&self, off: usize) -> &'a [u8] {
        let s = &self.data[off.min(self.data.len())..];
        let end = memchr::memchr(0, s).unwrap_or(s.len());
        &s[..end]
    }

    /// The raw bytes of a section's contents (empty for .bss / uninitialized).
    pub fn section_data(&self, sh: &SectionHeader) -> &'a [u8] {
        section_bytes(self.data, sh)
    }

    /// MSVC linker options embedded in `.drectve` sections, in input order.
    ///
    /// COFF directives are ASCII command-line fragments such as
    /// `/include:registration_anchor`. Linkers accept option names
    /// case-insensitively and accept either `/` or `-` as the introducer.
    /// Values may be quoted by compiler drivers; surrounding quotes are not
    /// part of the symbol or filename they name.
    pub fn directives(&self) -> impl ExactSizeIterator<Item = (&'a [u8], Option<&'a [u8]>)> + '_ {
        self.directives.iter().copied()
    }

    /// Values of one MSVC linker option embedded in `.drectve` sections.
    pub fn directive_values<'s>(&'s self, option: &'s [u8]) -> impl Iterator<Item = &'s [u8]> + 's {
        self.directives().filter_map(move |(name, value)| {
            name.eq_ignore_ascii_case(option).then_some(value).flatten()
        })
    }

    /// Iterate a section's already-validated relocation records without
    /// allocating or repeating its bounds proof.
    #[inline(always)]
    pub fn relocs(&self, section_index: usize) -> impl ExactSizeIterator<Item = Reloc> + '_ {
        self.relocations[section_index].iter()
    }
}

fn section_is_droppable(section: &SectionHeader, name: &[u8]) -> bool {
    section.characteristics & (IMAGE_SCN_LNK_REMOVE | IMAGE_SCN_LNK_INFO) != 0
        || matches!(
            name,
            b".gfids$y" | b".giats$y" | b".gljmp$y" | b".gehcont$y"
        )
        || name == b".llvm_addrsig"
        || name == b".llvm.call-graph-profile"
        || name.starts_with(b".debug")
        || name == b".drectve"
}

fn section_bytes<'a>(data: &'a [u8], section: &SectionHeader) -> &'a [u8] {
    if section.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
        || section.pointer_to_raw_data == 0
    {
        return &[];
    }
    bald_binary_read::slice(
        data,
        section.pointer_to_raw_data as usize,
        section.size_of_raw_data as usize,
    )
    .unwrap_or(&[])
}

fn append_directives<'a>(data: &'a [u8], directives: &mut Vec<Directive<'a>>) {
    // `.drectve` is a command-line fragment. Whitespace separates options
    // only outside quotes: clang emits, for example,
    // `/FAILIFMISMATCH:"name=a value with spaces"`.
    let mut at = 0;
    while at < data.len() {
        while at < data.len() && (data[at].is_ascii_whitespace() || data[at] == 0) {
            at += 1;
        }
        let start = at;
        let mut quoted = false;
        while at < data.len() {
            match data[at] {
                b'"' => quoted = !quoted,
                0 if !quoted => break,
                byte if !quoted && byte.is_ascii_whitespace() => break,
                _ => {}
            }
            at += 1;
        }
        let token = &data[start..at];
        if token.is_empty() {
            continue;
        }
        let Some(rest) = token
            .strip_prefix(b"/")
            .or_else(|| token.strip_prefix(b"-"))
        else {
            continue;
        };
        let (name, mut value) = match rest.iter().position(|&byte| byte == b':') {
            Some(colon) => (&rest[..colon], Some(&rest[colon + 1..])),
            None => (rest, None),
        };
        if let Some(quoted) = value
            && quoted.len() >= 2
            && quoted.first() == Some(&b'"')
            && quoted.last() == Some(&b'"')
        {
            value = Some(&quoted[1..quoted.len() - 1]);
        }
        directives.push((name, value));
    }
}

/// Parse the global `/ALTERNATENAME:from=to` map from live COFF objects.
/// Identical repetitions are harmless (common headers emit them in many
/// translation units), while two different fallbacks for one name are a link
/// error regardless of whether that name is ultimately referenced.
pub fn alternate_names<'a>(
    objects: impl IntoIterator<Item = &'a CoffObject<'a>>,
) -> Result<Vec<(&'a [u8], &'a [u8])>> {
    let mut mappings = Vec::new();
    let mut by_source: std::collections::HashMap<&[u8], &[u8]> = std::collections::HashMap::new();
    for object in objects {
        for value in object.directive_values(b"alternatename") {
            let Some(equal) = value.iter().position(|&byte| byte == b'=') else {
                bail!(
                    "{}: /ALTERNATENAME has invalid argument `{}`",
                    object.name,
                    String::from_utf8_lossy(value)
                );
            };
            let (from, rest) = value.split_at(equal);
            let to = &rest[1..];
            if from.is_empty() || to.is_empty() {
                bail!(
                    "{}: /ALTERNATENAME has invalid argument `{}`",
                    object.name,
                    String::from_utf8_lossy(value)
                );
            }
            if let Some(&previous) = by_source.get(from) {
                if previous != to {
                    bail!(
                        "conflicting /ALTERNATENAME for `{}`: `{}` and `{}`",
                        String::from_utf8_lossy(from),
                        String::from_utf8_lossy(previous),
                        String::from_utf8_lossy(to)
                    );
                }
                continue;
            }
            by_source.insert(from, to);
            mappings.push((from, to));
        }
    }
    Ok(mappings)
}

/// Enforce `/FAILIFMISMATCH:key=value` directives from the live objects.
/// Compilers use these to prevent ABI-incompatible configurations (notably
/// different C/C++ runtimes) from being combined into one image. Directives
/// in archive members that were never extracted are intentionally absent from
/// `objects` and therefore do not affect the link.
pub fn validate_fail_if_mismatch(objects: &[CoffObject<'_>]) -> Result<()> {
    let mut required: std::collections::HashMap<Vec<u8>, (Vec<u8>, String)> =
        std::collections::HashMap::new();
    for object in objects {
        for argument in object.directive_values(b"failifmismatch") {
            let Some(equal) = argument.iter().position(|&byte| byte == b'=') else {
                bail!(
                    "{}: /FAILIFMISMATCH has invalid argument `{}`",
                    object.name,
                    String::from_utf8_lossy(argument)
                );
            };
            let (key, rest) = argument.split_at(equal);
            let value = &rest[1..];
            if key.is_empty() || value.is_empty() {
                bail!(
                    "{}: /FAILIFMISMATCH has invalid argument `{}`",
                    object.name,
                    String::from_utf8_lossy(argument)
                );
            }
            if let Some((previous, source)) = required.get(key) {
                if previous != value {
                    bail!(
                        "/FAILIFMISMATCH mismatch for `{}`: {} requires `{}`, but {} requires `{}`",
                        String::from_utf8_lossy(key),
                        source,
                        String::from_utf8_lossy(previous),
                        object.name,
                        String::from_utf8_lossy(value)
                    );
                }
                continue;
            }
            required.insert(key.to_vec(), (value.to_vec(), object.name.clone()));
        }
    }
    Ok(())
}

fn validate_string_offset(
    object: &str,
    table_start: usize,
    table_end: usize,
    last_nul: Option<usize>,
    offset: usize,
    kind: &str,
    index: usize,
) -> Result<()> {
    if offset < 4 {
        bail!("{object}: {kind} {index} has invalid string-table offset {offset}");
    }
    let start = table_start
        .checked_add(offset)
        .context("COFF string offset overflow")?;
    if start > table_end {
        bail!("{object}: {kind} {index} string-table offset {offset} is out of bounds");
    }
    if !matches!(last_nul, Some(position) if position >= start) {
        bail!("{object}: {kind} {index} string is not NUL-terminated");
    }
    Ok(())
}

/// Windows resource streams start with a null resource header. Build systems
/// such as SCons can give these files an .obj extension; inspect their bytes.
pub fn is_resource(data: &[u8]) -> bool {
    data.starts_with(&[0, 0, 0, 0, 32, 0, 0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0])
}

/// A quick magic check: COFF objects begin with a known machine word. (Import
/// libraries and archives are detected separately, before this.)
pub fn is_coff(data: &[u8]) -> bool {
    bald_coff_archive::is_bigobj(data)
        || !is_resource(data)
            && data.len() >= 20
            && (matches!(
                bald_binary_read::read_u16_le(data, 0),
                Some(IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64)
            ) || (bald_binary_read::read_u16_le(data, 0) == Some(IMAGE_FILE_MACHINE_UNKNOWN)
                && bald_binary_read::read_u16_le(data, 2).is_some_and(|n| n != 0xffff)
                && bald_binary_read::read_u16_le(data, 16) == Some(0)
                && bald_binary_read::read_u32_le(data, 8).is_some_and(|offset| offset >= 20)))
}

#[cfg(test)]
use bald_coff_archive::{
    ARCHIVE_MAGIC, Archive, IMPORT_NAME_EXPORTAS, IMPORT_NAME_UNDECORATE, IMPORT_TYPE_CODE,
    parse_short_import,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn object(size: usize, sections: u16, symbol_offset: u32, symbols: u32) -> Vec<u8> {
        let mut bytes = vec![0; size];
        put16(&mut bytes, 0, IMAGE_FILE_MACHINE_AMD64);
        put16(&mut bytes, 2, sections);
        put32(&mut bytes, 8, symbol_offset);
        put32(&mut bytes, 12, symbols);
        bytes
    }

    fn archive_member(name: &str, body: &[u8], declared_size: usize) -> Vec<u8> {
        let mut header = [b' '; 60];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size = declared_size.to_string();
        header[48..48 + size.len()].copy_from_slice(size.as_bytes());
        header[58..60].copy_from_slice(b"`\n");
        let mut bytes = ARCHIVE_MAGIC.to_vec();
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(body);
        if body.len() & 1 != 0 {
            bytes.push(b'\n');
        }
        bytes
    }

    fn short_import(name_type: u16, names: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 20 + names.len()];
        put16(&mut bytes, 2, 0xffff);
        put16(&mut bytes, 6, IMAGE_FILE_MACHINE_AMD64);
        put32(&mut bytes, 12, names.len() as u32);
        put16(&mut bytes, 18, IMPORT_TYPE_CODE | (name_type << 2));
        bytes[20..].copy_from_slice(names);
        bytes
    }

    #[test]
    fn bigobj_keeps_wide_sections_auxiliary_records_and_borrowed_names() {
        let nsec = 70000;
        let symtab = 56 + nsec * 40;
        let long = b"long-bigobj-symbol\0";
        let mut bytes = vec![0; symtab + 5 * 20 + 4 + long.len()];
        put16(&mut bytes, 2, 0xffff);
        put16(&mut bytes, 4, 2);
        put16(&mut bytes, 6, IMAGE_FILE_MACHINE_AMD64);
        bytes[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ]);
        put32(&mut bytes, 44, nsec as u32);
        put32(&mut bytes, 48, symtab as u32);
        put32(&mut bytes, 52, 5);
        bytes[symtab..symtab + 5].copy_from_slice(b".text");
        put32(&mut bytes, symtab + 12, nsec as u32);
        bytes[symtab + 18] = IMAGE_SYM_CLASS_STATIC;
        bytes[symtab + 19] = 1;
        bytes[symtab + 20 + 14] = IMAGE_COMDAT_SELECT_ANY;
        put32(&mut bytes, symtab + 40 + 4, 4);
        put32(&mut bytes, symtab + 40 + 12, nsec as u32);
        bytes[symtab + 40 + 18] = IMAGE_SYM_CLASS_EXTERNAL;
        bytes[symtab + 60..symtab + 64].copy_from_slice(b"weak");
        bytes[symtab + 60 + 18] = IMAGE_SYM_CLASS_WEAK_EXTERNAL;
        bytes[symtab + 60 + 19] = 1;
        put32(&mut bytes, symtab + 80, 2);
        put32(&mut bytes, symtab + 100, (4 + long.len()) as u32);
        bytes[symtab + 104..].copy_from_slice(long);
        assert!(is_coff(&bytes));
        let object = CoffObject::parse("big", &bytes).unwrap();
        assert_eq!(object.header.number_of_sections, 70000);
        assert_eq!(object.symbols[2].section_number, 70000);
        assert_eq!(object.first_aux_record(0).unwrap().len(), 20);
        assert_eq!(
            object.weak_fallback_index(SymbolId::from_u32(3)),
            Some(SymbolId::from_u32(2))
        );
        assert_eq!(
            object.symbol_name_at(SymbolId::from_u32(2)),
            &long[..long.len() - 1]
        );
        assert_eq!(object.symbol_name_at(SymbolId::from_u32(3)), b"weak");
        let archive = archive_member("big.obj/", &bytes, bytes.len());
        assert!(matches!(
            Archive::parse(&archive).unwrap().members[0].1,
            bald_coff_archive::Member::Coff(_)
        ));
        for end in [28, 55, symtab, symtab + 99] {
            assert!(CoffObject::parse("truncated", &bytes[..end]).is_err());
        }
        put16(&mut bytes, 4, 3);
        assert!(CoffObject::parse("version", &bytes).is_err());
    }

    #[test]
    fn rejects_truncated_relocation_table() {
        let mut bytes = object(60, 1, 0, 0);
        put32(&mut bytes, 20 + 24, 60);
        put16(&mut bytes, 20 + 32, 1);
        let error = CoffObject::parse("bad.obj", &bytes)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("relocation table"), "{error}");
    }

    #[test]
    fn rejects_initialized_data_without_a_file_pointer() {
        let mut bytes = object(60, 1, 0, 0);
        put32(&mut bytes, 20 + 16, 4);
        put32(&mut bytes, 20 + 36, IMAGE_SCN_CNT_INITIALIZED_DATA);
        let error = CoffObject::parse("bad.obj", &bytes)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("no raw-data pointer"), "{error}");
    }

    #[test]
    fn rejects_aux_records_past_declared_symbol_count() {
        let mut bytes = object(42, 0, 20, 1);
        bytes[20] = b'x';
        bytes[20 + 17] = 1;
        put32(&mut bytes, 38, 4);
        let error = CoffObject::parse("bad.obj", &bytes)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("auxiliary records"), "{error}");
    }

    #[test]
    fn accepts_cvtres_empty_string_table_but_rejects_names_in_it() {
        let mut bytes = object(42, 0, 20, 1);
        bytes[20] = b'x';
        CoffObject::parse("resource.obj", &bytes).unwrap();
        bytes[20] = 0;
        put32(&mut bytes, 24, 4);
        let error = CoffObject::parse("bad.obj", &bytes)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("string-table offset"), "{error}");
    }

    #[test]
    fn symbol_names_borrow_input_bytes_after_decoded_object_is_dropped() {
        let long = b"a_long_external_symbol_name\0";
        let mut bytes = object(20 + 3 * SYMBOL_SIZE + 4 + long.len(), 0, 20, 3);
        bytes[20..28].copy_from_slice(b"inline\0\0");
        bytes[20 + SYMBOL_SIZE..28 + SYMBOL_SIZE].copy_from_slice(b"eightchr");
        put32(&mut bytes, 20 + 2 * SYMBOL_SIZE + 4, 4);
        put32(&mut bytes, 20 + 3 * SYMBOL_SIZE, (4 + long.len()) as u32);
        bytes[24 + 3 * SYMBOL_SIZE..].copy_from_slice(long);
        let names = {
            let object = CoffObject::parse("names.obj", &bytes).unwrap();
            (0..3)
                .map(|i| {
                    let name = object.symbol_name_at(SymbolId::from_usize_unchecked(i));
                    assert_eq!(name, object.symbol_name(&object.symbols[i]));
                    name
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names,
            [b"inline".as_slice(), b"eightchr", &long[..long.len() - 1]]
        );
    }

    #[test]
    fn rejects_symbol_name_outside_declared_string_table() {
        let mut bytes = object(42, 0, 20, 1);
        put32(&mut bytes, 20 + 4, 99);
        put32(&mut bytes, 38, 4);
        let error = CoffObject::parse("bad.obj", &bytes)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("string-table offset"), "{error}");
    }

    #[test]
    fn rejects_symbol_name_after_last_string_terminator() {
        let mut bytes = object(45, 0, 20, 1);
        put32(&mut bytes, 20 + 4, 6);
        put32(&mut bytes, 38, 7);
        bytes[42..45].copy_from_slice(b"a\0x");
        let error = CoffObject::parse("bad.obj", &bytes)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("not NUL-terminated"), "{error}");
    }

    #[test]
    fn caches_directives_with_quoted_values() {
        let options = b"/include:anchor /FAILIFMISMATCH:\"kind=a value\"";
        let mut bytes = object(60 + options.len(), 1, 0, 0);
        bytes[20..28].copy_from_slice(b".drectve");
        put32(&mut bytes, 20 + 16, options.len() as u32);
        put32(&mut bytes, 20 + 20, 60);
        put32(
            &mut bytes,
            20 + 36,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        bytes[60..].copy_from_slice(options);

        let object = CoffObject::parse("directives.obj", &bytes).unwrap();
        assert_eq!(object.directives().len(), 2);
        assert_eq!(
            object.directive_values(b"include").collect::<Vec<_>>(),
            [b"anchor".as_slice()]
        );
        assert_eq!(
            object
                .directive_values(b"failifmismatch")
                .collect::<Vec<_>>(),
            [b"kind=a value".as_slice()]
        );
    }

    #[test]
    fn rejects_truncated_archive_member() {
        let bytes = archive_member("one/", b"short", 10);
        let error = Archive::parse(&bytes).err().unwrap().to_string();
        assert!(error.contains("extends past end"), "{error}");
    }

    #[test]
    fn rejects_unterminated_archive_symbol_index() {
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&8u32.to_be_bytes());
        body.extend_from_slice(b"symbol");
        let bytes = archive_member("/", &body, body.len());
        let error = Archive::parse(&bytes).err().unwrap().to_string();
        assert!(error.contains("not NUL-terminated"), "{error}");
    }

    #[test]
    fn derives_and_reads_short_import_export_names() {
        let undecorated = short_import(IMPORT_NAME_UNDECORATE, b"_decorated@16\0fixture.dll\0");
        assert_eq!(
            parse_short_import(&undecorated).unwrap().import_name,
            "decorated"
        );

        let export_as = short_import(
            IMPORT_NAME_EXPORTAS,
            b"public_symbol\0fixture.dll\0actual_export\0",
        );
        assert_eq!(
            parse_short_import(&export_as).unwrap().import_name,
            "actual_export"
        );
    }
}
