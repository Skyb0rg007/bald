pub mod sections;
use anyhow::Result;
use bald_binary_read::{FixedRecord, FixedRecordTable};
use bytemuck::{Pod, Zeroable};

bald_id::define_u32_id! {
    /// Index of one entry in a COFF object's symbol table.
    pub struct SymbolId;
}

pub const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;
/// 32-bit x86: PE32 images.
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x14C;

pub const IMAGE_REL_I386_ABSOLUTE: u16 = 0x0000;
pub const IMAGE_REL_I386_DIR32: u16 = 0x0006;
pub const IMAGE_REL_I386_DIR32NB: u16 = 0x0007;
pub const IMAGE_REL_I386_SECTION: u16 = 0x000A;
pub const IMAGE_REL_I386_SECREL: u16 = 0x000B;
pub const IMAGE_REL_I386_REL32: u16 = 0x0014;

/// Embedded CodeView types, including the precompiled-header provider stream.
pub fn is_codeview_type_section(name: &[u8]) -> bool {
    matches!(name, b".debug$T" | b".debug$P")
}

/// Stack-local selection for callers already walking an object's debug sections.
#[derive(Default)]
pub struct CodeViewTypeSections<'a> {
    local: &'a [u8],
    precompiled: &'a [u8],
}

impl<'a> CodeViewTypeSections<'a> {
    #[inline]
    pub fn observe(&mut self, object: &str, name: &[u8], data: impl FnOnce() -> &'a [u8]) -> Result<()> {
        let stream = match name {
            b".debug$P" => &mut self.precompiled,
            b".debug$T" => &mut self.local,
            _ => return Ok(()),
        };
        if !stream.is_empty() {
            anyhow::bail!("{object}: multiple CodeView type sections");
        }
        *stream = data();
        Ok(())
    }

    pub fn selected(self) -> &'a [u8] {
        // lld-link uses the PCH provider first. A C13 signature without
        // records cannot supply a PCH when local type records are available.
        if self.precompiled.is_empty() || (!self.local.is_empty() && self.precompiled == 4u32.to_le_bytes()) {
            self.local
        } else {
            self.precompiled
        }
    }
}

pub const IMAGE_SCN_TYPE_NO_PAD: u32 = 0x0000_0008;
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_LNK_COMDAT: u32 = 0x0000_1000;
pub const IMAGE_SCN_LNK_REMOVE: u32 = 0x0000_0800;
pub const IMAGE_SCN_LNK_INFO: u32 = 0x0000_0200;
const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;
pub const IMAGE_SCN_ALIGN_MASK: u32 = 0x00F0_0000;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Decode the ALIGN_*BYTES nibble in the section characteristics to a byte
/// alignment, as LLVM's coff_section::getAlignment() does: the legacy
/// TYPE_NO_PAD bit means 1, and no nibble means COFF's default of 16 (which
/// keeps cvtres's 8-byte-aligned resource data aligned, as lld-link does).
pub fn align_of_characteristics(ch: u32) -> u64 {
    if ch & IMAGE_SCN_TYPE_NO_PAD != 0 {
        return 1;
    }
    let nibble = (ch & IMAGE_SCN_ALIGN_MASK) >> 20;
    if nibble == 0 { 16 } else { 1u64 << (nibble - 1) }
}

/// GNU ld's (BFD's) default for a section without an alignment nibble is
/// the target's COFF_DEFAULT_SECTION_ALIGNMENT_POWER: 4 bytes for i386,
/// where LLVM gives 16. The characteristics of an i386 input section
/// spelled with that default, or `None` where nothing changes.
pub fn gnu_default_alignment(ch: u32, machine: u16) -> Option<u32> {
    const IMAGE_SCN_ALIGN_4BYTES: u32 = 0x0030_0000;
    (machine == IMAGE_FILE_MACHINE_I386 && ch & (IMAGE_SCN_ALIGN_MASK | IMAGE_SCN_TYPE_NO_PAD) == 0)
        .then_some(ch | IMAGE_SCN_ALIGN_4BYTES)
}

/// Whether a symbol's type is a function's (base type NULL, complex type
/// FUNCTION: 0x20), as LLVM's isFunctionDefinition() tests it.
pub fn is_function_type(sym_type: u16) -> bool {
    sym_type & 0xff == 0x20
}

pub const IMAGE_SYM_CLASS_EXTERNAL: u8 = 2;
pub const IMAGE_SYM_CLASS_STATIC: u8 = 3;
pub const IMAGE_SYM_CLASS_LABEL: u8 = 6;
pub const IMAGE_SYM_CLASS_SECTION: u8 = 104;
pub const IMAGE_SYM_CLASS_WEAK_EXTERNAL: u8 = 105;
pub const IMAGE_WEAK_EXTERN_SEARCH_ALIAS: u32 = 3;
/// A weak anti-dependency can be superseded by a search alias.
pub const IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY: u32 = 4;

/// Compare weak defaults in input order. LINK lets library-search records
/// coexist; only SEARCH_ALIAS can replace an anti-dependency or conflict.
pub fn conflicting_weak_default<T: PartialEq>(first: &mut (T, u32), next: (T, u32), msvc: bool) -> bool {
    if msvc {
        if next.1 != IMAGE_WEAK_EXTERN_SEARCH_ALIAS {
            return false;
        }
        if first.1 == IMAGE_WEAK_EXTERN_ANTI_DEPENDENCY {
            *first = next;
            return false;
        }
    }
    first.0 != next.0
}

// Normalized to i32 for bigobj.
pub const IMAGE_SYM_UNDEFINED: i32 = 0;
pub const IMAGE_SYM_ABSOLUTE: i32 = -1;

// In the aux section-definition record.
pub const IMAGE_COMDAT_SELECT_NODUPLICATES: u8 = 1;
pub const IMAGE_COMDAT_SELECT_ANY: u8 = 2;
pub const IMAGE_COMDAT_SELECT_SAME_SIZE: u8 = 3;
pub const IMAGE_COMDAT_SELECT_EXACT_MATCH: u8 = 4;
pub const IMAGE_COMDAT_SELECT_ASSOCIATIVE: u8 = 5;
pub const IMAGE_COMDAT_SELECT_LARGEST: u8 = 6;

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
pub const IMAGE_REL_ARM64_SECTION: u16 = 0x000D;
pub const IMAGE_REL_ARM64_ADDR64: u16 = 0x000E; // 64-bit VA
pub const IMAGE_REL_ARM64_BRANCH19: u16 = 0x000F; // B.cond
pub const IMAGE_REL_ARM64_BRANCH14: u16 = 0x0010; // TBZ/TBNZ
pub const IMAGE_REL_ARM64_REL32: u16 = 0x0011;

/// COFF file header — 20 bytes, naturally sized (no interior padding).
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
#[repr(C)]
pub struct FileHeader {
    machine: u16,
    number_of_sections: u16,
    time_date_stamp: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    pub size_of_optional_header: u16,
    characteristics: u16,
}

/// Normalized object header, retaining bigobj's 32-bit section count.
#[derive(Clone, Copy)]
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
    pointer_to_line_numbers: u32,
    pub number_of_relocations: u16,
    pub number_of_line_numbers: u16,
    pub characteristics: u32,
}

pub const SYMBOL_SIZE: usize = 18;
const RELOC_SIZE: usize = 10;

/// One COFF relocation, decoded from its 10 packed bytes.
#[derive(Clone, Copy, Debug)]
pub struct Reloc {
    pub virtual_address: u32,
    pub symbol: SymbolId,
    pub rtype: u16,
}

#[derive(Clone, Copy)]
pub struct RelocationRecord<'a>(FixedRecord<'a, RELOC_SIZE>);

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
pub struct RelocationTable<'a> {
    bytes: &'a [u8],
    first_real: u8,
}

const _: [(); 24] = [(); std::mem::size_of::<RelocationTable>()];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelocationTableError {
    MissingPointer,
    InvalidExtendedSentinel(u16),
    TruncatedExtendedCount,
    ExtendedCountTooSmall(usize),
    OutOfBounds,
}

impl<'a> RelocationTable<'a> {
    pub fn parse(data: &'a [u8], section: &SectionHeader) -> Result<Self, RelocationTableError> {
        let extended = section.characteristics & IMAGE_SCN_LNK_NRELOC_OVFL != 0;
        if extended && section.number_of_relocations != u16::MAX {
            return Err(RelocationTableError::InvalidExtendedSentinel(section.number_of_relocations));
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
        Ok(Self { bytes: records.bytes(), first_real })
    }

    #[inline(always)]
    pub fn iter(self) -> impl ExactSizeIterator<Item = Reloc> + 'a {
        self.bytes.as_chunks::<RELOC_SIZE>().0.iter().skip(self.first_real as usize).map(|bytes| {
            let record = FixedRecord::new(bytes).expect("fixed-size relocation chunk");
            RelocationRecord(record).decode()
        })
    }
}

#[derive(Clone, Copy)]
pub struct SymbolRecord<'a>(pub FixedRecord<'a, SYMBOL_SIZE>);

impl SymbolRecord<'_> {
    #[inline(always)]
    pub fn decode(self) -> Symbol {
        let bytes = self.0.bytes();
        Symbol {
            name_raw: [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]],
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
    /// Either an inline 8-byte name or, after four zero bytes, a
    /// string-table offset.
    pub name_raw: [u8; 8],
    pub name_len: u32,
    pub value: u32,
    pub section_number: i32,
    pub sym_type: u16,
    pub storage_class: u8,
    pub aux_count: u8,
}

impl Symbol {
    pub fn placeholder() -> Symbol {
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
    pub fn long_name_offset(&self) -> Option<usize> {
        (self.name_raw[..4] == [0; 4]).then(|| {
            u32::from_le_bytes([self.name_raw[4], self.name_raw[5], self.name_raw[6], self.name_raw[7]]) as usize
        })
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

/// Content and memory bits that distinguish COFF output sections in LLD.
/// Alignment, COMDAT selection and linker-only input flags are excluded.
pub const OUTPUT_CHARACTERISTICS_MASK: u32 = 0xFE00_00E0;

/// An object the PE linker makes itself, which stands among the inputs
/// under one of these names (and is recorded by it in incremental state).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyntheticObject {
    /// The command line's directives and symbols.
    CommandLine,
    /// `--defsym` and `/alternatename`-style absolute definitions.
    Defsym,
    /// GNU `--enable-stdcall-fixup` aliases.
    StdcallFixup,
    /// MinGW auto-import stubs and pseudo-relocations.
    AutoImport,
    /// An incremental link's spare room.
    Incremental,
    /// Compiled `.res` resources.
    Resources,
    /// An incremental state's record of an object no longer linked.
    Removed,
}

impl SyntheticObject {
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommandLine => "<command line>",
            Self::Defsym => "<defsym>",
            Self::StdcallFixup => "<stdcall-fixup>",
            Self::AutoImport => "<auto-import>",
            Self::Incremental => "<incremental>",
            Self::Resources => "<resources>",
            Self::Removed => "<removed>",
        }
    }

    /// The synthetic object an input name stands for, if any.
    #[inline]
    pub fn of(name: &str) -> Option<Self> {
        // Every input file is asked: reject real files' names on one byte.
        if !name.starts_with('<') {
            return None;
        }
        Some(match name {
            "<command line>" => Self::CommandLine,
            "<defsym>" => Self::Defsym,
            "<stdcall-fixup>" => Self::StdcallFixup,
            "<auto-import>" => Self::AutoImport,
            "<incremental>" => Self::Incremental,
            "<resources>" => Self::Resources,
            "<removed>" => Self::Removed,
            _ => return None,
        })
    }

    /// Whether `name` is this object's.
    #[inline]
    pub fn is(self, name: &str) -> bool {
        name == self.name()
    }

    /// The objects made from options rather than code: GNU ld neither
    /// reads directives in them nor lets them lead a link's inputs.
    #[inline]
    pub fn from_options(name: &str) -> bool {
        matches!(Self::of(name), Some(Self::CommandLine | Self::StdcallFixup | Self::AutoImport))
    }
}

/// The section-name families PE links treat specially. A grouped name
/// (`.pdata$x`) belongs to its base's family.
pub mod section_family {
    /// Exception directory entries: `.pdata`, `.pdata$*` and `.pdata.*`.
    #[inline]
    pub fn is_pdata(name: &[u8]) -> bool {
        name == b".pdata" || name.starts_with(b".pdata$") || name.starts_with(b".pdata.")
    }
    /// Thread-local data: `.tls` and `.tls$*`.
    #[inline]
    pub fn is_tls(name: &[u8]) -> bool {
        name == b".tls" || name.starts_with(b".tls$")
    }
    /// The C runtime's initializer and terminator tables: `.CRT$X*`.
    #[inline]
    pub fn is_crt_table(name: &[u8]) -> bool {
        name.starts_with(b".CRT$X")
    }
    /// DWARF: `.debug_*`.
    #[inline]
    pub fn is_dwarf(name: &[u8]) -> bool {
        name.starts_with(b".debug_")
    }
    /// CodeView: `.debug$*`.
    #[inline]
    pub fn is_codeview(name: &[u8]) -> bool {
        name.starts_with(b".debug$")
    }
}
