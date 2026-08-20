//! Zero-copy COFF (Windows object) definitions and reader.
//!
//! Input `.obj` files are mmapped and the fixed-layout headers are cast
//! directly onto the bytes as `Pod`. The two packed records COFF defines —
//! the 18-byte symbol and the 10-byte relocation, neither naturally aligned —
//! are read field-by-field instead of cast, so no `repr(packed)` references
//! are ever formed.

#![allow(dead_code)]

use anyhow::{Context, Result, bail};
use bytemuck::{Pod, Zeroable};

// --- Machine types ---------------------------------------------------------
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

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

// --- Special section numbers (stored as i16) ------------------------------
pub const IMAGE_SYM_UNDEFINED: i16 = 0;
pub const IMAGE_SYM_ABSOLUTE: i16 = -1;
pub const IMAGE_SYM_DEBUG: i16 = -2;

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
    pub symbol_index: u32,
    pub rtype: u16,
}

/// One COFF symbol-table entry, decoded from its 18 packed bytes. Aux records
/// that follow are exposed as raw byte slices via `Symbol::aux`.
#[derive(Clone, Copy, Debug)]
pub struct Symbol {
    /// Either an inline 8-byte name (`Inline`) or a string-table offset.
    pub name_raw: [u8; 8],
    pub value: u32,
    pub section_number: i16,
    pub sym_type: u16,
    pub storage_class: u8,
    pub aux_count: u8,
}

impl Symbol {
    fn from_bytes(b: &[u8]) -> Symbol {
        let g32 = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        Symbol {
            name_raw: b[0..8].try_into().unwrap(),
            value: g32(8),
            section_number: i16::from_le_bytes([b[12], b[13]]),
            sym_type: u16::from_le_bytes([b[14], b[15]]),
            storage_class: b[16],
            aux_count: b[17],
        }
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
    pub header: FileHeader,
    pub sections: Vec<SectionHeader>,
    pub symbols: Vec<Symbol>,
    /// The first aux record for symbol `i` (`None` when aux_count == 0). Only
    /// the first is consumed (COMDAT selection), so we don't retain the rest.
    pub aux: Vec<Option<[u8; SYMBOL_SIZE]>>,
    string_table_off: usize,
}

impl<'a> CoffObject<'a> {
    pub fn parse(name: impl Into<String>, data: &'a [u8]) -> Result<CoffObject<'a>> {
        let name = name.into();
        if data.len() < std::mem::size_of::<FileHeader>() {
            bail!("{name}: too small for a COFF header");
        }
        // pod_read_unaligned, not from_bytes: `from_bytes` panics unless the
        // slice is aligned for the type, and this one need not be — a COFF
        // object inside an archive starts at whatever offset the member header
        // left it at, not a 4-byte boundary.
        let header: FileHeader = bytemuck::pod_read_unaligned(&data[..20]);
        if !matches!(
            header.machine,
            IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64
        ) {
            bail!("{name}: unsupported COFF machine {:#06x}", header.machine);
        }
        // Section headers follow the (optional-header-less for objects) file
        // header immediately.
        let sec_off = 20usize
            .checked_add(header.size_of_optional_header as usize)
            .context("COFF section-header offset overflow")?;
        let nsec = header.number_of_sections as usize;
        let section_headers_end = nsec
            .checked_mul(40)
            .and_then(|size| sec_off.checked_add(size))
            .context("COFF section-header size overflow")?;
        if section_headers_end > data.len() {
            bail!(
                "{name}: {} section headers at {sec_off:#x} exceed the {:#x}-byte object",
                nsec,
                data.len()
            );
        }
        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let o = sec_off + i * 40;
            // Unaligned read: `sec_off` carries the object's own
            // size_of_optional_header, so `o` lands wherever that field says —
            // an odd value made `from_bytes` panic on alignment rather than
            // report a bad object.
            let sh: SectionHeader = bytemuck::pod_read_unaligned(
                data.get(o..o + 40)
                    .with_context(|| format!("{name}: truncated section header {i}"))?,
            );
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
                let end = (sh.pointer_to_raw_data as usize)
                    .checked_add(sh.size_of_raw_data as usize)
                    .context("COFF section raw-data size overflow")?;
                if end > data.len() {
                    bail!(
                        "{name}: section {i} claims {} bytes of raw data at {:#x}, past the {:#x}-byte object",
                        sh.size_of_raw_data,
                        sh.pointer_to_raw_data,
                        data.len()
                    );
                }
            }
            let extended_relocations = sh.characteristics & IMAGE_SCN_LNK_NRELOC_OVFL != 0;
            if extended_relocations && sh.number_of_relocations != u16::MAX {
                bail!(
                    "{name}: section {i} sets IMAGE_SCN_LNK_NRELOC_OVFL but its relocation count is {:#x}, not 0xffff",
                    sh.number_of_relocations
                );
            }
            if sh.number_of_relocations != 0 || extended_relocations {
                if sh.pointer_to_relocations == 0 {
                    bail!(
                        "{name}: section {i} has {} relocations but no relocation-table pointer",
                        sh.number_of_relocations
                    );
                }
                let table_entries = if extended_relocations {
                    let first_start = sh.pointer_to_relocations as usize;
                    let first_end = first_start
                        .checked_add(RELOC_SIZE)
                        .context("COFF extended relocation-count offset overflow")?;
                    let first = data.get(first_start..first_end).with_context(|| {
                        format!("{name}: section {i} has a truncated extended relocation count")
                    })?;
                    let count = u32::from_le_bytes(first[..4].try_into().unwrap()) as usize;
                    // The stored count includes the synthetic first entry;
                    // therefore 0x10000 means exactly 0xffff real relocations.
                    if count <= u16::MAX as usize {
                        bail!(
                            "{name}: section {i} extended relocation count {count:#x} represents fewer than 0xffff relocations"
                        );
                    }
                    count
                } else {
                    sh.number_of_relocations as usize
                };
                let reloc_end = (sh.pointer_to_relocations as usize)
                    .checked_add(
                        table_entries
                            .checked_mul(RELOC_SIZE)
                            .context("COFF relocation-table size overflow")?,
                    )
                    .context("COFF relocation-table size overflow")?;
                if reloc_end > data.len() {
                    bail!(
                        "{name}: section {i} relocation table ends at {reloc_end:#x}, past the {:#x}-byte object",
                        data.len()
                    );
                }
            }
            sections.push(sh);
        }
        // Symbol table + the string table immediately after it.
        let symtab = header.pointer_to_symbol_table as usize;
        let nsym = header.number_of_symbols as usize;
        if nsym != 0 && (symtab == 0 || symtab < section_headers_end) {
            bail!("{name}: invalid COFF symbol-table offset {symtab:#x}");
        }
        let string_table_off = nsym
            .checked_mul(SYMBOL_SIZE)
            .and_then(|size| symtab.checked_add(size))
            .context("COFF symbol-table size overflow")?;
        if nsym != 0 && string_table_off > data.len() {
            bail!(
                "{name}: symbol table ends at {string_table_off:#x}, past the {:#x}-byte object",
                data.len()
            );
        }
        let has_long_section_name = sections.iter().any(|section| section.name[0] == b'/');
        let string_table_end = if nsym != 0 || symtab != 0 || has_long_section_name {
            let size_bytes = data
                .get(string_table_off..string_table_off + 4)
                .with_context(|| format!("{name}: missing COFF string-table header"))?;
            let size = u32::from_le_bytes(size_bytes.try_into().unwrap()) as usize;
            if size < 4 {
                bail!("{name}: invalid COFF string-table size {size}");
            }
            let end = string_table_off
                .checked_add(size)
                .context("COFF string-table size overflow")?;
            if end > data.len() {
                bail!(
                    "{name}: string table ends at {end:#x}, past the {:#x}-byte object",
                    data.len()
                );
            }
            end
        } else {
            string_table_off
        };
        let mut symbols = Vec::with_capacity(nsym);
        // Only the first aux record of a symbol is ever consumed (COMDAT
        // selection), so keep it inline rather than a heap Vec per symbol —
        // a COMDAT-heavy object has thousands of section symbols with aux.
        let mut aux: Vec<Option<[u8; SYMBOL_SIZE]>> = Vec::with_capacity(nsym);
        let mut i = 0;
        while i < nsym {
            let o = symtab + i * SYMBOL_SIZE;
            let raw = data
                .get(o..o + SYMBOL_SIZE)
                .with_context(|| format!("{name}: truncated symbol {i}"))?;
            let sym = Symbol::from_bytes(raw);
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
            if sym.name_raw[..4] == [0, 0, 0, 0] {
                let offset = u32::from_le_bytes(sym.name_raw[4..].try_into().unwrap()) as usize;
                validate_string_offset(
                    &name,
                    data,
                    string_table_off,
                    string_table_end,
                    offset,
                    &format!("symbol {i}"),
                )?;
            }
            // Validate every aux record's bounds (a malformed count must not
            // slip through), but retain only the first.
            let mut first_aux = None;
            for a in 0..naux {
                let ao = symtab + (i + 1 + a) * SYMBOL_SIZE;
                let ar: [u8; SYMBOL_SIZE] = data
                    .get(ao..ao + SYMBOL_SIZE)
                    .with_context(|| format!("{name}: truncated aux record for symbol {i}"))?
                    .try_into()
                    .unwrap();
                if a == 0 {
                    first_aux = Some(ar);
                }
            }
            symbols.push(sym);
            aux.push(first_aux);
            // Aux slots are kept parallel to the primary symbol: push empty
            // placeholders so indices line up with the raw symbol table.
            for _ in 0..naux {
                symbols.push(Symbol::from_bytes(&[0u8; SYMBOL_SIZE]));
                aux.push(None);
            }
            i = next;
        }
        for (i, section) in sections.iter().enumerate() {
            if section.name[0] != b'/' {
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
                data,
                string_table_off,
                string_table_end,
                offset,
                &format!("section {i}"),
            )?;
        }
        Ok(CoffObject {
            name,
            data,
            header,
            sections,
            symbols,
            aux,
            string_table_off,
        })
    }

    /// Resolve a symbol's name: inline 8 bytes (NUL-padded) or, when the first
    /// four bytes are zero, an offset into the string table. Inline names are
    /// borrowed from the symbol itself, so the result is tied to `sym`.
    pub fn symbol_name<'s>(&'s self, sym: &'s Symbol) -> &'s [u8] {
        let raw = &sym.name_raw;
        if raw[0] == 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
            let off = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
            self.string_at(self.string_table_off + off)
        } else {
            let end = raw.iter().position(|&c| c == 0).unwrap_or(8);
            &raw[..end]
        }
    }

    /// Raw symbol-table index named by a weak external's auxiliary record.
    /// COFF uses this for aliases such as clang's `__attribute__((weak))`:
    /// resolve the public name normally first, then use the linked symbol when
    /// no strong definition exists.
    pub fn weak_fallback_index(&self, index: usize) -> Option<u32> {
        let sym = self.symbols.get(index)?;
        if sym.storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            return None;
        }
        let aux = self.aux.get(index)?.as_ref()?;
        Some(u32::from_le_bytes(aux[..4].try_into().unwrap()))
    }

    /// A section's name (same encoding: inline, or `/<decimal>` string offset).
    pub fn section_name<'s>(&'s self, sh: &'s SectionHeader) -> &'s [u8] {
        if sh.name[0] == b'/' {
            // "/<decimal offset>" into the string table (long section names).
            let s = &sh.name[1..];
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            if let Ok(txt) = std::str::from_utf8(&s[..end])
                && let Ok(off) = txt.parse::<usize>()
            {
                return self.string_at(self.string_table_off + off);
            }
        }
        let end = sh.name.iter().position(|&c| c == 0).unwrap_or(8);
        &sh.name[..end]
    }

    fn string_at(&self, off: usize) -> &'a [u8] {
        let s = &self.data[off.min(self.data.len())..];
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        &s[..end]
    }

    /// The raw bytes of a section's contents (empty for .bss / uninitialized).
    pub fn section_data(&self, sh: &SectionHeader) -> &'a [u8] {
        if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 || sh.pointer_to_raw_data == 0
        {
            return &[];
        }
        let o = sh.pointer_to_raw_data as usize;
        let n = sh.size_of_raw_data as usize;
        self.data.get(o..o + n).unwrap_or(&[])
    }

    /// MSVC linker options embedded in `.drectve` sections, in input order.
    ///
    /// COFF directives are ASCII command-line fragments such as
    /// `/include:registration_anchor`. Linkers accept option names
    /// case-insensitively and accept either `/` or `-` as the introducer.
    /// Values may be quoted by compiler drivers; surrounding quotes are not
    /// part of the symbol or filename they name.
    pub fn directives(&self) -> Vec<(&[u8], Option<&[u8]>)> {
        let mut directives = Vec::new();
        for section in &self.sections {
            if self.section_name(section) != b".drectve" {
                continue;
            }
            // `.drectve` is a command-line fragment. Whitespace separates
            // options only outside quotes: clang emits, for example,
            // `/FAILIFMISMATCH:"name=a value with spaces"`.
            let data = self.section_data(section);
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
        directives
    }

    /// Values of one MSVC linker option embedded in `.drectve` sections.
    pub fn directive_values<'s>(&'s self, option: &[u8]) -> Vec<&'s [u8]> {
        self.directives()
            .into_iter()
            .filter_map(|(name, value)| {
                name.eq_ignore_ascii_case(option).then_some(value).flatten()
            })
            .collect()
    }

    /// Decode a section's relocation table.
    pub fn relocs(&self, sh: &SectionHeader) -> Vec<Reloc> {
        let mut base = sh.pointer_to_relocations as usize;
        let count = if sh.characteristics & IMAGE_SCN_LNK_NRELOC_OVFL != 0 {
            // `parse` validated the sentinel and the complete table. Its count
            // includes itself, but callers must see only real relocations.
            let Some(end) = base.checked_add(RELOC_SIZE) else {
                return Vec::new();
            };
            let Some(first) = self.data.get(base..end) else {
                return Vec::new();
            };
            base = end;
            let Some(count) =
                (u32::from_le_bytes(first[..4].try_into().unwrap()) as usize).checked_sub(1)
            else {
                return Vec::new();
            };
            count
        } else {
            sh.number_of_relocations as usize
        };
        let mut v = Vec::with_capacity(count);
        for i in 0..count {
            let Some(o) = i
                .checked_mul(RELOC_SIZE)
                .and_then(|offset| base.checked_add(offset))
            else {
                break;
            };
            let Some(end) = o.checked_add(RELOC_SIZE) else {
                break;
            };
            let Some(b) = self.data.get(o..end) else {
                break;
            };
            v.push(Reloc {
                virtual_address: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                symbol_index: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
                rtype: u16::from_le_bytes([b[8], b[9]]),
            });
        }
        v
    }
}

/// Parse the global `/ALTERNATENAME:from=to` map from live COFF objects.
/// Identical repetitions are harmless (common headers emit them in many
/// translation units), while two different fallbacks for one name are a link
/// error regardless of whether that name is ultimately referenced.
pub fn alternate_names<'a>(objects: &'a [CoffObject<'a>]) -> Result<Vec<(&'a [u8], &'a [u8])>> {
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
    data: &[u8],
    table_start: usize,
    table_end: usize,
    offset: usize,
    what: &str,
) -> Result<()> {
    if offset < 4 {
        bail!("{object}: {what} has invalid string-table offset {offset}");
    }
    let start = table_start
        .checked_add(offset)
        .context("COFF string offset overflow")?;
    let string = data.get(start..table_end).with_context(|| {
        format!("{object}: {what} string-table offset {offset} is out of bounds")
    })?;
    if !string.contains(&0) {
        bail!("{object}: {what} string is not NUL-terminated");
    }
    Ok(())
}

/// A quick magic check: COFF objects begin with a known machine word. (Import
/// libraries and archives are detected separately, before this.)
pub fn is_coff(data: &[u8]) -> bool {
    data.len() >= 20
        && matches!(
            u16::from_le_bytes([data[0], data[1]]),
            IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64
        )
}

pub const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";

/// Is this a `ar` archive (a static library or an import library)?
pub fn is_archive(data: &[u8]) -> bool {
    data.starts_with(ARCHIVE_MAGIC)
}

// Short-import "Type" field: low 2 bits = import type, next 3 = name type.
pub const IMPORT_TYPE_CODE: u16 = 0;
pub const IMPORT_TYPE_DATA: u16 = 1;
pub const IMPORT_TYPE_CONST: u16 = 2;
pub const IMPORT_NAME_ORDINAL: u16 = 0;
pub const IMPORT_NAME_NAME: u16 = 1;
pub const IMPORT_NAME_NOPREFIX: u16 = 2;
pub const IMPORT_NAME_UNDECORATE: u16 = 3;
pub const IMPORT_NAME_EXPORTAS: u16 = 4;

/// A "short import" record from an import library: the DLL and symbol an
/// `__imp_<name>` reference binds to.
#[derive(Clone, Debug)]
pub struct ShortImport {
    pub machine: u16,
    pub dll: String,
    /// Public COFF symbol satisfied by this member.
    pub name: String,
    /// Name stored in the PE hint/name table after applying the short-import
    /// NOPREFIX/UNDECORATE rule. Empty for ordinal-only imports.
    pub import_name: String,
    pub import_type: u16,
    pub name_type: u16,
    pub ordinal_or_hint: u16,
}

/// One archive member's classification.
pub enum Member<'a> {
    /// A regular COFF object (bytes borrowed from the archive).
    Coff(&'a [u8]),
    /// A short-import record.
    Import(ShortImport),
    /// A linker/symbol-index or long-name member — not a real input.
    Meta,
}

/// A parsed `ar` archive: its members and a symbol → member-offset index for
/// lazy extraction (the first linker member).
pub struct Archive<'a> {
    pub members: Vec<(u64, Member<'a>)>, // (header file offset, member)
    /// symbol name -> member header file offset (from the first linker member).
    pub index: Vec<(Vec<u8>, u64)>,
}

impl<'a> Archive<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Archive<'a>> {
        if !is_archive(data) {
            bail!("not an archive");
        }
        let mut members = Vec::new();
        let mut index = Vec::new();
        let mut off = ARCHIVE_MAGIC.len();
        let mut linker_member_seen = 0u32;
        while off < data.len() {
            let header_end = off
                .checked_add(60)
                .context("archive member-header offset overflow")?;
            if header_end > data.len() {
                bail!("truncated archive member header at {off:#x}");
            }
            let hdr = &data[off..off + 60];
            if &hdr[58..60] != b"`\n" {
                bail!("invalid archive member header at {off:#x}");
            }
            let name = std::str::from_utf8(&hdr[0..16])
                .context("archive member name is not ASCII")?
                .trim_end();
            let size_text = std::str::from_utf8(&hdr[48..58])
                .context("archive member size is not ASCII")?
                .trim()
                .to_string();
            let size: usize = size_text.parse().with_context(|| {
                format!("invalid archive member size `{size_text}` at {off:#x}")
            })?;
            let body_off = header_end;
            let body_end = body_off
                .checked_add(size)
                .context("archive member size overflow")?;
            let body = data
                .get(body_off..body_end)
                .with_context(|| format!("archive member at {off:#x} extends past end of file"))?;
            let member = if name == "/" || name.is_empty() {
                // The first "/" is the symbol index (System V / MS first
                // linker member): u32 BE count, count BE offsets, then names.
                if linker_member_seen == 0 {
                    parse_first_linker_member(body, &mut index)?;
                }
                linker_member_seen += 1;
                Member::Meta
            } else if name == "//" {
                Member::Meta // long-name string table
            } else if body.len() >= 4
                && u16::from_le_bytes([body[0], body[1]]) == 0
                && u16::from_le_bytes([body[2], body[3]]) == 0xFFFF
            {
                Member::Import(parse_short_import(body)?)
            } else {
                Member::Coff(body)
            };
            members.push((off as u64, member));
            off = body_end
                .checked_add(size & 1)
                .context("archive member alignment overflow")?;
            if off > data.len() {
                bail!("archive member at {body_off:#x} is missing its alignment byte");
            }
        }
        let member_offsets: std::collections::HashSet<u64> =
            members.iter().map(|(offset, _)| *offset).collect();
        if let Some((_, offset)) = index
            .iter()
            .find(|(_, offset)| !member_offsets.contains(offset))
        {
            bail!("archive symbol index names missing member at {offset:#x}");
        }
        Ok(Archive { members, index })
    }
}

/// First linker member: `u32 BE nsyms`, then `nsyms × u32 BE` member offsets,
/// then `nsyms` NUL-terminated symbol names.
fn parse_first_linker_member(body: &[u8], index: &mut Vec<(Vec<u8>, u64)>) -> Result<()> {
    if body.len() < 4 {
        bail!("archive linker member is too small");
    }
    let n = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let offsets_start = 4usize;
    let names_start = n
        .checked_mul(4)
        .and_then(|size| offsets_start.checked_add(size))
        .context("archive symbol-index size overflow")?;
    if names_start > body.len() {
        bail!("archive symbol index is truncated");
    }
    let mut name_cur = names_start;
    for i in 0..n {
        // `n` is the member's own claim; the names region need not actually
        // hold that many. When the last name runs to the end with no NUL,
        // `end` is body.len() and `name_cur` becomes one PAST the end, so the
        // next slice panicked. Stop instead: a short names region means the
        // index is truncated, which is a bad library, not a crash.
        if name_cur >= body.len() {
            bail!("archive symbol index has fewer than {n} names");
        }
        let o = offsets_start + i * 4;
        let moff = u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]) as u64;
        let end = body[name_cur..]
            .iter()
            .position(|&c| c == 0)
            .map(|p| name_cur + p)
            .context("archive symbol-index name is not NUL-terminated")?;
        index.push((body[name_cur..end].to_vec(), moff));
        name_cur = end + 1;
    }
    Ok(())
}

fn parse_short_import(body: &[u8]) -> Result<ShortImport> {
    if body.len() < 20 {
        bail!("short import member too small");
    }
    let machine = u16::from_le_bytes([body[6], body[7]]);
    if !matches!(machine, IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64) {
        bail!("unsupported short-import machine {machine:#06x}");
    }
    let size_of_data = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
    let version = u16::from_le_bytes([body[4], body[5]]);
    if version != 0 {
        bail!("unsupported short-import version {version}");
    }
    let ordinal_or_hint = u16::from_le_bytes([body[16], body[17]]);
    let type_field = u16::from_le_bytes([body[18], body[19]]);
    let data_end = 20usize
        .checked_add(size_of_data)
        .context("short-import data size overflow")?;
    let rest = body
        .get(20..data_end)
        .context("short import member has truncated name data")?;
    if rest.last() != Some(&0) {
        bail!("short import member name data is not NUL-terminated");
    }
    let import_type = type_field & 0x3;
    let name_type = (type_field >> 2) & 0x7;
    if type_field & !0x1f != 0
        || import_type > IMPORT_TYPE_CONST
        || name_type > IMPORT_NAME_EXPORTAS
    {
        bail!("unsupported short-import type field {type_field:#06x}");
    }
    let mut it = rest.split(|&c| c == 0);
    let name_bytes = it.next().unwrap_or(&[]);
    let dll_bytes = it
        .next()
        .context("short import member has no NUL-terminated DLL name")?;
    if name_bytes.is_empty() || dll_bytes.is_empty() {
        bail!("short import member has an empty symbol or DLL name");
    }
    let name = std::str::from_utf8(name_bytes)
        .context("short-import symbol name is not UTF-8")?
        .to_string();
    let dll = std::str::from_utf8(dll_bytes)
        .context("short-import DLL name is not UTF-8")?
        .to_string();
    let stripped = name.strip_prefix(['?', '@', '_']).unwrap_or(name.as_str());
    let import_name = match name_type {
        IMPORT_NAME_ORDINAL => String::new(),
        IMPORT_NAME_NAME => name.clone(),
        IMPORT_NAME_NOPREFIX => stripped.to_string(),
        IMPORT_NAME_UNDECORATE => stripped.split('@').next().unwrap_or("").to_string(),
        IMPORT_NAME_EXPORTAS => {
            let export = it
                .next()
                .context("short IMPORT_NAME_EXPORTAS member has no export-name string")?;
            std::str::from_utf8(export)
                .context("short-import export name is not UTF-8")?
                .to_string()
        }
        _ => unreachable!(),
    };
    if name_type != IMPORT_NAME_ORDINAL && import_name.is_empty() {
        bail!("short import member has an empty derived import name");
    }
    Ok(ShortImport {
        machine,
        dll,
        name,
        import_name,
        import_type,
        name_type,
        ordinal_or_hint,
    })
}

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
