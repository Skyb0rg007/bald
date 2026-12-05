mod gnu;
use anyhow::{Context, Result, bail};
use bald_binary_read::FixedRecord;
use bald_coff_directive_option::DirectiveOption;
use bald_coff_types::{
    CodeViewTypeSections, FileHeader, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_LNK_REMOVE, IMAGE_SYM_CLASS_EXTERNAL,
    IMAGE_SYM_CLASS_WEAK_EXTERNAL, ObjectHeader, Reloc, RelocationTable, RelocationTableError, SYMBOL_SIZE,
    SectionHeader, Symbol, SymbolId, SymbolRecord,
};
use bald_error::ResultExt as _;
use bald_error::implementation::integer_context as int_context;
use bald_error_core::ErrorKind;
use std::collections::HashMap;
#[derive(Clone)]
pub struct CoffObject<'a> {
    pub name: String,
    pub origin: bald_input_origin::Origin,
    pub data: &'a [u8],
    pub header: ObjectHeader,
    pub sections: Vec<SectionHeader>,
    /// COMDAT choices already resolved against LTO selection objects.
    pub selected_comdats: Vec<Option<bool>>,
    /// /FUNCTIONPADMIN bytes before a hot-patchable code section.
    pub hotpatch_padding: u32,
    /// LLVM codegen definitions participate in LLD's auto-export policy even
    /// when COFF represents a source weak definition as a fallback alias.
    pub lto_generated: bool,
    /// A directive-only view retained for a selected LLVM IR input.
    pub lto_summary: bool,
    pub symbols: Vec<Symbol>,
    symbol_records: &'a [u8],
    symbol_size: usize,
    defined_external_count: usize,
    string_table_off: usize,
    section_names: Vec<SectionName>,
    droppable_sections: Vec<u8>,
    directives: Vec<Directive<'a>>,
    directive_start: usize,
    raw_directives: RawSectionsCache<'a>,
    relocations: Vec<RelocationTable<'a>>,
}
use bald_coff_directive_sources::SourceDirective as Directive;
use raw_sections::RawSectionsCache;
mod raw_sections;

#[derive(Clone, Copy)]
struct SectionName {
    start: usize,
    end: usize,
}
use bald_coff_types::sections::long_name_offset;
impl<'a> CoffObject<'a> {
    pub fn parse(name: impl Into<String>, data: &'a [u8]) -> bald_error_core::Result<CoffObject<'a>> {
        Self::parse_impl(name.into(), data).with_kind(ErrorKind::InvalidInput)
    }
    fn parse_impl(name: String, data: &'a [u8]) -> Result<CoffObject<'a>> {
        if data.len() < std::mem::size_of::<FileHeader>() {
            bail!("{name}: too small for a COFF header");
        }
        // Archive headers can be unaligned; sec_off includes the optional header.
        let bigobj = bald_coff_archive::is_bigobj(data);
        if !bigobj && data.starts_with(&[0, 0, 0xff, 0xff]) {
            return Err(bald_error::unsupported(format!(
                "{name}: not a native COFF object (an MSVC /GL object?); recompile without /GL"
            )));
        }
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
            let h: FileHeader =
                bald_binary_read::pod(data, 0).with_context(|| format!("{name}: too small for a COFF header"))?;
            let off = 20usize
                .checked_add(h.size_of_optional_header as usize)
                .context("COFF section-header offset overflow")?;
            (ObjectHeader::from(h), off, SYMBOL_SIZE)
        };
        if !matches!(
            header.machine,
            IMAGE_FILE_MACHINE_UNKNOWN | IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_I386
        ) {
            return Err(bald_error::unsupported(format!("{name}: unsupported COFF machine {:#06x}", header.machine)));
        }
        // Section headers follow the (optional-header-less for objects) file
        // header immediately.
        let nsec = header.number_of_sections as usize;
        let Some(section_headers_end) =
            bald_binary_read::array_end(data, sec_off, nsec, std::mem::size_of::<SectionHeader>())
        else {
            bail!("{name}: {} section headers at {sec_off:#x} exceed the {:#x}-byte object", nsec, data.len());
        };
        let mut sections = Vec::with_capacity(nsec);
        let mut relocations = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let o = sec_off + i * 40;
            let sh: SectionHeader =
                bald_binary_read::pod(data, o).with_context(|| format!("{name}: truncated section header {i}"))?;
            // A zero raw pointer denotes virtual zero-filled storage even
            // when the input carries initialized-data characteristics.
            if sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                && sh.size_of_raw_data != 0
                && sh.pointer_to_raw_data != 0
                && bald_binary_read::range_end(data, sh.pointer_to_raw_data as usize, sh.size_of_raw_data as usize)
                    .is_none()
            {
                bail!(
                    "{name}: section {i} claims {} bytes of raw data at {:#x}, past the {:#x}-byte object",
                    sh.size_of_raw_data,
                    sh.pointer_to_raw_data,
                    data.len()
                );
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
            bail!("{name}: symbol table is out of bounds in the {:#x}-byte object", data.len());
        };
        let symbol_records = &data[symtab..symbol_end];
        let string_table_off = symbol_end;
        let has_long_section_name = sections.iter().any(|section| section.name[0] == b'/');
        let string_table_end = if nsym != 0 || symtab != 0 || has_long_section_name {
            let size = bald_binary_read::read_u32_le(data, string_table_off)
                .with_context(|| format!("{name}: missing COFF string-table header"))? as usize;
            // cvtres emits zero for an empty string table. Long-name offsets
            // are still validated against the resulting empty range below.
            if size != 0 && size < 4 {
                bail!("{name}: invalid COFF string-table size {size}");
            }
            let Some(end) = bald_binary_read::range_end(data, string_table_off, size) else {
                bail!("{name}: string table is out of bounds in the {:#x}-byte object", data.len());
            };
            end
        } else {
            string_table_off
        };
        let last_string_nul = if string_table_end > string_table_off {
            let payload_start = string_table_off + 4;
            memchr::memrchr(0, &data[payload_start..string_table_end]).map(|relative| payload_start + relative)
        } else {
            None
        };
        let mut symbols = vec![Symbol::placeholder(); nsym];
        let mut defined_external_count = 0usize;
        let mut i = 0;
        while i < nsym {
            let mut sym = if bigobj {
                let r = FixedRecord::<20>::at(symbol_records, i * symbol_size).context("truncated bigobj symbol")?;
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
                    FixedRecord::<SYMBOL_SIZE>::at(symbol_records, i * symbol_size).context("truncated COFF symbol")?,
                )
                .decode()
            };
            let naux = sym.aux_count as usize;
            if sym.section_number > 0 && sym.section_number as usize > nsec {
                bail!("{name}: symbol {i} names section {} but the object has {nsec}", sym.section_number);
            }
            let next = i.checked_add(1 + naux).context("COFF auxiliary-symbol count overflow")?;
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
                .map_err(|e| int_context(e, "COFF symbol name exceeds u32"))?;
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
        let mut directive_start = 0;
        let mut raw_directives = RawSectionsCache::default();
        for (i, section) in sections.iter().enumerate() {
            // `start == usize::MAX` marks a name inline in the header.
            let (section_name, cached) = if section.name[0] != b'/' {
                let end = section.name.iter().position(|&byte| byte == 0).unwrap_or(section.name.len());
                let cached = SectionName { start: usize::MAX, end };
                (&section.name[..end], cached)
            } else {
                let digits = &section.name[1..];
                let end = digits.iter().position(|&byte| byte == 0).unwrap_or(digits.len());
                let text = std::str::from_utf8(&digits[..end])
                    .with_context(|| format!("{name}: section {i} has a non-ASCII long-name offset"))?;
                let offset = long_name_offset(text)
                    .with_context(|| format!("{name}: section {i} has invalid long-name offset `{text}`"))?;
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
                let cached = SectionName { start, end: start + end };
                (&string[..end], cached)
            };
            if section_name == b".drectve" {
                let raw = section_bytes(data, section);
                raw_directives.push(raw);
                // LLVM retains only the last directive section. GNU's raw
                // directive grammar still reads the complete source stream.
                directive_start = directives.len();
                bald_coff_directive_sources::append_section(raw, i as u32, &mut directives);
            }
            droppable_sections.push(if section_is_droppable(section, section_name) {
                // DWARF, which an image keeps only when asked (`keep_dwarf`).
                1 + u8::from(
                    bald_coff_types::section_family::is_dwarf(section_name)
                        && section.characteristics & IMAGE_SCN_LNK_REMOVE == 0,
                )
            } else {
                0
            });
            section_names.push(cached);
        }
        Ok(CoffObject {
            origin: Default::default(),
            name,
            data,
            header,
            sections,
            symbols,
            selected_comdats: Vec::new(),
            hotpatch_padding: 0,
            lto_generated: false,
            lto_summary: false,
            symbol_records,
            symbol_size,
            defined_external_count,
            string_table_off,
            section_names,
            droppable_sections,
            directives,
            directive_start,
            raw_directives,
            relocations,
        })
    }
    /// Resolve inline or string-table names, borrowed from sym or mapped input.
    pub fn symbol_name<'s>(&'s self, sym: &'s Symbol) -> &'s [u8] {
        let raw = &sym.name_raw;
        if let Some(off) = sym.long_name_offset() {
            &self.data[self.string_table_off + off..self.string_table_off + off + sym.name_len as usize]
        } else {
            &raw[..sym.name_len as usize]
        }
    }
    /// Borrow names directly from validated input, surviving decoded metadata.
    pub fn symbol_name_at(&self, index: SymbolId) -> &'a [u8] {
        let sym = &self.symbols[index.index()];
        let at = if let Some(off) = sym.long_name_offset() {
            self.string_table_off + off
        } else {
            self.header.pointer_to_symbol_table as usize + index.index() * self.symbol_size
        };
        &self.data[at..at + sym.name_len as usize]
    }
    /// A weak external's auxiliary target, used when no strong definition exists.
    pub fn weak_fallback_index(&self, index: SymbolId) -> Option<SymbolId> {
        let sym = self.symbols.get(index.index())?;
        if sym.storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            return None;
        }
        let aux = self.first_aux_record(index.index())?;
        Some(SymbolId::from_u32(u32::from_le_bytes([aux[0], aux[1], aux[2], aux[3]])))
    }
    #[inline(always)]
    pub fn weak_external(&self, index: SymbolId) -> Option<(SymbolId, u32)> {
        let sym = self.symbols.get(index.index())?;
        if sym.storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            return None;
        }
        let aux = self.first_aux_record(index.index())?;
        Some((
            SymbolId::from_u32(u32::from_le_bytes([aux[0], aux[1], aux[2], aux[3]])),
            u32::from_le_bytes([aux[4], aux[5], aux[6], aux[7]]),
        ))
    }
    #[inline]
    pub fn weak_search(&self, index: SymbolId) -> Option<u32> {
        self.weak_external(index).map(|(_, search)| search)
    }
    pub fn first_aux_record(&self, index: usize) -> Option<&[u8]> {
        let symbol = self.symbols.get(index)?;
        if symbol.aux_count == 0 {
            return None;
        }
        let start = index.checked_add(1)?.checked_mul(self.symbol_size)?;
        self.symbol_records.get(start..start.checked_add(self.symbol_size)?)
    }
    /// Concrete codegen fallback used to classify an LTO weak auto-export.
    /// An alias of another external is not a source weak definition.
    pub fn lto_weak_definition(&self, index: usize) -> Option<Symbol> {
        let weak = self.symbols.get(index)?;
        if !self.lto_generated || weak.storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL {
            return None;
        }
        let (target, _) = self.weak_external(SymbolId::from_usize_unchecked(index))?;
        let target = self.symbols[target.index()];
        let suffix = self.symbol_name(&target).strip_prefix(b".weak.")?.strip_prefix(self.symbol_name(weak))?;
        (target.section_number > 0 && (suffix == b".default" || suffix.starts_with(b".default."))).then_some(target)
    }
    pub fn defined_external_count(&self) -> usize {
        self.defined_external_count
    }
    /// Section names use inline bytes or decimal/base64 string-table offsets.
    pub fn section_name<'s>(&'s self, sh: &'s SectionHeader) -> &'s [u8] {
        if sh.name[0] == b'/' {
            // "/<decimal offset>" into the string table (long section names).
            let s = &sh.name[1..];
            let end = memchr::memchr(0, s).unwrap_or(s.len());
            if let Ok(txt) = std::str::from_utf8(&s[..end])
                && let Some(off) = long_name_offset(txt)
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
        if name.start == usize::MAX { &self.sections[index].name[..name.end] } else { &self.data[name.start..name.end] }
    }
    #[inline]
    pub fn is_droppable_section(&self, index: usize) -> bool {
        self.droppable_sections[index] != 0
    }
    /// Keep this object's DWARF `.debug_*` sections in the image, as GNU ld
    /// does. They stay droppable to COMDAT selection, GC and ICF, so debug
    /// information keeps nothing else alive.
    pub fn keep_dwarf(&mut self) {
        for code in &mut self.droppable_sections {
            if *code == 2 {
                *code = 3;
            }
        }
    }
    pub fn is_kept_dwarf(&self, index: usize) -> bool {
        self.droppable_sections[index] == 3
    }
    pub fn discard_section(&mut self, index: usize) {
        self.droppable_sections[index] = 1;
    }

    fn string_at(&self, off: usize) -> &'a [u8] {
        let s = &self.data[off.min(self.data.len())..];
        let end = memchr::memchr(0, s).unwrap_or(s.len());
        &s[..end]
    }

    pub fn section_data(&self, sh: &SectionHeader) -> &'a [u8] {
        section_bytes(self.data, sh)
    }

    /// The flags of the first CodeView `S_COMPILE3` record in `.debug$S`:
    /// the source language in the low byte, HotPatch at bit 14. `None` when
    /// no compiler or assembler recorded one.
    pub fn compile_flags(&self) -> Option<u32> {
        const DEBUG_S_SYMBOLS: u32 = 0xf1;
        const S_COMPILE3: u16 = 0x113c;
        let u16_at = |bytes: &[u8], at: usize| bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let u32_at =
            |bytes: &[u8], at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        for (index, section) in self.sections.iter().enumerate() {
            if self.section_name_at(index) != b".debug$S" {
                continue;
            }
            let data = self.section_data(section);
            let mut at = 4;
            while let (Some(kind), Some(len)) = (u32_at(data, at), u32_at(data, at + 4)) {
                let start = at + 8;
                let end = start.saturating_add(len as usize).min(data.len());
                if kind == DEBUG_S_SYMBOLS {
                    let mut record = start;
                    while let (Some(size), Some(record_kind)) = (u16_at(data, record), u16_at(data, record + 2)) {
                        if record + 2 + usize::from(size) > end || size < 2 {
                            break;
                        }
                        if record_kind == S_COMPILE3 {
                            return u32_at(data, record + 4);
                        }
                        record += 2 + usize::from(size);
                    }
                }
                at = (end + 3) & !3;
            }
        }
        None
    }

    /// Whether a C, C++ or Rust compiler says it wrote the object: its code
    /// takes an address with a relocation or a RIP-relative `lea`, and calls
    /// only to call. An assembler (MASM's language, or no record) may read
    /// a return address and compute anything from it.
    pub fn compiled(&self) -> bool {
        // CV_CFL_C, CV_CFL_CXX, CV_CFL_RUST.
        self.compile_flags().is_some_and(|flags| matches!(flags & 0xff, 0x00 | 0x01 | 0x15))
    }

    /// Select one CodeView type source for full links, cache probes and relinks.
    pub fn codeview_types(&self) -> Result<&'a [u8]> {
        let mut types = CodeViewTypeSections::default();
        for (i, section) in self.sections.iter().enumerate() {
            let name = if section.name[0] == b'/' { self.section_name_at(i) } else { &section.name };
            types.observe(&self.name, name, || self.section_data(section))?;
        }
        Ok(types.selected())
    }

    /// COFF linker options in input order, with Windows quoting undone.
    pub fn directives(&self) -> impl ExactSizeIterator<Item = (&[u8], Option<&[u8]>)> + '_ {
        (self.directives[self.directive_start..].iter()).map(|directive| (directive.name(), directive.value()))
    }

    pub fn directive_sources(&self) -> impl Iterator<Item = &Directive<'a>> {
        self.directives.iter()
    }
    pub fn raw_directives(&self) -> impl Iterator<Item = &[u8]> {
        self.raw_directives
            .iter(self.sections.iter().filter(|s| self.section_name(s) == b".drectve").map(|s| self.section_data(s)))
    }
    /// Windows exports remain supported under GNU links; native GNU exports
    /// use their DEF grammar and are processed after archive extraction.
    pub fn export_directives(&self, gnu: bool) -> impl Iterator<Item = &[u8]> {
        let sources = if gnu { &self.directives[..] } else { &self.directives[self.directive_start..] };
        sources.iter().filter_map(move |directive| {
            let (name, value) = (directive.name(), directive.value());
            (DirectiveOption::Export.is(name) && (!gnu || !directive.gnu_export())).then_some(value).flatten()
        })
    }

    /// Values of one MSVC linker option embedded in `.drectve` sections.
    pub fn directive_values(&self, option: DirectiveOption) -> impl Iterator<Item = &[u8]> + '_ {
        self.directives().filter_map(move |(name, value)| option.is(name).then_some(value).flatten())
    }

    /// Iterate a section's already-validated relocation records without
    /// allocating or repeating its bounds proof.
    #[inline(always)]
    pub fn relocs(&self, section_index: usize) -> impl ExactSizeIterator<Item = Reloc> + '_ {
        self.relocations[section_index].iter()
    }
}

/// IMAGE_SCN_LNK_INFO alone keeps a section, as lld-link and GNU ld do.
fn section_is_droppable(section: &SectionHeader, name: &[u8]) -> bool {
    section.characteristics & IMAGE_SCN_LNK_REMOVE != 0
        || matches!(name, b".gfids$y" | b".giats$y" | b".gljmp$y" | b".gehcont$y" | b".sxdata")
        || name == b".llvm_addrsig"
        || name == b".llvm.call-graph-profile"
        || name == b".debug"
        || bald_coff_types::section_family::is_dwarf(name)
        || bald_coff_types::section_family::is_codeview(name)
        || name == b".drectve"
}

fn section_bytes<'a>(data: &'a [u8], section: &SectionHeader) -> &'a [u8] {
    if section.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 || section.pointer_to_raw_data == 0 {
        return &[];
    }
    bald_binary_read::slice(data, section.pointer_to_raw_data as usize, section.size_of_raw_data as usize)
        .unwrap_or(&[])
}

/// Parse the global `/ALTERNATENAME:from=to` map from live COFF objects.
/// Identical repetitions are harmless (common headers emit them in many
/// translation units), while two different fallbacks for one name are a link
/// error regardless of whether that name is ultimately referenced.
pub fn alternate_names<'a>(objects: impl IntoIterator<Item = &'a CoffObject<'a>>) -> Result<Vec<(&'a [u8], &'a [u8])>> {
    let mut mappings = Vec::new();
    let mut by_source: HashMap<&[u8], &[u8]> = HashMap::new();
    for object in objects {
        for value in object.directive_values(DirectiveOption::AlternateName) {
            let (from, to) = key_value(object, "/ALTERNATENAME", value)?;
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

/// Enforce `/FAILIFMISMATCH:key=value` directives from the live objects;
/// unextracted archive members' directives do not count.
pub fn validate_fail_if_mismatch(objects: &[CoffObject<'_>]) -> Result<()> {
    let mut required: HashMap<Vec<u8>, (Vec<u8>, String)> = HashMap::new();
    for object in objects {
        for argument in object.directive_values(DirectiveOption::FailIfMismatch) {
            let (key, value) = key_value(object, "/FAILIFMISMATCH", argument)?;
            // Command-line options arrive as the command-line object.
            let name = Some(&*object.name)
                .filter(|n| !bald_coff_types::SyntheticObject::CommandLine.is(n))
                .unwrap_or("cmd-line");
            if let Some((previous, source)) = required.get(key) {
                if previous != value {
                    bail!(
                        "/failifmismatch: mismatch detected for '{}':\n>>> {source} has value {}\n>>> {name} has value {}",
                        String::from_utf8_lossy(key),
                        String::from_utf8_lossy(previous),
                        String::from_utf8_lossy(value)
                    );
                }
                continue;
            }
            required.insert(key.to_vec(), (value.to_vec(), name.to_owned()));
        }
    }
    Ok(())
}

/// Split a directive's `key=value` argument; both halves must be non-empty.
fn key_value<'v>(object: &CoffObject<'_>, option: &str, argument: &'v [u8]) -> Result<(&'v [u8], &'v [u8])> {
    match argument.iter().position(|&byte| byte == b'=') {
        Some(equal) if equal != 0 && equal + 1 != argument.len() => Ok((&argument[..equal], &argument[equal + 1..])),
        _ => bail!("{}: {option} has invalid argument `{}`", object.name, String::from_utf8_lossy(argument)),
    }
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
    let start = table_start.checked_add(offset).context("COFF string offset overflow")?;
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
                Some(IMAGE_FILE_MACHINE_AMD64 | IMAGE_FILE_MACHINE_ARM64 | IMAGE_FILE_MACHINE_I386)
            ) || (bald_binary_read::read_u16_le(data, 0) == Some(IMAGE_FILE_MACHINE_UNKNOWN)
                && bald_binary_read::read_u16_le(data, 2).is_some_and(|n| n != 0xffff)
                && bald_binary_read::read_u16_le(data, 16) == Some(0)
                && (bald_binary_read::read_u32_le(data, 8).is_some_and(|offset| offset >= 20)
                    || (bald_binary_read::read_u32_le(data, 8) == Some(0)
                        && bald_binary_read::read_u32_le(data, 12) == Some(0)))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_ar::ARCHIVE_MAGIC;
    use bald_binary_read::endian::{ByteOrder, Le};
    use bald_coff_archive::{
        Archive, IMPORT_NAME_EXPORTAS, IMPORT_NAME_UNDECORATE, IMPORT_TYPE_CODE, parse_short_import,
    };
    use bald_coff_types::{
        IMAGE_COMDAT_SELECT_ANY, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, IMAGE_SYM_CLASS_STATIC,
    };

    fn object(size: usize, sections: u16, symbol_offset: u32, symbols: u32) -> Vec<u8> {
        let mut bytes = vec![0; size];
        Le::put_at::<u16>(&mut bytes, 0, IMAGE_FILE_MACHINE_AMD64);
        Le::put_at::<u16>(&mut bytes, 2, sections);
        Le::put_at::<u32>(&mut bytes, 8, symbol_offset);
        Le::put_at::<u32>(&mut bytes, 12, symbols);
        bytes
    }

    #[test]
    fn codeview_types_choose_pch_records_before_local_records() {
        let pch = b"\x04\0\0\0pch".as_slice();
        let local = b"\x04\0\0\0local".as_slice();
        let signature = &pch[..4];
        for (first, second, expected) in [
            ((b".debug$P", pch), (b".debug$T", local), Some(pch)),
            ((b".debug$T", local), (b".debug$P", pch), Some(pch)),
            ((b".debug$P", signature), (b".debug$T", local), Some(local)),
            ((b".debug$T", local), (b".debug$P", &[][..]), Some(local)),
            ((b".debug$T", local), (b".debug$T", local), None),
            ((b".debug$P", pch), (b".debug$P", pch), None),
        ] {
            let mut bytes = object(100, 2, 0, 0);
            for (i, (name, data)) in [first, second].into_iter().enumerate() {
                let header = 20 + i * 40;
                let start = bytes.len() as u32;
                bytes[header..header + 8].copy_from_slice(name);
                Le::put_at(&mut bytes, header + 16, data.len() as u32);
                Le::put_at(&mut bytes, header + 20, start);
                bytes.extend_from_slice(data);
            }
            let obj = CoffObject::parse("types.obj", &bytes).unwrap();
            assert_eq!(obj.codeview_types().ok(), expected);
        }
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
        Le::put_at::<u16>(&mut bytes, 2, 0xffff);
        Le::put_at::<u16>(&mut bytes, 6, IMAGE_FILE_MACHINE_AMD64);
        Le::put_at::<u32>(&mut bytes, 12, names.len() as u32);
        Le::put_at::<u16>(&mut bytes, 18, IMPORT_TYPE_CODE | (name_type << 2));
        bytes[20..].copy_from_slice(names);
        bytes
    }

    #[test]
    fn bigobj_keeps_wide_sections_auxiliary_records_and_borrowed_names() {
        let nsec = 70000;
        let symtab = 56 + nsec * 40;
        let long = b"long-bigobj-symbol\0";
        let mut bytes = vec![0; symtab + 5 * 20 + 4 + long.len()];
        Le::put_at::<u16>(&mut bytes, 2, 0xffff);
        Le::put_at::<u16>(&mut bytes, 4, 2);
        Le::put_at::<u16>(&mut bytes, 6, IMAGE_FILE_MACHINE_AMD64);
        bytes[12..28].copy_from_slice(&[
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
        ]);
        Le::put_at::<u32>(&mut bytes, 44, nsec as u32);
        Le::put_at::<u32>(&mut bytes, 48, symtab as u32);
        Le::put_at::<u32>(&mut bytes, 52, 5);
        bytes[symtab..symtab + 5].copy_from_slice(b".text");
        Le::put_at::<u32>(&mut bytes, symtab + 12, nsec as u32);
        bytes[symtab + 18] = IMAGE_SYM_CLASS_STATIC;
        bytes[symtab + 19] = 1;
        bytes[symtab + 20 + 14] = IMAGE_COMDAT_SELECT_ANY;
        Le::put_at::<u32>(&mut bytes, symtab + 40 + 4, 4);
        Le::put_at::<u32>(&mut bytes, symtab + 40 + 12, nsec as u32);
        bytes[symtab + 40 + 18] = IMAGE_SYM_CLASS_EXTERNAL;
        bytes[symtab + 60..symtab + 64].copy_from_slice(b"weak");
        bytes[symtab + 60 + 18] = IMAGE_SYM_CLASS_WEAK_EXTERNAL;
        bytes[symtab + 60 + 19] = 1;
        Le::put_at::<u32>(&mut bytes, symtab + 80, 2);
        Le::put_at::<u32>(&mut bytes, symtab + 100, (4 + long.len()) as u32);
        bytes[symtab + 104..].copy_from_slice(long);
        assert!(is_coff(&bytes));
        let object = CoffObject::parse("big", &bytes).unwrap();
        assert_eq!(object.header.number_of_sections, 70000);
        assert_eq!(object.symbols[2].section_number, 70000);
        assert_eq!(object.first_aux_record(0).unwrap().len(), 20);
        assert_eq!(object.weak_fallback_index(SymbolId::from_u32(3)), Some(SymbolId::from_u32(2)));
        assert_eq!(object.symbol_name_at(SymbolId::from_u32(2)), &long[..long.len() - 1]);
        assert_eq!(object.symbol_name_at(SymbolId::from_u32(3)), b"weak");
        let archive = archive_member("big.obj/", &bytes, bytes.len());
        assert!(matches!(Archive::parse(&archive).unwrap().members[0].1, bald_coff_archive::Member::Coff(_)));
        for end in [28, 55, symtab, symtab + 99] {
            assert!(CoffObject::parse("truncated", &bytes[..end]).is_err());
        }
        Le::put_at::<u16>(&mut bytes, 4, 3);
        assert!(CoffObject::parse("version", &bytes).is_err());
    }

    #[test]
    fn long_section_names_take_decimal_and_base64_offsets() {
        let names = b"\0\0\0\0.text$a_long_name\0";
        for raw in [b"/4\0\0\0\0\0\0", b"//AAAAAE"] {
            let mut bytes = object(60 + names.len(), 1, 60, 0);
            bytes[20..28].copy_from_slice(raw);
            bytes[60..].copy_from_slice(names);
            Le::put_at::<u32>(&mut bytes, 60, names.len() as u32);
            let object = CoffObject::parse("long.obj", &bytes).unwrap();
            assert_eq!(object.section_name_at(0), b".text$a_long_name");
            assert_eq!(object.section_name(&object.sections[0]), b".text$a_long_name");
        }
    }

    #[test]
    fn rejects_truncated_relocation_table() {
        let mut bytes = object(60, 1, 0, 0);
        Le::put_at::<u32>(&mut bytes, 20 + 24, 60);
        Le::put_at::<u16>(&mut bytes, 20 + 32, 1);
        let error = CoffObject::parse("bad.obj", &bytes).err().unwrap().to_string();
        assert!(error.contains("relocation table"), "{error}");
    }

    #[test]
    fn initialized_data_without_a_file_pointer_is_virtual() {
        let mut bytes = object(60, 1, 0, 0);
        Le::put_at::<u32>(&mut bytes, 20 + 16, 4);
        Le::put_at::<u32>(&mut bytes, 20 + 36, IMAGE_SCN_CNT_INITIALIZED_DATA);
        let object = CoffObject::parse("virtual.obj", &bytes).unwrap();
        assert_eq!(object.sections[0].size_of_raw_data, 4);
        assert!(object.section_data(&object.sections[0]).is_empty());
    }

    #[test]
    fn rejects_aux_records_past_declared_symbol_count() {
        let mut bytes = object(42, 0, 20, 1);
        bytes[20] = b'x';
        bytes[20 + 17] = 1;
        Le::put_at::<u32>(&mut bytes, 38, 4);
        let error = CoffObject::parse("bad.obj", &bytes).err().unwrap().to_string();
        assert!(error.contains("auxiliary records"), "{error}");
    }

    #[test]
    fn accepts_cvtres_empty_string_table_but_rejects_names_in_it() {
        let mut bytes = object(42, 0, 20, 1);
        bytes[20] = b'x';
        CoffObject::parse("resource.obj", &bytes).unwrap();
        bytes[20] = 0;
        Le::put_at::<u32>(&mut bytes, 24, 4);
        let error = CoffObject::parse("bad.obj", &bytes).err().unwrap().to_string();
        assert!(error.contains("string-table offset"), "{error}");
    }

    #[test]
    fn symbol_names_borrow_input_bytes_after_decoded_object_is_dropped() {
        let long = b"a_long_external_symbol_name\0";
        let mut bytes = object(20 + 3 * SYMBOL_SIZE + 4 + long.len(), 0, 20, 3);
        bytes[20..28].copy_from_slice(b"inline\0\0");
        bytes[20 + SYMBOL_SIZE..28 + SYMBOL_SIZE].copy_from_slice(b"eightchr");
        Le::put_at::<u32>(&mut bytes, 20 + 2 * SYMBOL_SIZE + 4, 4);
        Le::put_at::<u32>(&mut bytes, 20 + 3 * SYMBOL_SIZE, (4 + long.len()) as u32);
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
        assert_eq!(names, [b"inline".as_slice(), b"eightchr", &long[..long.len() - 1]]);
    }

    #[test]
    fn rejects_symbol_name_outside_declared_string_table() {
        let mut bytes = object(42, 0, 20, 1);
        Le::put_at::<u32>(&mut bytes, 20 + 4, 99);
        Le::put_at::<u32>(&mut bytes, 38, 4);
        let error = CoffObject::parse("bad.obj", &bytes).err().unwrap().to_string();
        assert!(error.contains("string-table offset"), "{error}");
    }

    #[test]
    fn rejects_symbol_name_after_last_string_terminator() {
        let mut bytes = object(45, 0, 20, 1);
        Le::put_at::<u32>(&mut bytes, 20 + 4, 6);
        Le::put_at::<u32>(&mut bytes, 38, 7);
        bytes[42..45].copy_from_slice(b"a\0x");
        let error = CoffObject::parse("bad.obj", &bytes).err().unwrap().to_string();
        assert!(error.contains("not NUL-terminated"), "{error}");
    }

    #[test]
    fn caches_directives_with_quoted_values() {
        let options = b"/include:anchor /FAILIFMISMATCH:\"kind=a value\"";
        let mut bytes = object(60 + options.len(), 1, 0, 0);
        bytes[20..28].copy_from_slice(b".drectve");
        Le::put_at::<u32>(&mut bytes, 20 + 16, options.len() as u32);
        Le::put_at::<u32>(&mut bytes, 20 + 20, 60);
        Le::put_at::<u32>(&mut bytes, 20 + 36, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);
        bytes[60..].copy_from_slice(options);

        let object = CoffObject::parse("directives.obj", &bytes).unwrap();
        assert_eq!(object.directives().len(), 2);
        assert_eq!(object.directive_values(DirectiveOption::Include).collect::<Vec<_>>(), [b"anchor".as_slice()]);
        assert_eq!(
            object.directive_values(DirectiveOption::FailIfMismatch).collect::<Vec<_>>(),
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
        assert_eq!(parse_short_import(&undecorated).unwrap().import_name, "decorated");

        let export_as = short_import(IMPORT_NAME_EXPORTAS, b"public_symbol\0fixture.dll\0actual_export\0");
        assert_eq!(parse_short_import(&export_as).unwrap().import_name, "actual_export");
    }

    #[test]
    fn archived_gl_objects_are_members_not_bad_imports() {
        let mut anonymous = short_import(IMPORT_NAME_EXPORTAS, b"x\0y.dll\0");
        Le::put_at::<u16>(&mut anonymous, 4, 1);
        let archive = archive_member("gl.obj/", &anonymous, anonymous.len());
        let parsed = Archive::parse(&archive).unwrap();
        assert!(matches!(parsed.members[0].1, bald_coff_archive::Member::Coff(_)));
    }
}
