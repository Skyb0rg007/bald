mod indexed;
pub mod object_only;
use anyhow::{Context, Result, anyhow, bail};

use bald_dynamic::validate_elf_string_table;
use bald_elf_abi::{Shdr, Sym};
use bald_elf_types::{
    SHF_GROUP, SHN_COMMON, SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX, STB_WEAK,
};
use bald_elf64_view::{Elf64View, SymbolTable};
use bald_input_elf32 as elf32;
use bald_input_name::{NameHashKeys, c_str_hash2, name_bytes_hash, name_confirm, name_hash_pair};
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use bald_llvm_irsymtab::SymbolKind;
use bald_parallel_write::{assume_init_prefix, prefetch_read};

/// Section headers ahead of the member scan whose names are fetched.
const SECTION_NAME_AHEAD: usize = 16;

pub fn is_bitcode(data: &[u8]) -> bool {
    data.starts_with(b"BC\xc0\xde") || data.starts_with(&[0xde, 0xc0, 0x17, 0x0b])
}

/// Mark a definition spelled `foo@@V`: archive extraction lets it answer
/// for `foo` and `foo@V`, as GNU ld's and lld's archive lookups do.
#[inline]
fn default_version_flag(definition: bool, name: &[u8]) -> u32 {
    let default = definition && bald_byte_search::find(b'@', name).is_some_and(|at| name.get(at + 1) == Some(&b'@'));
    if default { GsymMeta::DEFAULT_VERSION } else { 0 }
}

/// GCC's slim-LTO proxy ELF symbol table contains only `__gnu_lto_slim`.
/// The real linker-visible symbols live in `.gnu.lto_.symtab.*`, encoded as
/// two NUL-terminated strings (name and COMDAT key) followed by kind,
/// visibility, size, and slot fields. Decode the subset archive extraction
/// needs. Returning `None` is deliberate: an unfamiliar future encoding must
/// make early LTO extraction fail closed rather than discard a live member.
fn scan_gcc_lto_symbols<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    tables: &[&'link [u8]],
) -> Option<(&'link [LazySym<'link>], &'link [GsymMeta])> {
    const RECORD_TAIL: usize = 1 + 1 + 8 + 4;
    const DEF: u8 = 0;
    const WEAK_DEF: u8 = 1;
    const UNDEF: u8 = 2;
    const WEAK_UNDEF: u8 = 3;
    const COMMON: u8 = 4;

    let next = |data: &'link [u8], pos: &mut usize| -> Option<LazySym<'link>> {
        let rest = data.get(*pos..)?;
        let name_len = rest.iter().position(|&byte| byte == 0)?;
        let name = &rest[..name_len];
        *pos = pos.checked_add(name_len + 1)?;
        let rest = data.get(*pos..)?;
        let comdat_len = rest.iter().position(|&byte| byte == 0)?;
        *pos = pos.checked_add(comdat_len + 1)?;
        let tail = data.get(*pos..pos.checked_add(RECORD_TAIL)?)?;
        let symbol = match tail[0] {
            DEF => LazySym::StrongDef(name),
            WEAK_DEF => LazySym::Def(name),
            UNDEF => LazySym::StrongUndef(name),
            WEAK_UNDEF => LazySym::WeakUndef(name),
            COMMON => LazySym::Common(name),
            _ => return None,
        };
        *pos += RECORD_TAIL;
        Some(symbol)
    };
    let decode = |data: &'link [u8]| {
        let mut pos = 0usize;
        std::iter::from_fn(move || (pos < data.len()).then(|| next(data, &mut pos)))
    };

    if let [data] = tables {
        // Validate and count first so the metadata can use the same
        // arena-backed, exactly-sized representation as ordinary object
        // summaries.
        let mut count = 0usize;
        for symbol in decode(data) {
            symbol?;
            count += 1;
        }
        return Some(retain_plugin_summary(storage, name_hash_keys, count, decode(data).flatten()));
    }
    // Several tables: a relocatable link (`ld -r`) of LTO objects keeps each
    // input's. A name one of them defines is no longer undefined.
    let symbols = (tables.iter()).flat_map(|data| decode(data)).collect::<Option<Vec<_>>>()?;
    let defined = (symbols.iter())
        .filter_map(|symbol| match *symbol {
            LazySym::StrongDef(name) | LazySym::Def(name) | LazySym::Common(name) => Some(name),
            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => None,
        })
        .collect::<std::collections::HashSet<_>>();
    let symbols = symbols
        .into_iter()
        .filter(|symbol| match *symbol {
            LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => !defined.contains(name),
            LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_) => true,
        })
        .collect::<Vec<_>>();
    Some(retain_plugin_summary(storage, name_hash_keys, symbols.len(), symbols.into_iter()))
}

/// GCC plugin IR definitions can satisfy GNU's archive upgrade of a COMMON,
/// including weak and common rows whose plugin table has no native ELF type.
pub fn retain_plugin_summary<'link>(
    storage: &'link LinkStorage,
    keys: &NameHashKeys,
    count: usize,
    symbols: impl Iterator<Item = LazySym<'link>>,
) -> (&'link [LazySym<'link>], &'link [GsymMeta]) {
    retain_summary_flags(storage, keys, count, symbols, GsymMeta::PLUGIN_IR_DEFINITION)
}

/// Retain the IR summary API used by callers that do not distinguish plugin kinds.
pub fn retain_ir_summary<'link>(
    storage: &'link LinkStorage,
    keys: &NameHashKeys,
    count: usize,
    symbols: impl Iterator<Item = LazySym<'link>>,
) -> (&'link [LazySym<'link>], &'link [GsymMeta]) {
    retain_plugin_summary(storage, keys, count, symbols)
}

/// LLVM references keep IR chronology without GCC's COMMON-upgrade policy.
pub fn retain_llvm_summary<'link>(
    storage: &'link LinkStorage,
    keys: &NameHashKeys,
    count: usize,
    symbols: impl Iterator<Item = LazySym<'link>>,
) -> (&'link [LazySym<'link>], &'link [GsymMeta]) {
    retain_summary_flags(storage, keys, count, symbols, GsymMeta::PLUGIN_IR_SOURCE)
}

/// LLVM bitcode's IR symbol table as an archive summary, as lld reads it to
/// decide which bitcode members to extract. Bitcode without a table this
/// reader understands yields `None`, so selection fails closed.
fn scan_bitcode_symbols<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    data: &'link [u8],
) -> Option<(&'link [LazySym<'link>], &'link [GsymMeta])> {
    let (symbols, dependencies) = bald_llvm_irsymtab::linker_symbols_with_dependencies(data)?;
    if dependencies {
        storage.note_dependent_libraries();
    }
    let summary = retain_llvm_summary(
        storage,
        name_hash_keys,
        symbols.len(),
        symbols.into_iter().map(|(name, kind)| match kind {
            SymbolKind::Defined => LazySym::StrongDef(name),
            SymbolKind::WeakDefined => LazySym::Def(name),
            SymbolKind::Common => LazySym::Common(name),
            SymbolKind::Undefined => LazySym::StrongUndef(name),
            SymbolKind::WeakUndefined => LazySym::WeakUndef(name),
        }),
    );
    Some(summary)
}

/// Copy exactly `count` summary rows into the link arena, hashing each name
/// as the ELF member scan does.
pub fn retain_summary<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    count: usize,
    symbols: impl Iterator<Item = LazySym<'link>>,
) -> (&'link [LazySym<'link>], &'link [GsymMeta]) {
    retain_summary_flags(storage, name_hash_keys, count, symbols, 0)
}
fn retain_summary_flags<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    count: usize,
    symbols: impl Iterator<Item = LazySym<'link>>,
    definition_flags: u32,
) -> (&'link [LazySym<'link>], &'link [GsymMeta]) {
    let (meta, syms) = storage
        .with_arena(|arena| (arena.slice_zeroed::<GsymMeta>(count), arena.slice_uninit::<LazySym<'link>>(count)));
    let mut written = 0;
    for ((row, slot), symbol) in meta.iter_mut().zip(syms.iter_mut()).zip(symbols) {
        let name = symbol.name();
        *row = GsymMeta {
            len: name.len() as u32,
            flags: default_version_flag(matches!(symbol, LazySym::StrongDef(_) | LazySym::Def(_)), name)
                | if definition_flags != 0 { GsymMeta::PLUGIN_IR_SOURCE } else { 0 }
                | if matches!(symbol, LazySym::StrongDef(_) | LazySym::Def(_) | LazySym::Common(_)) {
                    definition_flags
                } else {
                    0
                },
            h: name_bytes_hash(name),
            c: name_confirm(name_hash_keys, name),
        };
        slot.write(symbol);
        written += 1;
    }
    assert_eq!(written, count, "symbol summary changed length while copied");
    // SAFETY: the assertion proves every slot was initialized.
    let syms = unsafe { assume_init_prefix(syms, count) };
    (syms, meta)
}

/// Unaligned symbol summary scan of a relocatable object. Only reads the
/// fields the extraction fixpoint needs; full validation happens later in
/// ObjectFile::parse for members that actually join the link.
pub fn scan_lazy_symbols<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<Vec<LazySym<'link>>> {
    Ok(scan_member_retained(storage, name, data)?.symbols.to_vec())
}

/// Archive-member facts discovered in one section-header walk.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemberScan<'link> {
    pub symbols: &'link [LazySym<'link>],
    pub metadata: &'link [GsymMeta],
    pub is_lto: bool,
    pub summary_known: bool,
    pub has_deplibs: bool,
    pub has_object_only: bool,
}

const _: [(); std::mem::size_of::<(&'static [LazySym<'static>], &'static [GsymMeta], bool, bool, bool, bool)>()] =
    [(); std::mem::size_of::<MemberScan<'static>>()];

/// Compact IDs name table entries and string lengths, not physical file offsets.
#[inline]
pub fn validate_compact_object(name: &str, data: &[u8]) -> Result<()> {
    if data.len() >= u32::MAX as usize {
        validate_large_object(name, data)?;
    }
    Ok(())
}

/// File offsets are ELF64 values; only table identities and name lengths
/// use compact IDs. Large sparse files need no widening or data copying.
#[cold]
#[inline(never)]
fn validate_large_object(name: &str, data: &[u8]) -> Result<()> {
    let view = Elf64View::parse(data).map_err(|error| anyhow!("{name}: {error}"))?;
    let limit = u32::MAX as usize;
    anyhow::ensure!(view.section_count() <= limit, "{name}: too many ELF sections");
    for section in view.sections() {
        // These payloads encode byte offsets/lengths rather than table ordinals.
        let lto_symbols = view
            .section_name_table()
            .get(section.name_offset() as usize..)
            .is_some_and(|name| name.starts_with(b".gnu.lto_.symtab"));
        if section.section_type() == bald_elf_types::SHT_GROUP || lto_symbols {
            anyhow::ensure!(section.size() < limit as u64, "{name}: ELF metadata table exceeds compact ID limits");
        }
        let entry = match section.section_type() {
            bald_elf_types::SHT_SYMTAB | bald_elf_types::SHT_DYNSYM | bald_elf_types::SHT_RELA => {
                std::mem::size_of::<Sym>()
            }
            bald_elf_types::SHT_REL => 16,
            bald_elf_types::SHT_CREL => 0,
            SHT_STRTAB => 1,
            _ => continue,
        };
        let range = section.file_range(data.len()).with_context(|| format!("{name}: table exceeds file"))?;
        if entry == 0 {
            anyhow::ensure!(bald_elf_crel::count(&data[range])? <= limit, "{name}: too many entries in CREL table");
        } else if section.section_type() == SHT_STRTAB {
            if range.len() >= limit {
                anyhow::ensure!(
                    data[range].split(|&byte| byte == 0).all(|name| name.len() < limit),
                    "{name}: ELF name exceeds compact name length"
                );
            }
        } else {
            anyhow::ensure!(range.len() / entry <= limit, "{name}: too many entries in ELF table");
        }
    }
    Ok(())
}

/// Archive-member probe whose immutable summary already has the process
/// lifetime required by `MemberUnit` and `LtoUnit`. ELF LTO members retain
/// GCC's real IR summary so archive reachability can be decided before the
/// plugin compiles them, and LLVM bitcode its IR symbol table. Bitcode
/// without one and unknown future LTO encodings leave `summary_known` false
/// so the caller can fail closed.
pub fn scan_member_retained<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<MemberScan<'link>> {
    let mut matched = false;
    let mut scan = scan_member_impl::<false>(storage, name, data, true, &[], &mut matched)?;
    if scan.is_lto && scan.has_object_only {
        scan = object_only::with_native_symbols(storage, name, data, scan)?;
    }
    if scan.has_deplibs {
        storage.note_dependent_libraries();
    }
    Ok(scan)
}

/// Validate an ordinary GNU index during the native summary's existing walk.
/// Reordered indexes and IR summaries leave the caller a cold set comparison.
pub fn scan_indexed_member<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    names: &[&[u8]],
) -> Result<(MemberScan<'link>, bool)> {
    let mut matched = false;
    let mut scan = scan_member_impl::<true>(storage, name, data, true, names, &mut matched)?;
    if scan.is_lto && scan.has_object_only {
        scan = object_only::with_native_symbols(storage, name, data, scan)?;
    }
    if scan.has_deplibs {
        storage.note_dependent_libraries();
    }
    Ok((scan, matched))
}

/// Scan the proxy ELF symbols of a fat LTO object that the plugin declined,
/// rather than its IR symbols. These rows must remain parallel to the ELF
/// symbol table because full parsing can reuse them.
pub fn scan_elf_member<'link>(storage: &'link LinkStorage, name: &str, data: &'link [u8]) -> Result<MemberScan<'link>> {
    scan_member_impl::<false>(storage, name, data, false, &[], &mut false)
}

/// Whether an LTO input has no machine code to link without a plugin: LLVM
/// bitcode, or a GCC object carrying the `__gnu_lto_slim` marker. A fat GCC
/// object has both its IR and ordinary sections.
pub fn is_slim_lto<'link>(storage: &'link LinkStorage, name: &str, data: &'link [u8]) -> bool {
    is_bitcode(data)
        || scan_elf_member(storage, name, data).is_ok_and(|scan| {
            scan.symbols.iter().any(|symbol| {
                let name = symbol.name();
                name == b"__gnu_lto_slim"
            })
        })
}

#[inline(always)]
fn checked_elf64_view<'a>(name: &str, data: &'a [u8]) -> Result<Elf64View<'a>> {
    match Elf64View::parse(data) {
        Ok(view) => Ok(view),
        Err(bald_elf64_view::Error::UnsupportedClass(class)) => {
            Err(bald_error::unsupported(format!("{name}: unsupported ELF class {class}")))
        }
        Err(bald_elf64_view::Error::UnsupportedEncoding(_)) => {
            bail!("{name}: only little-endian ELF is supported")
        }
        Err(error) => Err(anyhow!("{name}: {error}")),
    }
}

fn scan_member_impl<'link, const INDEXED: bool>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
    prefer_lto_symbols: bool,
    indexed: &[&[u8]],
    matched: &mut bool,
) -> Result<MemberScan<'link>> {
    validate_compact_object(name, data)?;
    let name_hash_keys = storage.name_hash().keys();
    // The summary reads the same tables the parser does, so a 32-bit or
    // big-endian member is transcoded here too — into an image of just
    // those tables, converted exactly as a later full parse of the same
    // member sees them. Most members are only ever scanned.
    let native = !elf32::needs_transcoding(data);
    let data = if !native { elf32::transcode_summary(storage, name, data)? } else { data };
    if is_bitcode(data) {
        let summary = scan_bitcode_symbols(storage, name_hash_keys, data);
        return Ok(MemberScan {
            symbols: summary.map_or(&[], |summary| summary.0),
            metadata: summary.map_or(&[], |summary| summary.1),
            has_deplibs: false,
            has_object_only: false,
            is_lto: true,
            summary_known: summary.is_some(),
        });
    }
    let view = checked_elf64_view(name, data)?;
    let sparc_registers = view.machine() == bald_elf_types::EM_SPARCV9;
    let shnum = view.section_count();
    let shstr = view.section_name_table();
    // Small name tables fit within a page; fetching future headers merely
    // to prefetch their nearby names adds work to every tiny archive member.
    let prefetch_names = shstr.len() >= 4096;

    // One walk over the headers: spot `.gnu.lto_*` sections (LTO input) and
    // find the symbol table. The summary is still collected for an LTO
    // object — a fat LTO member the plugin declines joins the extraction
    // fixpoint like any other member.
    let mut lto = false;
    let mut has_deplibs = false;
    let mut has_object_only = false;
    let mut lto_symtabs: Vec<&[u8]> = Vec::new();
    let mut symtab_section = None;
    let mut extended_indices = None;
    let mut plain = native && view.object_type() == bald_elf_types::ET_REL;
    for (i, sh) in view.sections().enumerate() {
        has_deplibs |= sh.section_type() == bald_elf_types::SHT_LLVM_DEPENDENT_LIBRARIES;
        // Names sit scattered through a cold section-name table; fetch the
        // name a few headers ahead.
        if prefetch_names
            && let Some(ahead) = view.section(i + SECTION_NAME_AHEAD)
            && let Some(byte) = shstr.get(ahead.name_offset() as usize)
        {
            prefetch_read(byte);
        }
        let name_off = sh.name_offset() as usize;
        if name_off >= shstr.len() {
            bail!("{name}: section {i} name offset {name_off} is outside the section-name string table");
        }
        let rest = &shstr[name_off..];
        has_object_only |=
            sh.section_type() == bald_elf_types::SHT_GNU_OBJECT_ONLY && rest.starts_with(b".gnu_object_only\0");
        plain &= sh.section_type() != bald_elf_types::SHT_GROUP && sh.flags() & SHF_GROUP == 0;
        // Most section names cannot name either special container. Share their
        // discriminator with the preexisting GNU LTO check.
        match rest.get(1) {
            Some(b'g') => {
                if let Some(gnu_name) = rest.strip_prefix(b".gnu.") {
                    plain &= !gnu_name.starts_with(b"linkonce.");
                    if let Some(lto_name) = gnu_name.strip_prefix(b"lto_") {
                        lto = true;
                        // `ld -r` can retain a symbol table for each LTO input.
                        if prefer_lto_symbols
                            && (lto_name.starts_with(b".symtab\0") || lto_name.starts_with(b".symtab."))
                            && let Some(range) = sh.file_range(data.len())
                        {
                            lto_symtabs.push(&data[range]);
                        }
                    }
                }
            }
            Some(b'l') => {
                plain &= !(rest.starts_with(b".llvm.lto\0") || rest.starts_with(b".llvmbc\0"));
            }
            _ => {}
        }
        if sh.section_type() == SHT_SYMTAB {
            plain &= symtab_section.is_none();
            if symtab_section.is_none() {
                symtab_section = Some((i, sh));
                extended_indices =
                    extended_indices.filter(|table: &bald_elf64_view::SectionHeader<'_>| table.link() as usize == i);
            }
        }
        if sh.section_type() == SHT_SYMTAB_SHNDX
            && bald_elf64_view::select_symtab_companion(
                symtab_section.map(|(i, _)| i),
                extended_indices.map(|table| table.link() as usize),
                sh.link() as usize,
            )
        {
            extended_indices = Some(sh);
        }
    }

    if lto
        && prefer_lto_symbols
        && !lto_symtabs.is_empty()
        && let Some(summary) = scan_gcc_lto_symbols(storage, name_hash_keys, &lto_symtabs)
    {
        return Ok(MemberScan {
            has_deplibs,
            has_object_only,
            symbols: summary.0,
            metadata: summary.1,
            is_lto: true,
            summary_known: true,
        });
    }

    let mut syms: &'link [LazySym<'link>] = &[];
    let mut meta: &'link [GsymMeta] = &[];
    if let Some((symtab_index, sh)) = symtab_section {
        // Construction couples the entry-size, divisibility, first-global,
        // and file-range proofs to the exact records iterated below.
        let symtab = SymbolTable::parse(data, sh).map_err(|error| anyhow!("{name}: {error}"))?;
        let strtab_idx = sh.link() as usize;
        if strtab_idx >= shnum {
            bail!("{name}: symbol table string-table index out of range");
        }
        let ssh = view
            .section(strtab_idx)
            .with_context(|| format!("{name}: symbol table string-table index out of range"))?;
        if ssh.section_type() != SHT_STRTAB {
            bail!("{name}: symbol string table is not SHT_STRTAB");
        }
        let strtab =
            ssh.file_range(data.len()).map(|range| &data[range]).with_context(|| format!("{name}: bad strtab"))?;
        let strtab = validate_elf_string_table(name, strtab, "symbol string table")?;
        // A definition in section 0xff00 or later names it here (SHN_XINDEX).
        let extended = extended_indices
            .filter(|table| table.link() as usize == symtab_index)
            .and_then(|table| table.file_range(data.len()))
            .map_or(&[][..], |range| &data[range]);
        let nglobals = symtab.global_count();
        let (sym_slots, globals) = storage.with_arena(|arena| {
            // SAFETY: the count comes from a validated suffix of the ELF Sym
            // table; LazySym and GsymMeta are each the same width as Sym.
            unsafe {
                (
                    arena.slice_uninit_trusted_len::<LazySym<'link>>(nglobals),
                    arena.slice_zeroed_trusted_len::<GsymMeta>(nglobals),
                )
            }
        });
        let mut index_row = 0usize;
        let mut index_matches = true;
        for (gi, symbol) in symtab.globals().enumerate() {
            let st_name = symbol.name_offset();
            if st_name as usize >= strtab.len() {
                bail!(
                    "{name}: global symbol {} name offset {st_name} is outside its string table",
                    sh.info() as usize + gi
                );
            }
            let st_info = symbol.info();
            let st_shndx = symbol.section_index();
            // Find the NUL and build both hashes in the summary's first walk.
            // Resolution and any later full parse consume these exact bits.
            let undefined = st_shndx == SHN_UNDEF;
            let (nm, h, c) = if INDEXED && !undefined {
                let expected = indexed.get(index_row).copied();
                index_row += 1;
                if let Some(nm) = expected.and_then(|expected| indexed::checked_name(strtab, st_name, expected)) {
                    let (h, c) = name_hash_pair(name_hash_keys, nm);
                    (nm, h, c)
                } else {
                    index_matches = false;
                    c_str_hash2(name_hash_keys, strtab, st_name)
                }
            } else {
                c_str_hash2(name_hash_keys, strtab, st_name)
            };
            // Local visibility also prevents a shared definition from
            // displacing a tentative definition in a selected member.
            let local = symbol.other() & 3 != 0;
            globals[gi] = GsymMeta {
                len: nm.len() as u32,
                flags: (if local { GsymMeta::LOCAL_REFERENCE } else { 0 })
                    | GsymMeta::replace_flags(u32::from(st_shndx), symbol.other()),
                h,
                c,
            };
            if matches!(st_info & 15, bald_elf_types::STT_FUNC | bald_elf_types::STT_GNU_IFUNC)
                || ((0xff00..=0xff1f).contains(&st_shndx) && st_shndx != 0xff02)
            {
                globals[gi].flags |= GsymMeta::NON_DATA_DEFINITION;
                if st_info & 15 == bald_elf_types::STT_GNU_IFUNC && !undefined {
                    storage.note_ifunc_definition();
                }
            }
            if sparc_registers && st_info & 15 == 13 {
                globals[gi].flags |= GsymMeta::REGISTER_REFERENCE;
            }
            let binding = st_info >> 4;
            plain &= st_info.wrapping_sub(bald_elf_types::STB_GLOBAL << 4) <= 2;
            let section = match st_shndx {
                SHN_XINDEX => {
                    let at = (sh.info() as usize + gi) * 4;
                    let index = extended.get(at..at + 4).and_then(|b| b.try_into().ok());
                    index.map_or(usize::MAX, |b| u32::from_le_bytes(b) as usize)
                }
                index if index >= SHN_LORESERVE => usize::MAX,
                index => usize::from(index),
            };
            if binding == STB_WEAK
                && !undefined
                && view.section(section).is_some_and(|section| section.flags() & SHF_GROUP != 0)
            {
                globals[gi].flags |= GsymMeta::GROUPED_DEFINITION;
            }
            let summary = if undefined {
                if binding == STB_WEAK { LazySym::WeakUndef(nm) } else { LazySym::StrongUndef(nm) }
            } else if st_shndx == SHN_COMMON || st_shndx == 0xff02 && view.machine() == bald_elf_types::EM_X86_64 {
                plain = false;
                LazySym::Common(nm)
            } else if binding == STB_WEAK {
                LazySym::Def(nm)
            } else {
                LazySym::StrongDef(nm)
            };
            sym_slots[gi].write(summary);
        }
        // SAFETY: the validated typed table yields exactly `nglobals` records,
        // and the loop initialized the correspondingly indexed slot each time.
        syms = unsafe { assume_init_prefix(sym_slots, sym_slots.len()) };
        // One pass over the whole table finds the rare member with a
        // versioned name; checking each name would cost every member.
        if bald_byte_search::find(b'@', strtab).is_some() {
            plain = false;
            if let Some(first) = globals.first_mut() {
                first.flags |= GsymMeta::MEMBER_NAMES_HOLD_AT;
            }
            for (row, symbol) in globals.iter_mut().zip(syms.iter()) {
                let (LazySym::Def(name) | LazySym::StrongDef(name)) = *symbol else {
                    continue;
                };
                row.flags |= default_version_flag(true, name);
            }
        }
        if plain
            && !lto
            && !has_deplibs
            && let Some(first) = globals.first_mut()
        {
            first.flags |= GsymMeta::PLAIN_NATIVE_MEMBER;
        }
        meta = globals;
        *matched = INDEXED && !lto && index_matches && index_row == indexed.len();
    }
    Ok(MemberScan {
        has_deplibs,
        has_object_only,
        symbols: syms,
        metadata: meta,
        is_lto: lto,
        summary_known: !lto || !prefer_lto_symbols,
    })
}

/// Cold BFD alignment repair; ordinary inputs use only the fused validation walk.
pub fn normalize_section_alignments<'a>(storage: &'a LinkStorage, sections: &'a [Shdr]) -> &'a [Shdr] {
    let normalized = storage.with_arena(|arena| arena.slice(sections.len(), sections[0]));
    normalized.copy_from_slice(sections);
    for header in normalized.iter_mut() {
        header.sh_addralign &= header.sh_addralign.wrapping_neg();
    }
    normalized
}

/// Normalize x86-64 large commons only after the caller found one in validation.
pub fn normalize_large_commons<'a>(storage: &'a LinkStorage, symbols: &[Sym]) -> &'a [Sym] {
    storage
        .retain(
            symbols
                .iter()
                .map(|symbol| {
                    let mut symbol = *symbol;
                    if symbol.st_shndx == 0xff02 {
                        symbol.st_shndx = SHN_COMMON;
                    }
                    symbol
                })
                .collect::<Vec<_>>(),
        )
        .as_slice()
}

/// LLD drops a default-version suffix on references before symbol resolution.
pub fn lld_reference_names<'a>(
    storage: &'a bald_input_storage::LinkStorage,
    symbols: &'a [Sym],
    strings: &'a [u8],
) -> (&'a [Sym], &'a [u8]) {
    if bald_byte_search::find(b'@', strings).is_none() {
        return (symbols, strings);
    }
    let mut replacements = Vec::new();
    for (index, symbol) in symbols.iter().enumerate().filter(|(_, s)| s.is_undef()) {
        let name = bald_input_name::c_str(strings, symbol.st_name);
        if let Some(at) = name.windows(2).position(|w| w == b"@@") {
            replacements.push((index, &name[..at]));
        }
    }
    if replacements.is_empty() {
        return (symbols, strings);
    }
    let mut symbols = symbols.to_vec();
    let mut strings = strings.to_vec();
    for (index, name) in replacements {
        symbols[index].st_name = u32::try_from(strings.len()).expect("symbol string table fits u32");
        strings.extend_from_slice(name);
        strings.push(0);
    }
    (storage.retain(symbols).as_slice(), storage.retain(strings).as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_elf_types::{SHN_XINDEX, SHT_PROGBITS};

    fn error_message(data: &[u8]) -> String {
        let storage = LinkStorage::new();
        match scan_member_retained(&storage, "bad.o", data) {
            Ok(_) => panic!("malformed object was accepted"),
            Err(error) => error.to_string(),
        }
    }

    fn elf_with_symtab(first_global: u32, sym_size: u64, sym_entsize: u64) -> Vec<u8> {
        const SHOFF: usize = 64;
        const SHNUM: usize = 3;
        const SYMOFF: usize = SHOFF + SHNUM * 64;
        let mut data = vec![0; SYMOFF + sym_size as usize + 1];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&(SHNUM as u16).to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&(2u16).to_le_bytes());

        let sym = SHOFF + 64;
        data[sym + 4..sym + 8].copy_from_slice(&SHT_SYMTAB.to_le_bytes());
        data[sym + 24..sym + 32].copy_from_slice(&(SYMOFF as u64).to_le_bytes());
        data[sym + 32..sym + 40].copy_from_slice(&sym_size.to_le_bytes());
        data[sym + 40..sym + 44].copy_from_slice(&(2u32).to_le_bytes());
        data[sym + 44..sym + 48].copy_from_slice(&first_global.to_le_bytes());
        data[sym + 56..sym + 64].copy_from_slice(&sym_entsize.to_le_bytes());

        let strtab = SHOFF + 128;
        data[strtab + 4..strtab + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        data[strtab + 24..strtab + 32].copy_from_slice(&((SYMOFF + sym_size as usize) as u64).to_le_bytes());
        data[strtab + 32..strtab + 40].copy_from_slice(&(1u64).to_le_bytes());
        data
    }

    fn elf_with_extended_shstrndx() -> Vec<u8> {
        const SHOFF: usize = 64;
        const SHNUM: usize = 3;
        const STROFF: usize = SHOFF + SHNUM * 64;
        const NAMES: &[u8] = b"\0.gnu.lto_.opts\0";
        let mut data = vec![0; STROFF + NAMES.len()];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&(SHNUM as u16).to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&SHN_XINDEX.to_le_bytes());

        // Extended e_shstrndx stores the real index in section zero's sh_link.
        data[SHOFF + 40..SHOFF + 44].copy_from_slice(&(2u32).to_le_bytes());
        let lto = SHOFF + 64;
        data[lto..lto + 4].copy_from_slice(&(1u32).to_le_bytes());
        data[lto + 4..lto + 8].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
        let strtab = SHOFF + 128;
        data[strtab + 4..strtab + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        data[strtab + 24..strtab + 32].copy_from_slice(&(STROFF as u64).to_le_bytes());
        data[strtab + 32..strtab + 40].copy_from_slice(&(NAMES.len() as u64).to_le_bytes());
        data[STROFF..].copy_from_slice(NAMES);
        data
    }

    #[test]
    fn accepts_well_formed_empty_global_symbol_table() {
        let storage = LinkStorage::new();
        let data = elf_with_symtab(1, 24, 24);
        let scan = scan_member_retained(&storage, "valid.o", &data).unwrap();
        assert!(scan.symbols.is_empty());
    }

    #[test]
    fn rejects_first_global_past_symbol_table() {
        let data = elf_with_symtab(2, 24, 24);
        assert!(error_message(&data).contains("first-global index out of range"));
    }

    #[test]
    fn rejects_partial_symbol_entry() {
        let data = elf_with_symtab(1, 25, 24);
        assert!(error_message(&data).contains("whole number of entries"));
    }

    #[test]
    fn rejects_wrong_symbol_entry_size() {
        let data = elf_with_symtab(1, 24, 16);
        assert!(error_message(&data).contains("invalid symbol table entry size"));
    }

    #[test]
    fn rejects_section_name_offset_outside_string_table() {
        let mut data = elf_with_symtab(1, 24, 24);
        let section = 64 + 64;
        data[section..section + 4].copy_from_slice(&1u32.to_le_bytes());
        assert!(error_message(&data).contains("section 1 name offset 1"));
    }

    #[test]
    fn rejects_global_symbol_name_offset_outside_string_table() {
        let mut data = elf_with_symtab(0, 24, 24);
        let symbol = 64 + 3 * 64;
        data[symbol..symbol + 4].copy_from_slice(&1u32.to_le_bytes());
        assert!(error_message(&data).contains("global symbol 0 name offset 1"));
    }

    #[test]
    fn rejects_unterminated_elf_string_table() {
        let mut data = elf_with_symtab(1, 24, 24);
        *data.last_mut().unwrap() = b'x';
        assert!(error_message(&data).contains("must begin and end with a NUL byte"));
    }

    /// One weak global defined in grouped section 1, named through the
    /// extended index table when `xindex`.
    fn elf_with_grouped_weak_definition(xindex: bool) -> Vec<u8> {
        const SHOFF: usize = 64;
        const SYMOFF: usize = SHOFF + 5 * 64;
        const STROFF: usize = SYMOFF + 48;
        const SHNDX: usize = STROFF + 3;
        let mut data = vec![0; SHNDX + 8];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[0x28..0x30].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        data[0x3a..0x3c].copy_from_slice(&(64u16).to_le_bytes());
        data[0x3c..0x3e].copy_from_slice(&(5u16).to_le_bytes());
        data[0x3e..0x40].copy_from_slice(&(3u16).to_le_bytes());
        let mut header = |i: usize, kind: u32, flags: u64, at: usize, size: usize, link: u32| {
            let h = SHOFF + i * 64;
            data[h + 4..h + 8].copy_from_slice(&kind.to_le_bytes());
            data[h + 8..h + 16].copy_from_slice(&flags.to_le_bytes());
            data[h + 24..h + 32].copy_from_slice(&(at as u64).to_le_bytes());
            data[h + 32..h + 40].copy_from_slice(&(size as u64).to_le_bytes());
            data[h + 40..h + 44].copy_from_slice(&link.to_le_bytes());
            data[h + 44..h + 48].copy_from_slice(&1u32.to_le_bytes());
            data[h + 56..h + 64].copy_from_slice(&24u64.to_le_bytes());
        };
        header(1, SHT_PROGBITS, SHF_GROUP | 2, 0, 0, 0);
        header(2, SHT_SYMTAB, 0, SYMOFF, 48, 3);
        header(3, SHT_STRTAB, 0, STROFF, 3, 0);
        header(4, SHT_SYMTAB_SHNDX, 0, SHNDX, 8, 2);
        let symbol = SYMOFF + 24;
        data[symbol..symbol + 4].copy_from_slice(&1u32.to_le_bytes());
        data[symbol + 4] = (STB_WEAK << 4) | 1;
        let shndx = if xindex { SHN_XINDEX } else { 1 };
        data[symbol + 6..symbol + 8].copy_from_slice(&shndx.to_le_bytes());
        data[STROFF..STROFF + 3].copy_from_slice(b"\0w\0");
        data[SHNDX + 4..SHNDX + 8].copy_from_slice(&1u32.to_le_bytes());
        data
    }

    #[test]
    fn extended_section_indices_mark_grouped_definitions() {
        for xindex in [false, true] {
            let storage = LinkStorage::new();
            let data = elf_with_grouped_weak_definition(xindex);
            let scan = scan_member_retained(&storage, "grouped.o", &data).unwrap();
            assert!(matches!(scan.symbols, [LazySym::Def(b"w")]));
            assert_ne!(scan.metadata[0].flags & GsymMeta::GROUPED_DEFINITION, 0);
        }
    }

    #[test]
    fn follows_extended_section_name_index_for_lto_detection() {
        let storage = LinkStorage::new();
        let data = elf_with_extended_shstrndx();
        let scan = scan_member_retained(&storage, "extended.o", &data).unwrap();
        assert!(scan.is_lto);
    }

    fn gcc_lto_record(name: &[u8], kind: u8) -> Vec<u8> {
        let mut record = name.to_vec();
        record.extend_from_slice(b"\0\0");
        record.push(kind);
        record.extend_from_slice(&[0; 13]);
        record
    }

    #[test]
    fn decodes_every_gcc_lto_symbol_table() {
        let storage = LinkStorage::new();
        let first = [gcc_lto_record(b"first", 0), gcc_lto_record(b"second", 2)].concat();
        let second = [gcc_lto_record(b"second", 0), gcc_lto_record(b"puts", 2)].concat();
        let keys = storage.name_hash().keys();
        let (symbols, metadata) = scan_gcc_lto_symbols(&storage, keys, &[&first, &second]).unwrap();
        assert!(matches!(
            symbols,
            [LazySym::StrongDef(b"first"), LazySym::StrongDef(b"second"), LazySym::StrongUndef(b"puts"),]
        ));
        assert_eq!(metadata.len(), 3);
        assert!(scan_gcc_lto_symbols(&storage, keys, &[&first, &[1][..]]).is_none());
    }
}
