use std::mem::size_of;
use std::num::NonZeroU32;

use anyhow::{Context, Result, bail};

use bald_dynamic::validate_elf_string_table;
use bald_elf_abi::{Ehdr, Shdr, Sym};
use bald_elf_types::{
    Arch, EI_OSABI, EI_TRANSCODED_MSB, EI_WIDENED_ELF32, ELFCLASS32, ELFDATA2MSB, ELFOSABI_GNU,
    ET_REL, GRP_COMDAT, SHF_COMPRESSED, SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX,
    SHT_AARCH64_ATTRIBUTES, SHT_CREL, SHT_GROUP, SHT_LLVM_ADDRSIG, SHT_LLVM_CALL_GRAPH_PROFILE,
    SHT_LLVM_DEPENDENT_LIBRARIES, SHT_NOBITS, SHT_NULL, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
    SHT_SYMTAB_SHNDX, STT_SECTION,
};
use bald_elf64_view::Elf64View;
use bald_input_cache_format::Key;
use bald_input_cache_state::{CacheRead, CacheRecorder};
use bald_input_cache_store::{CachedParseTables, ParsedFileRecord, lookup, record};
use bald_input_decompress::{decompress_section, section_data};
use bald_input_elf32 as elf32;
use bald_input_fingerprint::probe_hash;
use bald_input_name::{NameHashKeys, c_str, c_str_hash2};
use bald_input_scan::is_bitcode;
use bald_input_storage::LinkStorage;
use bald_input_types::{
    COMDAT_OFFSETS_ZERO, ComdatGroup, ComdatGroupId, GsymMeta, NAME_SHARDS, ObjectFile, SectionId,
    SectionNameLength, aligned_slice,
};
use bald_section_class::SectionClass;
use rustc_hash::FxHashMap;

/// The string-table bytes from `offset` onward, *not* NUL-terminated. For
/// prefix tests (`.starts_with`) that only inspect the first few bytes, this
/// skips the SIMD NUL scan `c_str` would run over the whole name — worth it
/// when checking every section name (LTO / .zdebug_ probes) across every file.
#[inline]
fn name_at(strtab: &[u8], offset: u32) -> &[u8] {
    strtab.get(offset as usize..).unwrap_or(&[])
}

/// Marker in `sec_name_lens` for a section whose type makes its name
/// irrelevant to the normal link. In particular, relocation-section names
/// mirror their targets (`.rela.text.<long mangled name>`) but the relocation
/// table is reached through `sh_info`, never by that name. Keeping these lazy
/// avoids a full NUL scan over every mirrored name during parse. A cold or
/// diagnostic caller can still ask for one: `section_name` falls back to the
/// bounded scanner when it sees this marker.
#[inline]
fn section_name_is_lazy(sh_type: u32) -> bool {
    matches!(
        sh_type,
        SHT_NULL | SHT_SYMTAB | SHT_STRTAB | SHT_RELA | SHT_CREL | SHT_GROUP | SHT_LLVM_ADDRSIG
    )
}

/// How one object is parsed. With `probe_lto`, parsing stops as soon as a
/// `.gnu.lto_*` section name is seen — the caller hands the raw bytes to the
/// linker plugin instead of linking them.
#[derive(Clone, Copy)]
struct ParseOptions<'link> {
    cache: CacheRecorder<'link>,
    probe_lto: bool,
    allow_slim_lto: bool,
    cache_key: Option<Key<'link>>,
    prehashed_globals: Option<&'link [GsymMeta]>,
}

#[derive(Clone, Copy)]
struct Headers<'link> {
    data: &'link [u8],
    ehdr: &'link Ehdr,
    sections: &'link [Shdr],
    shstrtab: &'link [u8],
}

struct SectionScan<'link> {
    symtab: Option<(usize, &'link Shdr)>,
    shndx_ext: Option<&'link Shdr>,
    groups: Vec<SectionId>,
    relocation_tables: usize,
    has_compressed: bool,
    has_lto: bool,
    section_features: bald_section_class::features::SectionFeatures,
    name_facts: bald_section_class::features::NameFacts,
    has_deplibs: bool,
    attributes_section: Option<NonZeroU32>,
}

#[derive(Clone, Copy)]
struct SymbolTables<'link> {
    symbols: &'link [Sym],
    strtab: &'link [u8],
    shndx_ext: &'link [u32],
    first_global: usize,
    has_ifunc: bool,
    has_merge_symbol: bool,
    has_large_common: bool,
}

#[derive(Clone, Copy)]
struct CacheLookup<'link> {
    tables: Option<CachedParseTables<'link>>,
    probe: u64,
}

struct ComdatTables<'link> {
    groups: &'link [ComdatGroup<'link>],
    order: &'link [ComdatGroupId],
    offsets: &'link [u32; NAME_SHARDS + 1],
    signatures: &'link [GsymMeta],
}

enum ObjectParse<'link> {
    Object(&'link mut ObjectFile<'link>),
    Lto,
}

fn require_object<'link>(parsed: ObjectParse<'link>) -> Result<&'link mut ObjectFile<'link>> {
    match parsed {
        ObjectParse::Object(object) => Ok(object),
        ObjectParse::Lto => bail!("object parsing unexpectedly stopped at the LTO probe"),
    }
}

fn parse_headers<'link>(
    storage: &'link LinkStorage,
    name: &str,
    data: &'link [u8],
) -> Result<Headers<'link>> {
    // Normalize ELF32 before casting the ELF64 tables below.
    let data = if elf32::needs_transcoding(data) {
        elf32::transcode(storage, name, data)?
    } else {
        data
    };
    // Validate the capacity of compact IDs and name lengths before hot loops.
    const MAX_ID_BACKED_OBJECT_SIZE: u64 = u32::MAX as u64 - 1;
    if data.len() as u64 > MAX_ID_BACKED_OBJECT_SIZE {
        bail!(
            "{name}: ELF object exceeds the supported {}-byte size limit",
            MAX_ID_BACKED_OBJECT_SIZE
        );
    }
    let view = match Elf64View::parse(data) {
        Ok(view) => view,
        Err(bald_elf64_view::Error::UnsupportedClass(_))
        | Err(bald_elf64_view::Error::UnsupportedEncoding(_)) => {
            return Err(bald_error::unsupported(format!(
                "{name}: only 64-bit little-endian ELF is supported"
            )));
        }
        Err(error) => return Err(anyhow::anyhow!("{name}: {error}")),
    };
    let ehdr: &Ehdr = &aligned_slice::<Ehdr>(storage, data, 0, 1, "ELF header")?[0];
    if ehdr.e_type != ET_REL {
        let e_type = ehdr.e_type;
        bail!("{name}: not a relocatable object file (e_type={e_type})");
    }
    if ehdr.e_machine != 0 && Arch::from_machine(ehdr.e_machine).is_none() {
        let machine = ehdr.e_machine;
        return Err(bald_error::unsupported(format!(
            "{name}: unsupported machine {machine} (bald links {})",
            Arch::SUPPORTED_MACHINES
        )));
    }

    let shnum = view.section_count();
    if storage.is_one_shot()
        && (data.len() >= 16 << 20
            || bald_performance_policy::input::PRODUCTION.dense_sections(shnum))
    {
        bald_memory_advice::process_heap::advise();
    }
    let sections: &'link [Shdr] = aligned_slice::<Shdr>(
        storage,
        data,
        view.section_table_offset() as u64,
        shnum,
        "section headers",
    )
    .with_context(|| format!("{name}: bad section header table"))?;
    if ehdr.e_machine == 0
        && sections
            .iter()
            .any(|s| s.sh_size != 0 && matches!(s.sh_type, SHT_REL | SHT_RELA | SHT_CREL))
    {
        bail!("{name}: EM_NONE object cannot contain relocations");
    }
    let shstrtab = view.section_name_table();
    Ok(Headers {
        data,
        ehdr,
        sections,
        shstrtab,
    })
}

/// One fused walk over the section headers: bounds validation, the symtab
/// search, the LTO and compressed-name probes, and RELA/GROUP mapping read
/// each header once and each section name at most once.
fn scan_sections<'link>(
    name: &str,
    headers: Headers<'link>,
    options: ParseOptions<'link>,
) -> Result<Option<SectionScan<'link>>> {
    let mut scan = SectionScan {
        symtab: None,
        shndx_ext: None,
        groups: Vec::new(),
        relocation_tables: 0,
        has_compressed: false,
        has_lto: false,
        section_features: Default::default(),
        name_facts: Default::default(),
        has_deplibs: false,
        attributes_section: None,
    };
    for (i, shdr) in headers.sections.iter().enumerate() {
        // Headers stream in order, but their names are scattered over the
        // string table: fetch the name a few headers ahead.
        if let Some(ahead) = headers.sections.get(i + 16)
            && let Some(byte) = headers.shstrtab.get(ahead.sh_name as usize)
        {
            bald_parallel_write::prefetch_read(byte);
        }
        // Like lld, refuse alignments above 4 GiB: legal, but padding to one
        // would make a terabyte-scale output out of a tiny object.
        if shdr.sh_name as usize >= headers.shstrtab.len()
            || shdr.sh_addralign > u64::from(u32::MAX)
            || shdr.sh_addralign & shdr.sh_addralign.wrapping_sub(1) != 0
        {
            return Err(bad_section_header(name, i, shdr, headers.shstrtab.len()));
        }
        // `.gnu.lto_*` marks LTO intermediate representation. When the caller
        // asked for the probe (the expansion path, where a plugin may claim
        // the file), stop immediately — the bits are the plugin's problem.
        let nm = name_at(headers.shstrtab, shdr.sh_name);
        scan.section_features.observe(shdr, nm);
        scan.name_facts.observe(shdr, nm);
        // Prehashed globals can also come from a declined LTO archive
        // member. Reusing hashes must not bypass slim-LTO rejection.
        if nm.starts_with(b".gnu.lto_") {
            if options.probe_lto {
                return Ok(None);
            }
            scan.has_lto = true;
        }
        if shdr.sh_flags & SHF_COMPRESSED != 0 || nm.starts_with(b".zdebug_") {
            scan.has_compressed = true;
        }
        match shdr.sh_type {
            SHT_NULL | SHT_NOBITS => continue,
            SHT_SYMTAB if scan.symtab.is_none() => {
                scan.symtab = Some((i, shdr));
                scan.shndx_ext = scan.shndx_ext.filter(|table| table.sh_link as usize == i);
            }
            SHT_SYMTAB_SHNDX => {
                if bald_elf64_view::select_symtab_companion(
                    scan.symtab.map(|(i, _)| i),
                    scan.shndx_ext.map(|table| table.sh_link as usize),
                    shdr.sh_link as usize,
                ) {
                    scan.shndx_ext = Some(shdr);
                }
            }
            SHT_REL | SHT_RELA | SHT_CREL => scan.relocation_tables += 1,
            SHT_LLVM_CALL_GRAPH_PROFILE => scan.section_features.note_cg_profile(),
            SHT_LLVM_DEPENDENT_LIBRARIES => scan.has_deplibs = true,
            SHT_AARCH64_ATTRIBUTES if scan.attributes_section.is_none() => {
                scan.attributes_section = u32::try_from(i).ok().and_then(NonZeroU32::new);
            }
            SHT_GROUP => scan.groups.push(SectionId::from_usize_unchecked(i)),
            _ => {}
        }
        // Every section that carries file content must lie within the
        // file. A malformed sh_size/sh_offset — e.g. a section claiming
        // 0xffff_ffff_ffff_ffff bytes in a tiny object — would otherwise
        // flow into layout as a section size and overrun the output
        // image (panicking in the write-phase slice split). NOBITS
        // occupies no file bytes, so its sh_size is a memory size and is
        // left unchecked above.
        let fits =
            bald_binary_read::slice_u64(headers.data, shdr.sh_offset, shdr.sh_size).is_some();
        if !fits {
            let (off, size) = (shdr.sh_offset, shdr.sh_size);
            bail!(
                "{name}: section {i} extends past the file (offset {off}, size {size}, file size {})",
                headers.data.len()
            );
        }
    }
    scan.section_features.finish_names(scan.name_facts);
    Ok(Some(scan))
}

#[cold]
#[inline(never)]
fn bad_section_header(name: &str, i: usize, shdr: &Shdr, names: usize) -> anyhow::Error {
    let (offset, align) = (shdr.sh_name, shdr.sh_addralign);
    if offset as usize >= names {
        anyhow::anyhow!(
            "{name}: section {i} name offset {offset} is outside the section-name string table"
        )
    } else {
        anyhow::anyhow!("{name}: section {i} alignment {align} is too large or not a power of two")
    }
}

fn parse_symbol_tables<'link>(
    storage: &'link LinkStorage,
    name: &str,
    headers: Headers<'link>,
    scan: &SectionScan<'link>,
) -> Result<SymbolTables<'link>> {
    let mut symbols: &'link [Sym] = &[];
    let mut strtab: &'link [u8] = &[];
    let mut shndx_ext: &'link [u32] = &[];
    let mut first_global = 0usize;
    let mut has_ifunc = false;
    let mut has_merge_symbol = false;
    let mut has_large_common = false;
    if let Some((_, shdr)) = scan.symtab {
        if shdr.sh_entsize != size_of::<Sym>() as u64 {
            let size = shdr.sh_entsize;
            bail!(
                "{name}: invalid symbol table entry size {size} (expected {})",
                size_of::<Sym>()
            );
        }
        if !shdr.sh_size.is_multiple_of(size_of::<Sym>() as u64) {
            bail!("{name}: symbol table is not a whole number of entries");
        }
        let count = (shdr.sh_size / size_of::<Sym>() as u64) as usize;
        symbols =
            aligned_slice::<Sym>(storage, headers.data, shdr.sh_offset, count, "symbol table")
                .with_context(|| format!("{name}: bad symbol table"))?;
        first_global = shdr.sh_info as usize;
        if first_global > count {
            bail!("{name}: symbol table first-global index out of range");
        }
        // Extended section indices (>64k sections): a u32 per symtab
        // entry; symbols whose st_shndx is SHN_XINDEX take their real
        // index from it. Loaded before validation so XINDEX entries can
        // be bounds-checked here, making sym_shndx() infallible.
        if let Some(xh) = scan.shndx_ext {
            if xh.sh_entsize != 4 || xh.sh_size % 4 != 0 {
                bail!("{name}: invalid SHT_SYMTAB_SHNDX entry size or length");
            }
            let count = (xh.sh_size / 4) as usize;
            let tab = aligned_slice::<u32>(
                storage,
                headers.data,
                xh.sh_offset,
                count,
                "extended section indices",
            )
            .with_context(|| format!("{name}: bad SHT_SYMTAB_SHNDX"))?;
            if tab.len() < symbols.len() {
                bail!("{name}: SHT_SYMTAB_SHNDX shorter than the symbol table");
            }
            shndx_ext = tab;
        }
        let strtab_hdr = headers
            .sections
            .get(shdr.sh_link as usize)
            .with_context(|| format!("{name}: bad symbol-table string-table link"))?;
        if strtab_hdr.sh_type != SHT_STRTAB {
            let sh_type = strtab_hdr.sh_type;
            bail!("{name}: symbol string table has type {sh_type} (expected SHT_STRTAB)");
        }
        strtab = section_data(headers.data, headers.sections, shdr.sh_link as usize, name)?;
        strtab = validate_elf_string_table(name, strtab, "symbol string table")?;
        // Prove both compact indices in one pass. Name access and placement
        // lookup downstream can then remain branch-free.
        for (i, symbol) in symbols.iter().enumerate() {
            has_ifunc |= symbol.sym_type() == bald_elf_types::STT_GNU_IFUNC;
            if symbol.st_name as usize >= strtab.len() {
                let offset = symbol.st_name;
                bail!("{name}: symbol {i} name offset {offset} is outside its string table");
            }
            let section_out_of_range = if symbol.st_shndx == SHN_XINDEX {
                shndx_ext
                    .get(i)
                    .is_none_or(|&index| index as usize >= headers.sections.len())
            } else if symbol.st_shndx >= SHN_LORESERVE {
                has_large_common |= symbol.st_shndx == 0xff02
                    && headers.ehdr.e_machine == bald_elf_types::EM_X86_64;
                false
            } else {
                symbol.st_shndx != SHN_UNDEF && symbol.st_shndx as usize >= headers.sections.len()
            };
            if section_out_of_range {
                let st_shndx = symbol.st_shndx;
                let section_index = if st_shndx == SHN_XINDEX {
                    shndx_ext
                        .get(i)
                        .map(u32::to_string)
                        .unwrap_or_else(|| "<missing extended index>".to_owned())
                } else {
                    st_shndx.to_string()
                };
                bail!(
                    "{name}: symbol {i} section index {section_index} exceeds {} sections",
                    headers.sections.len()
                );
            }
            // Merge-fragment GC roots fragments at such symbols; a file
            // with none skips that symbol walk.
            if !has_merge_symbol && symbol.sym_type() != bald_elf_types::STT_SECTION {
                // The walk reads each symbol's scattered section header.
                if let Some(ahead) = symbols.get(i + 16)
                    && let Some(shdr) = headers.sections.get(usize::from(ahead.st_shndx))
                {
                    bald_parallel_write::prefetch_read(shdr);
                }
                has_merge_symbol = names_merge_bytes(headers, symbol, shndx_ext.get(i), strtab);
            }
        }
    }
    if has_large_common {
        symbols = bald_input_scan::normalize_large_commons(storage, symbols);
    }
    Ok(SymbolTables {
        has_large_common,
        symbols,
        strtab,
        shndx_ext,
        first_global,
        has_ifunc,
        has_merge_symbol,
    })
}

/// Whether `symbol` is defined in an allocated SHF_MERGE section under a
/// name the output keeps: neither an empty nor a `.L` local.
fn names_merge_bytes(headers: Headers<'_>, symbol: &Sym, ext: Option<&u32>, strtab: &[u8]) -> bool {
    let st_shndx = symbol.st_shndx;
    let shndx = match st_shndx {
        SHN_XINDEX => ext.map_or(usize::MAX, |&index| index as usize),
        SHN_UNDEF => return false,
        index if index >= SHN_LORESERVE => return false,
        index => index as usize,
    };
    let merge = bald_elf_types::SHF_MERGE | bald_elf_types::SHF_ALLOC;
    if headers
        .sections
        .get(shndx)
        .is_none_or(|section| section.sh_flags & merge != merge)
    {
        return false;
    }
    let name = &strtab[symbol.st_name as usize..];
    let local = symbol.binding() == bald_elf_types::STB_LOCAL;
    !(local && (name.first().is_none_or(|&byte| byte == 0) || name.starts_with(b".L")))
}

fn reject_slim_lto(
    name: &str,
    symbols: SymbolTables<'_>,
    has_lto: bool,
    allow_slim_lto: bool,
) -> Result<()> {
    // GCC slim LTO objects (default -flto) carry only intermediate
    // representation — the __gnu_lto_slim marker means there is no
    // machine code to link. Erroring beats silently linking an object
    // whose every function is missing. (Fat LTO objects lack the marker
    // and link fine via their machine-code sections.)
    if !allow_slim_lto
        && has_lto
        && symbols
            .symbols
            .iter()
            .any(|s| c_str(symbols.strtab, s.st_name) == b"__gnu_lto_slim")
    {
        bail!(
            "{name}: GCC LTO object with no machine code (slim LTO), which only GCC's \
             liblto_plugin.so can compile; link with gcc, or recompile with -ffat-lto-objects"
        );
    }
    Ok(())
}

type DecompressedSections<'link> = FxHashMap<u32, (&'link [u8], u64)>;

fn parse_compressed_sections<'link>(
    storage: &'link LinkStorage,
    name: &str,
    headers: Headers<'link>,
    has_compressed: bool,
) -> Result<Option<&'link DecompressedSections<'link>>> {
    // Decompress SHF_COMPRESSED sections (compiled with -gz) up front so
    // every downstream consumer — sizing, copying, relocation offsets —
    // sees the uncompressed content the relocations were computed against.
    let mut decompressed = FxHashMap::default();
    if has_compressed {
        // Widening keeps an ELFCLASS32 file's 12-byte Elf32_Chdr.
        let elf32 = headers.ehdr.e_ident[EI_WIDENED_ELF32] == ELFCLASS32;
        for (i, shdr) in headers.sections.iter().enumerate() {
            let is_zdebug = name_at(headers.shstrtab, shdr.sh_name).starts_with(b".zdebug_");
            if shdr.sh_flags & SHF_COMPRESSED == 0 && !is_zdebug {
                continue;
            }
            let raw = section_data(headers.data, headers.sections, i, name)?;
            let (bytes, align) = decompress_section(storage, raw, shdr, is_zdebug, elf32)
                .with_context(|| {
                    format!(
                        "{name}: cannot decompress section {}",
                        String::from_utf8_lossy(c_str(headers.shstrtab, shdr.sh_name))
                    )
                })?;
            decompressed.insert(i as u32, (bytes, align));
        }
    }
    // SAFETY: metadata teardown drops owned containers without reading borrowed input.
    Ok((!decompressed.is_empty())
        .then(|| storage.with_arena(|arena| &*unsafe { arena.boxed_borrowed(decompressed) })))
}

fn lookup_cache<'link>(
    cache_session: CacheRead<'link>,
    headers: Headers<'link>,
    symbols: SymbolTables<'link>,
    cache_key: Option<Key<'link>>,
) -> CacheLookup<'link> {
    // After size, time, shape and content validation, cached global-name
    // and COMDAT hashes skip the c_str_hash2 scans. Both paths record their
    // tables for cache refresh by the teardown child.
    let mut tables = None;
    let mut probe = 0u64;
    if let Some(key) = cache_key
        && symbols.symbols.len() > symbols.first_global
    {
        // The probe pins the symtab (every st_name offset) AND the
        // section-name string table, so the cached name-length tables
        // below are covered by content, not just mtime.
        probe = probe_hash(bytemuck::cast_slice(symbols.symbols))
            ^ probe_hash(headers.shstrtab).rotate_left(1);
        let names = symbols.symbols[symbols.first_global..].iter();
        tables = lookup(
            cache_session,
            key,
            headers.data.len() as u64,
            symbols.symbols.len() as u32,
            symbols.first_global as u32,
            (symbols.strtab.len() as u64, names.map(|s| s.st_name)),
            probe,
        );
    }
    CacheLookup { tables, probe }
}

fn global_symbol_metadata<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    symbols: SymbolTables<'link>,
    lookup: CacheLookup<'link>,
    prehashed_globals: Option<&'link [GsymMeta]>,
) -> &'link [GsymMeta] {
    // Name-length + deterministic route + keyed identity hash for every
    // global. Build this before COMDAT decoding: most group signatures
    // name a global symbol, so their metadata can be reused instead of
    // scanning and hashing the same long mangled name twice.
    if symbols.symbols.len() <= symbols.first_global {
        return &[];
    }
    let nglobals = symbols.symbols.len() - symbols.first_global;
    if let Some(tables) = lookup.tables {
        return tables.globals;
    }
    if let Some(metadata) = prehashed_globals.filter(|metadata| metadata.len() == nglobals) {
        return metadata;
    }
    let m = storage.with_arena(|arena| {
        // SAFETY: GsymMeta has the same width as each Sym in the
        // already-valid suffix that supplies this count.
        unsafe { arena.slice_zeroed_trusted_len::<GsymMeta>(nglobals) }
    });
    for (i, sym) in symbols.symbols[symbols.first_global..].iter().enumerate() {
        let (nm, h, c) = c_str_hash2(name_hash_keys, symbols.strtab, sym.st_name);
        m[i] = GsymMeta {
            len: nm.len() as u32,
            flags: 0,
            h,
            c,
        };
    }
    m
}

#[expect(
    clippy::too_many_arguments,
    reason = "COMDAT parsing needs nine independent table views and policies"
)]
fn parse_comdat_tables<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    name: &str,
    headers: Headers<'link>,
    scan: &SectionScan<'link>,
    symbols: SymbolTables<'link>,
    globals: &'link [GsymMeta],
    lookup: CacheLookup<'link>,
    record_signatures: bool,
) -> Result<ComdatTables<'link>> {
    if scan.groups.is_empty() {
        return Ok(ComdatTables {
            groups: &[],
            order: &[],
            offsets: &COMDAT_OFFSETS_ZERO,
            signatures: &[],
        });
    }
    // The signature copy exists only for the relink cache's record.
    let signature_rows = usize::from(record_signatures) * scan.groups.len();
    let (out, sig_out) = storage.with_arena(|arena| {
        // SAFETY: there can be at most one group per Shdr; both output
        // records are no larger than that validated input record.
        unsafe {
            (
                arena.slice_trusted_len(scan.groups.len(), ComdatGroup::default()),
                arena.slice_zeroed_trusted_len::<GsymMeta>(signature_rows),
            )
        }
    });
    let cached_sigs = lookup.tables.map(|tables| tables.comdat_signatures);
    let mut shard_counts = [0u32; NAME_SHARDS];
    let mut n = 0usize;
    for &gsec in &scan.groups {
        let shdr = &headers.sections[gsec.index()];
        let count = (shdr.sh_size / 4) as usize;
        let content = aligned_slice::<u32>(
            storage,
            headers.data,
            shdr.sh_offset,
            count,
            "section group",
        )
        .with_context(|| format!("{name}: bad section group"))?;
        let Some((&flags, members)) = content.split_first() else {
            continue;
        };
        let last = headers.sections.len() - 1;
        if members.iter().any(|&m| m.wrapping_sub(1) as usize >= last) {
            bail!("{name}: section group references a missing section");
        }
        let sig_idx = shdr.sh_info as usize;
        if sig_idx >= symbols.symbols.len() {
            bail!("{name}: group signature symbol index out of range");
        }
        let st_name = symbols.symbols[sig_idx].st_name as usize;
        if st_name >= symbols.strtab.len() {
            bail!("{name}: group signature name offset out of range");
        }
        // Row n of the cached table IS the n-th emitted group — the emission
        // order is a pure function of the file bytes the validators pinned down.
        let known = cached_sigs.and_then(|s| s.get(n)).copied().or_else(|| {
            (sig_idx >= symbols.first_global).then(|| globals[sig_idx - symbols.first_global])
        });
        let (sig, hash, confirm) = known
            .and_then(|GsymMeta { len, h, c, .. }| {
                symbols
                    .strtab
                    .get(st_name..)
                    .and_then(|rest| rest.get(..len as usize))
                    .map(|sig| (sig, h, c))
            })
            .unwrap_or_else(|| {
                // An unnamed section symbol stands for its section's name,
                // as lld reads old gold `-r` output.
                let symbol = &symbols.symbols[sig_idx];
                let ext = symbols
                    .shndx_ext
                    .get(sig_idx)
                    .filter(|_| symbol.st_shndx == SHN_XINDEX);
                let shndx = ext.map_or(usize::from(symbol.st_shndx), |&index| index as usize);
                let unnamed = symbol.sym_type() == STT_SECTION && symbols.strtab[st_name] == 0;
                match headers.sections.get(shndx).filter(|_| unnamed) {
                    Some(section) => c_str_hash2(name_hash_keys, headers.shstrtab, section.sh_name),
                    None => c_str_hash2(name_hash_keys, symbols.strtab, symbol.st_name),
                }
            });
        if let Some(row) = sig_out.get_mut(n) {
            *row = GsymMeta {
                len: sig.len() as u32,
                flags: 0,
                h: hash,
                c: confirm,
            };
        }
        let shard = (hash as usize & (NAME_SHARDS - 1)) as u8;
        out[n] = ComdatGroup {
            confirm,
            members: bytemuck::cast_slice(members),
            sig_len: sig.len() as u32,
            shard,
            comdat: flags & GRP_COMDAT != 0,
        };
        shard_counts[usize::from(shard)] += 1;
        n += 1;
    }
    let mut offsets = [0u32; NAME_SHARDS + 1];
    for sh in 0..NAME_SHARDS {
        offsets[sh + 1] = offsets[sh] + shard_counts[sh];
    }
    let order = storage.with_arena(|arena| {
        // SAFETY: `n` cannot exceed the already-valid group output above
        // and ComdatGroupId is smaller than one group record.
        unsafe { arena.slice_zeroed_trusted_len::<ComdatGroupId>(n) }
    });
    let mut cursor = offsets;
    for (gi, g) in out[..n].iter().enumerate() {
        let sh = g.shard_index();
        order[cursor[sh] as usize] = ComdatGroupId::from_usize_unchecked(gi);
        cursor[sh] += 1;
    }
    Ok(ComdatTables {
        groups: &out[..n],
        order: &*order,
        // SAFETY: metadata teardown drops owned containers without reading borrowed input.
        offsets: storage.with_arena(|arena| &*unsafe { arena.boxed_borrowed(offsets) }),
        signatures: &sig_out[..n.min(sig_out.len())],
    })
}

fn section_name_lengths<'link>(
    storage: &'link LinkStorage,
    headers: Headers<'link>,
    lookup: CacheLookup<'link>,
) -> &'link [SectionNameLength] {
    match lookup.tables {
        // The cached lengths derive from shstrtab + sh_name, both
        // pinned by the probe; the count check is defensive.
        Some(tables) if tables.section_name_lengths.len() == headers.sections.len() => {
            tables.section_name_lengths
        }
        _ => {
            let lengths = storage.with_arena(|arena| {
                // SAFETY: one four-byte length corresponds to each much
                // larger Shdr in this already-valid section table.
                unsafe {
                    arena.slice_zeroed_trusted_len::<SectionNameLength>(headers.sections.len())
                }
            });
            for (i, shdr) in headers.sections.iter().enumerate() {
                lengths[i] = if section_name_is_lazy(shdr.sh_type) {
                    SectionNameLength::LAZY
                } else {
                    SectionNameLength::from_validated_length(
                        c_str(headers.shstrtab, shdr.sh_name).len(),
                    )
                };
            }
            lengths
        }
    }
}

/// Parse one object, already arena-boxed: constructing in place spares each
/// caller moves of the wide `ObjectFile` through result rewraps.
fn object_parse_impl<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    options: ParseOptions<'link>,
) -> Result<ObjectParse<'link>> {
    let name_hash_keys = storage.name_hash().keys();
    let headers = parse_headers(storage, name, data)?;
    let Some(scan) = scan_sections(name, headers, options)? else {
        return Ok(ObjectParse::Lto);
    };
    let symbols = parse_symbol_tables(storage, name, headers, &scan)?;
    reject_slim_lto(name, symbols, scan.has_lto, options.allow_slim_lto)?;
    let bald_input_relocations::Parsed {
        relas,
        alloc_rela_count,
        lazy: lazy_relas,
    } = bald_input_relocations::parse(
        storage,
        name,
        headers.data,
        headers.sections,
        (symbols.symbols.len(), scan.symtab.map(|(_, table)| table)),
        scan.relocation_tables,
    )?;
    let decompressed = parse_compressed_sections(storage, name, headers, scan.has_compressed)?;
    let lookup = lookup_cache(options.cache.read(), headers, symbols, options.cache_key);
    let gsym_meta = global_symbol_metadata(
        storage,
        name_hash_keys,
        symbols,
        lookup,
        options.prehashed_globals,
    );
    let comdats = parse_comdat_tables(
        storage,
        name_hash_keys,
        name,
        headers,
        &scan,
        symbols,
        gsym_meta,
        lookup,
        options.cache_key.is_some(),
    )?;
    let sec_name_lens = section_name_lengths(storage, headers, lookup);
    let sec_class =
        storage.with_arena(|arena| arena.slice(headers.sections.len(), SectionClass::default()));
    let (mut copied_bytes, mut merge_bytes) = (0u64, 0u64);
    // Section GC needs each allocated section's name; its lengths were just
    // measured, so slicing it here is cheaper than GC's cold reread later.
    let gc_names = storage.gc_names_enabled();
    // COMDAT also drops link-order dependents without GC. Record all section
    // types here, including non-allocated metadata such as .stack_sizes.
    let mut may_have_link_order = false;
    for ((class, shdr), length) in sec_class
        .iter_mut()
        .zip(headers.sections)
        .zip(sec_name_lens)
    {
        *class = SectionClass::of(shdr);
        may_have_link_order |= shdr.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0;
        if gc_names && class.alloc() {
            let start = shdr.sh_name as usize;
            let name = length
                .get()
                .and_then(|len| headers.shstrtab.get(start..start.checked_add(len)?))
                .unwrap_or_else(|| c_str(headers.shstrtab, shdr.sh_name));
            *class = class.with_gc_name(name, shdr);
        }
        if class.copied() {
            copied_bytes = copied_bytes.saturating_add(shdr.sh_size);
            if shdr.sh_flags & bald_elf_types::SHF_MERGE != 0 {
                merge_bytes = merge_bytes.saturating_add(shdr.sh_size);
            }
        }
    }
    let sec_class: &'link [SectionClass] = sec_class;
    let cache_record = if let Some(key) = options.cache_key
        && symbols.symbols.len() > symbols.first_global
    {
        record(
            options.cache,
            &ParsedFileRecord {
                key,
                data: headers.data,
                nsyms: symbols.symbols.len() as u32,
                first_global: symbols.first_global as u32,
                strtab_len: symbols.strtab.len() as u64,
                symtab_hash: lookup.probe,
                meta: gsym_meta,
                sig: comdats.signatures,
                seclens: sec_name_lens,
                hit: lookup.tables.is_some(),
            },
        )
    } else {
        None
    };

    // SAFETY: metadata teardown does not read borrowed input.
    Ok(ObjectParse::Object(storage.with_arena(|arena| unsafe {
        arena.boxed_borrowed(ObjectFile {
            name,
            cache_record,
            data: headers.data,
            e_machine: headers.ehdr.e_machine,
            elf32: headers.ehdr.e_ident[EI_WIDENED_ELF32] == ELFCLASS32,
            big_endian: headers.ehdr.e_ident[EI_TRANSCODED_MSB] == ELFDATA2MSB,
            e_flags: headers.ehdr.e_flags,
            origin: bald_input_origin::Origin::default().with_native(storage.has_native_name(name)),
            gnu_osabi: headers.ehdr.e_ident[EI_OSABI] == ELFOSABI_GNU,
            section_features: scan
                .section_features
                .with_large_common(symbols.has_large_common),
            common_storage: None,
            has_deplibs: scan.has_deplibs,
            attributes_section: scan.attributes_section,
            sections: headers.sections,
            shstrtab: headers.shstrtab,
            symbols: symbols.symbols,
            strtab: symbols.strtab,
            shndx_ext: symbols.shndx_ext,
            first_global: symbols.first_global,
            relas,
            lazy_relas,
            storage,
            alloc_rela_count,
            comdat_groups: comdats.groups,
            comdat_order: comdats.order,
            comdat_offsets: comdats.offsets,
            gsym_meta,
            sec_name_lens,
            sec_class,
            copied_bytes,
            merge_bytes,
            has_ifunc: symbols.has_ifunc,
            has_merge_symbol: symbols.has_merge_symbol,
            may_have_link_order,
            versioned_globals: bald_byte_search::find(b'@', symbols.strtab).is_some(),
            decompressed,
        })
    })))
}

/// Parse an object during expansion, where a linker plugin may claim LTO
/// input: `None` means the file carries `.gnu.lto_*` sections and stays raw
/// for the claim pass. One section walk decides both.
pub fn parse_object_or_lto<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    name: &'link str,
    data: &'link [u8],
    cache_key: Option<Key<'link>>,
) -> Result<Option<&'link mut ObjectFile<'link>>> {
    if is_bitcode(data) {
        return Ok(None);
    }
    let options = ParseOptions {
        cache: cache_session,
        probe_lto: true,
        allow_slim_lto: false,
        cache_key,
        prehashed_globals: None,
    };
    let parsed = object_parse_impl(storage, name, data, options)
        .with_context(|| format!("failed to parse {name}"))?;
    Ok(match parsed {
        ObjectParse::Object(object) => Some(object),
        ObjectParse::Lto => None,
    })
}

/// Fully parse an object. A 2-aligned archive member is not copied whole:
/// parse borrows the bulk section content in place and aligns only the small
/// structural tables (headers/symbols/relocations) via `aligned_slice`.
pub fn parse_object<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
) -> Result<&'link mut ObjectFile<'link>> {
    parse_non_lto(storage, name, data, None)
}

fn parse_non_lto<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    prehashed_globals: Option<&'link [GsymMeta]>,
) -> Result<&'link mut ObjectFile<'link>> {
    // Bitcode reaching here means LTO didn't consume it: no plugin was found,
    // or the plugin declined it. Report that clearly rather than failing the
    // ELF parse with a cryptic magic-mismatch error.
    if is_bitcode(data) {
        return Err(bald_error::unsupported(format!(
            "{name}: LLVM bitcode (LTO) object, but no linker plugin claimed it. \
             Pass -plugin <LLVMgold.so|liblto_plugin.so>, or recompile without \
             -flto / with -ffat-lto-objects"
        )));
    }
    let options = ParseOptions {
        cache: CacheRecorder::disabled(),
        probe_lto: false,
        allow_slim_lto: false,
        cache_key: None,
        prehashed_globals,
    };
    object_parse_impl(storage, name, data, options)
        .and_then(require_object)
        .with_context(|| format!("failed to parse {name}"))
}

/// Parse the slim LTO object emitted by GCC's plugin for a relocatable link.
/// It is safe only as input to Bald's `-r` writer, which preserves its IR
/// sections for a later final LTO link instead of treating them as machine
/// code.
pub fn parse_relocatable_lto_object<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
) -> Result<&'link mut ObjectFile<'link>> {
    let options = ParseOptions {
        cache: CacheRecorder::disabled(),
        probe_lto: false,
        allow_slim_lto: true,
        cache_key: None,
        prehashed_globals: None,
    };
    object_parse_impl(storage, name, data, options)
        .and_then(require_object)
        .with_context(|| format!("failed to parse relocatable LTO output {name}"))
}

pub fn parse_object_prehashed<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    globals: &'link [GsymMeta],
) -> Result<&'link mut ObjectFile<'link>> {
    parse_non_lto(storage, name, data, Some(globals))
}
