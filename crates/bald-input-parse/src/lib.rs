use std::mem::size_of;

use anyhow::{Context, Result, bail};

use bald_elf::{
    Arch, EI_OSABI, ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, ELFOSABI_GNU, ET_REL, GRP_COMDAT,
    SHF_ALLOC, SHF_COMPRESSED, SHN_LORESERVE, SHN_UNDEF, SHN_XINDEX, SHT_GROUP, SHT_LLVM_ADDRSIG,
    SHT_LLVM_CALL_GRAPH_PROFILE, SHT_LLVM_DEPENDENT_LIBRARIES, SHT_NOBITS, SHT_NULL, SHT_RELA,
    SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_elf_abi::{Ehdr, Rela, Shdr, Sym};
use bald_elf64_view::Elf64View;
use bald_input_cache_fingerprint::probe_hash;
use bald_input_cache_format::Key;
use bald_input_cache_state::{CacheRead, CacheRecorder};
use bald_input_cache_store::{CachedParseTables, ParsedFileRecord, lookup, record};
use bald_input_elf32 as elf32;
use bald_input_name::{NameHashKeys, c_str, c_str_hash2};
use bald_input_scan::is_bitcode;
use bald_input_storage::LinkStorage;
use bald_input_types::{
    COMDAT_OFFSETS_ZERO, ComdatGroup, ComdatGroupId, GsymMeta, NAME_SHARDS, ObjectFile, SectionId,
    SectionNameLength,
};

fn aligned_slice<'link, T: bytemuck::Pod>(
    storage: &'link LinkStorage,
    data: &'link [u8],
    offset: u64,
    count: usize,
    what: &str,
) -> Result<&'link [T]> {
    let offset = usize::try_from(offset).context("file offset is too large")?;
    let Some(end) = bald_binary_read::array_end(data, offset, count, size_of::<T>()) else {
        bail!(
            "{what} out of bounds (offset {offset}, count {count}, entry size {}, file size {})",
            size_of::<T>(),
            data.len()
        );
    };
    let bytes = &data[offset..end];
    match bytemuck::try_cast_slice(bytes) {
        Ok(s) => Ok(s),
        // Misaligned: copy this range into an aligned buffer and cast that.
        Err(_) => Ok(bytemuck::cast_slice(
            storage.with_arena(|arena| arena.aligned_copy(bytes)),
        )),
    }
}

/// The string-table bytes from `offset` onward, *not* NUL-terminated. For
/// prefix tests (`.starts_with`) that only inspect the first few bytes, this
/// skips the SIMD NUL scan `c_str` would run over the whole name — worth it
/// when checking every section name (LTO / .zdebug_ probes) across every file.
#[inline]
fn name_at(strtab: &[u8], offset: u32) -> &[u8] {
    strtab.get(offset as usize..).unwrap_or(&[])
}

fn validate_elf_string_table(name: &str, table: &[u8], what: &str) -> Result<()> {
    if table.first() != Some(&0) || table.last() != Some(&0) {
        bail!("{name}: {what} must begin and end with a NUL byte");
    }
    Ok(())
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
        SHT_NULL | SHT_SYMTAB | SHT_STRTAB | SHT_RELA | SHT_GROUP | SHT_LLVM_ADDRSIG
    )
}

/// Parse, or classify as LTO input. With `probe_lto`, returns `None` as
/// soon as a `.gnu.lto_*` section name is seen — the caller hands the
/// raw bytes to the linker plugin instead of linking them.
/// Returns the object already arena-boxed: constructing in place spares
/// each caller two ~150-byte `ObjectFile` moves through result rewraps
/// (measured per-file on the profile).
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
    symtab: Option<&'link Shdr>,
    shndx_ext: Option<&'link Shdr>,
    groups: Vec<SectionId>,
    has_relocations: bool,
    has_compressed: bool,
    has_lto: bool,
    has_linkonce: bool,
    has_cg_profile: bool,
    has_deplibs: bool,
}

#[derive(Clone, Copy)]
struct SymbolTables<'link> {
    symbols: &'link [Sym],
    strtab: &'link [u8],
    shndx_ext: &'link [u32],
    first_global: usize,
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
    // A 32-bit object becomes the 64-bit object it would have been
    // before anything below looks at it: every path from here on casts
    // the bytes into 64-bit shapes.
    let data = if elf32::is_elf32(data) {
        elf32::widen(storage, name, data)?
    } else {
        data
    };
    // The u32-backed IDs and compact name lengths can represent every
    // contained table, record, offset, and name once the whole object fits.
    // Validate that capability once, before any parse-phase hot loop.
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
    // EM_NONE is the one machine that is not a mismatch: a `-b binary`
    // blob has no architecture, and an object that carries no code can
    // join a link for any of them.
    if ehdr.e_machine != 0 && Arch::from_machine(ehdr.e_machine).is_none() {
        let machine = ehdr.e_machine;
        return Err(bald_error::unsupported(format!(
            "{name}: unsupported machine {machine} (only x86-64, aarch64, riscv64)"
        )));
    }

    let shnum = view.section_count();
    let sections: &'link [Shdr] = aligned_slice::<Shdr>(
        storage,
        data,
        view.section_table_offset() as u64,
        shnum,
        "section headers",
    )
    .with_context(|| format!("{name}: bad section header table"))?;
    let shstrtab = view.section_name_table();
    Ok(Headers {
        data,
        ehdr,
        sections,
        shstrtab,
    })
}

/// One fused walk over the section headers. This used to be five
/// separate passes (bounds validation, symtab search, slim-LTO name
/// probe, RELA/GROUP mapping, compressed-section scan) plus a
/// pre-parse `.gnu.lto_*` probe by the caller; each pass re-fetched
/// headers and names. The single sweep reads each header once and
/// each section name at most once.
fn scan_sections<'link>(
    name: &str,
    headers: Headers<'link>,
    options: ParseOptions<'link>,
) -> Result<Option<SectionScan<'link>>> {
    let mut symtab: Option<&Shdr> = None;
    let mut shndx_ext_hdr: Option<&Shdr> = None;
    let mut group_sections = Vec::new();
    let mut any_rela = false;
    let mut any_compressed = false;
    let mut any_lto_name = false;
    let mut has_linkonce = false;
    let mut has_cg_profile = false;
    let mut has_deplibs = false;
    for (i, shdr) in headers.sections.iter().enumerate() {
        if shdr.sh_name as usize >= headers.shstrtab.len() {
            let offset = shdr.sh_name;
            bail!(
                "{name}: section {i} name offset {offset} is outside the section-name string table"
            );
        }
        // `.gnu.lto_*` marks LTO intermediate representation. When the
        // caller asked for the probe (the expansion path, where a plugin
        // may claim the file), stop immediately — the bits are the
        // plugin's problem, not ours.
        let nm = name_at(headers.shstrtab, shdr.sh_name);
        // Extracted archive members arrive with parser-native global
        // metadata from `scan_member`. That same header walk already
        // proved the member has no `.gnu.lto_*` section (members that do
        // are routed to the plugin instead), so do not repeat the prefix
        // probe over every section during their full materialization.
        // `.gnu.lto_` and `.gnu.linkonce.` share their first six bytes,
        // so the common case pays one comparison for both.
        if nm.starts_with(b".gnu.l") {
            if options.prehashed_globals.is_none() && nm.starts_with(b".gnu.lto_") {
                if options.probe_lto {
                    return Ok(None);
                }
                any_lto_name = true;
            }
            has_linkonce |= nm.starts_with(b".gnu.linkonce.");
        }
        if shdr.sh_flags & SHF_COMPRESSED != 0 || nm.starts_with(b".zdebug_") {
            any_compressed = true;
        }
        match shdr.sh_type {
            SHT_NULL | SHT_NOBITS => continue,
            SHT_SYMTAB => symtab = symtab.or(Some(shdr)),
            SHT_SYMTAB_SHNDX => shndx_ext_hdr = shndx_ext_hdr.or(Some(shdr)),
            SHT_RELA => any_rela = true,
            SHT_LLVM_CALL_GRAPH_PROFILE => has_cg_profile = true,
            SHT_LLVM_DEPENDENT_LIBRARIES => has_deplibs = true,
            SHT_GROUP => group_sections.push(SectionId::from_usize_unchecked(i)),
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
    Ok(Some(SectionScan {
        symtab,
        shndx_ext: shndx_ext_hdr,
        groups: group_sections,
        has_relocations: any_rela,
        has_compressed: any_compressed,
        has_lto: any_lto_name,
        has_linkonce,
        has_cg_profile,
        has_deplibs,
    }))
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
    if let Some(shdr) = scan.symtab {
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
        // sh_info is the index of the first global symbol. Every consumer
        // slices `symbols[first_global..]`, so reject rather than normalizing
        // a malformed value into a different symbol partition.
        first_global = shdr.sh_info as usize;
        if first_global > count {
            bail!("{name}: symbol table first-global index out of range");
        }
        // Extended section indices (>64k sections): a u32 per symtab
        // entry; symbols whose st_shndx is SHN_XINDEX take their real
        // index from it. Loaded before validation so XINDEX entries can
        // be bounds-checked here, making sym_shndx() infallible.
        if let Some(xh) = scan.shndx_ext {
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
        validate_elf_string_table(name, strtab, "symbol string table")?;
        // Prove both compact indices in one pass. Name access and placement
        // lookup downstream can then remain branch-free.
        for (i, symbol) in symbols.iter().enumerate() {
            if symbol.st_name as usize >= strtab.len() {
                let offset = symbol.st_name;
                bail!("{name}: symbol {i} name offset {offset} is outside its string table");
            }
            let section_out_of_range = if symbol.st_shndx == SHN_XINDEX {
                shndx_ext
                    .get(i)
                    .is_none_or(|&index| index as usize >= headers.sections.len())
            } else {
                symbol.st_shndx != SHN_UNDEF
                    && symbol.st_shndx < SHN_LORESERVE
                    && symbol.st_shndx as usize >= headers.sections.len()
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
        }
    }
    Ok(SymbolTables {
        symbols,
        strtab,
        shndx_ext,
        first_global,
    })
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
            "{name}: GCC LTO object with no machine code (slim LTO). \
                 bald does not run LTO; recompile with -ffat-lto-objects, or without -flto"
        );
    }
    Ok(())
}

fn parse_relocations<'link>(
    storage: &'link LinkStorage,
    name: &str,
    headers: Headers<'link>,
    symbols: SymbolTables<'link>,
    has_relocations: bool,
) -> Result<(&'link [&'link [Rela]], usize)> {
    // Map each section to its RELA section so relocation application can
    // find relocations in O(1) per section. Symbol indices are validated
    // up front ONLY for relocations targeting SHF_ALLOC sections: those
    // feed the scan/layout fast paths that index `symbols`/`values` by
    // `rela.sym()` without bounds checks. Non-alloc targets (the DWARF
    // relocation flood — 88% of all relocations on a -g C++ link) are
    // exempt: their only consumers (`apply_relocations`, gc's
    // `target_of`, the -r rewriter) each bounds-check per relocation
    // anyway, and eagerly streaming megabytes of debug relocation
    // records here just to re-check what the consumer checks measured
    // ~1M instructions and ~65k cache misses per link.
    // SAFETY: one slice pointer pair is smaller than the corresponding Shdr
    // in the already-valid section table.
    let relas: &'link mut [&'link [Rela]] = storage.with_arena(|arena| {
        // SAFETY: one slice pointer pair is smaller than the corresponding
        // Shdr in the already-valid section table.
        unsafe { arena.slice_trusted_len(headers.sections.len(), &[] as &[Rela]) }
    });
    let mut alloc_rela_count = 0usize;
    let nsyms = symbols.symbols.len() as u32;
    if has_relocations {
        for shdr in headers.sections {
            if shdr.sh_type != SHT_RELA {
                continue;
            }
            let count = (shdr.sh_size / size_of::<Rela>() as u64) as usize;
            let secrelas: &'link [Rela] =
                aligned_slice::<Rela>(storage, headers.data, shdr.sh_offset, count, "relocations")
                    .with_context(|| format!("{name}: bad relocation section"))?;
            let target = shdr.sh_info as usize;
            if target < headers.sections.len()
                && headers.sections[target].sh_flags & SHF_ALLOC != 0
                && let Some(bad) = secrelas.iter().find(|r| r.sym() >= nsyms)
            {
                bail!(
                    "{name}: relocation references symbol {} but the table has {}",
                    bad.sym(),
                    nsyms
                );
            }
            if target < headers.sections.len() {
                if headers.sections[target].sh_flags & SHF_ALLOC != 0 {
                    alloc_rela_count -= relas[target].len();
                    alloc_rela_count += secrelas.len();
                }
                relas[target] = secrelas;
            }
        }
    }
    Ok((&*relas, alloc_rela_count))
}

type DecompressedSections<'link> = rustc_hash::FxHashMap<u32, (&'link [u8], u64)>;

fn parse_compressed_sections<'link>(
    storage: &'link LinkStorage,
    name: &str,
    headers: Headers<'link>,
    has_compressed: bool,
) -> Result<Option<&'link DecompressedSections<'link>>> {
    // Decompress SHF_COMPRESSED sections (compiled with -gz) up front so
    // every downstream consumer — sizing, copying, relocation offsets —
    // sees the uncompressed content the relocations were computed against.
    let mut decompressed = rustc_hash::FxHashMap::default();
    if has_compressed {
        for (i, shdr) in headers.sections.iter().enumerate() {
            let is_zdebug = name_at(headers.shstrtab, shdr.sh_name).starts_with(b".zdebug_");
            if shdr.sh_flags & SHF_COMPRESSED == 0 && !is_zdebug {
                continue;
            }
            let raw = section_data(headers.data, headers.sections, i, name)?;
            let (bytes, align) =
                decompress_section(storage, raw, shdr, is_zdebug).with_context(|| {
                    format!(
                        "{name}: cannot decompress section {}",
                        String::from_utf8_lossy(c_str(headers.shstrtab, shdr.sh_name))
                    )
                })?;
            decompressed.insert(i as u32, (bytes, align));
        }
    }
    Ok((!decompressed.is_empty()).then(|| storage.with_arena(|arena| &*arena.boxed(decompressed))))
}

fn lookup_cache<'link>(
    cache_session: CacheRead<'link>,
    headers: Headers<'link>,
    symbols: SymbolTables<'link>,
    cache_key: Option<Key<'link>>,
) -> CacheLookup<'link> {
    // Warm-relink cache: after the file passes every validator (size,
    // mtime_ns, table shapes, and a content probe over the whole
    // symtab), the previous link's hash tables — per-global name
    // hashes AND COMDAT signature hashes — are served straight from
    // the cache mmap, skipping every c_str_hash2 scan below. Both
    // paths record their tables so the teardown child can refresh the
    // cache off the critical path.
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
        tables = lookup(
            cache_session,
            key,
            headers.data.len() as u64,
            symbols.symbols.len() as u32,
            symbols.first_global as u32,
            symbols.strtab.len() as u64,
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
    if symbols.symbols.len() > symbols.first_global {
        let nglobals = symbols.symbols.len() - symbols.first_global;
        match lookup.tables {
            Some(tables) => tables.globals,
            None => match prehashed_globals {
                Some(metadata) if metadata.len() == nglobals => metadata,
                _ => {
                    // SAFETY: GsymMeta has the same width as each Sym in the
                    // already-valid suffix that supplies this count.
                    let m = storage.with_arena(|arena| {
                        // SAFETY: GsymMeta has the same width as each Sym in
                        // the already-valid suffix that supplies this count.
                        unsafe { arena.slice_zeroed_trusted_len::<GsymMeta>(nglobals) }
                    });
                    for (i, sym) in symbols.symbols[symbols.first_global..].iter().enumerate() {
                        let (nm, h, c) = c_str_hash2(name_hash_keys, symbols.strtab, sym.st_name);
                        m[i] = GsymMeta {
                            len: nm.len() as u32,
                            _pad: 0,
                            h,
                            c,
                        };
                    }
                    m
                }
            },
        }
    } else {
        &[]
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "COMDAT parsing needs eight independent table views and policies"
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
) -> Result<ComdatTables<'link>> {
    if scan.groups.is_empty() {
        return Ok(ComdatTables {
            groups: &[],
            order: &[],
            offsets: &COMDAT_OFFSETS_ZERO,
            signatures: &[],
        });
    }
    let tables = {
        let empty = ComdatGroup {
            confirm: 0,
            members: &[],
            sig_len: 0,
            shard: 0,
        };
        // SAFETY: there can be at most one group per Shdr; both output
        // records are no larger than that validated input record.
        let (out, sig_out) = storage.with_arena(|arena| {
            // SAFETY: there can be at most one group per Shdr; both output
            // records are no larger than that validated input record.
            unsafe {
                (
                    arena.slice_trusted_len(scan.groups.len(), empty),
                    arena.slice_zeroed_trusted_len::<GsymMeta>(scan.groups.len()),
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
            if content.is_empty() || content[0] & GRP_COMDAT == 0 {
                continue;
            }
            let sig_idx = shdr.sh_info as usize;
            if sig_idx >= symbols.symbols.len() {
                bail!("{name}: group signature symbol index out of range");
            }
            let st_name = symbols.symbols[sig_idx].st_name as usize;
            if st_name >= symbols.strtab.len() {
                bail!("{name}: group signature name offset out of range");
            }
            // Row n of the cached table IS the n-th emitted group —
            // the emission order is a pure function of the file
            // bytes the validators pinned down.
            let known = cached_sigs.and_then(|s| s.get(n)).copied().or_else(|| {
                (sig_idx >= symbols.first_global).then(|| globals[sig_idx - symbols.first_global])
            });
            let (sig, hash, confirm) = match known.and_then(|GsymMeta { len, h, c, .. }| {
                symbols
                    .strtab
                    .get(st_name..)
                    .and_then(|rest| rest.get(..len as usize))
                    .map(|sig| (sig, h, c))
            }) {
                Some(x) => x,
                None => {
                    let (nm, h, c) = c_str_hash2(
                        name_hash_keys,
                        symbols.strtab,
                        symbols.symbols[sig_idx].st_name,
                    );
                    (nm, h, c)
                }
            };
            sig_out[n] = GsymMeta {
                len: sig.len() as u32,
                _pad: 0,
                h: hash,
                c: confirm,
            };
            let shard = (hash as usize & (NAME_SHARDS - 1)) as u8;
            out[n] = ComdatGroup {
                confirm,
                members: bytemuck::cast_slice(&content[1..]),
                sig_len: sig.len() as u32,
                shard,
            };
            shard_counts[usize::from(shard)] += 1;
            n += 1;
        }
        let mut offsets = [0u32; NAME_SHARDS + 1];
        for sh in 0..NAME_SHARDS {
            offsets[sh + 1] = offsets[sh] + shard_counts[sh];
        }
        // SAFETY: `n` cannot exceed the already-valid group output above and
        // ComdatGroupId is smaller than one group record.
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
        ComdatTables {
            groups: &out[..n],
            order: &*order,
            offsets: storage.with_arena(|arena| &*arena.boxed(offsets)),
            signatures: &sig_out[..n],
        }
    };
    Ok(tables)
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
            // SAFETY: one four-byte length corresponds to each much larger
            // Shdr in this already-valid section table.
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
                        c_str_link(headers.shstrtab, shdr.sh_name).len(),
                    )
                };
            }
            lengths
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "object parsing keeps independent inputs explicit instead of rebuilding a context bag"
)]
fn object_parse_impl<'link>(
    storage: &'link LinkStorage,
    cache_session: CacheRecorder<'link>,
    name: &'link str,
    data: &'link [u8],
    probe_lto: bool,
    allow_slim_lto: bool,
    cache_key: Option<Key<'link>>,
    prehashed_globals: Option<&'link [GsymMeta]>,
) -> Result<ObjectParse<'link>> {
    let name_hash_keys = storage.name_hash().keys();
    let options = ParseOptions {
        cache: cache_session,
        probe_lto,
        allow_slim_lto,
        cache_key,
        prehashed_globals,
    };
    let headers = parse_headers(storage, name, data)?;
    let Some(scan) = scan_sections(name, headers, options)? else {
        return Ok(ObjectParse::Lto);
    };
    let symbols = parse_symbol_tables(storage, name, headers, &scan)?;
    reject_slim_lto(name, symbols, scan.has_lto, options.allow_slim_lto)?;
    let (relas, alloc_rela_count) =
        parse_relocations(storage, name, headers, symbols, scan.has_relocations)?;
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
    )?;
    let sec_name_lens = section_name_lengths(storage, headers, lookup);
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

    Ok(ObjectParse::Object(storage.with_arena(|arena| {
        arena.boxed(ObjectFile {
            name,
            cache_record,
            data: headers.data,
            e_machine: headers.ehdr.e_machine,
            e_flags: headers.ehdr.e_flags,
            gnu_osabi: headers.ehdr.e_ident[EI_OSABI] == ELFOSABI_GNU,
            has_linkonce: scan.has_linkonce,
            has_cg_profile: scan.has_cg_profile,
            has_deplibs: scan.has_deplibs,
            sections: headers.sections,
            shstrtab: headers.shstrtab,
            symbols: symbols.symbols,
            strtab: symbols.strtab,
            shndx_ext: symbols.shndx_ext,
            first_global: symbols.first_global,
            relas,
            alloc_rela_count,
            comdat_groups: comdats.groups,
            comdat_order: comdats.order,
            comdat_offsets: comdats.offsets,
            gsym_meta,
            sec_name_lens,
            decompressed,
        })
    })))
}

/// Decompress one section's raw file contents. Modern form: an Elf64_Chdr
/// (ch_type/ch_reserved/ch_size/ch_addralign) followed by a zlib or zstd
/// stream. Legacy .zdebug_* form: "ZLIB" + big-endian u64 size + zlib stream.
fn decompress_section<'link>(
    storage: &'link LinkStorage,
    raw: &[u8],
    shdr: &Shdr,
    legacy_zdebug: bool,
) -> Result<(&'link [u8], u64)> {
    let (ch_type, size, align, stream) = if shdr.sh_flags & SHF_COMPRESSED != 0 {
        let header = bald_binary_read::FixedRecord::<24>::at(raw, 0)
            .context("truncated compression header")?;
        (
            header.u32_le::<0>(),
            header.u64_le::<8>(),
            header.u64_le::<16>(),
            &raw[24..],
        )
    } else {
        debug_assert!(legacy_zdebug);
        let Some(header) = bald_binary_read::FixedRecord::<12>::at(raw, 0) else {
            bail!("legacy .zdebug section without ZLIB header");
        };
        if &header.bytes()[..4] != b"ZLIB" {
            bail!("legacy .zdebug section without ZLIB header");
        }
        (
            ELFCOMPRESS_ZLIB,
            header.u64_be::<4>(),
            shdr.sh_addralign,
            &raw[12..],
        )
    };
    if size > 1 << 32 {
        bail!("implausible decompressed size {size}");
    }
    let bytes = match ch_type {
        ELFCOMPRESS_ZLIB => {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(stream, size as usize)
                .map_err(|e| anyhow::anyhow!("zlib: {e}"))?
        }
        ELFCOMPRESS_ZSTD => {
            use std::io::Read;
            let dec = ruzstd::decoding::StreamingDecoder::new(stream)
                .map_err(|e| anyhow::anyhow!("zstd: {e}"))?;
            let mut out = Vec::new();
            // Stop one byte beyond the declared size. `read_to_end` without
            // this bound lets a malformed stream expand without limit before
            // the size-mismatch check below gets a chance to reject it.
            dec.take(size + 1)
                .read_to_end(&mut out)
                .map_err(|e| anyhow::anyhow!("zstd: {e}"))?;
            out
        }
        other => bail!("unknown compression type {other}"),
    };
    if bytes.len() as u64 != size {
        bail!(
            "decompressed size {} does not match header's {size}",
            bytes.len()
        );
    }
    Ok((storage.retain(bytes), align))
}

fn section_data<'link>(
    data: &'link [u8],
    sections: &[Shdr],
    idx: usize,
    name: &str,
) -> Result<&'link [u8]> {
    if idx >= sections.len() {
        bail!("{name}: section index {idx} out of range");
    }
    let shdr = &sections[idx];
    if shdr.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    let section = bald_binary_read::slice_u64(data, shdr.sh_offset, shdr.sh_size)
        .with_context(|| format!("{name}: section {idx} data out of bounds"))?;
    Ok(section)
}

#[inline]
fn c_str_link(strtab: &[u8], offset: u32) -> &[u8] {
    c_str(strtab, offset)
}

/// Fully parse an object, realigning archive-member bytes when the ar
/// format's 2-byte alignment breaks our zero-copy Pod casts.
/// Parse an object during expansion, where a linker plugin may claim LTO
/// input: `None` means the file carries `.gnu.lto_*` sections and stays raw
/// for the claim pass. One walk decides both — the separate `is_lto_bytes`
/// pre-probe re-read every section header and name.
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
    let parsed = object_parse_impl(
        storage,
        cache_session,
        name,
        data,
        true,
        false,
        cache_key,
        None,
    )
    .with_context(|| format!("failed to parse {name}"))?;
    Ok(match parsed {
        ObjectParse::Object(object) => Some(object),
        ObjectParse::Lto => None,
    })
}

pub fn parse_object<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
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
    // No whole-member copy for 2-aligned archive members: parse borrows the
    // bulk section content in place and aligns only the small structural
    // tables (headers/symbols/relocations) via `aligned_slice`.
    require_object(object_parse_impl(
        storage,
        CacheRecorder::disabled(),
        name,
        data,
        false,
        false,
        None,
        None,
    )?)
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
    require_object(object_parse_impl(
        storage,
        CacheRecorder::disabled(),
        name,
        data,
        false,
        true,
        None,
        None,
    )?)
    .with_context(|| format!("failed to parse relocatable LTO output {name}"))
}

pub fn parse_object_prehashed<'link>(
    storage: &'link LinkStorage,
    name: &'link str,
    data: &'link [u8],
    globals: &'link [GsymMeta],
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
    // No whole-member copy for 2-aligned archive members: parse borrows the
    // bulk section content in place and aligns only the small structural
    // tables (headers/symbols/relocations) via `aligned_slice`.
    require_object(object_parse_impl(
        storage,
        CacheRecorder::disabled(),
        name,
        data,
        false,
        false,
        None,
        Some(globals),
    )?)
    .with_context(|| format!("failed to parse {name}"))
}
