use std::mem::size_of;

use anyhow::{Context, Result, bail};

use bald_elf::*;
use bald_input_cache as cache;
use bald_input_elf32 as elf32;
use bald_input_name::{c_str, c_str_hash2};
use bald_input_scan::{is_bitcode, validate_elf64_section_table};
use bald_input_storage::{aligned_static_copy, arena_box, arena_slice, arena_slice_zeroed};
use bald_input_types::*;

fn aligned_slice<T: bytemuck::Pod>(
    data: &'static [u8],
    offset: u64,
    count: usize,
    what: &str,
) -> Result<&'static [T]> {
    let offset = offset as usize;
    let len = count.checked_mul(size_of::<T>()).context("size overflow")?;
    let end = offset.checked_add(len).context("offset overflow")?;
    if end > data.len() {
        bail!(
            "{what} out of bounds (offset {offset}, len {len}, file size {})",
            data.len()
        );
    }
    let bytes = &data[offset..end];
    match bytemuck::try_cast_slice(bytes) {
        Ok(s) => Ok(s),
        // Misaligned: copy this range into an aligned buffer and cast that.
        Err(_) => Ok(bytemuck::cast_slice(aligned_static_copy(bytes))),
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

fn object_parse(name: &'static str, data: &'static [u8]) -> Result<&'static mut ObjectFile> {
    validate_elf64_section_table(name, data)?;
    // The probe is off, so `parse_impl` never returns None.
    Ok(object_parse_impl(name, data, false, false, None, None)?.unwrap())
}

/// Parse, or classify as LTO input. With `probe_lto`, returns `None` as
/// soon as a `.gnu.lto_*` section name is seen — the caller hands the
/// raw bytes to the linker plugin instead of linking them.
/// Returns the object already arena-boxed: constructing in place spares
/// each caller two ~150-byte `ObjectFile` moves through the
/// `Result<Option<Self>>` rewraps (measured per-file on the profile).
fn object_parse_impl(
    name: &'static str,
    data: &'static [u8],
    probe_lto: bool,
    allow_slim_lto: bool,
    cache_key: Option<cache::Key>,
    prehashed_globals: Option<&'static [GsymMeta]>,
) -> Result<Option<&'static mut ObjectFile>> {
    // A 32-bit object becomes the 64-bit object it would have been
    // before anything below looks at it: every path from here on casts
    // the bytes into 64-bit shapes.
    let data = if elf32::is_elf32(data) {
        elf32::widen(name, data)?
    } else {
        data
    };
    if data.len() < size_of::<Ehdr>() {
        bail!("{name}: file too small to be an ELF file");
    }
    let ehdr: &Ehdr = &aligned_slice::<Ehdr>(data, 0, 1, "ELF header")?[0];
    if ehdr.e_ident[..4] != ELF_MAGIC {
        bail!("{name}: not an ELF file");
    }
    if ehdr.e_ident[4] != ELFCLASS64 || ehdr.e_ident[5] != ELFDATA2LSB {
        bail!("{name}: only 64-bit little-endian ELF is supported");
    }
    if ehdr.e_type != ET_REL {
        let e_type = ehdr.e_type;
        bail!("{name}: not a relocatable object file (e_type={e_type})");
    }
    // EM_NONE is the one machine that is not a mismatch: a `-b binary`
    // blob has no architecture, and an object that carries no code can
    // join a link for any of them.
    if ehdr.e_machine != 0 && Arch::from_machine(ehdr.e_machine).is_none() {
        let machine = ehdr.e_machine;
        bail!("{name}: unsupported machine {machine} (only x86-64, aarch64, riscv64)");
    }

    // e_shnum == 0 means the real count is in section 0's sh_size.
    let shnum = if ehdr.e_shnum == 0 && ehdr.e_shoff != 0 {
        let first: &[Shdr] = aligned_slice::<Shdr>(data, ehdr.e_shoff, 1, "section header 0")?;
        first[0].sh_size as usize
    } else {
        ehdr.e_shnum as usize
    };
    let sections: &'static [Shdr] =
        aligned_slice::<Shdr>(data, ehdr.e_shoff, shnum, "section headers")
            .with_context(|| format!("{name}: bad section header table"))?;

    // --- One fused walk over the section headers. This used to be five
    // separate passes (bounds validation, symtab search, slim-LTO name
    // probe, RELA/GROUP mapping, compressed-section scan) plus a
    // pre-parse `.gnu.lto_*` probe by the caller; each pass re-fetched
    // headers and names. The single sweep reads each header once and
    // each section name at most once.
    let shstrndx = if ehdr.e_shstrndx == SHN_XINDEX {
        sections.first().map(|s| s.sh_link as usize).unwrap_or(0)
    } else {
        ehdr.e_shstrndx as usize
    };
    let shstrtab = section_data(data, sections, shstrndx, name)?;

    let mut symtab: Option<&Shdr> = None;
    let mut shndx_ext_hdr: Option<&Shdr> = None;
    let mut group_sections = Vec::new();
    let mut any_rela = false;
    let mut any_compressed = false;
    let mut any_lto_name = false;
    let mut has_linkonce = false;
    let mut has_cg_profile = false;
    let mut has_deplibs = false;
    for (i, shdr) in sections.iter().enumerate() {
        // `.gnu.lto_*` marks LTO intermediate representation. When the
        // caller asked for the probe (the expansion path, where a plugin
        // may claim the file), stop immediately — the bits are the
        // plugin's problem, not ours.
        let nm = name_at(shstrtab, shdr.sh_name);
        // Extracted archive members arrive with parser-native global
        // metadata from `scan_member`. That same header walk already
        // proved the member has no `.gnu.lto_*` section (members that do
        // are routed to the plugin instead), so do not repeat the prefix
        // probe over every section during their full materialization.
        // `.gnu.lto_` and `.gnu.linkonce.` share their first six bytes,
        // so the common case pays one comparison for both.
        if nm.starts_with(b".gnu.l") {
            if prehashed_globals.is_none() && nm.starts_with(b".gnu.lto_") {
                if probe_lto {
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
            SHT_GROUP => group_sections.push(i as u32),
            _ => {}
        }
        // Every section that carries file content must lie within the
        // file. A malformed sh_size/sh_offset — e.g. a section claiming
        // 0xffff_ffff_ffff_ffff bytes in a tiny object — would otherwise
        // flow into layout as a section size and overrun the output
        // image (panicking in the write-phase slice split). NOBITS
        // occupies no file bytes, so its sh_size is a memory size and is
        // left unchecked above.
        let fits = (shdr.sh_offset as usize)
            .checked_add(shdr.sh_size as usize)
            .is_some_and(|end| end <= data.len());
        if !fits {
            let (off, size) = (shdr.sh_offset, shdr.sh_size);
            bail!(
                "{name}: section {i} extends past the file (offset {off}, size {size}, file size {})",
                data.len()
            );
        }
    }

    // The symbol table (at most one SHT_SYMTAB per object).
    let mut symbols: &'static [Sym] = &[];
    let mut strtab: &'static [u8] = &[];
    let mut shndx_ext: &'static [u32] = &[];
    let mut first_global = 0usize;
    if let Some(shdr) = symtab {
        let count = (shdr.sh_size / size_of::<Sym>() as u64) as usize;
        symbols = aligned_slice::<Sym>(data, shdr.sh_offset, count, "symbol table")
            .with_context(|| format!("{name}: bad symbol table"))?;
        // sh_info is the index of the first global symbol; a malformed
        // object can set it past the table, so clamp it. Every consumer
        // slices `symbols[first_global..]`, which must stay in bounds.
        first_global = (shdr.sh_info as usize).min(count);
        // Extended section indices (>64k sections): a u32 per symtab
        // entry; symbols whose st_shndx is SHN_XINDEX take their real
        // index from it. Loaded before validation so XINDEX entries can
        // be bounds-checked here, making sym_shndx() infallible.
        if let Some(xh) = shndx_ext_hdr {
            let count = (xh.sh_size / 4) as usize;
            let tab = aligned_slice::<u32>(data, xh.sh_offset, count, "extended section indices")
                .with_context(|| format!("{name}: bad SHT_SYMTAB_SHNDX"))?;
            if tab.len() < symbols.len() {
                bail!("{name}: SHT_SYMTAB_SHNDX shorter than the symbol table");
            }
            shndx_ext = tab;
        }
        // A defined symbol's section index (st_shndx, or its extended
        // entry for SHN_XINDEX) indexes the section (and hence per-file
        // `placements`) table; an index past the section count is
        // malformed and would panic downstream.
        if let Some((i, bad)) = symbols.iter().enumerate().find(|(i, s)| {
            if s.st_shndx == SHN_XINDEX {
                shndx_ext.get(*i).is_none_or(|&x| x as usize >= shnum)
            } else {
                s.st_shndx != SHN_UNDEF
                    && s.st_shndx < SHN_LORESERVE
                    && (s.st_shndx as usize) >= shnum
            }
        }) {
            bail!(
                "{name}: symbol {i} section index {} exceeds {} sections",
                if bad.st_shndx == SHN_XINDEX {
                    shndx_ext.get(i).copied().unwrap_or(u32::MAX)
                } else {
                    bad.st_shndx as u32
                },
                shnum
            );
        }
        strtab = section_data(data, sections, shdr.sh_link as usize, name)?;
    }

    // GCC slim LTO objects (default -flto) carry only intermediate
    // representation — the __gnu_lto_slim marker means there is no
    // machine code to link. Erroring beats silently linking an object
    // whose every function is missing. (Fat LTO objects lack the marker
    // and link fine via their machine-code sections.)
    if !allow_slim_lto
        && any_lto_name
        && symbols
            .iter()
            .any(|s| c_str(strtab, s.st_name) == b"__gnu_lto_slim")
    {
        bail!(
            "{name}: GCC LTO object with no machine code (slim LTO). \
                 bald does not run LTO; recompile with -ffat-lto-objects, or without -flto"
        );
    }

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
    let relas: &'static mut [&'static [Rela]] = arena_slice(shnum, &[] as &[Rela]);
    let mut alloc_rela_count = 0usize;
    let nsyms = symbols.len() as u32;
    if any_rela {
        for shdr in sections {
            if shdr.sh_type != SHT_RELA {
                continue;
            }
            let count = (shdr.sh_size / size_of::<Rela>() as u64) as usize;
            let secrelas: &'static [Rela] =
                aligned_slice::<Rela>(data, shdr.sh_offset, count, "relocations")
                    .with_context(|| format!("{name}: bad relocation section"))?;
            let target = shdr.sh_info as usize;
            if target < shnum
                && sections[target].sh_flags & SHF_ALLOC != 0
                && let Some(bad) = secrelas.iter().find(|r| r.sym() >= nsyms)
            {
                bail!(
                    "{name}: relocation references symbol {} but the table has {}",
                    bad.sym(),
                    nsyms
                );
            }
            if target < shnum {
                if sections[target].sh_flags & SHF_ALLOC != 0 {
                    alloc_rela_count -= relas[target].len();
                    alloc_rela_count += secrelas.len();
                }
                relas[target] = secrelas;
            }
        }
    }

    // Decompress SHF_COMPRESSED sections (compiled with -gz) up front so
    // every downstream consumer — sizing, copying, relocation offsets —
    // sees the uncompressed content the relocations were computed against.
    let mut decompressed = rustc_hash::FxHashMap::default();
    if any_compressed {
        for (i, shdr) in sections.iter().enumerate() {
            let is_zdebug = name_at(shstrtab, shdr.sh_name).starts_with(b".zdebug_");
            if shdr.sh_flags & SHF_COMPRESSED == 0 && !is_zdebug {
                continue;
            }
            let raw = section_data(data, sections, i, name)?;
            let (bytes, align) = decompress_section(raw, shdr, is_zdebug).with_context(|| {
                format!(
                    "{name}: cannot decompress section {}",
                    String::from_utf8_lossy(c_str(shstrtab, shdr.sh_name))
                )
            })?;
            decompressed.insert(i as u32, (bytes, align));
        }
    }
    let decompressed = (!decompressed.is_empty()).then(|| &*arena_box(decompressed));
    // Warm-relink cache: after the file passes every validator (size,
    // mtime_ns, table shapes, and a content probe over the whole
    // symtab), the previous link's hash tables — per-global name
    // hashes AND COMDAT signature hashes — are served straight from
    // the cache mmap, skipping every c_str_hash2 scan below. Both
    // paths record their tables so the teardown child can refresh the
    // cache off the critical path.
    let mut served: Option<(&'static [GsymMeta], &'static [GsymMeta], &'static [u32])> = None;
    let mut probe = 0u64;
    if let Some(key) = cache_key
        && symbols.len() > first_global
    {
        // The probe pins the symtab (every st_name offset) AND the
        // section-name string table, so the cached name-length tables
        // below are covered by content, not just mtime.
        probe = cache::probe_hash(bytemuck::cast_slice(symbols))
            ^ cache::probe_hash(shstrtab).rotate_left(1);
        served = cache::lookup(
            key,
            data.len() as u64,
            symbols.len() as u32,
            first_global as u32,
            strtab.len() as u64,
            probe,
        );
    }

    // Name-length + deterministic route + keyed identity hash for every
    // global. Build this before COMDAT decoding: most group signatures
    // name a global symbol, so their metadata can be reused instead of
    // scanning and hashing the same long mangled name twice.
    let gsym_meta: &'static [GsymMeta] = if symbols.len() > first_global {
        let nglobals = symbols.len() - first_global;
        match served {
            Some((m, _, _)) => m,
            None if prehashed_globals.is_some_and(|m| m.len() == nglobals) => {
                prehashed_globals.unwrap()
            }
            None => {
                let m = arena_slice_zeroed::<GsymMeta>(nglobals);
                for (i, sym) in symbols[first_global..].iter().enumerate() {
                    let (nm, h, c) = c_str_hash2(strtab, sym.st_name);
                    m[i] = GsymMeta {
                        len: nm.len() as u32,
                        _pad: 0,
                        h,
                        c,
                    };
                }
                m
            }
        }
    } else {
        &[]
    };

    let mut sig_meta: &'static [GsymMeta] = &[];
    let (comdat_groups, comdat_order, comdat_offsets): (
        &'static [ComdatGroup],
        &'static [u32],
        &'static [u32; NAME_SHARDS + 1],
    ) = if group_sections.is_empty() {
        (&[], &[], &COMDAT_OFFSETS_ZERO)
    } else {
        let empty = ComdatGroup {
            confirm: 0,
            content: &[],
            sig_len: 0,
            shard: 0,
        };
        let out = arena_slice(group_sections.len(), empty);
        let sig_out = arena_slice_zeroed::<GsymMeta>(group_sections.len());
        let cached_sigs = served.map(|(_, s, _)| s);
        let mut shard_counts = [0u32; NAME_SHARDS];
        let mut n = 0usize;
        for &gsec in &group_sections {
            let shdr = &sections[gsec as usize];
            let count = (shdr.sh_size / 4) as usize;
            let content = aligned_slice::<u32>(data, shdr.sh_offset, count, "section group")
                .with_context(|| format!("{name}: bad section group"))?;
            if content.is_empty() || content[0] & GRP_COMDAT == 0 {
                continue;
            }
            let sig_idx = shdr.sh_info as usize;
            if sig_idx >= symbols.len() {
                bail!("{name}: group signature symbol index out of range");
            }
            let st_name = symbols[sig_idx].st_name as usize;
            if st_name >= strtab.len() {
                bail!("{name}: group signature name offset out of range");
            }
            // Row n of the cached table IS the n-th emitted group —
            // the emission order is a pure function of the file
            // bytes the validators pinned down.
            let known = cached_sigs
                .and_then(|s| s.get(n))
                .copied()
                .or_else(|| (sig_idx >= first_global).then(|| gsym_meta[sig_idx - first_global]));
            let (sig, hash, confirm) = match known.and_then(|GsymMeta { len, h, c, .. }| {
                strtab
                    .get(st_name..)
                    .and_then(|rest| rest.get(..len as usize))
                    .map(|sig| (sig, h, c))
            }) {
                Some(x) => x,
                None => {
                    let (nm, h, c) = c_str_hash2(strtab, symbols[sig_idx].st_name);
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
                content,
                sig_len: sig.len() as u32,
                shard,
            };
            shard_counts[shard as usize] += 1;
            n += 1;
        }
        sig_meta = &sig_out[..n];
        let mut offsets = [0u32; NAME_SHARDS + 1];
        for sh in 0..NAME_SHARDS {
            offsets[sh + 1] = offsets[sh] + shard_counts[sh];
        }
        let order = arena_slice_zeroed::<u32>(n);
        let mut cursor = offsets;
        for (gi, g) in out[..n].iter().enumerate() {
            let sh = g.shard as usize;
            order[cursor[sh] as usize] = gi as u32;
            cursor[sh] += 1;
        }
        (&out[..n], &*order, &*arena_box(offsets))
    };

    let sec_name_lens: &'static [u32] = match served {
        // The cached lengths derive from shstrtab + sh_name, both
        // pinned by the probe; the count check is defensive.
        Some((_, _, sl)) if sl.len() == sections.len() => sl,
        _ => {
            let m = arena_slice_zeroed::<u32>(sections.len());
            for (i, shdr) in sections.iter().enumerate() {
                m[i] = if section_name_is_lazy(shdr.sh_type) {
                    SEC_NAME_LAZY
                } else {
                    c_str_static(shstrtab, shdr.sh_name).len() as u32
                };
            }
            m
        }
    };

    if let Some(key) = cache_key
        && symbols.len() > first_global
    {
        cache::record(&cache::ParsedFileRecord {
            key,
            data,
            nsyms: symbols.len() as u32,
            first_global: first_global as u32,
            strtab_len: strtab.len() as u64,
            symtab_hash: probe,
            meta: gsym_meta,
            sig: sig_meta,
            seclens: sec_name_lens,
            hit: served.is_some(),
        });
    }

    Ok(Some(arena_box(ObjectFile {
        name,
        data,
        e_machine: ehdr.e_machine,
        e_flags: ehdr.e_flags,
        gnu_osabi: ehdr.e_ident[EI_OSABI] == ELFOSABI_GNU,
        has_linkonce,
        has_cg_profile,
        has_deplibs,
        sections,
        shstrtab,
        symbols,
        strtab,
        shndx_ext,
        first_global,
        relas,
        alloc_rela_count,
        comdat_groups,
        comdat_order,
        comdat_offsets,
        gsym_meta,
        sec_name_lens,
        decompressed,
    })))
}

/// Decompress one section's raw file contents. Modern form: an Elf64_Chdr
/// (ch_type/ch_reserved/ch_size/ch_addralign) followed by a zlib or zstd
/// stream. Legacy .zdebug_* form: "ZLIB" + big-endian u64 size + zlib stream.
fn decompress_section(
    raw: &[u8],
    shdr: &Shdr,
    legacy_zdebug: bool,
) -> Result<(&'static [u8], u64)> {
    let (ch_type, size, align, stream) = if shdr.sh_flags & SHF_COMPRESSED != 0 {
        if raw.len() < 24 {
            bail!("truncated compression header");
        }
        let ch_type = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let ch_size = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let ch_addralign = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        (ch_type, ch_size, ch_addralign, &raw[24..])
    } else {
        debug_assert!(legacy_zdebug);
        if raw.len() < 12 || &raw[0..4] != b"ZLIB" {
            bail!("legacy .zdebug section without ZLIB header");
        }
        let size = u64::from_be_bytes(raw[4..12].try_into().unwrap());
        (ELFCOMPRESS_ZLIB, size, shdr.sh_addralign, &raw[12..])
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
            let mut dec = ruzstd::decoding::StreamingDecoder::new(stream)
                .map_err(|e| anyhow::anyhow!("zstd: {e}"))?;
            let mut out = Vec::with_capacity(size as usize);
            dec.read_to_end(&mut out)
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
    Ok((Vec::leak(bytes), align))
}

fn section_data(
    data: &'static [u8],
    sections: &'static [Shdr],
    idx: usize,
    name: &str,
) -> Result<&'static [u8]> {
    if idx >= sections.len() {
        bail!("{name}: section index {idx} out of range");
    }
    let shdr = &sections[idx];
    if shdr.sh_type == SHT_NOBITS {
        return Ok(&[]);
    }
    let start = shdr.sh_offset as usize;
    let end = start
        .checked_add(shdr.sh_size as usize)
        .filter(|&e| e <= data.len())
        .with_context(|| format!("{name}: section {idx} data out of bounds"))?;
    Ok(&data[start..end])
}

#[inline]
fn c_str_static(strtab: &'static [u8], offset: u32) -> &'static [u8] {
    c_str(strtab, offset)
}

/// Fully parse an object, realigning archive-member bytes when the ar
/// format's 2-byte alignment breaks our zero-copy Pod casts.
/// Parse an object during expansion, where a linker plugin may claim LTO
/// input: `None` means the file carries `.gnu.lto_*` sections and stays raw
/// for the claim pass. One walk decides both — the separate `is_lto_bytes`
/// pre-probe re-read every section header and name.
pub fn parse_object_or_lto(
    name: &'static str,
    data: &'static [u8],
    cache_key: Option<cache::Key>,
) -> Result<Option<&'static mut ObjectFile>> {
    if is_bitcode(data) {
        return Ok(None);
    }
    validate_elf64_section_table(name, data)?;
    object_parse_impl(name, data, true, false, cache_key, None)
        .with_context(|| format!("failed to parse {name}"))
}

pub fn parse_object(name: &'static str, data: &'static [u8]) -> Result<&'static mut ObjectFile> {
    // Bitcode reaching here means LTO didn't consume it: no plugin was found,
    // or the plugin declined it. Report that clearly rather than failing the
    // ELF parse with a cryptic magic-mismatch error.
    if is_bitcode(data) {
        bail!(
            "{name}: LLVM bitcode (LTO) object, but no linker plugin claimed it. \
             Pass -plugin <LLVMgold.so|liblto_plugin.so>, or recompile without \
             -flto / with -ffat-lto-objects"
        );
    }
    // No whole-member copy for 2-aligned archive members: parse borrows the
    // bulk section content in place and aligns only the small structural
    // tables (headers/symbols/relocations) via `aligned_slice`.
    object_parse(name, data).with_context(|| format!("failed to parse {name}"))
}

/// Parse the slim LTO object emitted by GCC's plugin for a relocatable link.
/// It is safe only as input to Bald's `-r` writer, which preserves its IR
/// sections for a later final LTO link instead of treating them as machine
/// code.
pub fn parse_relocatable_lto_object(
    name: &'static str,
    data: &'static [u8],
) -> Result<&'static mut ObjectFile> {
    validate_elf64_section_table(name, data)?;
    object_parse_impl(name, data, false, true, None, None)?
        .with_context(|| format!("failed to parse relocatable LTO output {name}"))
}

pub fn parse_object_prehashed(
    name: &'static str,
    data: &'static [u8],
    globals: &'static [GsymMeta],
) -> Result<&'static mut ObjectFile> {
    // Bitcode reaching here means LTO didn't consume it: no plugin was found,
    // or the plugin declined it. Report that clearly rather than failing the
    // ELF parse with a cryptic magic-mismatch error.
    if is_bitcode(data) {
        bail!(
            "{name}: LLVM bitcode (LTO) object, but no linker plugin claimed it. \
             Pass -plugin <LLVMgold.so|liblto_plugin.so>, or recompile without \
             -flto / with -ffat-lto-objects"
        );
    }
    validate_elf64_section_table(name, data)?;
    // No whole-member copy for 2-aligned archive members: parse borrows the
    // bulk section content in place and aligns only the small structural
    // tables (headers/symbols/relocations) via `aligned_slice`.
    object_parse_impl(name, data, false, false, None, Some(globals))?
        .with_context(|| format!("failed to parse {name}"))
}
