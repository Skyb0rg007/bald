mod symbols64;
use anyhow::{Context, Result};
use bald_error::implementation::{integer_context as int_context, literal, message, missing};
use rayon::prelude::*;

use bald_elf_abi::{Elf32RangeError, Shdr, Shdr32, Sym, Sym32};
use bald_elf_types::{
    Arch, SHF_INFO_LINK, SHF_LINK_ORDER, SHN_LORESERVE, SHN_XINDEX, SHT_ANDROID_RELR, SHT_DYNAMIC, SHT_DYNSYM,
    SHT_FINI_ARRAY, SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_HASH, SHT_INIT_ARRAY,
    SHT_PREINIT_ARRAY, SHT_REL, SHT_RELA, SHT_RELR, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_layout_merge_types::{LinkOrderTarget, OutputSection, OutputSectionId};
use bald_layout_placement::sym_size;
use bald_layout_types::OutputRelocationSection;
use bald_layout_types::SymChunk;
use bald_output_digest::{DIGEST_CHUNK, DigestPartial, digest_chunk_partial};

#[derive(Clone, Copy)]
pub struct TailLayout<'a> {
    pub arch: Arch,
    pub lld: bool,
    pub dynamic_tables: Option<(OutputSectionId, OutputSectionId)>,
    pub plt_relocations: Option<(OutputSectionId, OutputSectionId)>,
    pub outsecs: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
    pub emit_relocs: &'a [OutputRelocationSection],
    pub link_order_targets: &'a [LinkOrderTarget],
    pub verneed_count: usize,
    pub verdef_count: usize,
}

pub struct SymbolTablePlan<'a, 'link> {
    pub local_chunks: &'a [SymChunk<'link>],
    pub global_syms: &'a [(Sym, &'link [u8])],
    pub local_meta: &'a [usize],
    pub global_meta: &'a [usize],
    pub gchunk: usize,
    pub strip: bool,
    pub symtab_off: u64,
    pub symtab_size: u64,
    pub strtab_off: u64,
    pub strtab_size: u64,
    pub first_global: u32,
}

/// `.symtab_shndx`: the true section index of each symbol whose `st_shndx`
/// says `SHN_XINDEX`, which a symbol table needs once the section count
/// reaches `SHN_LORESERVE`. It sits between `.strtab` and `.shstrtab`.
#[derive(Clone, Copy)]
pub struct ShndxTable {
    pub name: u32,
    pub offset: u64,
    pub size: u64,
}

impl ShndxTable {
    /// The table for `symbols` entries after a `.strtab` ending at
    /// `strtab_end`, when `section_names` gave it a name.
    pub fn after(name: Option<u32>, strtab_end: u64, symbols: u64) -> Option<Self> {
        name.map(|name| Self { name, offset: strtab_end.next_multiple_of(4), size: symbols * 4 })
    }

    pub fn end(self) -> u64 {
        self.offset + self.size
    }
}

pub struct SectionHeaderPlan<'a> {
    pub shstrtab_off: u64,
    pub shoff: u64,
    pub no_shdrs: bool,
    pub shstrtab: &'a [u8],
    pub name_offsets: &'a [u32],
    /// `.symtab`'s and `.strtab`'s names, or `None` under `-s`, which
    /// leaves both headers out as GNU ld and lld do.
    pub symtab_name: Option<u32>,
    pub strtab_name: Option<u32>,
    pub symtab_shndx: Option<ShndxTable>,
    pub shstrtab_name: u32,
}

#[derive(Clone, Copy)]
pub struct TailMode {
    pub compare_reused: bool,
    pub hash_id: bool,
    pub tail_chunk: usize,
    pub streaming_write: bool,
    pub giant_write: bool,
    pub prepared_covers_output: bool,
}

pub struct TailRequest<'a, 'link> {
    pub layout: TailLayout<'a>,
    pub symbols: SymbolTablePlan<'a, 'link>,
    pub sections: SectionHeaderPlan<'a>,
    pub mode: TailMode,
}

#[derive(Clone, Copy)]
struct SectionNumbering {
    output_count: usize,
    symtab: u32,
    strtab: u32,
}

#[derive(Clone, Copy, Default)]
struct SectionLinks {
    relocation_target: Option<u32>,
    order_target: Option<u32>,
}

/// Resolve section relationships once instead of searching the output order
/// and link-order list for every header. Ordinary links allocate nothing.
/// The caller has already validated every section in `order`.
// Keep this optional indexing pass out of write_tail: inlining it slowed
// ordinary small links even when neither kind of relationship was present.
#[cold]
#[inline(never)]
fn index_section_links(
    output_count: usize,
    order: &[OutputSectionId],
    numbering: SectionNumbering,
    relocations: &[OutputRelocationSection],
    ordered: &[LinkOrderTarget],
) -> Vec<SectionLinks> {
    if relocations.is_empty() && ordered.is_empty() {
        return Vec::new();
    }
    let mut indices = vec![0u32; output_count];
    for (position, section) in order.iter().enumerate() {
        // The first header wins if an ID occurs more than once.
        if indices[section.index()] == 0 {
            indices[section.index()] = numbering.output(position);
        }
    }
    let index_of = |section: OutputSectionId| indices.get(section.index()).copied().unwrap_or(0);
    let mut links = vec![SectionLinks::default(); output_count];
    for relocation in relocations {
        if let Some(link) = links.get_mut(relocation.section.index()) {
            // The last relocation record for a section wins.
            link.relocation_target = Some(index_of(relocation.target));
        }
    }
    for target in ordered {
        if let Some(link) = links.get_mut(target.section.index()) {
            // The first link-order record wins.
            link.order_target.get_or_insert_with(|| index_of(target.target));
        }
    }
    links
}

impl SectionNumbering {
    fn new(output_count: usize) -> Result<Self> {
        // The four mandatory headers, and room for `.symtab_shndx`.
        let section_count = output_count.checked_add(5).context("ELF section count overflows usize")?;
        let section_count =
            u32::try_from(section_count).map_err(|e| int_context(e, "ELF section count exceeds u32"))?;
        Ok(Self { output_count, symtab: section_count - 4, strtab: section_count - 3 })
    }

    #[inline]
    fn output(self, index: usize) -> u32 {
        debug_assert!(index < self.output_count);
        // `new` proved that output_count + the four mandatory section
        // headers fits u32, so every preceding output index does too.
        index as u32 + 1
    }
}

/// `.shstrtab`'s bytes and the offsets of the names the headers use.
pub struct SectionNames {
    pub bytes: Vec<u8>,
    pub offsets: Vec<u32>,
    pub symtab: Option<u32>,
    pub strtab: Option<u32>,
    pub symtab_shndx: Option<u32>,
    pub shstrtab: u32,
}

/// Build `.shstrtab`: each output section's name in header order, then
/// `.symtab` and `.strtab` when `symbol_tables` (and `.symtab_shndx` when
/// a section index reaches `SHN_LORESERVE`), then `.shstrtab`.
pub fn section_names(outsecs: &[OutputSection], order: &[OutputSectionId], symbol_tables: bool) -> SectionNames {
    let mut bytes = vec![0];
    let mut offsets = Vec::with_capacity(outsecs.len());
    for &i in order {
        let section = &outsecs[i];
        offsets.push(bytes.len() as u32);
        bytes.extend_from_slice(&section.name);
        bytes.push(0);
    }
    let (symtab, strtab) = if symbol_tables {
        let symtab = bytes.len() as u32;
        bytes.extend_from_slice(b".symtab\0");
        let strtab = bytes.len() as u32;
        bytes.extend_from_slice(b".strtab\0");
        (Some(symtab), Some(strtab))
    } else {
        (None, None)
    };
    let symtab_shndx = (symbol_tables && order.len() >= usize::from(SHN_LORESERVE)).then(|| {
        let name = bytes.len() as u32;
        bytes.extend_from_slice(b".symtab_shndx\0");
        name
    });
    let shstrtab = bytes.len() as u32;
    bytes.extend_from_slice(b".shstrtab\0");
    SectionNames { bytes, offsets, symtab, strtab, symtab_shndx, shstrtab }
}

pub fn write_tail(request: TailRequest<'_, '_>, tail: &mut [u8]) -> Result<Option<Vec<DigestPartial>>> {
    let TailRequest {
        layout,
        symbols:
            SymbolTablePlan {
                local_chunks,
                global_syms,
                local_meta,
                global_meta,
                gchunk,
                strip,
                symtab_off,
                symtab_size,
                strtab_off,
                strtab_size,
                first_global,
            },
        sections:
            SectionHeaderPlan {
                shstrtab_off,
                shoff,
                no_shdrs,
                shstrtab,
                name_offsets,
                symtab_name,
                strtab_name,
                symtab_shndx: shndx_table,
                shstrtab_name,
            },
        mode: TailMode { compare_reused, hash_id, tail_chunk, streaming_write, giant_write, prepared_covers_output },
    } = request;
    #[cfg(not(target_os = "linux"))]
    let _ = (streaming_write, giant_write);
    let mut background = None;
    let tail_off = usize::try_from(symtab_off).map_err(|e| int_context(e, "symbol-table offset exceeds usize"))?;
    if !strip {
        // Assemble .symtab/.strtab in place. Fresh mmap pages are zero, so
        // the null symbol and every NUL terminator come for free. The
        // per-chunk (count, name-bytes) totals give every chunk its exact
        // (symbol index, string offset) base, so the scatter runs in parallel.
        let symtab_end =
            symtab_off.checked_add(symtab_size).ok_or_else(|| missing("symbol-table range overflows u64"))?;
        if symtab_end != strtab_off {
            return Err(literal("symbol table does not end at the string-table offset"));
        }
        let strtab_end =
            strtab_off.checked_add(strtab_size).ok_or_else(|| missing("string-table range overflows u64"))?;
        let tables_end = shndx_table.map_or(strtab_end, |table| {
            if table.offset < strtab_end {
                return u64::MAX;
            }
            table.end()
        });
        if tables_end != shstrtab_off {
            return Err(literal("symbol tables do not end at the section-name table offset"));
        }
        let tables_size = usize::try_from(
            shstrtab_off
                .checked_sub(symtab_off)
                .ok_or_else(|| missing("section-name table precedes the symbol table"))?,
        )
        .map_err(|e| int_context(e, "symbol and string tables exceed usize"))?;
        let symtab_size =
            usize::try_from(symtab_size).map_err(|e| int_context(e, "symbol-table size exceeds usize"))?;
        let table_region =
            tail.get_mut(..tables_size).ok_or_else(|| missing("symbol and string tables exceed the tail buffer"))?;
        let (sym_region, str_region) = table_region.split_at_mut(symtab_size);
        let strtab_len = usize::try_from(strtab_size).map_err(|e| int_context(e, "string-table size exceeds usize"))?;
        let (str_region, shndx_region) = str_region.split_at_mut(strtab_len.min(str_region.len()));
        // The padding up to `.symtab_shndx` and its entries, zero but for
        // the `SHN_XINDEX` ones: none at all in an ordinary link.
        shndx_region.fill(0);
        let rest = shndx_region.len();
        let shndx_region = shndx_table.map(|table| {
            let pad = (table.offset - strtab_end) as usize;
            &mut shndx_region[pad.min(rest)..]
        });
        // One entry's width in the FILE, which is the only place the two
        // ELF classes differ here: the table is built out of 64-bit
        // symbols either way and narrowed as each is stored.
        let stride = usize::try_from(sym_size(layout.arch))
            .map_err(|e| int_context(e, "ELF symbol-table stride exceeds usize"))?;
        if local_meta.len() != local_chunks.len() {
            return Err(literal("local symbol metadata count does not match the local chunks"));
        }
        if gchunk == 0 && !global_syms.is_empty() {
            return Err(literal("global symbol chunk size is zero"));
        }
        let global_chunk_count = if global_syms.is_empty() { 0 } else { global_syms.len().div_ceil(gchunk) };
        if global_meta.len() != global_chunk_count {
            return Err(literal("global symbol metadata count does not match the global chunks"));
        }
        let symbol_count = local_chunks
            .iter()
            .try_fold(1usize, |total, chunk| total.checked_add(chunk.len()))
            .ok_or_else(|| missing("symbol count overflows usize"))?
            .checked_add(global_syms.len())
            .ok_or_else(|| missing("symbol count overflows usize"))?;
        let expected_symtab =
            symbol_count.checked_mul(stride).ok_or_else(|| missing("symbol-table size overflows usize"))?;
        if shndx_region.as_ref().is_some_and(|region| region.len() != symbol_count * 4) {
            return Err(literal("extended section-index table does not hold one entry per symbol"));
        }
        if expected_symtab != sym_region.len() {
            return Err(message(format!(
                "symbol table has {} bytes, but {} symbols require {expected_symtab}",
                sym_region.len(),
                symbol_count
            )));
        }
        let expected_strtab = local_meta
            .iter()
            .chain(global_meta)
            .try_fold(1usize, |total, &size| total.checked_add(size))
            .ok_or_else(|| missing("string-table size overflows usize"))?;
        if expected_strtab != str_region.len() {
            return Err(message(format!(
                "string table has {} bytes, but symbol names require {expected_strtab}",
                str_region.len()
            )));
        }
        let class32 = layout.arch.is_32bit();
        // A large table is assembled by digest chunk after the entries.
        let staged = !class32
            && shndx_region.is_none()
            && !compare_reused
            && strtab_size >= bald_output_strtab::MIN
            && cfg!(target_os = "linux")
            && !bald_execution::embedded();
        // On a reused mapping nothing is pre-zeroed: the null symbol,
        // the strtab's leading NUL, and every terminator are written
        // explicitly (free on a fresh mapping, required on reuse).
        sym_region[..stride].fill(0);
        str_region[0] = 0;
        // `st_name` is u32 in both ELF classes. Validate the largest
        // possible offset once so the parallel per-symbol loop stays
        // branch-free on the normal ELF64 path.
        u32::try_from(str_region.len().saturating_sub(1)).map_err(|_| Elf32RangeError::new("symbol-name offset"))?;
        struct SymtabUnit<'a, 'link> {
            entries: &'a [(Sym, &'link [u8])],
            symbol_index: usize,
            string_offset: usize,
            name_bytes: usize,
        }
        // Many small local chunks can cause Rayon to group the following
        // large global chunks into one leaf. Keep large string-table batches
        // independently stealable so their copying can use idle workers.
        // On unprepared mappings content copying is still the bottleneck;
        // finer symbol scheduling can compete with it without saving time.
        let max_units = if prepared_covers_output && str_region.len() >= 1 << 20 { 1 } else { usize::MAX };
        let view = (
            bald_parallel_write::SharedMut::new(sym_region),
            bald_parallel_write::SharedMut::new(str_region),
            shndx_region.map(bald_parallel_write::SharedMut::new),
        );
        let big_endian = layout.arch.big_endian();
        let mut units = Vec::with_capacity(local_chunks.len() + global_meta.len());
        let (mut si, mut so) = (1usize, 1usize);
        let chunks = local_chunks.iter().copied().zip(local_meta).chain(global_syms.chunks(gchunk).zip(global_meta));
        for (entries, &name_bytes) in chunks {
            units.push(SymtabUnit { entries, symbol_index: si, string_offset: so, name_bytes });
            si = si.checked_add(entries.len()).ok_or_else(|| missing("symbol index overflows usize"))?;
            so = so.checked_add(name_bytes).ok_or_else(|| missing("string offset overflows usize"))?;
        }
        // The global chunks always stay separately stealable: grouped into
        // one leaf behind Chrome's 40k file units, they ran alone for 18 ms.
        let (local_units, global_units) = units.split_at(local_chunks.len());
        let write_unit = |unit: &SymtabUnit| -> Result<(), Elf32RangeError> {
            // Only generated section-symbol units use the leading NUL.
            // Empty FILE scope markers retain their allocated string offset.
            let unnamed = unit.name_bytes == unit.entries.len()
                && unit.entries.iter().all(|(symbol, _)| symbol.sym_type() == bald_elf_types::STT_SECTION);
            if compare_reused && !big_endian {
                let first = unit.symbol_index;
                let end = first + unit.entries.len();
                let start = unit.string_offset;
                // SAFETY: checked table lengths and prefix sums above prove
                // every unit owns disjoint in-bounds ranges in all tables.
                let compare =
                    if unnamed { bald_output_tail_compare::unnamed } else { bald_output_tail_compare::unchanged };
                let matches = unsafe {
                    compare(
                        unit.entries,
                        view.0.range(first * stride..end * stride),
                        view.1.range(start..start + unit.name_bytes),
                        view.2.map(|indices| &*indices.range(first * 4..end * 4)),
                        start,
                        class32,
                    )?
                };
                if matches {
                    return Ok(());
                }
            }
            if !class32 && view.2.is_none() {
                let first = unit.symbol_index;
                let end = first + unit.entries.len();
                let start = unit.string_offset;
                // SAFETY: the checked prefix sums give this unit disjoint,
                // in-bounds symbol and string ranges, as in the reuse check.
                let (symbols, strings) = unsafe {
                    (view.0.range(first * stride..end * stride), view.1.range(start..start + unit.name_bytes))
                };
                if staged {
                    if unnamed {
                        symbols64::write_entries::<true>(unit.entries, symbols, start);
                    } else {
                        symbols64::write_entries::<false>(unit.entries, symbols, start);
                    }
                } else if unnamed {
                    symbols64::write::<true>(unit.entries, symbols, strings, start);
                } else {
                    symbols64::write::<false>(unit.entries, symbols, strings, start);
                }
                return Ok(());
            }
            let symp = view.0.as_mut_ptr();
            let strp = view.1.as_mut_ptr();
            let (mut si, mut so) = (unit.symbol_index, unit.string_offset);
            for &(mut sym, name) in unit.entries {
                // Until now `st_name` carried the section's header index.
                if let Some(shndx) = view.2
                    && sym.st_shndx == SHN_XINDEX
                {
                    let index = sym.st_name;
                    let bytes = if big_endian { index.to_be_bytes() } else { index.to_le_bytes() };
                    // SAFETY: one entry per symbol, checked above; each
                    // unit's symbol range is disjoint from the others'.
                    unsafe {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), shndx.as_mut_ptr().add(si * 4), 4);
                    }
                }
                sym.st_name = if unnamed {
                    0
                } else {
                    u32::try_from(so).map_err(|_| Elf32RangeError::new("symbol-name offset"))?
                };
                let narrow = class32.then(|| Sym32::try_from(&sym)).transpose()?;
                // SAFETY: unit ranges are disjoint by the prefix sums;
                // each stays within the regions sized from the same
                // sums. Names are copied with inline blocks —
                // the average symbol name is a few dozen bytes, and a
                // memcpy call's fixed dispatch dominated at that size
                // (~100k calls per large link).
                unsafe {
                    let n = name.len();
                    let (s, d) = (name.as_ptr(), strp.add(so));
                    let mut i = 0;
                    if n >= 16 {
                        while i + 16 < n {
                            d.add(i).cast::<u128>().write_unaligned(s.add(i).cast::<u128>().read_unaligned());
                            i += 16;
                        }
                        d.add(n - 16).cast::<u128>().write_unaligned(s.add(n - 16).cast::<u128>().read_unaligned());
                    } else if n >= 8 {
                        while i + 8 < n {
                            d.add(i).cast::<u64>().write_unaligned(s.add(i).cast::<u64>().read_unaligned());
                            i += 8;
                        }
                        // Overlapping tail word covers the remainder.
                        d.add(n - 8).cast::<u64>().write_unaligned(s.add(n - 8).cast::<u64>().read_unaligned());
                    } else {
                        while i < n {
                            *d.add(i) = *s.add(i);
                            i += 1;
                        }
                    }
                    strp.add(so + n).write(0);
                    let slot = symp.add(si * stride);
                    if let Some(narrow) = narrow {
                        slot.cast::<Sym32>().write_unaligned(narrow);
                    } else {
                        slot.cast::<Sym>().write_unaligned(sym);
                    }
                }
                so += name.len() + 1;
                si += 1;
            }
            Ok(())
        };
        let (locals, globals) = rayon::join(
            || local_units.par_iter().with_max_len(max_units).try_for_each(write_unit),
            || global_units.par_iter().with_max_len(1).try_for_each(write_unit),
        );
        locals?;
        globals?;
        if staged {
            let names: Vec<bald_output_strtab::NameUnit> =
                units.iter().map(|unit| (unit.string_offset, unit.entries)).collect();
            // SAFETY: every symbol unit has joined; the table is this pass's.
            let strings = unsafe { view.1.range(0..strtab_len) };
            let (chunks, hashed) = bald_output_strtab::write(&names, strings, strtab_off as usize, hash_id);
            background = bald_output_strtab::in_background(tail, tail_off, (strtab_off, strtab_size), false)
                .map(|(range, handle)| (range, Some((chunks, hashed)), handle));
        } else if !compare_reused {
            background = bald_output_strtab::in_background(tail, tail_off, (strtab_off, strtab_size), hash_id)
                .map(|(range, handle)| (range, None, handle));
        }
    }
    // -z nosectionheader: the file ends with the last section. No
    // header table, and none of the name and symbol tables that only
    // a header table could have pointed at.
    if !no_shdrs {
        if name_offsets.len() != layout.order.len() {
            return Err(literal("section-name offset count does not match output-section order"));
        }
        for &section in layout.order {
            if layout.outsecs.get(section.index()).is_none() {
                return Err(literal("output-section order contains an out-of-range index"));
            }
        }
        let numbering = SectionNumbering::new(layout.order.len())?;
        let verneed_count =
            u32::try_from(layout.verneed_count).map_err(|e| int_context(e, "ELF version-need count exceeds u32"))?;
        let verdef_count = u32::try_from(layout.verdef_count)
            .map_err(|e| int_context(e, "ELF version-definition count exceeds u32"))?;
        let shstr_start = usize::try_from(
            shstrtab_off.checked_sub(symtab_off).ok_or_else(|| missing("section-name table precedes the tail"))?,
        )
        .map_err(|e| int_context(e, "section-name table offset exceeds usize"))?;
        let shstr_end = shstr_start
            .checked_add(shstrtab.len())
            .ok_or_else(|| missing("section-name table range overflows usize"))?;
        let shoff_relative = usize::try_from(
            shoff.checked_sub(symtab_off).ok_or_else(|| missing("section-header table precedes the tail"))?,
        )
        .map_err(|e| int_context(e, "section-header table offset exceeds usize"))?;
        if shstr_end > shoff_relative {
            return Err(literal("section-name table overlaps the section-header table"));
        }
        tail.get_mut(shstr_start..shstr_end)
            .ok_or_else(|| missing("section-name table exceeds the tail buffer"))?
            .copy_from_slice(shstrtab);
        // Alignment pad up to the section header table (<= 7 bytes).
        tail.get_mut(shstr_end..shoff_relative)
            .ok_or_else(|| missing("section-header padding exceeds the tail buffer"))?
            .fill(0);

        // Section metadata readers (readelf, gdb) expect: dynsym/rela link
        // to their string/symbol tables with the right entry sizes.
        let shdr_index = |name: &[u8]| -> u32 {
            layout
                .order
                .iter()
                .position(|section| layout.outsecs[*section].name.as_ref() == name)
                .map(|p| numbering.output(p))
                .unwrap_or(0)
        };
        // Backend IDs can remain private after a script absorbs their bytes.
        // Prefer identity; otherwise require containment in both file and virtual
        // address space so an overlapping VMA alone cannot select the host.
        let table_index = |id: OutputSectionId| {
            let host = layout.outsecs[id].combined_host().unwrap_or(id);
            layout
                .order
                .iter()
                .position(|&section| section == host)
                .or_else(|| {
                    let target = &layout.outsecs[host];
                    layout.order.iter().position(|&section| {
                        let output = &layout.outsecs[section];
                        target.size != 0
                            && (output.flags & bald_elf_types::SHF_ALLOC) == (target.flags & bald_elf_types::SHF_ALLOC)
                            && target.addr >= output.addr
                            && target.offset >= output.offset
                            && target.addr - output.addr == (target.offset - output.offset)
                            && (target.offset - output.offset) <= output.size.saturating_sub(target.size)
                            && target.size <= output.size
                    })
                })
                .map_or(0, |position| numbering.output(position))
        };
        let (dynsym_shndx, dynstr_shndx) = layout
            .dynamic_tables
            .map(|(symbols, strings)| (table_index(symbols), table_index(strings)))
            .unwrap_or_else(|| (shdr_index(b".dynsym"), shdr_index(b".dynstr")));

        let plt_links =
            layout.plt_relocations.map(|(relocations, target)| (table_index(relocations), table_index(target)));

        // --emit-relocs sections point at the static symbol table and at the
        // section they describe, not at .dynsym like the loader's own.
        let symtab_shndx = numbering.symtab;
        let links = index_section_links(
            layout.outsecs.len(),
            layout.order,
            numbering,
            layout.emit_relocs,
            layout.link_order_targets,
        );

        let mut shdrs: Vec<Shdr> = vec![bytemuck::Zeroable::zeroed()];
        for (k, &i) in layout.order.iter().enumerate() {
            let osec = &layout.outsecs[i];
            let links = links.get(i.index()).copied().unwrap_or_default();
            if let Some(target) = links.relocation_target {
                shdrs.push(Shdr {
                    sh_name: name_offsets[k],
                    sh_type: if layout.arch.uses_rela() { SHT_RELA } else { SHT_REL },
                    sh_flags: osec.flags,
                    sh_addr: 0,
                    sh_offset: osec.offset.get(),
                    sh_size: osec.size,
                    sh_link: symtab_shndx,
                    sh_info: target,
                    sh_addralign: osec.align,
                    // i386 emits REL here, eight bytes an entry; RV32
                    // Elf32_Rela, twelve.
                    sh_entsize: layout.arch.reloc_entry_size(),
                });
                continue;
            }
            let word = layout.arch.word_size();
            let (sh_link, sh_info, sh_entsize) = match osec.sh_type {
                bald_elf_types::SHT_PROGBITS if osec.name.as_ref() == b".stab" => {
                    let strings = layout.order.iter().position(|section| {
                        let section = &layout.outsecs[*section];
                        section.sh_type == SHT_STRTAB && section.name.as_ref() == b".stabstr"
                    });
                    strings.map_or((0, 0, osec.entsize), |index| (numbering.output(index), 0, 12))
                }
                SHT_DYNSYM => (dynstr_shndx, 1, sym_size(layout.arch)),
                // A 32-bit image's dynamic relocations are REL: eight
                // bytes, addend in the content.
                // The PLT's relocations name the GOT they patch, as ld's
                // and lld's do (`.plt` is that GOT on PPC).
                SHT_RELA | SHT_REL => (
                    dynsym_shndx,
                    match plt_links {
                        Some((relocations, target)) if relocations == numbering.output(k) => target,
                        _ => match osec.name.as_ref() {
                            b".rela.plt" | b".rel.plt" => match shdr_index(b".got.plt") {
                                0 => shdr_index(b".plt"),
                                got => got,
                            },
                            _ => 0,
                        },
                    },
                    if osec.sh_type == SHT_RELA { layout.arch.reloc_entry_size() } else { 8 },
                ),
                // .relr.dyn: word-sized entries, no symbol table (relative
                // only). sh_entsize MUST be set — bfd (gdb/objdump/strip)
                // rejects the whole file as "not recognized" if a SHT_RELR
                // section has entsize 0, even though the kernel loads it fine.
                SHT_RELR | SHT_ANDROID_RELR | bald_aarch64_pauth::SHT_AARCH64_AUTH_RELR => (0, 0, word),
                bald_android_relocs::SHT_REL | bald_android_relocs::SHT_RELA if osec.backend_metadata.produced() => {
                    (dynsym_shndx, 0, 1)
                }
                SHT_HASH => (dynsym_shndx, 0, layout.arch.sysv_hash_word()),
                // bfd: `arch_size == 64 ? 0 : 4`; lld writes 0.
                SHT_GNU_HASH => (dynsym_shndx, 0, if layout.lld || word == 8 { 0 } else { 4 }),
                SHT_DYNAMIC => (dynstr_shndx, 0, word * 2),
                SHT_GNU_VERSYM => (dynsym_shndx, 0, 2),
                // sh_info = number of Verneed entries.
                SHT_GNU_VERNEED => (dynstr_shndx, verneed_count, 0),
                // sh_info = number of Verdef entries.
                SHT_GNU_VERDEF => (dynstr_shndx, verdef_count, 0),
                // The arrays are tables of pointers, and ld says so:
                // an entry size of one word is what a reader uses to walk one.
                SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY => (0, 0, word),
                _ if osec.name.as_ref() == b".stab" && shdr_index(b".stabstr") != 0 => (shdr_index(b".stabstr"), 0, 12),
                _ => (0, u32::from(osec.mbind_node), osec.entsize),
            };
            // SHF_LINK_ORDER survives into the output, pointing at the
            // output section this one describes — the header a reader
            // needs to know the two run in parallel.
            let (sh_flags, sh_link) = match links.order_target {
                Some(target) => (osec.flags | SHF_LINK_ORDER, target),
                None => (osec.flags, sh_link),
            };
            let sh_info = if osec.flags & 0x0100_0000 != 0 { u32::from(osec.mbind_node) } else { sh_info };
            let sh_flags = match osec.sh_type {
                SHT_RELA | SHT_REL if sh_info != 0 => sh_flags | SHF_INFO_LINK,
                _ => sh_flags,
            };
            shdrs.push(Shdr {
                sh_name: name_offsets[k],
                sh_type: osec.sh_type,
                sh_flags,
                sh_addr: osec.addr,
                sh_offset: osec.offset.get(),
                sh_size: osec.size,
                sh_link,
                sh_info,
                // LLD keeps the requested alignment after warning about an
                // unaligned script address; BFD reduces it to divide the VMA.
                sh_addralign: if layout.lld {
                    osec.align.max(1)
                } else {
                    (osec.align.max(1) | osec.addr).isolate_lowest_one()
                },
                sh_entsize,
            });
        }
        let strtab_shndx = numbering.strtab;
        if let (Some(symtab_name), Some(strtab_name)) = (symtab_name, strtab_name) {
            shdrs.push(Shdr {
                sh_name: symtab_name,
                sh_type: SHT_SYMTAB,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: symtab_off,
                sh_size: symtab_size,
                sh_link: strtab_shndx,
                sh_info: first_global,
                sh_addralign: layout.arch.word_size(),
                sh_entsize: sym_size(layout.arch),
            });
            shdrs.push(Shdr {
                sh_name: strtab_name,
                sh_type: SHT_STRTAB,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: strtab_off,
                sh_size: strtab_size,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            });
            if let Some(table) = shndx_table {
                shdrs.push(Shdr {
                    sh_name: table.name,
                    sh_type: SHT_SYMTAB_SHNDX,
                    sh_flags: 0,
                    sh_addr: 0,
                    sh_offset: table.offset,
                    sh_size: table.size,
                    sh_link: symtab_shndx,
                    sh_info: 0,
                    sh_addralign: 4,
                    sh_entsize: 4,
                });
            }
        }
        shdrs.push(Shdr {
            sh_name: shstrtab_name,
            sh_type: SHT_STRTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: shstrtab_off,
            sh_size: u64::try_from(shstrtab.len()).map_err(|e| int_context(e, "section-name table exceeds u64"))?,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        });
        let section_count = shdrs.len();
        let section_name_index = section_count - 1;
        if section_count >= usize::from(SHN_LORESERVE) {
            shdrs[0].sh_size =
                u64::try_from(section_count).map_err(|e| int_context(e, "ELF section-header count exceeds u64"))?;
        }
        if section_name_index >= usize::from(SHN_LORESERVE) {
            shdrs[0].sh_link = u32::try_from(section_name_index)
                .map_err(|e| int_context(e, "section-name table index exceeds u32"))?;
        }
        let narrowed: Vec<Shdr32>;
        let shdr_bytes: &[u8] = if layout.arch.is_32bit() {
            narrowed = shdrs.iter().map(Shdr32::try_from).collect::<Result<_, _>>()?;
            bytemuck::cast_slice(&narrowed)
        } else {
            bytemuck::cast_slice(&shdrs)
        };
        let shdr_end = shoff_relative
            .checked_add(shdr_bytes.len())
            .ok_or_else(|| missing("section-header table range overflows usize"))?;
        tail.get_mut(shoff_relative..shdr_end)
            .ok_or_else(|| missing("section-header table exceeds the tail buffer"))?
            .copy_from_slice(shdr_bytes);
    }
    // A big-endian target's tables, turned around now that they are whole.
    if layout.arch.big_endian() {
        let class = bald_elf_byteorder::Class::of(layout.arch.is_32bit());
        if !strip {
            let symtab = usize::try_from(symtab_size).map_err(|e| int_context(e, "symbol-table size exceeds usize"))?;
            bald_elf_byteorder::swap_records(&mut tail[..symtab], class.sym);
        }
        if !no_shdrs {
            let at = usize::try_from(shoff - symtab_off).map_err(|e| int_context(e, "section headers exceed usize"))?;
            bald_elf_byteorder::swap_records(&mut tail[at..], class.shdr);
        }
    }
    if !hash_id {
        drop(background.map(|(_, _, handle)| handle.join()));
        return Ok(None);
    }
    let inside = |chunk: usize| background.as_ref().is_some_and(|(range, _, _)| range.contains(&chunk));
    let tail_start = tail_chunk
        .checked_mul(DIGEST_CHUNK)
        .ok_or_else(|| missing("tail digest offset overflows usize"))?
        .checked_sub(tail_off)
        .ok_or_else(|| missing("tail digest begins before the tail buffer"))?
        .min(tail.len());
    let digest_tail = &tail[tail_start..];
    let digest_chunk_count = digest_tail.len().div_ceil(DIGEST_CHUNK);
    tail_chunk
        .checked_add(digest_chunk_count.saturating_sub(1))
        .ok_or_else(|| missing("tail chunk count overflows usize"))?;
    let partials: Vec<DigestPartial> = digest_tail
        .par_chunks(DIGEST_CHUNK)
        .enumerate()
        .map(|(k, chunk)| {
            // The complete chunk range was checked once above, keeping
            // this parallel hashing loop branch-free.
            let chunk_index = tail_chunk + k;
            if inside(chunk_index) {
                // The background pass hashes and discards it.
                return DigestPartial::default();
            }
            let partial = digest_chunk_partial(chunk_index, chunk);
            #[cfg(target_os = "linux")]
            if (streaming_write && !giant_write) || compare_reused {
                let discard = chunk.len() & !4095;
                if discard != 0 {
                    unsafe {
                        libc::madvise(chunk.as_ptr() as *mut libc::c_void, discard, libc::MADV_DONTNEED);
                    }
                }
            }
            partial
        })
        .collect();
    let mut partials = partials;
    if let Some((range, staged, handle)) = background {
        let joined = handle.join().map_err(|_| literal("string-table digest thread panicked"))?;
        let (range, hashed) = match staged {
            Some(staged) => staged,
            None => (range, joined),
        };
        for (chunk, partial) in range.zip(hashed) {
            if let Some(slot) = chunk.checked_sub(tail_chunk).and_then(|at| partials.get_mut(at)) {
                *slot = partial;
            }
        }
    }
    Ok(Some(partials))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_links_follow_header_order_and_preserve_missing_targets() {
        let section = OutputSectionId::from_u32;
        let order = [section(3), section(0), section(2), section(3), section(5), section(1)];
        let relocation =
            |from, to| OutputRelocationSection { section: section(from), target: section(to), entries: Vec::new() };
        let ordered = |from, to| LinkOrderTarget { section: section(from), target: section(to) };
        let links = index_section_links(
            7,
            &order,
            SectionNumbering::new(order.len()).unwrap(),
            &[relocation(0, 5), relocation(2, 3), relocation(0, 2), relocation(4, 99), relocation(99, 0)],
            &[ordered(0, 1), ordered(0, 5), ordered(5, 6), ordered(99, 0)],
        );
        // Relocation records keep their last association; link-order records
        // keep their first. Both use header positions rather than output IDs.
        assert_eq!(links[0].relocation_target, Some(3));
        assert_eq!(links[0].order_target, Some(6));
        assert_eq!(links[2].relocation_target, Some(1));
        assert_eq!(links[2].order_target, None);
        // An absent target still has a relationship with index zero; it must
        // not turn into a section without the relocation/link-order metadata.
        assert_eq!(links[4].relocation_target, Some(0));
        assert_eq!(links[5].order_target, Some(0));
        assert_eq!(links[1].relocation_target, None);
        assert_eq!(links[1].order_target, None);
    }

    #[test]
    fn ordinary_sections_need_no_link_index() {
        assert!(
            index_section_links(1, &[OutputSectionId::from_u32(0)], SectionNumbering::new(1).unwrap(), &[], &[])
                .is_empty()
        );
    }
}
