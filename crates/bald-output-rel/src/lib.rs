//! -r/--relocatable output: merge the inputs into one ET_REL object.
//!
//! Sections are concatenated (binning ran with merging, .eh_frame
//! rebuilding, and common allocation disabled), relocations are kept and
//! rewritten — offsets rebased to the output section, symbol indices
//! remapped to the merged symbol table, section-symbol addends adjusted by
//! the input section's placement — and undefined symbols stay undefined for
//! the final link to resolve. COMDAT groups were already deduplicated, so
//! the surviving copy is emitted without its SHT_GROUP wrapper.
use anyhow::{Context, Result, bail};
use bald_elf_abi::{Ehdr, Ehdr32, Shdr, Shdr32, Sym32};
use bald_elf_types::{
    Arch, EI_OSABI, ELF_MAGIC, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFOSABI_GNU, ET_REL, EV_CURRENT, SHF_EXECINSTR,
    SHF_GROUP, SHF_INFO_LINK, SHF_LINK_ORDER, SHN_LORESERVE, SHN_XINDEX, SHT_GROUP, SHT_LLVM_CALL_GRAPH_PROFILE,
    SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_error::implementation::{integer_context as integer, io_context_message as io_msg};
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{ehdr_size, shdr_size, sym_size};
use bald_layout_script_state::ScriptSymbols;
use bald_output_rel_copy::bounds::{add, output_range};
use bald_output_rel_copy::image::Image;
use bald_output_rel_copy::tombstones::write as write_tombstones;
use bald_output_rel_plan::{RelPlan, plan as plan_relocatable};
use bald_output_rel_tables::{SectionNames, build_section_names, entry_size, is_rel};
use bald_resolve_types::Resolution;
use std::path::Path;
fn align_up(value: u64, alignment: u64, what: &str) -> Result<u64> {
    let alignment = alignment.max(1);
    if !alignment.is_power_of_two() {
        bail!("{what} alignment {alignment} is not a power of two");
    }
    bald_arithmetic::checked_align_up_pow2(value, alignment).with_context(|| format!("{what} alignment overflows u64"))
}
fn byte_size(count: usize, width: u64, what: &str) -> Result<u64> {
    u64::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(width))
        .with_context(|| format!("{what} size overflows u64"))
}
fn copy_output(out: &mut Image, offset: u64, bytes: &[u8], what: &str) -> Result<()> {
    let range = output_range(out.len(), offset, bytes.len(), what)?;
    out.copy(range, bytes, true);
    Ok(())
}
struct TableOffsets {
    symbols: u64,
    symbol_size: u64,
    strings: u64,
    section_names: u64,
    extended_indices: u64,
    extended_indices_size: u64,
    section_headers: u64,
    total: u64,
}
struct OutputLayout {
    names: SectionNames,
    crel: Vec<Vec<u8>>,
    sections: Vec<u64>,
    relocations: Vec<u64>,
    groups: Vec<(u32, u32, Vec<u32>)>,
    group_offsets: Vec<u64>,
    tables: TableOffsets,
    class32: bool,
    /// i386's REL rather than RELA (RV32 is ELFCLASS32 and RELA).
    rel: bool,
    relocation_entry_size: u64,
    section_count: usize,
    section_name_table_index: usize,
    symbol_table_index: u32,
    needs_extended_indices: bool,
    /// GNU ld writes `.note.GNU-stack` only when an input had one.
    stack_note: bool,
}

struct PayloadLayout {
    sections: Vec<u64>,
    relocations: Vec<u64>,
    groups: Vec<(u32, u32, Vec<u32>)>,
    group_offsets: Vec<u64>,
    end: u64,
}

fn layout_payload(
    outsecs: &[OutputSection],
    plan: &mut RelPlan,
    arch: Arch,
    relocation_entry_size: u64,
    stack_note: bool,
    crel: &[Vec<u8>],
) -> Result<PayloadLayout> {
    if plan.n_content != outsecs.len() || plan.out_relas.len() != outsecs.len() {
        bail!(
            "relocatable payload plan has {} output sections, {} planned sections, and {} relocation lists",
            outsecs.len(),
            plan.n_content,
            plan.out_relas.len()
        );
    }
    let mut offset = ehdr_size(arch);
    let mut sections = Vec::with_capacity(plan.n_content);
    for section in outsecs {
        if section.is_nobits() {
            sections.push(offset);
        } else {
            offset = align_up(offset, section.align, "relocatable section")?;
            sections.push(offset);
            offset = add(offset, section.size, "relocatable section layout")?;
        }
    }
    offset = align_up(offset, 8, "relocation table")?;
    let mut relocations = Vec::with_capacity(plan.n_content);
    for (index, (section, entries)) in outsecs.iter().zip(&plan.out_relas).enumerate() {
        relocations.push(offset);
        offset = add(
            offset,
            if crel.get(index).is_some_and(|b| !b.is_empty()) {
                crel[index].len() as u64
            } else {
                byte_size(
                    entries.len(),
                    entry_size(relocation_entry_size, arch.is_32bit(), section),
                    "relocation table",
                )?
            },
            "relocation table layout",
        )?;
    }

    let first_relocation_index = 1usize
        .checked_add(plan.n_groups)
        .and_then(|index| index.checked_add(plan.n_headers()))
        .and_then(|index| index.checked_add(usize::from(stack_note)))
        .and_then(|index| u32::try_from(index).ok())
        .context("first relocation-section index exceeds u32")?;
    let mut relocation_section_indices = vec![None; plan.n_content];
    let mut next_relocation_index = first_relocation_index;
    for (index, entries) in plan.out_relas.iter().enumerate() {
        if !entries.is_empty() {
            relocation_section_indices[index] = Some(next_relocation_index);
            next_relocation_index =
                next_relocation_index.checked_add(1).context("relocation-section index exceeds u32")?;
        }
    }
    let mut groups = Vec::with_capacity(plan.groups.len());
    for group in &mut plan.groups {
        let mut members = std::mem::take(&mut group.members);
        for &index in &group.rela_members {
            let relocation_index = relocation_section_indices
                .get(index)
                .with_context(|| format!("COMDAT group names missing output section {index}"))?;
            if let Some(relocation_index) = relocation_index {
                members.push(*relocation_index);
            }
        }
        groups.push((group.sig_sym, group.flags, members));
    }
    offset = align_up(offset, 4, "COMDAT group table")?;
    let mut group_offsets = Vec::with_capacity(groups.len());
    for (_, _, members) in &groups {
        group_offsets.push(offset);
        let group_size = add(4, byte_size(members.len(), 4, "COMDAT group table")?, "COMDAT group table size")?;
        offset = add(offset, group_size, "COMDAT group table layout")?;
    }
    Ok(PayloadLayout { sections, relocations, groups, group_offsets, end: offset })
}

fn layout_output(
    outsecs: &[OutputSection],
    plan: &mut RelPlan,
    arch: Arch,
    stack_note: bool,
    crel: Vec<Vec<u8>>,
) -> Result<OutputLayout> {
    let (class32, rel) = (arch.is_32bit(), !arch.uses_rela());
    let needs_extended_indices = plan.sym_xindex.is_some();
    let relocation_entry_size = arch.reloc_entry_size();
    let names = build_section_names(outsecs, &plan.out_relas, rel, needs_extended_indices, &crel)?;
    let payload = layout_payload(outsecs, plan, arch, relocation_entry_size, stack_note, &crel)?;

    let symbol_offset = align_up(payload.end, 8, "symbol table")?;
    let symbol_size = byte_size(plan.syms.len(), sym_size(arch), "symbol table")?;
    let string_offset = add(symbol_offset, symbol_size, "string-table offset")?;
    let section_name_offset = add(
        string_offset,
        u64::try_from(plan.strtab.len()).map_err(|e| integer(e, "string-table size exceeds u64"))?,
        "section-name table offset",
    )?;
    let section_names_end = add(
        section_name_offset,
        u64::try_from(names.table.len()).map_err(|e| integer(e, "section-name table size exceeds u64"))?,
        "section-name table layout",
    )?;
    let extended_index_offset = align_up(section_names_end, 4, "extended-index table")?;
    let extended_index_size =
        if needs_extended_indices { byte_size(plan.syms.len(), 4, "extended-index table")? } else { 0 };
    let section_header_offset = align_up(
        add(extended_index_offset, extended_index_size, "extended-index table layout")?,
        8,
        "section-header table",
    )?;
    let relocation_section_count = plan.out_relas.iter().filter(|entries| !entries.is_empty()).count();
    let section_count = 1usize
        .checked_add(plan.n_groups)
        .and_then(|count| count.checked_add(plan.n_headers()))
        .and_then(|count| count.checked_add(usize::from(stack_note)))
        .and_then(|count| count.checked_add(relocation_section_count))
        .and_then(|count| count.checked_add(3))
        .and_then(|count| count.checked_add(needs_extended_indices as usize))
        .context("relocatable section count overflows usize")?;
    u32::try_from(section_count).map_err(|e| integer(e, "relocatable section count exceeds u32"))?;
    let section_name_table_index = section_count
        .checked_sub(1 + needs_extended_indices as usize)
        .context("relocatable output has no section-name table")?;
    let symbol_table_index = section_count
        .checked_sub(3 + needs_extended_indices as usize)
        .and_then(|index| u32::try_from(index).ok())
        .context("relocatable symbol-table index exceeds u32")?;
    let total = add(
        section_header_offset,
        byte_size(section_count, shdr_size(arch), "section-header table")?,
        "relocatable output size",
    )?;
    usize::try_from(total).map_err(|e| integer(e, "relocatable output size exceeds usize"))?;

    Ok(OutputLayout {
        names,
        crel,
        sections: payload.sections,
        relocations: payload.relocations,
        groups: payload.groups,
        group_offsets: payload.group_offsets,
        tables: TableOffsets {
            symbols: symbol_offset,
            symbol_size,
            strings: string_offset,
            section_names: section_name_offset,
            extended_indices: extended_index_offset,
            extended_indices_size: extended_index_size,
            section_headers: section_header_offset,
            total,
        },
        class32,
        rel,
        relocation_entry_size,
        section_count,
        section_name_table_index,
        symbol_table_index,
        needs_extended_indices,
        stack_note,
    })
}

/// Relocatable output path, ownership capability and prepared script data.
#[derive(Clone, Copy)]
pub struct RelocatableOutput<'a, 'cache> {
    pub alignment_padding: &'a [bald_elf_partial_align::Padding],
    pub entry: Option<(&'a [u8], bool)>,
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
    pub cache: bald_input_cache_state::CacheRecorder<'cache>,
    pub stats: bool,
    pub compression_reuse: bool,
    pub path: &'a Path,
    pub output_machine: u16,
    pub osabi: u8,
    /// The requested ELFCOMPRESS_* type for a section, if compressed.
    pub compress: Option<&'a bald_output_rel_compress::Scheme<'a>>,
    pub transaction: &'a bald_output_io::OutputTransaction,
    /// Prepared values; this writer never reevaluates script expressions.
    pub script_data: &'a [bald_layout_script_types::ScriptWrite],
    pub script_symbols: Option<ScriptSymbols<'a>>,
    pub note_offsets: &'a [(bald_layout_merge_types::OutputSectionId, u64, u64)],
    pub symbols: bald_output_rel_metadata::SymbolOptions<'a>,
    pub deletions: &'a bald_layout_placement::Deletions,
    /// Whether to write `.note.GNU-stack` (GNU ld: when an input had one).
    pub stack_note: bool,
}

fn create_output(output: &RelocatableOutput<'_, '_>, size: u64) -> Result<(std::fs::File, Image)> {
    let (file, reused) = bald_output_io::open_regular_output(output.path, output.transaction)?;
    // Zero alignment gaps so reused outputs cannot leak their earlier bytes.
    let sparse =
        reused && output.compression_reuse && output.compress.is_none() && output.cache.read().loaded().is_some();
    if reused && !sparse {
        file.set_len(0)?;
    }
    file.set_len(size)?;
    let map = unsafe { memmap2::MmapMut::map_mut(&file) }
        .map_err(|error| io_msg(error, format!("cannot mmap output file {}", output.path.display())))?;
    Ok((file, Image::new(map, sparse)))
}

fn write_payload_tables(
    plan: &RelPlan,
    layout: &OutputLayout,
    outsecs: &[OutputSection],
    out: &mut Image,
) -> Result<()> {
    for (section_index, relocations) in plan.out_relas.iter().enumerate() {
        let offset =
            *layout.relocations.get(section_index).context("relocation table layout is missing an output section")?;
        if let Some(bytes) = layout.crel.get(section_index).filter(|b| !b.is_empty()) {
            copy_output(out, offset, bytes, "CREL relocation table")?;
            continue;
        }
        bald_output_rel_tables::write_relocations(
            out,
            offset,
            relocations,
            &outsecs[section_index],
            layout.class32,
            layout.rel,
            layout.relocation_entry_size,
        )?;
    }
    for ((_, flags, members), &group_offset) in layout.groups.iter().zip(&layout.group_offsets) {
        let mut offset = group_offset;
        copy_output(out, offset, &flags.to_le_bytes(), "group flags")?;
        offset = add(offset, 4, "COMDAT group member offset")?;
        for &member in members {
            copy_output(out, offset, &member.to_le_bytes(), "COMDAT group member")?;
            offset = add(offset, 4, "COMDAT group member offset")?;
        }
    }

    let narrowed: Vec<Sym32>;
    let symbols: &[u8] = if layout.class32 {
        narrowed = plan.syms.iter().map(Sym32::try_from).collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed)
    } else {
        bytemuck::cast_slice(&plan.syms)
    };
    copy_output(out, layout.tables.symbols, symbols, "symbol table")?;
    copy_output(out, layout.tables.strings, &plan.strtab, "symbol string table")?;
    copy_output(out, layout.tables.section_names, &layout.names.table, "section-name string table")?;
    if let Some(extended_indices) = &plan.sym_xindex {
        for (index, &value) in extended_indices.iter().enumerate() {
            let offset = add(
                layout.tables.extended_indices,
                byte_size(index, 4, "extended-index entry offset")?,
                "extended-index entry offset",
            )?;
            copy_output(out, offset, &value.to_le_bytes(), "extended-index entry")?;
        }
    }
    Ok(())
}

fn write_elf_header(
    layout: &OutputLayout,
    (arch, output_machine, e_flags, osabi): (Arch, u16, u32, u8),
    out: &mut Image,
    entry: u64,
) -> Result<()> {
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = if layout.class32 { ELFCLASS32 } else { ELFCLASS64 };
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    ident[EI_OSABI] = osabi;
    let header = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: output_machine,
        e_version: 1,
        e_entry: entry,
        e_phoff: 0,
        e_shoff: layout.tables.section_headers,
        e_flags,
        e_ehsize: ehdr_size(arch) as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: shdr_size(arch) as u16,
        // Counts in the reserved range escape through section header zero.
        e_shnum: if layout.section_count >= SHN_LORESERVE as usize { 0 } else { layout.section_count as u16 },
        e_shstrndx: if layout.section_name_table_index >= SHN_LORESERVE as usize {
            SHN_XINDEX
        } else {
            layout.section_name_table_index as u16
        },
    };
    if layout.class32 {
        let header = Ehdr32::try_from(&header)?;
        copy_output(out, 0, bytemuck::bytes_of(&header), "ELF header")
    } else {
        copy_output(out, 0, bytemuck::bytes_of(&header), "ELF header")
    }
}

/// SHF_GROUP survives only when output groups are written, as in GNU ld.
fn group_flag(plan: &RelPlan) -> u64 {
    if plan.groups.is_empty() { !SHF_GROUP } else { !0 }
}

fn primary_section_headers(lld: bool, plan: &RelPlan, bin: &Bin<'_>, layout: &OutputLayout) -> Result<Vec<Shdr>> {
    let outsecs = &bin.outsecs.secs;
    let symbol_table_index = layout.symbol_table_index;
    let mut headers = Vec::with_capacity(layout.section_count);
    headers.push(bytemuck::Zeroable::zeroed());
    for ((signature, _, members), &offset) in layout.groups.iter().zip(&layout.group_offsets) {
        let group_size = add(4, byte_size(members.len(), 4, "COMDAT group section")?, "COMDAT group section size")?;
        headers.push(Shdr {
            sh_name: layout.names.group,
            sh_type: SHT_GROUP,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: offset,
            sh_size: group_size,
            sh_link: symbol_table_index,
            sh_info: *signature,
            sh_addralign: 4,
            sh_entsize: 4,
        });
    }
    let scripted = !bin.script_aux.order().is_empty();
    let count = if scripted { bin.script_aux.order().len() } else { outsecs.len() };
    for position in 0..count {
        let index = if scripted { bin.script_aux.order()[position].index() } else { position };
        let section = &outsecs[index];
        if plan.n_hidden != 0 && plan.shndx_of[index] == 0 {
            continue;
        }
        let name = *layout.names.contents.get(index).context("section-name layout is missing an output section")?;
        let offset = *layout.sections.get(index).context("payload layout is missing an output section")?;
        let address = if lld { 0 } else { section.addr };
        let strings = if !lld && section.name.as_ref() == b".stab" {
            outsecs
                .iter()
                .enumerate()
                .find(|(_, section)| section.sh_type == SHT_STRTAB && section.name.as_ref() == b".stabstr")
                .map_or(0, |(index, _)| plan.shndx_of[index])
        } else {
            0
        };
        headers.push(Shdr {
            sh_name: name,
            sh_type: section.sh_type,
            sh_flags: section.flags & group_flag(plan),
            sh_addr: address,
            sh_offset: offset,
            sh_size: section.size,
            sh_link: strings,
            sh_info: u32::from(section.mbind_node),
            sh_addralign: (section.align.max(1) | address).isolate_lowest_one(),
            sh_entsize: if strings != 0 { 12 } else { section.entsize },
        });
    }
    headers.extend(layout.stack_note.then_some(Shdr {
        sh_name: layout.names.stack_note,
        sh_type: SHT_PROGBITS,
        sh_flags: if bin.stack_exec { SHF_EXECINSTR } else { 0 },
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    }));
    Ok(headers)
}

fn append_relocation_headers(
    bin: &Bin<'_>,
    plan: &RelPlan,
    layout: &OutputLayout,
    arch: Arch,
    headers: &mut Vec<Shdr>,
) -> Result<()> {
    let outsecs = &bin.outsecs.secs;
    let symbol_table_index = layout.symbol_table_index;
    for (index, relocations) in plan.out_relas.iter().enumerate() {
        if relocations.is_empty() {
            continue;
        }
        let name =
            *layout.names.relocations.get(index).context("relocation-name layout is missing an output section")?;
        let output_section = outsecs.get(index).context("relocation plan references a missing output section")?;
        let offset = *layout.relocations.get(index).context("relocation layout is missing an output section")?;
        let target_index = *plan.shndx_of.get(index).context("relocation plan is missing a target section index")?;
        headers.push(Shdr {
            sh_name: name,
            sh_type: if layout.crel.get(index).is_some_and(|b| !b.is_empty()) {
                bald_elf_types::SHT_CREL
            } else if is_rel(layout.rel, output_section) {
                SHT_REL
            } else {
                SHT_RELA
            },
            // A COMDAT relocation section carries SHF_GROUP with its target.
            sh_flags: SHF_INFO_LINK | (output_section.flags & SHF_GROUP & group_flag(plan)),
            sh_addr: 0,
            sh_offset: offset,
            sh_size: if layout.crel.get(index).is_some_and(|b| !b.is_empty()) {
                layout.crel[index].len() as u64
            } else {
                byte_size(
                    relocations.len(),
                    entry_size(layout.relocation_entry_size, layout.class32, output_section),
                    "relocation section",
                )?
            },
            sh_link: symbol_table_index,
            sh_info: target_index,
            sh_addralign: if layout.crel.get(index).is_some_and(|b| !b.is_empty()) { 1 } else { arch.word_size() },
            sh_entsize: if layout.crel.get(index).is_some_and(|b| !b.is_empty()) {
                1
            } else {
                entry_size(layout.relocation_entry_size, layout.class32, output_section)
            },
        });
    }
    Ok(())
}

fn append_table_headers(plan: &RelPlan, layout: &OutputLayout, arch: Arch, headers: &mut Vec<Shdr>) -> Result<()> {
    let symbol_table_index = layout.symbol_table_index;
    headers.push(Shdr {
        sh_name: layout.names.symbols,
        sh_type: SHT_SYMTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: layout.tables.symbols,
        sh_size: layout.tables.symbol_size,
        sh_link: symbol_table_index + 1,
        sh_info: plan.first_global,
        sh_addralign: arch.word_size(),
        sh_entsize: sym_size(arch),
    });
    headers.push(Shdr {
        sh_name: layout.names.strings,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: layout.tables.strings,
        sh_size: u64::try_from(plan.strtab.len()).map_err(|e| integer(e, "string-table size exceeds u64"))?,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    headers.push(Shdr {
        sh_name: layout.names.section_names,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: layout.tables.section_names,
        sh_size: u64::try_from(layout.names.table.len())
            .map_err(|e| integer(e, "section-name table size exceeds u64"))?,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    if layout.needs_extended_indices {
        headers.push(Shdr {
            sh_name: layout.names.extended_indices,
            sh_type: SHT_SYMTAB_SHNDX,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: layout.tables.extended_indices,
            sh_size: layout.tables.extended_indices_size,
            sh_link: symbol_table_index,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 4,
        });
    }
    Ok(())
}

fn write_section_headers(
    files: &[FileRef],
    bin: &Bin<'_>,
    plan: &RelPlan,
    layout: &OutputLayout,
    arch: Arch,
    lld: bool,
    out: &mut Image,
) -> Result<()> {
    let mut headers = primary_section_headers(lld, plan, bin, layout)?;
    // SHF_LINK_ORDER now names the described output section.
    for (fi, obj) in files.iter().enumerate() {
        for (si, section) in obj.sections.iter().enumerate() {
            let placement = |index: usize| bin.placements[fi].get(index)?.out_sec.output_section();
            if section.sh_flags & SHF_LINK_ORDER != 0
                && let Some(out) = placement(si)
                && let Some(target) = placement(section.sh_link as usize)
            {
                headers[plan.shndx_of[out.index()] as usize].sh_link = plan.shndx_of[target.index()];
            }
        }
    }
    append_relocation_headers(bin, plan, layout, arch, &mut headers)?;
    append_table_headers(plan, layout, arch, &mut headers)?;
    // Section header zero carries ELF values outside the reserved u16 range.
    if layout.section_count >= SHN_LORESERVE as usize {
        headers[0].sh_size = layout.section_count as u64;
    }
    if layout.section_name_table_index >= SHN_LORESERVE as usize {
        headers[0].sh_link = u32::try_from(layout.section_name_table_index)
            .map_err(|e| integer(e, "section-name table index exceeds u32"))?;
    }
    if headers.len() != layout.section_count {
        bail!("relocatable output planned {} section headers but built {}", layout.section_count, headers.len());
    }
    let narrowed: Vec<Shdr32>;
    let bytes: &[u8] = if layout.class32 {
        narrowed = headers.iter().map(Shdr32::try_from).collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed)
    } else {
        bytemuck::cast_slice(&headers)
    };
    copy_output(out, layout.tables.section_headers, bytes, "section-header table")
}

fn clear_alignment_gaps(
    out: &mut Image,
    bin: &Bin<'_>,
    plan: &RelPlan,
    layout: &OutputLayout,
    arch: Arch,
) -> Result<()> {
    if !out.sparse {
        return Ok(());
    }
    let mut spans = Vec::new();
    let mut add = |offset, size| -> Result<()> {
        spans.push(output_range(out.len(), offset, usize::try_from(size)?, "occupied partial output")?);
        Ok(())
    };
    add(0, ehdr_size(arch))?;
    for (section, &offset) in bin.outsecs.secs.iter().zip(&layout.sections) {
        if !section.is_nobits() {
            add(offset, section.size)?;
        }
    }
    for ((_, _, members), &offset) in layout.groups.iter().zip(&layout.group_offsets) {
        add(offset, byte_size(members.len() + 1, 4, "group")?)?;
    }
    for (index, ((section, relocations), &offset)) in
        bin.outsecs.secs.iter().zip(&plan.out_relas).zip(&layout.relocations).enumerate()
    {
        if let Some(bytes) = layout.crel.get(index).filter(|b| !b.is_empty()) {
            add(offset, bytes.len() as u64)?;
            continue;
        }
        add(
            offset,
            byte_size(
                relocations.len(),
                entry_size(layout.relocation_entry_size, layout.class32, section),
                "relocations",
            )?,
        )?;
    }
    add(layout.tables.symbols, layout.tables.symbol_size)?;
    add(layout.tables.strings, plan.strtab.len() as u64)?;
    add(layout.tables.section_names, layout.names.table.len() as u64)?;
    add(layout.tables.extended_indices, layout.tables.extended_indices_size)?;
    add(layout.tables.section_headers, byte_size(layout.section_count, shdr_size(arch), "section headers")?)?;
    out.gaps(0..out.len(), spans)
}

pub fn write<'link>(
    storage: &'link LinkStorage,
    output: RelocatableOutput<'_, '_>,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: &Bin<'link>,
    arch: Arch,
    e_flags: u32,
) -> Result<()> {
    let reuse =
        bald_relink_reuse::Session::open_derived(output.cache.read(), bald_relink_reuse::ReuseStore::ElfPartial);
    let (stats, output_machine, osabi) = (output.stats, output.output_machine, output.osabi);
    let compression_cache = (output.cache.read(), output.stats, output.compression_reuse);
    let alignment_padding = output.alignment_padding;
    let (symbols, mut options, deletions) = (output.script_symbols, output.symbols, output.deletions);
    options.elf32 = arch.is_32bit();
    let mut plan = plan_relocatable(
        storage,
        files,
        resolution,
        bin,
        symbols,
        (options, alignment_padding, deletions),
        reuse.as_deref(),
    )?;
    // The plan already contains the final section-relative values, including
    // script assignments and rebased concatenated inputs. Only explicit
    // entries apply to a partial link; there is no default entry or fallback.
    let entry = output.entry.map_or(0, |(name, thumb)| {
        let value = plan.syms.iter().find_map(|symbol| {
            let start = symbol.st_name as usize;
            let tail = plan.strtab.get(start..)?;
            let end = tail.iter().position(|&byte| byte == 0)?;
            (symbol.st_shndx != 0 && &tail[..end] == name).then_some(symbol.st_value)
        });
        match value {
            Some(value) if thumb => value | 1,
            Some(value) => value,
            None => bald_layout_assign_finish::missing_entry(name, true, options.lld, arch, &[], |what| {
                output
                    .diagnostics
                    .warn(format_args!("cannot find entry symbol {}; {what}", String::from_utf8_lossy(name)));
            }),
        }
    });
    let crel = if options.lld && files.iter().any(|f| f.name_flags.crel()) {
        let mut enabled = vec![false; bin.outsecs.secs.len()];
        for (file, placements) in files.iter().zip(&bin.placements).filter(|(file, _)| file.name_flags.crel()) {
            for section in file.sections.iter().filter(|s| s.sh_type == bald_elf_types::SHT_CREL) {
                if let Some(index) = placements.get(section.sh_info as usize).and_then(|p| p.out_sec.output_section()) {
                    enabled[index.index()] = true;
                }
            }
        }
        plan.out_relas
            .iter()
            .zip(enabled)
            .map(
                |(records, enabled)| {
                    if enabled && !records.is_empty() {
                        bald_output_rel_tables::encode_crel(records)
                    } else {
                        Vec::new()
                    }
                },
            )
            .collect()
    } else {
        Vec::new()
    };
    let layout = layout_output(&bin.outsecs.secs, &mut plan, arch, output.stack_note, crel)?;
    let recorder = output.compress.is_none().then_some(output.cache);
    let (data, compress, note_offsets) = (output.script_data, output.compress, output.note_offsets);
    let (mut file, mut output) = create_output(&output, layout.tables.total)?;
    clear_alignment_gaps(&mut output, bin, &plan, &layout, arch)?;
    bald_output_rel_copy::copy(files, bin, &layout.sections, recorder, (arch, options.lld, deletions), &mut output)?;
    bald_elf_partial_align::fill(alignment_padding, arch, bin, &layout.sections, &mut output)?;
    write_tombstones(&plan.tombstones, arch, &bin.outsecs.secs, &layout.sections, &mut output)?;
    if !options.lld {
        merge_sframe(bin, &mut plan, &layout, arch, &mut output)?;
    }
    if !data.is_empty() || !bin.script_fills.is_empty() {
        bald_layout_script_output::apply_relocatable_bytes(
            &bin.outsecs.secs,
            (data, &bin.script_fills),
            &layout.sections,
            arch.big_endian(),
            &mut output,
        )?;
    }
    // SH-4 is RELA in form, but its objects keep the addend in place like
    // REL and say 0 in the record, which is what GNU ld and mold write.
    let sh4 = arch.is_sh4();
    if layout.rel || sh4 {
        bald_output_rel_addends::write_rel_addends(
            arch,
            options.lld,
            &bin.outsecs.secs,
            &plan.out_relas,
            &layout.sections,
            &mut output,
        )?;
    }
    if sh4 {
        plan.out_relas.iter_mut().flatten().for_each(|r| {
            // Relaxable short branches use an explicit target offset.
            if r.rtype() != bald_elf_sh4::R_SH_IND12W {
                r.r_addend = 0;
            }
        });
    }
    bald_output_rel_metadata::write(bin, &layout.sections, note_offsets, arch, options.lld, &mut output)?;
    write_payload_tables(&plan, &layout, &bin.outsecs.secs, &mut output)?;
    let osabi = if !options.lld
        && osabi == 0
        && (plan.syms.iter().any(|sym| {
            sym.sym_type() == bald_elf_types::STT_GNU_IFUNC || sym.binding() == bald_elf_types::STB_GNU_UNIQUE
        }) || bin.outsecs.secs.iter().enumerate().any(|(index, section)| {
            plan.shndx_of[index] != 0 && section.flags & bald_section_class::SHF_GNU_RETAIN != 0
        })) {
        ELFOSABI_GNU
    } else {
        osabi
    };
    write_elf_header(&layout, (arch, output_machine, e_flags, osabi), &mut output, entry)?;
    write_section_headers(files, bin, &plan, &layout, arch, options.lld, &mut output)?;
    if arch.big_endian() {
        swap_tables(bin, &plan, &layout, &mut output)?;
    }
    bald_output_rel_metadata::finish_build_id(bin, &layout.sections, note_offsets, &mut output)?;
    if let Some(recorder) = recorder {
        bald_output_rel_metadata::record_build_id(recorder, bin, &layout.sections, note_offsets)?;
    }
    if stats {
        output.report();
    }
    if let Some(image) = compress
        .map(|scheme| bald_output_rel_compress::cached(&output, scheme, compression_cache, options.lld))
        .transpose()?
        .flatten()
    {
        use std::io::{Seek, Write};
        drop(output);
        file.set_len(image.len() as u64)?;
        file.seek(std::io::SeekFrom::Start(0))?;
        file.write_all(&image)?;
    }
    if let Some(reuse) = reuse {
        reuse.save();
        if stats {
            reuse.report();
        }
    }
    Ok(())
}

/// GNU ld merges `-r` inputs' `.sframe` tables into one (ld.lld knows no
/// SFrame and concatenates them, as the copy above did).
fn merge_sframe(bin: &Bin<'_>, plan: &mut RelPlan, layout: &OutputLayout, arch: Arch, out: &mut Image) -> Result<()> {
    let Some(section) = bin.outsecs.by_name.get(&b".sframe"[..]).map(|id| id.index()) else {
        return Ok(());
    };
    let size = usize::try_from(bin.outsecs.secs[section].size)?;
    let range = output_range(out.len(), layout.sections[section], size, ".sframe")?;
    let relocations = &mut plan.out_relas[section];
    let mut offsets: Vec<u64> = relocations.iter().map(|r| r.r_offset).collect();
    if bald_sframe::merge_relocatable_checked(&mut out[range], arch.big_endian(), &mut offsets)? {
        for (relocation, offset) in relocations.iter_mut().zip(offsets) {
            relocation.r_offset = offset;
        }
    }
    Ok(())
}

/// Turn every table written above into a big-endian target's byte order;
/// the section contents were copied and relocated in it already.
fn swap_tables(bin: &Bin<'_>, plan: &RelPlan, layout: &OutputLayout, out: &mut [u8]) -> Result<()> {
    use bald_elf_byteorder::{Class, record_size, swap_records};
    let class = Class::of(layout.class32);
    let mut table = |offset: u64, count: usize, fields: bald_elf_byteorder::Fields| {
        let width = record_size(fields);
        output_range(out.len(), offset, count * width, "byte-swapped table")
            .map(|range| swap_records(&mut out[range], fields))
    };
    table(0, 1, class.ehdr)?;
    table(layout.tables.section_headers, layout.section_count, class.shdr)?;
    table(layout.tables.symbols, plan.syms.len(), class.sym)?;
    for (section, relocations) in plan.out_relas.iter().enumerate() {
        if layout.crel.get(section).is_some_and(|b| !b.is_empty()) {
            continue;
        }
        let relocation = if is_rel(layout.rel, &bin.outsecs.secs[section]) { class.rel } else { class.rela };
        table(layout.relocations[section], relocations.len(), relocation)?;
    }
    for (section, &offset) in bin.outsecs.secs.iter().zip(&layout.sections) {
        if section.sh_type == SHT_LLVM_CALL_GRAPH_PROFILE {
            table(offset, (section.size / 8) as usize, &[8])?;
        }
    }
    for ((_, _, members), &offset) in layout.groups.iter().zip(&layout.group_offsets) {
        table(offset, 1 + members.len(), &[4])?;
    }
    if let Some(indices) = &plan.sym_xindex {
        table(layout.tables.extended_indices, indices.len(), &[4])?;
    }
    // The property-note writer already uses the target byte order.
    out[bald_elf_types::EI_DATA] = bald_elf_types::ELFDATA2MSB;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_rejects_invalid_and_overflowing_layouts() {
        let invalid = align_up(4, 3, "test").unwrap_err();
        assert!(invalid.to_string().contains("power of two"), "{invalid}");

        let overflow = align_up(u64::MAX, 8, "test").unwrap_err();
        assert!(overflow.to_string().contains("overflows u64"), "{overflow}");
    }
}
