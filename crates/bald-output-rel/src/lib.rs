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
use bald_elf::{
    Arch, EI_OSABI, ELF_MAGIC, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFOSABI_GNU, ET_REL,
    EV_CURRENT, GRP_COMDAT, NT_GNU_PROPERTY_TYPE_0, SHF_EXECINSTR, SHF_GROUP, SHF_INFO_LINK,
    SHF_LINK_ORDER, SHN_LORESERVE, SHN_XINDEX, SHT_GROUP, SHT_PROGBITS, SHT_REL, SHT_RELA,
    SHT_STRTAB, SHT_SYMTAB, SHT_SYMTAB_SHNDX,
};
use bald_elf_abi::{Ehdr, Ehdr32, Rela, Shdr, Shdr32, Sym32, put_reloc32};
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::{DROPPED, ehdr_size, shdr_size, sym_size};
use bald_layout_script_output::symbol_free_data_writes;
use bald_layout_script_state::ScriptSymbols;
use bald_output_rel_plan::{RelPlan, plan as plan_relocatable};
use bald_resolve_types::Resolution;
use bald_script_sections::Sections;
use std::ops::Range;
use std::path::Path;

fn align_up(value: u64, alignment: u64, what: &str) -> Result<u64> {
    let alignment = alignment.max(1);
    if !alignment.is_power_of_two() {
        bail!("{what} alignment {alignment} is not a power of two");
    }
    bald_arithmetic::checked_align_up_pow2(value, alignment)
        .with_context(|| format!("{what} alignment overflows u64"))
}

fn add(left: u64, right: u64, what: &str) -> Result<u64> {
    left.checked_add(right)
        .with_context(|| format!("{what} overflows u64"))
}

fn byte_size(count: usize, width: u64, what: &str) -> Result<u64> {
    u64::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(width))
        .with_context(|| format!("{what} size overflows u64"))
}

fn output_range(output_len: usize, offset: u64, width: usize, what: &str) -> Result<Range<usize>> {
    let start = usize::try_from(offset).with_context(|| format!("{what} offset exceeds usize"))?;
    let end = start
        .checked_add(width)
        .with_context(|| format!("{what} range overflows usize"))?;
    if end > output_len {
        bail!(
            "{what} range {start:#x}..{end:#x} exceeds the {output_len:#x}-byte relocatable output"
        );
    }
    Ok(start..end)
}

fn copy_output(out: &mut [u8], offset: u64, bytes: &[u8], what: &str) -> Result<()> {
    let range = output_range(out.len(), offset, bytes.len(), what)?;
    out[range].copy_from_slice(bytes);
    Ok(())
}

fn name_offset(table: &[u8], what: &str) -> Result<u32> {
    u32::try_from(table.len()).with_context(|| format!("{what} offset exceeds u32"))
}

struct SectionNames {
    table: Vec<u8>,
    contents: Vec<u32>,
    relocations: Vec<u32>,
    stack_note: u32,
    group: u32,
    symbols: u32,
    strings: u32,
    section_names: u32,
    extended_indices: u32,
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
    sections: Vec<u64>,
    relocations: Vec<u64>,
    groups: Vec<(u32, Vec<u32>)>,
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
}

fn build_section_names(
    outsecs: &[OutputSection],
    relocations: &[Vec<Rela>],
    rel: bool,
    needs_extended_indices: bool,
) -> Result<SectionNames> {
    if relocations.len() != outsecs.len() {
        bail!(
            "relocatable section-name plan has {} sections but {} relocation lists",
            outsecs.len(),
            relocations.len()
        );
    }
    let mut table = vec![0];
    let mut contents = Vec::with_capacity(outsecs.len());
    for section in outsecs {
        contents.push(name_offset(&table, "relocatable section name")?);
        table.extend_from_slice(&section.name);
        table.push(0);
    }
    let stack_note = name_offset(&table, "GNU-stack section name")?;
    table.extend_from_slice(b".note.GNU-stack\0");
    let group = name_offset(&table, "COMDAT group section name")?;
    table.extend_from_slice(b".group\0");
    let mut relocation_names = Vec::with_capacity(outsecs.len());
    for (index, section) in outsecs.iter().enumerate() {
        if relocations[index].is_empty() {
            relocation_names.push(0);
            continue;
        }
        relocation_names.push(name_offset(&table, "relocation section name")?);
        // The section name must advertise the table representation a reader
        // will decode: i386 uses REL, every other target RELA.
        table.extend_from_slice(if rel { b".rel".as_slice() } else { b".rela" });
        table.extend_from_slice(&section.name);
        table.push(0);
    }
    let symbols = name_offset(&table, "symbol-table section name")?;
    table.extend_from_slice(b".symtab\0");
    let strings = name_offset(&table, "string-table section name")?;
    table.extend_from_slice(b".strtab\0");
    let section_names = name_offset(&table, "section-name table name")?;
    table.extend_from_slice(b".shstrtab\0");
    let extended_indices = name_offset(&table, "extended-index section name")?;
    if needs_extended_indices {
        table.extend_from_slice(b".symtab_shndx\0");
    }
    Ok(SectionNames {
        table,
        contents,
        relocations: relocation_names,
        stack_note,
        group,
        symbols,
        strings,
        section_names,
        extended_indices,
    })
}

struct PayloadLayout {
    sections: Vec<u64>,
    relocations: Vec<u64>,
    groups: Vec<(u32, Vec<u32>)>,
    group_offsets: Vec<u64>,
    end: u64,
}

fn layout_payload(
    outsecs: &[OutputSection],
    plan: &mut RelPlan,
    arch: Arch,
    relocation_entry_size: u64,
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
    for entries in &plan.out_relas {
        relocations.push(offset);
        offset = add(
            offset,
            byte_size(entries.len(), relocation_entry_size, "relocation table")?,
            "relocation table layout",
        )?;
    }

    let first_relocation_index = 1usize
        .checked_add(plan.n_groups)
        .and_then(|index| index.checked_add(plan.n_content))
        .and_then(|index| index.checked_add(1))
        .and_then(|index| u32::try_from(index).ok())
        .context("first relocation-section index exceeds u32")?;
    let mut relocation_section_indices = vec![None; plan.n_content];
    let mut next_relocation_index = first_relocation_index;
    for (index, entries) in plan.out_relas.iter().enumerate() {
        if !entries.is_empty() {
            relocation_section_indices[index] = Some(next_relocation_index);
            next_relocation_index = next_relocation_index
                .checked_add(1)
                .context("relocation-section index exceeds u32")?;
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
        groups.push((group.sig_sym, members));
    }
    offset = align_up(offset, 4, "COMDAT group table")?;
    let mut group_offsets = Vec::with_capacity(groups.len());
    for (_, members) in &groups {
        group_offsets.push(offset);
        let group_size = add(
            4,
            byte_size(members.len(), 4, "COMDAT group table")?,
            "COMDAT group table size",
        )?;
        offset = add(offset, group_size, "COMDAT group table layout")?;
    }
    Ok(PayloadLayout {
        sections,
        relocations,
        groups,
        group_offsets,
        end: offset,
    })
}

fn layout_output(
    outsecs: &[OutputSection],
    plan: &mut RelPlan,
    arch: Arch,
) -> Result<OutputLayout> {
    let (class32, rel) = (arch.is_32bit(), !arch.uses_rela());
    let needs_extended_indices = plan.sym_xindex.is_some();
    let relocation_entry_size = arch.reloc_entry_size();
    let names = build_section_names(outsecs, &plan.out_relas, rel, needs_extended_indices)?;
    let payload = layout_payload(outsecs, plan, arch, relocation_entry_size)?;

    let symbol_offset = align_up(payload.end, 8, "symbol table")?;
    let symbol_size = byte_size(plan.syms.len(), sym_size(arch), "symbol table")?;
    let string_offset = add(symbol_offset, symbol_size, "string-table offset")?;
    let section_name_offset = add(
        string_offset,
        u64::try_from(plan.strtab.len()).context("string-table size exceeds u64")?,
        "section-name table offset",
    )?;
    let section_names_end = add(
        section_name_offset,
        u64::try_from(names.table.len()).context("section-name table size exceeds u64")?,
        "section-name table layout",
    )?;
    let extended_index_offset = align_up(section_names_end, 4, "extended-index table")?;
    let extended_index_size = if needs_extended_indices {
        byte_size(plan.syms.len(), 4, "extended-index table")?
    } else {
        0
    };
    let section_header_offset = align_up(
        add(
            extended_index_offset,
            extended_index_size,
            "extended-index table layout",
        )?,
        8,
        "section-header table",
    )?;
    let relocation_section_count = plan
        .out_relas
        .iter()
        .filter(|entries| !entries.is_empty())
        .count();
    let section_count = 1usize
        .checked_add(plan.n_groups)
        .and_then(|count| count.checked_add(plan.n_content))
        .and_then(|count| count.checked_add(1))
        .and_then(|count| count.checked_add(relocation_section_count))
        .and_then(|count| count.checked_add(3))
        .and_then(|count| count.checked_add(needs_extended_indices as usize))
        .context("relocatable section count overflows usize")?;
    u32::try_from(section_count).context("relocatable section count exceeds u32")?;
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
    usize::try_from(total).context("relocatable output size exceeds usize")?;

    Ok(OutputLayout {
        names,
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
    })
}

/// The path and ownership capability for one relocatable output, and the
/// linker script whose data commands and fills it carries.
#[derive(Clone, Copy)]
pub struct RelocatableOutput<'a> {
    pub path: &'a Path,
    pub transaction: &'a bald_output_io::OutputTransaction,
    pub script: Option<&'a Sections>,
    pub script_symbols: Option<ScriptSymbols<'a>>,
    pub symbols: bald_output_rel_plan::SymbolOptions,
}

fn create_output(output: RelocatableOutput<'_>, size: u64) -> Result<memmap2::MmapMut> {
    let (file, reused) = bald_output_io::open_regular_output(output.path, output.transaction)?;
    // The writer fills only section contents and tables; the alignment gaps
    // between them must read as zeros, not as an earlier file's bytes.
    if reused {
        file.set_len(0)?;
    }
    file.set_len(size)?;
    unsafe { memmap2::MmapMut::map_mut(&file) }
        .with_context(|| format!("cannot mmap output file {}", output.path.display()))
}

fn copy_section_contents(
    files: &[FileRef<'_>],
    bin: &Bin<'_>,
    layout: &OutputLayout,
    arch: Arch,
    out: &mut [u8],
) -> Result<()> {
    let outsecs = &bin.outsecs.secs;
    // Fill alignment gaps in executable sections with instructions rather
    // than zero bytes, which can desynchronise objtool's decoder.
    let mut filled = vec![0u64; outsecs.len()];
    for (file_index, object) in files.iter().enumerate() {
        let placements = bin.placements.get(file_index).with_context(|| {
            format!(
                "{}: relocatable output is missing placement state",
                object.name
            )
        })?;
        for (section_index, placement) in placements.iter().enumerate() {
            if placement.out_sec == DROPPED {
                continue;
            }
            let output_index = placement.out_sec.output_index();
            let output_section = outsecs.get(output_index).with_context(|| {
                format!(
                    "{}: input section {section_index} references missing output section {output_index}",
                    object.name
                )
            })?;
            if output_section.is_nobits() {
                continue;
            }
            let bytes = object.section_bytes(section_index)?;
            let section_offset = *layout.sections.get(output_index).with_context(|| {
                format!("relocatable layout is missing output section {output_index}")
            })?;
            let content_end = add(
                placement.offset,
                u64::try_from(bytes.len()).context("input section size exceeds u64")?,
                "input-section placement",
            )?;
            if content_end > output_section.size {
                bail!(
                    "{}: input section {section_index} ends at {content_end:#x}, past output section {} size {:#x}",
                    object.name,
                    String::from_utf8_lossy(&output_section.name),
                    output_section.size
                );
            }
            let destination_offset = add(
                section_offset,
                placement.offset,
                "input-section output offset",
            )?;
            let destination = output_range(
                out.len(),
                destination_offset,
                bytes.len(),
                "input-section contents",
            )?;
            if output_section.flags & SHF_EXECINSTR != 0 {
                let gap = filled
                    .get_mut(output_index)
                    .context("relocatable executable-fill state is missing an output section")?;
                if placement.offset > *gap {
                    let gap_offset = add(section_offset, *gap, "executable fill offset")?;
                    let gap_size = usize::try_from(placement.offset - *gap)
                        .context("executable fill size exceeds usize")?;
                    let gap_range =
                        output_range(out.len(), gap_offset, gap_size, "executable alignment fill")?;
                    bald_elf_code_fill::code_fill_object(arch, &mut out[gap_range], *gap);
                }
                *gap = (*gap).max(content_end);
            }
            out[destination].copy_from_slice(bytes);
        }
    }
    Ok(())
}

fn write_synthetic_sections(bin: &Bin<'_>, layout: &OutputLayout, out: &mut [u8]) -> Result<()> {
    if let Some(metadata) = &bin.metadata.gnu_property {
        let section = metadata.section.index();
        let properties = &metadata.value;
        let offset = *layout
            .sections
            .get(section)
            .context("GNU property note references a missing output section")?;
        // The layout sized each entry for the output class: 12 bytes in
        // ELF32, 16 in ELF64.
        let stride = if properties.is_empty() {
            16
        } else {
            bin.outsecs.secs[section].size.saturating_sub(16) / properties.len() as u64
        };
        let property_size = byte_size(properties.len(), stride, "GNU property payload")?;
        let descriptor_size = u32::try_from(property_size)
            .context("GNU property payload exceeds the ELF note size field")?;
        let total_size = add(16, property_size, "GNU property note size")?;
        let range = output_range(
            out.len(),
            offset,
            usize::try_from(total_size).context("GNU property note size exceeds usize")?,
            "GNU property note",
        )?;
        let note = &mut out[range];
        note[..4].copy_from_slice(&4u32.to_le_bytes());
        note[4..8].copy_from_slice(&descriptor_size.to_le_bytes());
        note[8..12].copy_from_slice(&NT_GNU_PROPERTY_TYPE_0.to_le_bytes());
        note[12..16].copy_from_slice(b"GNU\0");
        for (index, property) in properties.iter().enumerate() {
            let at = 16 + index * stride as usize;
            note[at..at + 4].copy_from_slice(&property.kind.to_le_bytes());
            note[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
            note[at + 8..at + 12].copy_from_slice(&property.value.to_le_bytes());
        }
    }
    if let Some(metadata) = &bin.metadata.riscv_attributes {
        let section = metadata.section;
        let attributes = &metadata.value;
        let offset = *layout
            .sections
            .get(section.index())
            .context("RISC-V attributes reference a missing output section")?;
        copy_output(out, offset, attributes, "RISC-V attributes")?;
    }
    Ok(())
}

fn write_payload_tables(plan: &RelPlan, layout: &OutputLayout, out: &mut [u8]) -> Result<()> {
    for (section_index, relocations) in plan.out_relas.iter().enumerate() {
        let offset = *layout
            .relocations
            .get(section_index)
            .context("relocation table layout is missing an output section")?;
        if layout.class32 {
            let size = layout.relocation_entry_size as usize;
            let mut bytes = vec![0; relocations.len() * size];
            for (r, record) in relocations.iter().zip(bytes.chunks_exact_mut(size)) {
                put_reloc32(record, r, !layout.rel)?;
            }
            copy_output(out, offset, &bytes, "32-bit relocation table")?;
        } else {
            let bytes: &[u8] = bytemuck::cast_slice(relocations);
            copy_output(out, offset, bytes, "relocation table")?;
        }
    }
    for ((_, members), &group_offset) in layout.groups.iter().zip(&layout.group_offsets) {
        let mut offset = group_offset;
        copy_output(out, offset, &GRP_COMDAT.to_le_bytes(), "COMDAT group flags")?;
        offset = add(offset, 4, "COMDAT group member offset")?;
        for &member in members {
            copy_output(out, offset, &member.to_le_bytes(), "COMDAT group member")?;
            offset = add(offset, 4, "COMDAT group member offset")?;
        }
    }

    let narrowed: Vec<Sym32>;
    let symbols: &[u8] = if layout.class32 {
        narrowed = plan
            .syms
            .iter()
            .map(Sym32::try_from)
            .collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed)
    } else {
        bytemuck::cast_slice(&plan.syms)
    };
    copy_output(out, layout.tables.symbols, symbols, "symbol table")?;
    copy_output(
        out,
        layout.tables.strings,
        &plan.strtab,
        "symbol string table",
    )?;
    copy_output(
        out,
        layout.tables.section_names,
        &layout.names.table,
        "section-name string table",
    )?;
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
    files: &[FileRef<'_>],
    layout: &OutputLayout,
    arch: Arch,
    e_flags: u32,
    out: &mut [u8],
) -> Result<()> {
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = if layout.class32 {
        ELFCLASS32
    } else {
        ELFCLASS64
    };
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    if files.iter().any(|file| file.gnu_osabi) {
        ident[EI_OSABI] = ELFOSABI_GNU;
    }
    let header = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: arch.e_machine(),
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: layout.tables.section_headers,
        e_flags,
        e_ehsize: ehdr_size(arch) as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: shdr_size(arch) as u16,
        // Counts in the reserved range escape through section header zero.
        e_shnum: if layout.section_count >= SHN_LORESERVE as usize {
            0
        } else {
            layout.section_count as u16
        },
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

fn primary_section_headers(bin: &Bin<'_>, layout: &OutputLayout) -> Result<Vec<Shdr>> {
    let outsecs = &bin.outsecs.secs;
    let symbol_table_index = layout.symbol_table_index;
    let mut headers = vec![bytemuck::Zeroable::zeroed()];
    for ((signature, members), &offset) in layout.groups.iter().zip(&layout.group_offsets) {
        let group_size = add(
            4,
            byte_size(members.len(), 4, "COMDAT group section")?,
            "COMDAT group section size",
        )?;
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
    for (index, section) in outsecs.iter().enumerate() {
        let name = *layout
            .names
            .contents
            .get(index)
            .context("section-name layout is missing an output section")?;
        let offset = *layout
            .sections
            .get(index)
            .context("payload layout is missing an output section")?;
        headers.push(Shdr {
            sh_name: name,
            sh_type: section.sh_type,
            sh_flags: section.flags,
            sh_addr: section.addr,
            sh_offset: offset,
            sh_size: section.size,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: section.align,
            sh_entsize: section.entsize,
        });
    }
    headers.push(Shdr {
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
    });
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
        let name = *layout
            .names
            .relocations
            .get(index)
            .context("relocation-name layout is missing an output section")?;
        let output_section = outsecs
            .get(index)
            .context("relocation plan references a missing output section")?;
        let offset = *layout
            .relocations
            .get(index)
            .context("relocation layout is missing an output section")?;
        let target_index = *plan
            .shndx_of
            .get(index)
            .context("relocation plan is missing a target section index")?;
        headers.push(Shdr {
            sh_name: name,
            sh_type: if layout.rel { SHT_REL } else { SHT_RELA },
            // A relocation section is a member of the same COMDAT group as
            // its target and must carry SHF_GROUP as well.
            sh_flags: SHF_INFO_LINK | (output_section.flags & SHF_GROUP),
            sh_addr: 0,
            sh_offset: offset,
            sh_size: byte_size(
                relocations.len(),
                layout.relocation_entry_size,
                "relocation section",
            )?,
            sh_link: symbol_table_index,
            sh_info: target_index,
            sh_addralign: arch.word_size(),
            sh_entsize: layout.relocation_entry_size,
        });
    }
    Ok(())
}

fn append_table_headers(
    plan: &RelPlan,
    layout: &OutputLayout,
    arch: Arch,
    headers: &mut Vec<Shdr>,
) -> Result<()> {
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
        sh_size: u64::try_from(plan.strtab.len()).context("string-table size exceeds u64")?,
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
            .context("section-name table size exceeds u64")?,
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
    out: &mut [u8],
) -> Result<()> {
    let mut headers = primary_section_headers(bin, layout)?;
    // SHF_LINK_ORDER (ARM's `.ARM.exidx`, `__patchable_function_entries`)
    // names the section it describes, which is now an output section.
    let first = 1 + layout.groups.len();
    for (fi, obj) in files.iter().enumerate() {
        for (si, section) in obj.sections.iter().enumerate() {
            let placement = |index: usize| bin.placements[fi].get(index)?.out_sec.output_section();
            if section.sh_flags & SHF_LINK_ORDER != 0
                && let Some(out) = placement(si)
                && let Some(target) = placement(section.sh_link as usize)
            {
                headers[first + out.index()].sh_link = (first + target.index()) as u32;
            }
        }
    }
    append_relocation_headers(bin, plan, layout, arch, &mut headers)?;
    append_table_headers(plan, layout, arch, &mut headers)?;
    // Section header zero carries values that no longer fit in the ELF
    // header's reserved-range u16 fields.
    if layout.section_count >= SHN_LORESERVE as usize {
        headers[0].sh_size = layout.section_count as u64;
    }
    if layout.section_name_table_index >= SHN_LORESERVE as usize {
        headers[0].sh_link = u32::try_from(layout.section_name_table_index)
            .context("section-name table index exceeds u32")?;
    }
    if headers.len() != layout.section_count {
        bail!(
            "relocatable output planned {} section headers but built {}",
            layout.section_count,
            headers.len()
        );
    }
    let narrowed: Vec<Shdr32>;
    let bytes: &[u8] = if layout.class32 {
        narrowed = headers
            .iter()
            .map(Shdr32::try_from)
            .collect::<std::result::Result<_, _>>()?;
        bytemuck::cast_slice(&narrowed)
    } else {
        bytemuck::cast_slice(&headers)
    };
    copy_output(
        out,
        layout.tables.section_headers,
        bytes,
        "section-header table",
    )
}

pub fn write<'link>(
    storage: &'link LinkStorage,
    output: RelocatableOutput<'_>,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    bin: &Bin<'link>,
    arch: Arch,
    e_flags: u32,
) -> Result<()> {
    let (symbols, options) = (output.script_symbols, output.symbols);
    let mut plan = plan_relocatable(storage, files, resolution, bin, symbols, options)?;
    let layout = layout_output(&bin.outsecs.secs, &mut plan, arch)?;
    let script = output.script;
    let mut output = create_output(output, layout.tables.total)?;
    copy_section_contents(files, bin, &layout, arch, &mut output)?;
    write_script_bytes(script, bin, &layout, arch, &mut output)?;
    // SH-4 is RELA in form, but its objects keep the addend in place like
    // REL and say 0 in the record, which is what GNU ld and mold write.
    let sh4 = arch.is_sh4();
    if layout.rel || sh4 {
        bald_output_rel_addends::write_rel_addends(
            arch,
            &bin.outsecs.secs,
            &plan.out_relas,
            &layout.sections,
            &mut output,
        )?;
    }
    if sh4 {
        plan.out_relas
            .iter_mut()
            .flatten()
            .for_each(|r| r.r_addend = 0);
    }
    write_synthetic_sections(bin, &layout, &mut output)?;
    write_payload_tables(&plan, &layout, &mut output)?;
    write_elf_header(files, &layout, arch, e_flags, &mut output)?;
    write_section_headers(files, bin, &plan, &layout, arch, &mut output)?;
    if arch.big_endian() {
        swap_tables(bin, &plan, &layout, &mut output)?;
    }
    Ok(())
}

/// A script's `BYTE`-family data and `=fill`/`FILL` padding, which GNU ld
/// writes into a relocatable output as it does into an executable. The
/// values cannot name symbols here: nothing has an address to give them.
fn write_script_bytes(
    script: Option<&Sections>,
    bin: &Bin<'_>,
    layout: &OutputLayout,
    arch: Arch,
    out: &mut [u8],
) -> Result<()> {
    let Some(sc) = script else { return Ok(()) };
    let outsecs = &bin.outsecs.secs;
    let page = arch.default_max_page_size();
    let data = symbol_free_data_writes(sc, outsecs, &bin.script_data, page)?;
    for write in bin.script_fills.iter().chain(&data) {
        let index = write.out_sec.index();
        if outsecs.get(index).is_none_or(OutputSection::is_nobits) || write.plen == 0 {
            continue;
        }
        let start = *layout
            .sections
            .get(index)
            .context("script write names a missing output section")?;
        let width = usize::try_from(write.len).context("script write exceeds usize")?;
        let range = output_range(out.len(), start + write.offset, width, "script data")?;
        // Stored little-endian; a big-endian target writes it reversed.
        let mut value = write.pattern;
        let pattern = &mut value[..usize::from(write.plen)];
        if arch.big_endian() {
            pattern.reverse();
        }
        for (i, byte) in out[range].iter_mut().enumerate() {
            *byte = pattern[i % pattern.len()];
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
    table(
        layout.tables.section_headers,
        layout.section_count,
        class.shdr,
    )?;
    table(layout.tables.symbols, plan.syms.len(), class.sym)?;
    let relocation = if layout.rel { class.rel } else { class.rela };
    for (section, relocations) in plan.out_relas.iter().enumerate() {
        table(layout.relocations[section], relocations.len(), relocation)?;
    }
    for ((_, members), &offset) in layout.groups.iter().zip(&layout.group_offsets) {
        table(offset, 1 + members.len(), &[4])?;
    }
    if let Some(indices) = &plan.sym_xindex {
        table(layout.tables.extended_indices, indices.len(), &[4])?;
    }
    // No big-endian target has program properties to merge into a note.
    debug_assert!(bin.metadata.gnu_property.is_none());
    out[bald_elf::EI_DATA] = bald_elf::ELFDATA2MSB;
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

    #[test]
    fn output_ranges_reject_offset_and_end_overflow() {
        let offset = output_range(8, u64::MAX, 1, "test").unwrap_err();
        assert!(offset.to_string().contains("usize"), "{offset}");

        let end = output_range(8, 7, 2, "test").unwrap_err();
        assert!(end.to_string().contains("exceeds"), "{end}");
    }
}
