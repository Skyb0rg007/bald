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
    Arch, EI_OSABI, ELF_MAGIC, ELFCLASS64, ELFDATA2LSB, ELFOSABI_GNU, ET_REL, EV_CURRENT,
    GRP_COMDAT, NT_GNU_PROPERTY_TYPE_0, SHF_EXECINSTR, SHF_GROUP, SHF_INFO_LINK, SHN_LORESERVE,
    SHN_XINDEX, SHT_GROUP, SHT_PROGBITS, SHT_REL, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
    SHT_SYMTAB_SHNDX, code_fill, i386_rel_addend_width,
};
use bald_elf_abi::{Ehdr, Ehdr32, REL32_SIZE, Rel32, Rela, Shdr, Shdr32, Sym32};
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{DROPPED, EHDR_SIZE, ehdr_size, shdr_size, sym_size};
use bald_output_rel_plan::{RelPlan, plan as plan_relocatable};
use bald_resolve_types::Resolution;
use std::path::Path;

fn align_up(v: u64, align: u64) -> u64 {
    let a = align.max(1);
    (v + a - 1) & !(a - 1)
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
    relocation_entry_size: u64,
    section_count: usize,
    section_name_table_index: usize,
    needs_extended_indices: bool,
}

impl OutputLayout {
    fn symbol_table_index(&self) -> u32 {
        (self.section_count - 3 - self.needs_extended_indices as usize) as u32
    }
}

fn build_section_names(
    outsecs: &[OutputSection],
    relocations: &[Vec<Rela>],
    class32: bool,
    needs_extended_indices: bool,
) -> SectionNames {
    let mut table = vec![0];
    let mut contents = Vec::with_capacity(outsecs.len());
    for section in outsecs {
        contents.push(table.len() as u32);
        table.extend_from_slice(&section.name);
        table.push(0);
    }
    let stack_note = table.len() as u32;
    table.extend_from_slice(b".note.GNU-stack\0");
    let group = table.len() as u32;
    table.extend_from_slice(b".group\0");
    let mut relocation_names = Vec::with_capacity(outsecs.len());
    for (index, section) in outsecs.iter().enumerate() {
        if relocations[index].is_empty() {
            relocation_names.push(0);
            continue;
        }
        relocation_names.push(table.len() as u32);
        // The section name must advertise the table representation a reader
        // will decode: i386 uses REL, every 64-bit target uses RELA.
        table.extend_from_slice(if class32 {
            b".rel".as_slice()
        } else {
            b".rela"
        });
        table.extend_from_slice(&section.name);
        table.push(0);
    }
    let symbols = table.len() as u32;
    table.extend_from_slice(b".symtab\0");
    let strings = table.len() as u32;
    table.extend_from_slice(b".strtab\0");
    let section_names = table.len() as u32;
    table.extend_from_slice(b".shstrtab\0");
    let extended_indices = table.len() as u32;
    if needs_extended_indices {
        table.extend_from_slice(b".symtab_shndx\0");
    }
    SectionNames {
        table,
        contents,
        relocations: relocation_names,
        stack_note,
        group,
        symbols,
        strings,
        section_names,
        extended_indices,
    }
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
) -> PayloadLayout {
    let mut offset = ehdr_size(arch);
    let mut sections = Vec::with_capacity(plan.n_content);
    for section in outsecs {
        if section.is_nobits() {
            sections.push(offset);
        } else {
            offset = align_up(offset, section.align);
            sections.push(offset);
            offset += section.size;
        }
    }
    offset = align_up(offset, 8);
    let mut relocations = Vec::with_capacity(plan.n_content);
    for entries in &plan.out_relas {
        relocations.push(offset);
        offset += entries.len() as u64 * relocation_entry_size;
    }

    let first_relocation_index = (1 + plan.n_groups + plan.n_content + 1) as u32;
    let mut relocation_section_indices = vec![None; plan.n_content];
    let mut next_relocation_index = first_relocation_index;
    for (index, entries) in plan.out_relas.iter().enumerate() {
        if !entries.is_empty() {
            relocation_section_indices[index] = Some(next_relocation_index);
            next_relocation_index += 1;
        }
    }
    let groups = plan
        .groups
        .iter_mut()
        .map(|group| {
            let mut members = std::mem::take(&mut group.members);
            members.extend(
                group
                    .rela_members
                    .iter()
                    .filter_map(|&index| relocation_section_indices[index]),
            );
            (group.sig_sym, members)
        })
        .collect::<Vec<_>>();
    offset = align_up(offset, 4);
    let mut group_offsets = Vec::with_capacity(groups.len());
    for (_, members) in &groups {
        group_offsets.push(offset);
        offset += 4 + members.len() as u64 * 4;
    }
    PayloadLayout {
        sections,
        relocations,
        groups,
        group_offsets,
        end: offset,
    }
}

fn layout_output(outsecs: &[OutputSection], plan: &mut RelPlan, arch: Arch) -> OutputLayout {
    let class32 = arch.is_32bit();
    let needs_extended_indices = plan.sym_xindex.is_some();
    let relocation_entry_size = if class32 {
        REL32_SIZE
    } else {
        std::mem::size_of::<Rela>() as u64
    };
    let names = build_section_names(outsecs, &plan.out_relas, class32, needs_extended_indices);
    let payload = layout_payload(outsecs, plan, arch, relocation_entry_size);

    let symbol_offset = align_up(payload.end, 8);
    let symbol_size = plan.syms.len() as u64 * sym_size(arch);
    let string_offset = symbol_offset + symbol_size;
    let section_name_offset = string_offset + plan.strtab.len() as u64;
    let extended_index_offset = align_up(section_name_offset + names.table.len() as u64, 4);
    let extended_index_size = if needs_extended_indices {
        (plan.syms.len() * 4) as u64
    } else {
        0
    };
    let section_header_offset = align_up(extended_index_offset + extended_index_size, 8);
    let relocation_section_count = plan
        .out_relas
        .iter()
        .filter(|entries| !entries.is_empty())
        .count();
    let section_count = 1
        + plan.n_groups
        + plan.n_content
        + 1
        + relocation_section_count
        + 3
        + needs_extended_indices as usize;
    let section_name_table_index = section_count - 1 - needs_extended_indices as usize;
    let total = section_header_offset + section_count as u64 * shdr_size(arch);

    OutputLayout {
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
        relocation_entry_size,
        section_count,
        section_name_table_index,
        needs_extended_indices,
    }
}
struct EmitContext<'a, 'link> {
    files: &'a [FileRef<'link>],
    bin: &'a Bin<'link>,
    plan: &'a RelPlan,
    layout: &'a OutputLayout,
    arch: Arch,
    e_flags: u32,
}

/// The path and ownership capability for one relocatable output.
#[derive(Clone, Copy)]
pub struct RelocatableOutput<'a> {
    pub path: &'a Path,
    pub transaction: &'a bald_output_io::OutputTransaction,
}

fn create_output(
    path: &Path,
    size: u64,
    output_transaction: &bald_output_io::OutputTransaction,
) -> Result<memmap2::MmapMut> {
    let (file, _) = bald_output_io::open_regular_output(path, output_transaction)?;
    file.set_len(size)?;
    unsafe { memmap2::MmapMut::map_mut(&file) }
        .with_context(|| format!("cannot mmap output file {}", path.display()))
}

fn copy_section_contents(context: &EmitContext<'_, '_>, out: &mut [u8]) -> Result<()> {
    let outsecs = &context.bin.outsecs.secs;
    // Fill alignment gaps in executable sections with instructions rather
    // than zero bytes, which can desynchronise objtool's decoder.
    let mut filled = vec![0u64; outsecs.len()];
    for (file_index, object) in context.files.iter().enumerate() {
        for (section_index, placement) in context.bin.placements[file_index].iter().enumerate() {
            if placement.out_sec == DROPPED {
                continue;
            }
            let output_section = &outsecs[placement.out_sec.output_index()];
            if output_section.is_nobits() {
                continue;
            }
            let bytes = object.section_bytes(section_index)?;
            let destination = (context.layout.sections[placement.out_sec.output_index()]
                + placement.offset) as usize;
            if output_section.flags & SHF_EXECINSTR != 0 {
                let gap = &mut filled[placement.out_sec.output_index()];
                if placement.offset > *gap {
                    let start =
                        (context.layout.sections[placement.out_sec.output_index()] + *gap) as usize;
                    code_fill(context.arch, &mut out[start..destination]);
                }
                *gap = (*gap).max(placement.offset + bytes.len() as u64);
            }
            out[destination..destination + bytes.len()].copy_from_slice(bytes);
        }
    }
    Ok(())
}

fn write_i386_addends(context: &EmitContext<'_, '_>, out: &mut [u8]) -> Result<()> {
    if !context.layout.class32 {
        return Ok(());
    }
    let outsecs = &context.bin.outsecs.secs;
    // REL carries its addend in the relocated field. Section concatenation
    // may have rebased a section-symbol addend, so write the final value back
    // before narrowing the planned RELA-shaped records.
    for (section_index, relocations) in context.plan.out_relas.iter().enumerate() {
        if outsecs[section_index].is_nobits() {
            if relocations.iter().any(|relocation| {
                i386_rel_addend_width(relocation.rtype()).is_some() && relocation.r_addend != 0
            }) {
                bail!(
                    "cannot encode a nonzero i386 REL addend in NOBITS section {}",
                    String::from_utf8_lossy(&outsecs[section_index].name)
                );
            }
            continue;
        }
        for relocation in relocations {
            let Some(width) = i386_rel_addend_width(relocation.rtype()) else {
                continue;
            };
            let relocation_offset = relocation.r_offset;
            let at = (context.layout.sections[section_index] + relocation_offset) as usize;
            let field = out.get_mut(at..at + width).ok_or_else(|| {
                anyhow::anyhow!(
                    "i386 relocation at {:#x} is outside section {}",
                    relocation_offset,
                    String::from_utf8_lossy(&outsecs[section_index].name)
                )
            })?;
            match width {
                1 => field[0] = relocation.r_addend as u8,
                2 => field.copy_from_slice(&(relocation.r_addend as u16).to_le_bytes()),
                4 => field.copy_from_slice(&(relocation.r_addend as u32).to_le_bytes()),
                _ => unreachable!(),
            }
        }
    }
    Ok(())
}

fn write_synthetic_sections(context: &EmitContext<'_, '_>, out: &mut [u8]) {
    if let Some(section) = context.bin.gnu_property_sec {
        let offset = context.layout.sections[section.index()] as usize;
        out[offset..offset + 4].copy_from_slice(&4u32.to_le_bytes());
        out[offset + 4..offset + 8]
            .copy_from_slice(&(context.bin.gnu_properties.len() as u32 * 16).to_le_bytes());
        out[offset + 8..offset + 12].copy_from_slice(&NT_GNU_PROPERTY_TYPE_0.to_le_bytes());
        out[offset + 12..offset + 16].copy_from_slice(b"GNU\0");
        for (index, &(property_type, value)) in context.bin.gnu_properties.iter().enumerate() {
            let property_offset = offset + 16 + index * 16;
            out[property_offset..property_offset + 4].copy_from_slice(&property_type.to_le_bytes());
            out[property_offset + 4..property_offset + 8].copy_from_slice(&4u32.to_le_bytes());
            out[property_offset + 8..property_offset + 12].copy_from_slice(&value.to_le_bytes());
        }
    }
    if let (Some(section), Some(attributes)) = (
        context.bin.riscv_attributes_sec,
        &context.bin.riscv_attributes,
    ) {
        let offset = context.layout.sections[section.index()] as usize;
        out[offset..offset + attributes.len()].copy_from_slice(attributes);
    }
}

fn write_payload_tables(context: &EmitContext<'_, '_>, out: &mut [u8]) -> Result<()> {
    for (section_index, relocations) in context.plan.out_relas.iter().enumerate() {
        let offset = context.layout.relocations[section_index] as usize;
        if context.layout.class32 {
            let narrowed = relocations
                .iter()
                .map(Rel32::try_from)
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let bytes: &[u8] = bytemuck::cast_slice(&narrowed);
            out[offset..offset + bytes.len()].copy_from_slice(bytes);
        } else {
            let bytes: &[u8] = bytemuck::cast_slice(relocations);
            out[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
    }
    for ((_, members), &group_offset) in context
        .layout
        .groups
        .iter()
        .zip(&context.layout.group_offsets)
    {
        let mut offset = group_offset as usize;
        out[offset..offset + 4].copy_from_slice(&GRP_COMDAT.to_le_bytes());
        offset += 4;
        for &member in members {
            out[offset..offset + 4].copy_from_slice(&member.to_le_bytes());
            offset += 4;
        }
    }

    if context.layout.class32 {
        let narrowed = context
            .plan
            .syms
            .iter()
            .map(Sym32::try_from)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let bytes: &[u8] = bytemuck::cast_slice(&narrowed);
        let offset = context.layout.tables.symbols as usize;
        out[offset..offset + bytes.len()].copy_from_slice(bytes);
    } else {
        let bytes: &[u8] = bytemuck::cast_slice(&context.plan.syms);
        let offset = context.layout.tables.symbols as usize;
        out[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    let string_offset = context.layout.tables.strings as usize;
    out[string_offset..string_offset + context.plan.strtab.len()]
        .copy_from_slice(&context.plan.strtab);
    let name_offset = context.layout.tables.section_names as usize;
    out[name_offset..name_offset + context.layout.names.table.len()]
        .copy_from_slice(&context.layout.names.table);
    if let Some(extended_indices) = &context.plan.sym_xindex {
        for (index, &value) in extended_indices.iter().enumerate() {
            let offset = context.layout.tables.extended_indices as usize + index * 4;
            out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    Ok(())
}

fn write_elf_header(context: &EmitContext<'_, '_>, out: &mut [u8]) -> Result<()> {
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    if context.files.iter().any(|file| file.gnu_osabi) {
        ident[EI_OSABI] = ELFOSABI_GNU;
    }
    let header = Ehdr {
        e_ident: ident,
        e_type: ET_REL,
        e_machine: context.arch.e_machine(),
        e_version: 1,
        e_entry: 0,
        e_phoff: 0,
        e_shoff: context.layout.tables.section_headers,
        e_flags: context.e_flags,
        e_ehsize: ehdr_size(context.arch) as u16,
        e_phentsize: 0,
        e_phnum: 0,
        e_shentsize: shdr_size(context.arch) as u16,
        // Counts in the reserved range escape through section header zero.
        e_shnum: if context.layout.section_count >= SHN_LORESERVE as usize {
            0
        } else {
            context.layout.section_count as u16
        },
        e_shstrndx: if context.layout.section_name_table_index >= SHN_LORESERVE as usize {
            SHN_XINDEX
        } else {
            context.layout.section_name_table_index as u16
        },
    };
    if context.layout.class32 {
        let header = Ehdr32::try_from(&header)?;
        out[..ehdr_size(context.arch) as usize].copy_from_slice(bytemuck::bytes_of(&header));
    } else {
        out[..EHDR_SIZE as usize].copy_from_slice(bytemuck::bytes_of(&header));
    }
    Ok(())
}

fn primary_section_headers(context: &EmitContext<'_, '_>) -> Vec<Shdr> {
    let outsecs = &context.bin.outsecs.secs;
    let symbol_table_index = context.layout.symbol_table_index();
    let mut headers = vec![bytemuck::Zeroable::zeroed()];
    for ((signature, members), &offset) in context
        .layout
        .groups
        .iter()
        .zip(&context.layout.group_offsets)
    {
        headers.push(Shdr {
            sh_name: context.layout.names.group,
            sh_type: SHT_GROUP,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: offset,
            sh_size: 4 + members.len() as u64 * 4,
            sh_link: symbol_table_index,
            sh_info: *signature,
            sh_addralign: 4,
            sh_entsize: 4,
        });
    }
    for (index, section) in outsecs.iter().enumerate() {
        headers.push(Shdr {
            sh_name: context.layout.names.contents[index],
            sh_type: section.sh_type,
            sh_flags: section.flags,
            sh_addr: 0,
            sh_offset: context.layout.sections[index],
            sh_size: section.size,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: section.align,
            sh_entsize: section.entsize,
        });
    }
    headers.push(Shdr {
        sh_name: context.layout.names.stack_note,
        sh_type: SHT_PROGBITS,
        sh_flags: if context.bin.stack_exec {
            SHF_EXECINSTR
        } else {
            0
        },
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    headers
}

fn append_relocation_headers(context: &EmitContext<'_, '_>, headers: &mut Vec<Shdr>) {
    let outsecs = &context.bin.outsecs.secs;
    let symbol_table_index = context.layout.symbol_table_index();
    for (index, relocations) in context.plan.out_relas.iter().enumerate() {
        if relocations.is_empty() {
            continue;
        }
        headers.push(Shdr {
            sh_name: context.layout.names.relocations[index],
            sh_type: if context.layout.class32 {
                SHT_REL
            } else {
                SHT_RELA
            },
            // A relocation section is a member of the same COMDAT group as
            // its target and must carry SHF_GROUP as well.
            sh_flags: SHF_INFO_LINK | (outsecs[index].flags & SHF_GROUP),
            sh_addr: 0,
            sh_offset: context.layout.relocations[index],
            sh_size: relocations.len() as u64 * context.layout.relocation_entry_size,
            sh_link: symbol_table_index,
            sh_info: context.plan.shndx_of[index],
            sh_addralign: context.arch.word_size(),
            sh_entsize: context.layout.relocation_entry_size,
        });
    }
}

fn append_table_headers(context: &EmitContext<'_, '_>, headers: &mut Vec<Shdr>) {
    let symbol_table_index = context.layout.symbol_table_index();
    headers.push(Shdr {
        sh_name: context.layout.names.symbols,
        sh_type: SHT_SYMTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: context.layout.tables.symbols,
        sh_size: context.layout.tables.symbol_size,
        sh_link: symbol_table_index + 1,
        sh_info: context.plan.first_global,
        sh_addralign: context.arch.word_size(),
        sh_entsize: sym_size(context.arch),
    });
    headers.push(Shdr {
        sh_name: context.layout.names.strings,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: context.layout.tables.strings,
        sh_size: context.plan.strtab.len() as u64,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    headers.push(Shdr {
        sh_name: context.layout.names.section_names,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: context.layout.tables.section_names,
        sh_size: context.layout.names.table.len() as u64,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    if context.layout.needs_extended_indices {
        headers.push(Shdr {
            sh_name: context.layout.names.extended_indices,
            sh_type: SHT_SYMTAB_SHNDX,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: context.layout.tables.extended_indices,
            sh_size: context.layout.tables.extended_indices_size,
            sh_link: symbol_table_index,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 4,
        });
    }
}

fn write_section_headers(context: &EmitContext<'_, '_>, out: &mut [u8]) -> Result<()> {
    let mut headers = primary_section_headers(context);
    append_relocation_headers(context, &mut headers);
    append_table_headers(context, &mut headers);
    // Section header zero carries values that no longer fit in the ELF
    // header's reserved-range u16 fields.
    if context.layout.section_count >= SHN_LORESERVE as usize {
        headers[0].sh_size = context.layout.section_count as u64;
    }
    if context.layout.section_name_table_index >= SHN_LORESERVE as usize {
        headers[0].sh_link = context.layout.section_name_table_index as u32;
    }
    debug_assert_eq!(
        headers.len(),
        context.layout.section_count,
        "section header count"
    );
    let offset = context.layout.tables.section_headers as usize;
    if context.layout.class32 {
        let narrowed = headers
            .iter()
            .map(Shdr32::try_from)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let bytes: &[u8] = bytemuck::cast_slice(&narrowed);
        out[offset..offset + bytes.len()].copy_from_slice(bytes);
    } else {
        let bytes: &[u8] = bytemuck::cast_slice(&headers);
        out[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    Ok(())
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
    let mut plan = plan_relocatable(storage, files, resolution, bin)?;
    let layout = layout_output(&bin.outsecs.secs, &mut plan, arch);
    let mut output = create_output(output.path, layout.tables.total, output.transaction)?;
    let context = EmitContext {
        files,
        bin,
        plan: &plan,
        layout: &layout,
        arch,
        e_flags,
    };
    copy_section_contents(&context, &mut output)?;
    write_i386_addends(&context, &mut output)?;
    write_synthetic_sections(&context, &mut output);
    write_payload_tables(&context, &mut output)?;
    write_elf_header(&context, &mut output)?;
    write_section_headers(&context, &mut output)?;
    Ok(())
}
