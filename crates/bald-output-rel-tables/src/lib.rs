//! Partial-link table representation, including LLVM's target-independent REL pairs.
use anyhow::Result;
use bald_elf_abi::{Rela, put_reloc32};
use bald_elf_types::SHT_LLVM_CALL_GRAPH_PROFILE;
use bald_layout_merge_types::OutputSection;
use bald_output_rel_copy::{bounds::output_range, image::Image};
#[inline]
pub fn is_rel(native: bool, section: &OutputSection) -> bool {
    native || section.sh_type == SHT_LLVM_CALL_GRAPH_PROFILE
}
#[inline]
pub fn entry_size(native: u64, class32: bool, section: &OutputSection) -> u64 {
    if section.sh_type == SHT_LLVM_CALL_GRAPH_PROFILE {
        if class32 { 8 } else { 16 }
    } else {
        native
    }
}
pub fn write_relocations(
    out: &mut Image,
    offset: u64,
    records: &[Rela],
    section: &OutputSection,
    class32: bool,
    native_rel: bool,
    native_size: u64,
) -> Result<()> {
    let rel = is_rel(native_rel, section);
    let width = entry_size(native_size, class32, section) as usize;
    if class32 || rel {
        let mut bytes = vec![0; records.len() * width];
        for (record, bytes) in records.iter().zip(bytes.chunks_exact_mut(width)) {
            if class32 {
                put_reloc32(bytes, record, !rel)?;
            } else {
                bytes[..8].copy_from_slice(&record.r_offset.to_le_bytes());
                bytes[8..].copy_from_slice(&record.r_info.to_le_bytes());
            }
        }
        let range = output_range(out.len(), offset, bytes.len(), "relocation table")?;
        out.copy(range, &bytes, true);
    } else {
        let bytes = bytemuck::cast_slice(records);
        let range = output_range(out.len(), offset, bytes.len(), "relocation table")?;
        out.copy(range, bytes, true);
    }
    Ok(())
}

fn name_offset(table: &[u8], what: &str) -> Result<u32> {
    u32::try_from(table.len()).map_err(|error| {
        bald_error::implementation::integer_context_message(
            error,
            format!("{what} offset exceeds u32"),
        )
    })
}
pub struct SectionNames {
    pub table: Vec<u8>,
    pub contents: Vec<u32>,
    pub relocations: Vec<u32>,
    pub stack_note: u32,
    pub group: u32,
    pub symbols: u32,
    pub strings: u32,
    pub section_names: u32,
    pub extended_indices: u32,
}
pub fn build_section_names(
    outsecs: &[OutputSection],
    relocations: &[Vec<Rela>],
    rel: bool,
    needs_extended_indices: bool,
) -> Result<SectionNames> {
    if relocations.len() != outsecs.len() {
        return Err(bald_error::implementation::message(format!(
            "relocatable section-name plan has {} sections but {} relocation lists",
            outsecs.len(),
            relocations.len()
        )));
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
        table.extend_from_slice(if is_rel(rel, section) {
            b".rel".as_slice()
        } else {
            b".rela"
        });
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
