//! PE CodeView and PDB data collection.

use anyhow::{Context, Result};
use bald_coff::{
    CoffObject, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION, IMAGE_REL_ARM64_ADDR32NB,
    IMAGE_REL_ARM64_SECREL, IMAGE_REL_ARM64_SECTION, IMAGE_SCN_CNT_CODE, IMAGE_SYM_CLASS_EXTERNAL,
};
use bald_pe_pdb as pdb;
use bald_pe_write_plan::{Def, OutSec, Placement};
use rustc_hash::{FxHashMap, FxHashSet};
use std::ops::Range;

fn checked_range(start: usize, width: usize, what: &str) -> Result<Range<usize>> {
    bald_arithmetic::checked_range(start, width)
        .with_context(|| format!("{what} range overflows usize"))
}

pub fn collect_pdb_modules(
    objects: &[CoffObject],
    placements: &[Vec<Placement>],
    defs: &FxHashMap<&[u8], Def>,
    local_rva: &[Vec<Option<u64>>],
    outsecs: &[OutSec],
    out_to_pe_section: &[u16],
) -> Result<Vec<pdb::Module>> {
    let relocation_context = DebugRelocationContext {
        placements,
        definitions: defs,
        local_rvas: local_rva,
        output_sections: outsecs,
        pe_section_numbers: out_to_pe_section,
    };
    let mut modules = Vec::with_capacity(objects.len());
    for (oi, object) in objects.iter().enumerate() {
        let object_rvas = local_rva
            .get(oi)
            .with_context(|| format!("{}: PDB symbol state is missing object {oi}", object.name))?;
        let object_placements = placements.get(oi).with_context(|| {
            format!(
                "{}: PDB placement state is missing object {oi}",
                object.name
            )
        })?;
        let mut symbols = Vec::new();
        let mut seen = FxHashSet::default();
        for (sym_index, sym) in object.symbols.iter().enumerate() {
            if sym.storage_class != IMAGE_SYM_CLASS_EXTERNAL || sym.section_number <= 0 {
                continue;
            }
            let Some(rva) = object_rvas.get(sym_index).copied().with_context(|| {
                format!(
                    "{}: PDB symbol state is missing symbol {sym_index}",
                    object.name
                )
            })?
            else {
                continue;
            };
            let name = object.symbol_name(sym);
            if defs.get(name).is_none_or(|def| def.rva != rva) || !seen.insert(name) {
                continue;
            }
            let input_section = sym.section_number as usize - 1;
            let out = object_placements
                .get(input_section)
                .with_context(|| {
                    format!(
                        "{}: PDB symbol names missing input section {}",
                        object.name, sym.section_number
                    )
                })?
                .out;
            let section = *out_to_pe_section.get(out.index()).with_context(|| {
                format!(
                    "{}: PDB symbol references missing output section {}",
                    object.name,
                    out.index()
                )
            })?;
            if section == 0 {
                continue;
            }
            let output = outsecs.get(out.index()).with_context(|| {
                format!(
                    "{}: PDB symbol references missing output section {}",
                    object.name,
                    out.index()
                )
            })?;
            let offset = rva
                .checked_sub(output.rva)
                .and_then(|value| u32::try_from(value).ok())
                .with_context(|| {
                    format!(
                        "{}: symbol `{}` has an invalid PDB section offset",
                        object.name,
                        String::from_utf8_lossy(name)
                    )
                })?;
            symbols.push(pdb::PublicSymbol {
                name: String::from_utf8_lossy(name).into_owned(),
                section,
                offset,
                function: sym.sym_type & 0x20 != 0 || output.chars & IMAGE_SCN_CNT_CODE != 0,
            });
        }

        let mut module = pdb::Module {
            name: object.name.clone(),
            symbols,
            c13: Vec::new(),
            checksum_names: Vec::new(),
            sources: Vec::new(),
        };
        for (section_index, sh) in object.sections.iter().enumerate() {
            if object.section_name(sh) != b".debug$S" {
                continue;
            }
            let mut debug = object.section_data(sh).to_vec();
            relocate_debug_section(object, section_index, &mut debug, oi, &relocation_context)?;
            append_c13_lines(&debug, &mut module)?;
        }
        modules.push(module);
    }
    Ok(modules)
}

struct DebugRelocationContext<'a, 'data> {
    placements: &'a [Vec<Placement>],
    definitions: &'a FxHashMap<&'data [u8], Def>,
    local_rvas: &'a [Vec<Option<u64>>],
    output_sections: &'a [OutSec],
    pe_section_numbers: &'a [u16],
}

fn relocate_debug_section(
    object: &CoffObject,
    section_index: usize,
    debug: &mut [u8],
    object_index: usize,
    context: &DebugRelocationContext<'_, '_>,
) -> Result<()> {
    let local_rvas = context.local_rvas.get(object_index).with_context(|| {
        format!(
            "{}: debug symbol state is missing object {object_index}",
            object.name
        )
    })?;
    let placements = context.placements.get(object_index).with_context(|| {
        format!(
            "{}: debug placement state is missing object {object_index}",
            object.name
        )
    })?;
    for reloc in object.relocs(section_index) {
        let sym = object
            .symbols
            .get(reloc.symbol_index as usize)
            .with_context(|| {
                format!(
                    "{}: debug relocation names symbol {} but the table has {}",
                    object.name,
                    reloc.symbol_index,
                    object.symbols.len()
                )
            })?;
        let local_rva = local_rvas
            .get(reloc.symbol_index as usize)
            .with_context(|| {
                format!(
                    "{}: debug symbol state is missing symbol {}",
                    object.name, reloc.symbol_index
                )
            })?;
        let target = if let Some(rva) = *local_rva {
            let input = sym
                .section_number
                .checked_sub(1)
                .and_then(|section| usize::try_from(section).ok())
                .with_context(|| format!("{}: local debug target has no section", object.name))?;
            let out = placements
                .get(input)
                .with_context(|| {
                    format!(
                        "{}: local debug target names missing section {}",
                        object.name, sym.section_number
                    )
                })?
                .out;
            Some(Def { rva, out })
        } else {
            context.definitions.get(object.symbol_name(sym)).copied()
        };
        let Some(target) = target else {
            continue;
        };
        let at = reloc.virtual_address as usize;
        let section_number = *context
            .pe_section_numbers
            .get(target.out.index())
            .context("debug relocation target has no PE section number")?;
        let output_section = context
            .output_sections
            .get(target.out.index())
            .context("debug relocation target has no output section")?;
        let section_offset = target
            .rva
            .checked_sub(output_section.rva)
            .context("debug relocation target precedes its PE section")?;
        match (object.header.machine, reloc.rtype) {
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECREL)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECREL) => {
                let field = debug
                    .get_mut(checked_range(at, 4, "debug SECREL field")?)
                    .with_context(|| {
                        format!("{}: debug SECREL field is out of bounds", object.name)
                    })?;
                let addend = i32::from_le_bytes(field.try_into().unwrap());
                let value = u32::try_from(i128::from(section_offset) + i128::from(addend))
                    .context("debug SECREL relocation value exceeds 32 bits")?;
                field.copy_from_slice(&value.to_le_bytes());
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECTION)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECTION) => {
                let field = debug
                    .get_mut(checked_range(at, 2, "debug SECTION field")?)
                    .with_context(|| {
                        format!("{}: debug SECTION field is out of bounds", object.name)
                    })?;
                let addend = i16::from_le_bytes(field.try_into().unwrap());
                let value = u16::try_from(i32::from(section_number) + i32::from(addend))
                    .context("debug SECTION relocation value exceeds 16 bits")?;
                field.copy_from_slice(&value.to_le_bytes());
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB) => {
                let field = debug
                    .get_mut(checked_range(at, 4, "debug ADDR32NB field")?)
                    .with_context(|| {
                        format!("{}: debug ADDR32NB field is out of bounds", object.name)
                    })?;
                let addend = i32::from_le_bytes(field.try_into().unwrap());
                let value = u32::try_from(i128::from(target.rva) + i128::from(addend))
                    .context("debug ADDR32NB relocation value exceeds 32 bits")?;
                field.copy_from_slice(&value.to_le_bytes());
            }
            _ => {}
        }
    }
    Ok(())
}

fn append_c13_lines(debug: &[u8], module: &mut pdb::Module) -> Result<()> {
    if debug.get(..4) != Some(&4u32.to_le_bytes()) {
        return Ok(());
    }
    let mut subsections = Vec::new();
    let mut at = 4usize;
    while at < debug.len() {
        let header = debug
            .get(checked_range(at, 8, "CodeView debug subsection header")?)
            .context("truncated CodeView debug subsection header")?;
        let kind = bald_binary_read::read_u32_le(header, 0)
            .context("truncated CodeView debug subsection header")?;
        let len = bald_binary_read::read_u32_le(header, 4)
            .context("truncated CodeView debug subsection header")? as usize;
        let end = at
            .checked_add(8)
            .and_then(|value| value.checked_add(len))
            .context("CodeView debug subsection size overflow")?;
        let padded = end
            .checked_add(3)
            .map(|value| value & !3)
            .context("CodeView debug subsection padding overflows usize")?;
        let data_start = at
            .checked_add(8)
            .context("CodeView debug subsection offset overflows usize")?;
        let data = debug
            .get(data_start..end)
            .context("truncated CodeView debug subsection")?;
        subsections.push((kind, data));
        at = padded;
    }
    let strings = subsections
        .iter()
        .find_map(|(kind, data)| (*kind == 0xf3).then_some(*data))
        .unwrap_or(&[]);
    for (kind, data) in subsections {
        if kind != 0xf2 && kind != 0xf4 {
            continue;
        }
        let record = module.c13.len();
        module.c13.extend_from_slice(&kind.to_le_bytes());
        let data_len = u32::try_from(data.len()).context("CodeView subsection exceeds 4 GiB")?;
        module.c13.extend_from_slice(&data_len.to_le_bytes());
        module.c13.extend_from_slice(data);
        while !module.c13.len().is_multiple_of(4) {
            module.c13.push(0);
        }
        if kind != 0xf4 {
            continue;
        }
        let mut entry = 0usize;
        while entry < data.len() {
            let head = data
                .get(checked_range(entry, 6, "CodeView file-checksum header")?)
                .context("truncated CodeView file checksum")?;
            let name_offset = bald_binary_read::read_u32_le(head, 0)
                .context("truncated CodeView file checksum")?
                as usize;
            let checksum_size = head[4] as usize;
            let entry_size = 6usize
                .checked_add(checksum_size)
                .context("CodeView checksum size overflow")?
                .checked_add(3)
                .map(|size| size & !3)
                .context("CodeView checksum padding overflows usize")?;
            data.get(checked_range(entry, entry_size, "CodeView checksum bytes")?)
                .context("truncated CodeView checksum bytes")?;
            let source = c13_string(strings, name_offset);
            if !source.is_empty() {
                let source = String::from_utf8_lossy(source).into_owned();
                let patch = record
                    .checked_add(8)
                    .and_then(|offset| offset.checked_add(entry))
                    .context("CodeView checksum patch offset overflows usize")?;
                module.checksum_names.push((patch, source.clone()));
                if !module.sources.contains(&source) {
                    module.sources.push(source);
                }
            } else {
                let patch = record
                    .checked_add(8)
                    .and_then(|offset| offset.checked_add(entry))
                    .context("CodeView checksum patch offset overflows usize")?;
                module
                    .c13
                    .get_mut(checked_range(patch, 4, "CodeView checksum patch")?)
                    .context("CodeView checksum patch exceeds its subsection")?
                    .copy_from_slice(&0u32.to_le_bytes());
            }
            entry = entry
                .checked_add(entry_size)
                .context("CodeView checksum offset overflows usize")?;
        }
    }
    Ok(())
}

fn c13_string(strings: &[u8], offset: usize) -> &[u8] {
    let Some(rest) = strings.get(offset..) else {
        return &[];
    };
    &rest[..rest
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(rest.len())]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_module() -> pdb::Module {
        pdb::Module {
            name: "object.o".to_string(),
            symbols: Vec::new(),
            c13: Vec::new(),
            checksum_names: Vec::new(),
            sources: Vec::new(),
        }
    }

    #[test]
    fn checked_range_rejects_overflow() {
        let error = checked_range(usize::MAX, 1, "test").unwrap_err();
        assert!(error.to_string().contains("range overflows"), "{error}");
    }

    #[test]
    fn rejects_truncated_codeview_subsections() {
        let mut debug = Vec::from(4u32.to_le_bytes());
        debug.extend_from_slice(&0xf4u32.to_le_bytes());
        debug.extend_from_slice(&u32::MAX.to_le_bytes());

        let error = append_c13_lines(&debug, &mut empty_module()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("truncated CodeView debug subsection"),
            "{error}"
        );
    }

    #[test]
    fn rejects_truncated_codeview_checksums() {
        let mut debug = Vec::from(4u32.to_le_bytes());
        debug.extend_from_slice(&0xf4u32.to_le_bytes());
        debug.extend_from_slice(&8u32.to_le_bytes());
        debug.extend_from_slice(&[0, 0, 0, 0, u8::MAX, 0, 0, 0]);

        let error = append_c13_lines(&debug, &mut empty_module()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("truncated CodeView checksum bytes"),
            "{error}"
        );
    }
}
