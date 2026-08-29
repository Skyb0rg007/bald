//! PE CodeView and PDB data collection.

use anyhow::{Context, Result};
use bald_coff::{
    CoffObject, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR32NB,
    IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION, IMAGE_REL_ARM64_ADDR32NB,
    IMAGE_REL_ARM64_SECREL, IMAGE_REL_ARM64_SECTION, IMAGE_SCN_CNT_CODE, IMAGE_SYM_CLASS_EXTERNAL,
    SectionHeader,
};
use bald_pe_pdb as pdb;
use bald_pe_write_plan::{Def, OutSec, Placement};
use rustc_hash::{FxHashMap, FxHashSet};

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
        let mut symbols = Vec::new();
        let mut seen = FxHashSet::default();
        for (sym_index, sym) in object.symbols.iter().enumerate() {
            if sym.storage_class != IMAGE_SYM_CLASS_EXTERNAL || sym.section_number <= 0 {
                continue;
            }
            let Some(rva) = local_rva[oi][sym_index] else {
                continue;
            };
            let name = object.symbol_name(sym);
            if defs.get(name).is_none_or(|def| def.rva != rva) || !seen.insert(name) {
                continue;
            }
            let input_section = sym.section_number as usize - 1;
            let out = placements[oi][input_section].out;
            let section = out_to_pe_section[out.index()];
            if section == 0 {
                continue;
            }
            let offset = rva
                .checked_sub(outsecs[out.index()].rva)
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
                function: sym.sym_type & 0x20 != 0
                    || outsecs[out.index()].chars & IMAGE_SCN_CNT_CODE != 0,
            });
        }

        let mut module = pdb::Module {
            name: object.name.clone(),
            symbols,
            c13: Vec::new(),
            checksum_names: Vec::new(),
            sources: Vec::new(),
        };
        for sh in &object.sections {
            if object.section_name(sh) != b".debug$S" {
                continue;
            }
            let mut debug = object.section_data(sh).to_vec();
            relocate_debug_section(object, sh, &mut debug, oi, &relocation_context)?;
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
    section: &SectionHeader,
    debug: &mut [u8],
    object_index: usize,
    context: &DebugRelocationContext<'_, '_>,
) -> Result<()> {
    for reloc in object.relocs(section) {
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
        let target = if let Some(rva) =
            context.local_rvas[object_index][reloc.symbol_index as usize]
        {
            let input = usize::try_from(sym.section_number - 1)
                .with_context(|| format!("{}: local debug target has no section", object.name))?;
            let out = context.placements[object_index][input].out;
            Some(Def { rva, out })
        } else {
            context.definitions.get(object.symbol_name(sym)).copied()
        };
        let Some(target) = target else {
            continue;
        };
        let at = reloc.virtual_address as usize;
        let section_number = context.pe_section_numbers[target.out.index()];
        let section_offset = target
            .rva
            .checked_sub(context.output_sections[target.out.index()].rva)
            .context("debug relocation target precedes its PE section")?;
        match (object.header.machine, reloc.rtype) {
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECREL)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECREL) => {
                let field = debug.get_mut(at..at + 4).with_context(|| {
                    format!("{}: debug SECREL field is out of bounds", object.name)
                })?;
                let addend = u32::from_le_bytes(field.try_into().unwrap());
                let value = u32::try_from(section_offset)
                    .context("debug SECREL target exceeds 32-bit section offset")?;
                field.copy_from_slice(&addend.wrapping_add(value).to_le_bytes());
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECTION)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECTION) => {
                let field = debug.get_mut(at..at + 2).with_context(|| {
                    format!("{}: debug SECTION field is out of bounds", object.name)
                })?;
                let addend = u16::from_le_bytes(field.try_into().unwrap());
                field.copy_from_slice(&addend.wrapping_add(section_number).to_le_bytes());
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB) => {
                let field = debug.get_mut(at..at + 4).with_context(|| {
                    format!("{}: debug ADDR32NB field is out of bounds", object.name)
                })?;
                let addend = u32::from_le_bytes(field.try_into().unwrap());
                let value = u32::try_from(target.rva).context("debug RVA exceeds 32 bits")?;
                field.copy_from_slice(&addend.wrapping_add(value).to_le_bytes());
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
            .get(at..at + 8)
            .context("truncated CodeView debug subsection header")?;
        let kind = bald_binary_read::read_u32_le(header, 0)
            .context("truncated CodeView debug subsection header")?;
        let len = bald_binary_read::read_u32_le(header, 4)
            .context("truncated CodeView debug subsection header")? as usize;
        let end = at
            .checked_add(8)
            .and_then(|value| value.checked_add(len))
            .context("CodeView debug subsection size overflow")?;
        let padded = (end + 3) & !3;
        let data = debug
            .get(at + 8..end)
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
        module
            .c13
            .extend_from_slice(&(data.len() as u32).to_le_bytes());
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
                .get(entry..entry + 6)
                .context("truncated CodeView file checksum")?;
            let name_offset = bald_binary_read::read_u32_le(head, 0)
                .context("truncated CodeView file checksum")?
                as usize;
            let checksum_size = head[4] as usize;
            let entry_size = (6usize
                .checked_add(checksum_size)
                .context("CodeView checksum size overflow")?
                + 3)
                & !3;
            data.get(entry..entry + entry_size)
                .context("truncated CodeView checksum bytes")?;
            let source = c13_string(strings, name_offset);
            if !source.is_empty() {
                let source = String::from_utf8_lossy(source).into_owned();
                module
                    .checksum_names
                    .push((record + 8 + entry, source.clone()));
                if !module.sources.contains(&source) {
                    module.sources.push(source);
                }
            } else {
                module.c13[record + 8 + entry..record + 12 + entry]
                    .copy_from_slice(&0u32.to_le_bytes());
            }
            entry += entry_size;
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
