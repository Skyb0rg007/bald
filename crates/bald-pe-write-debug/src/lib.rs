//! PE CodeView and PDB data collection.

mod gc;

use anyhow::{Context, Result, bail};
use bald_binary_read::{read_u16_le, read_u32_le};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_COMDAT_SELECT_ANY, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_REL_AMD64_ADDR32NB, IMAGE_REL_AMD64_SECREL, IMAGE_REL_AMD64_SECTION,
    IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_ARM64_SECREL, IMAGE_REL_ARM64_SECTION, IMAGE_SCN_CNT_CODE,
    IMAGE_SYM_CLASS_EXTERNAL, is_codeview_type_section,
};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB, IMAGE_REL_I386_SECREL, IMAGE_REL_I386_SECTION,
};
use bald_output_field::Field;
use bald_pdb_model::{C13Patch, Module, PublicSymbol};
use bald_pe_comdat::{Comdat, comdat_info};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, NO_RVA, OutSec, Placement};
use rayon::prelude::*;
use std::ops::Range;

fn checked_range(start: usize, width: usize, what: &str) -> Result<Range<usize>> {
    bald_arithmetic::checked_range(start, width)
        .with_context(|| format!("{what} range overflows usize"))
}

fn relocation_field<'a, const N: usize>(
    debug: &'a mut [u8],
    at: usize,
    object_name: &str,
    name: &str,
) -> Result<Field<'a, N>> {
    Field::at(debug, at)
        .with_context(|| format!("{object_name}: debug {name} field is out of bounds"))
}

pub struct ModuleMetadata<'a, 'data> {
    pub record_patches: bool,
    pub patch_inputs: Option<&'a rustc_hash::FxHashSet<String>>,
    pub comdats: Option<&'a [Vec<Option<Comdat<'data>>>]>,
    /// Selected input symbol indices in each object's original symbol order.
    /// Invalidate these if an input definition is subsequently replaced.
    pub public_sources: Option<&'a [Vec<usize>]>,
    /// GNU ld's `--pdb` rule for public functions: any definition in a code
    /// section. Otherwise lld-link's: the COFF function type alone.
    pub code_publics: bool,
}

pub fn collect_pdb_modules_with_metadata<'a>(
    objects: &'a [CoffObject<'a>],
    placements: &[Vec<Placement>],
    defs: &NameMap<'_, Def>,
    local_rva: &[Vec<u64>],
    outsecs: &[OutSec],
    out_to_pe_section: &[u16],
    metadata: ModuleMetadata<'_, 'a>,
) -> Result<Vec<Module<'a>>> {
    let relocation_context = DebugRelocationContext {
        placements,
        definitions: defs,
        local_rvas: local_rva,
        output_sections: outsecs,
        pe_section_numbers: out_to_pe_section,
    };
    // Indexed collection retains object order for stable PDB stream numbers
    // and deterministic error selection while each module is independent.
    let modules: Vec<Result<Module<'a>>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            collect_pdb_module(
                object,
                object_index,
                &relocation_context,
                metadata.record_patches
                    && metadata
                        .patch_inputs
                        .is_none_or(|inputs| inputs.contains(&object.name)),
                metadata.comdats.map(|rows| rows[object_index].as_slice()),
                metadata
                    .public_sources
                    .map(|rows| rows[object_index].as_slice()),
                metadata.code_publics,
            )
        })
        .collect();
    modules.into_iter().collect()
}

fn collect_pdb_module<'a>(
    object: &'a CoffObject<'a>,
    object_index: usize,
    context: &DebugRelocationContext<'_, '_>,
    record_patches: bool,
    comdats: Option<&[Option<Comdat<'a>>]>,
    public_sources: Option<&[usize]>,
    code_publics: bool,
) -> Result<Module<'a>> {
    let (object_rvas, object_placements) = context.object(object, object_index, "PDB")?;
    let public_capacity =
        public_sources.map_or_else(|| object.defined_external_count(), <[_]>::len);
    let mut symbols = Vec::with_capacity(public_capacity);
    let count = public_sources.map_or(object.symbols.len(), <[_]>::len);
    for position in 0..count {
        let symbol_index = public_sources.map_or(position, |indices| indices[position]);
        let symbol = &object.symbols[symbol_index];
        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
            continue;
        }
        let rva = object_rvas.get(symbol_index).copied().with_context(|| {
            format!(
                "{}: PDB symbol state is missing symbol {symbol_index}",
                object.name
            )
        })?;
        if rva == NO_RVA {
            continue;
        }
        let name = object.symbol_name(symbol);
        if public_sources.is_none()
            && context
                .definitions
                .get(name)
                .is_none_or(|def| !def.is_source(object_index, symbol_index))
        {
            continue;
        }
        let input_section = symbol.section_number as usize - 1;
        let out = object_placements
            .get(input_section)
            .with_context(|| {
                format!(
                    "{}: PDB symbol names missing input section {}",
                    object.name, symbol.section_number
                )
            })?
            .out;
        let section = *context
            .pe_section_numbers
            .get(out.index())
            .with_context(|| {
                format!(
                    "{}: PDB symbol references missing output section {}",
                    object.name,
                    out.index()
                )
            })?;
        if section == 0 {
            continue;
        }
        let output = context.output_sections.get(out.index()).with_context(|| {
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
        symbols.push(PublicSymbol {
            name,
            section,
            offset,
            // lld-link's isFunctionDefinition(): the function type alone,
            // not the section (a MinGW import thunk has none). GNU ld's
            // `--pdb` takes the section instead.
            function: if code_publics {
                output.chars & IMAGE_SCN_CNT_CODE != 0
            } else {
                bald_coff_types::is_function_type(symbol.sym_type)
            },
        });
    }

    let mut module = Module {
        name: object.name.clone(),
        dbi_name: None,
        symbols,
        types: &[],
        codeview_symbols: Vec::new(),
        symbol_names: Vec::new(),
        inlinee_indices: Vec::new(),
        frame_data: Vec::new(),
        old_fpo: Vec::new(),
        c13: Vec::new(),
        c13_patches: Vec::new(),
        checksum_names: Vec::new(),
        sources: Vec::new(),
    };
    let parsed_comdats;
    let comdats = if let Some(comdats) = comdats {
        comdats
    } else {
        parsed_comdats = comdat_info(object)?;
        &parsed_comdats
    };
    let has_discarded_code_or_data = object_placements
        .iter()
        .enumerate()
        .any(|(index, placement)| placement.dropped && !object.is_droppable_section(index));
    // Function-level .debug$S contributions share the object's string table;
    // a FILESTATIC/DEFRANGE record need not be in the section defining it.
    let mut strings = &[][..];
    for (index, section) in object.sections.iter().enumerate() {
        if object.section_name_at(index) == b".debug$S"
            && let Some(table) = c13_strings(object.section_data(section))?
        {
            strings = table;
            break;
        }
    }
    let mut debug = Vec::new();
    for (section_index, section) in object.sections.iter().enumerate() {
        if is_codeview_type_section(object.section_name_at(section_index)) {
            if !module.types.is_empty() {
                bail!("{}: multiple CodeView type sections", object.name);
            }
            module.types = object.section_data(section);
            continue;
        }
        let fpo = object.section_name_at(section_index) == b".debug$F";
        if object.section_name_at(section_index) != b".debug$S" && !fpo {
            continue;
        }
        // Metadata itself is marked droppable from the PE image. Follow its
        // associative COMDAT to the code/data owner to decide PDB liveness.
        let mut owner = section_index;
        for depth in 0..=comdats.len() {
            if depth == comdats.len() {
                bail!("{}: cyclic debug COMDAT association", object.name);
            }
            match comdats[owner] {
                Some(Comdat::Associative { parent }) => owner = parent.index(),
                _ => break,
            }
        }
        if owner != section_index && object_placements[owner].dropped {
            continue;
        }
        let dead = if has_discarded_code_or_data {
            gc::dead_relocations(object, section_index, object_placements)?
        } else {
            Vec::new()
        };
        debug.clear();
        debug.extend_from_slice(object.section_data(section));
        relocate_debug_section(object, section_index, &mut debug, object_index, context)?;
        if fpo {
            // x86 FPO_DATA records, their RVAs relocated, go to the old FPO
            // stream as lld-link copies them; those of discarded code do not.
            for (index, record) in debug.as_chunks::<16>().0.iter().enumerate() {
                if dead.binary_search(&(index * 16)).is_err() {
                    module.old_fpo.extend_from_slice(record);
                }
            }
            continue;
        }
        if !dead.is_empty() {
            debug = gc::prune(&debug, &dead)?;
        }
        let before = module.c13_patches.len();
        append_c13_records(
            &debug,
            strings,
            &mut module,
            (record_patches
                && dead.is_empty()
                && !matches!(comdats[section_index], Some(Comdat::Leader { selection, .. })
                    if selection != IMAGE_COMDAT_SELECT_ANY))
            .then_some(section_index),
        )
        .with_context(|| format!("{}: collecting CodeView symbols", object.name))?;
        // A direct patch must never overwrite a relocation, even in unusual COFF inputs.
        let patches = module.c13_patches.split_off(before);
        module.c13_patches.extend(patches.into_iter().filter(|p| {
            !object.relocs(section_index).any(|r| {
                let at = r.virtual_address as usize;
                at < p.input + p.len && at.saturating_add(8) > p.input
            })
        }));
    }
    Ok(module)
}

struct DebugRelocationContext<'a, 'data> {
    placements: &'a [Vec<Placement>],
    definitions: &'a NameMap<'data, Def>,
    local_rvas: &'a [Vec<u64>],
    output_sections: &'a [OutSec],
    pe_section_numbers: &'a [u16],
}

impl<'a> DebugRelocationContext<'a, '_> {
    /// One object's local symbol RVAs and section placements; `state` names
    /// the consumer in the error for a missing object.
    fn object(
        &self,
        object: &CoffObject,
        object_index: usize,
        state: &str,
    ) -> Result<(&'a [u64], &'a [Placement])> {
        let rvas = self.local_rvas.get(object_index).with_context(|| {
            format!(
                "{}: {state} symbol state is missing object {object_index}",
                object.name
            )
        })?;
        let placements = self.placements.get(object_index).with_context(|| {
            format!(
                "{}: {state} placement state is missing object {object_index}",
                object.name
            )
        })?;
        Ok((rvas, placements))
    }
}

fn relocate_debug_section(
    object: &CoffObject,
    section_index: usize,
    debug: &mut [u8],
    object_index: usize,
    context: &DebugRelocationContext<'_, '_>,
) -> Result<()> {
    let (local_rvas, placements) = context.object(object, object_index, "debug")?;
    // CodeView emits SECREL/SECTION relocation pairs for the same record and
    // symbol. Keep the immediately preceding resolution so the second half of
    // each pair need not repeat symbol, placement, and definition lookups.
    let mut cached_target = None;
    for reloc in object.relocs(section_index) {
        let target = if let Some((symbol, target)) = cached_target
            && symbol == reloc.symbol
        {
            target
        } else {
            let sym = object.symbols.get(reloc.symbol.index()).with_context(|| {
                format!(
                    "{}: debug relocation names symbol {} but the table has {}",
                    object.name,
                    reloc.symbol.get(),
                    object.symbols.len()
                )
            })?;
            let local_rva = *local_rvas.get(reloc.symbol.index()).with_context(|| {
                format!(
                    "{}: debug symbol state is missing symbol {}",
                    object.name,
                    reloc.symbol.get()
                )
            })?;
            let target = if local_rva != NO_RVA {
                let input = sym
                    .section_number
                    .checked_sub(1)
                    .and_then(|section| usize::try_from(section).ok())
                    .with_context(|| {
                        format!("{}: local debug target has no section", object.name)
                    })?;
                let out = placements
                    .get(input)
                    .with_context(|| {
                        format!(
                            "{}: local debug target names missing section {}",
                            object.name, sym.section_number
                        )
                    })?
                    .out;
                Some(Def::synthetic(local_rva, out))
            } else {
                context.definitions.get(object.symbol_name(sym)).copied()
            };
            cached_target = Some((reloc.symbol, target));
            target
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
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECREL)
            | (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_SECREL) => {
                let mut field = relocation_field::<4>(debug, at, &object.name, "SECREL")?;
                let addend = field.read_signed_le();
                let value = u32::try_from(i128::from(section_offset) + i128::from(addend))
                    .context("debug SECREL relocation value exceeds 32 bits")?;
                field.write_le(value);
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_SECTION)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_SECTION)
            | (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_SECTION) => {
                let mut field = relocation_field::<2>(debug, at, &object.name, "SECTION")?;
                let addend = field.read_signed_le();
                let value = u16::try_from(i32::from(section_number) + i32::from(addend))
                    .context("debug SECTION relocation value exceeds 16 bits")?;
                field.write_le(value);
            }
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB)
            | (IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB) => {
                let mut field = relocation_field::<4>(debug, at, &object.name, "ADDR32NB")?;
                let addend = field.read_signed_le();
                let value = u32::try_from(i128::from(target.rva) + i128::from(addend))
                    .context("debug ADDR32NB relocation value exceeds 32 bits")?;
                field.write_le(value);
            }
            _ => {}
        }
    }
    Ok(())
}

fn c13_strings(debug: &[u8]) -> Result<Option<&[u8]>> {
    if debug.get(..4) != Some(&4u32.to_le_bytes()) {
        return Ok(None);
    }
    let mut at = 4usize;
    while at < debug.len() {
        let (kind, data, next) = c13_subsection_at(debug, at)?;
        if kind == 0xf3 {
            return Ok(Some(data));
        }
        at = next;
    }
    Ok(None)
}

// Only values copied verbatim into C13 are mutable. Preserve record counts,
// source IDs, checksum kinds/sizes, relocation addends and all type references.
fn direct_c13_ranges(kind: u32, data: &[u8]) -> Option<Vec<Range<usize>>> {
    let u32_at = |at| read_u32_le(data, at).map(|v| v as usize);
    let mut ranges = Vec::new();
    match kind {
        0xf2 => {
            data.get(..12)?;
            let columns = read_u16_le(data, 6)? & 1 != 0;
            let mut at = 12;
            while at < data.len() {
                let count = u32_at(at + 4)?;
                let size = u32_at(at + 8)?;
                let length = count.checked_mul(if columns { 12 } else { 8 })?;
                if size != 12usize.checked_add(length)? {
                    return None;
                }
                let end = at.checked_add(size)?;
                data.get(at..end)?;
                if length != 0 {
                    ranges.push(at + 12..end);
                }
                at = end;
            }
        }
        0xf4 => {
            let mut at = 0;
            while at < data.len() {
                let head = data.get(at..at.checked_add(6)?)?;
                let len = head[4] as usize;
                let end = at.checked_add(6)?.checked_add(len)?;
                data.get(at..end)?;
                if len != 0 {
                    ranges.push(at + 6..end);
                }
                at = end.checked_add(3)? & !3;
                data.get(..at)?;
            }
        }
        _ => {}
    }
    Some(ranges)
}

fn append_c13_records(
    debug: &[u8],
    strings: &[u8],
    module: &mut Module<'_>,
    section: Option<usize>,
) -> Result<()> {
    if debug.get(..4) != Some(&4u32.to_le_bytes()) {
        return Ok(());
    }
    let mut at = 4;
    while at < debug.len() {
        let (kind, data, next) = c13_subsection_at(debug, at)?;
        let input = at + 8;
        at = next;
        if kind == 0xf1 {
            append_symbols(data, strings, module)?;
            continue;
        }
        if kind == 0xf5 {
            // DEBUG_S_FRAMEDATA: the relocated RVA of the function, when the
            // size says it is there, and records relative to it.
            let (base, records) = match data.len() % 32 {
                0 => (0, data),
                4 => (
                    read_u32_le(data, 0).context("truncated frame data")?,
                    &data[4..],
                ),
                _ => bail!("truncated CodeView frame data"),
            };
            for record in records.as_chunks::<32>().0 {
                let mut frame = *record;
                let rva = u32::from_le_bytes(frame[..4].try_into()?).wrapping_add(base);
                frame[..4].copy_from_slice(&rva.to_le_bytes());
                let program = u32::from_le_bytes(frame[20..24].try_into()?) as usize;
                let program = String::from_utf8_lossy(c13_string(strings, program)).into_owned();
                module.frame_data.push((frame, program));
            }
            continue;
        }
        if kind != 0xf2 && kind != 0xf4 && kind != 0xf6 {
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
        if let Some(section) = section {
            let ranges = direct_c13_ranges(kind, data);
            module
                .c13_patches
                .extend(ranges.into_iter().flatten().map(|range| C13Patch {
                    section,
                    input: input + range.start,
                    c13: record + 8 + range.start,
                    len: range.len(),
                }));
        }
        if kind == 0xf6 {
            let signature = read_u32_le(data, 0).context("truncated inlinee lines")?;
            if signature > 1 {
                bail!("unsupported inlinee lines signature {signature}");
            }
            let mut entry = 4;
            while entry < data.len() {
                data.get(checked_range(entry, 12, "inlinee line")?)
                    .context("truncated inlinee line")?;
                module.inlinee_indices.push(record + 8 + entry);
                entry += 12;
                if signature == 1 {
                    let count = read_u32_le(data, entry)
                        .context("truncated inlinee extra file count")?
                        as usize;
                    let size = count
                        .checked_mul(4)
                        .and_then(|n| n.checked_add(4))
                        .context("inlinee extra files overflow")?;
                    data.get(checked_range(entry, size, "inlinee extra files")?)
                        .context("truncated inlinee extra files")?;
                    entry += size;
                }
            }
            continue;
        }
        if kind != 0xf4 {
            continue;
        }
        let mut entry = 0usize;
        while entry < data.len() {
            let head = data
                .get(checked_range(entry, 6, "CodeView file-checksum header")?)
                .context("truncated CodeView file checksum")?;
            let name_offset =
                read_u32_le(head, 0).context("truncated CodeView file checksum")? as usize;
            let checksum_size = head[4] as usize;
            let entry_size = 6usize
                .checked_add(checksum_size)
                .context("CodeView checksum size overflow")?
                .checked_add(3)
                .map(|size| size & !3)
                .context("CodeView checksum padding overflows usize")?;
            data.get(checked_range(entry, entry_size, "CodeView checksum bytes")?)
                .context("truncated CodeView checksum bytes")?;
            let patch = record
                .checked_add(8)
                .and_then(|offset| offset.checked_add(entry))
                .context("CodeView checksum patch offset overflows usize")?;
            let source = c13_string(strings, name_offset);
            if !source.is_empty() {
                let source = String::from_utf8_lossy(source).into_owned();
                module.checksum_names.push((patch, source.clone()));
                if !module.sources.contains(&source) {
                    module.sources.push(source);
                }
            } else {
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

fn append_symbols(data: &[u8], strings: &[u8], module: &mut Module<'_>) -> Result<()> {
    let mut at = 0;
    while at < data.len() {
        let length = read_u16_le(data, at).context("truncated CodeView symbol")? as usize + 2;
        if length < 4 {
            bail!("CodeView symbol is shorter than its header");
        }
        let record = data
            .get(checked_range(at, length, "CodeView symbol")?)
            .context("truncated CodeView symbol")?;
        let kind = read_u16_le(record, 2).context("truncated CodeView symbol kind")?;
        // FILESTATIC's module filename and DEFRANGE's program expression
        // address the object's string table, not its type table.
        let string_field = match kind {
            0x1153 => Some(8),
            0x113f | 0x1140 => Some(4),
            _ => None,
        };
        if let Some(field) = string_field {
            let offset =
                read_u32_le(record, field).context("truncated CodeView string reference")? as usize;
            let name = c13_string(strings, offset);
            if offset != 0 && name.is_empty() {
                bail!("CodeView symbol references a missing string");
            }
            module.symbol_names.push((
                module.codeview_symbols.len(),
                at + field,
                String::from_utf8_lossy(name).into_owned(),
            ));
        }
        at += length;
    }
    module.codeview_symbols.push(data.to_vec());
    Ok(())
}

fn c13_subsection_at(debug: &[u8], at: usize) -> Result<(u32, &[u8], usize)> {
    let header = debug
        .get(checked_range(at, 8, "CodeView debug subsection header")?)
        .context("truncated CodeView debug subsection header")?;
    let kind = read_u32_le(header, 0).context("truncated CodeView debug subsection header")?;
    let len =
        read_u32_le(header, 4).context("truncated CodeView debug subsection header")? as usize;
    // The header range check above guarantees `at + 8` fits.
    let data_start = at + 8;
    let end = data_start
        .checked_add(len)
        .context("CodeView debug subsection size overflow")?;
    let next = end
        .checked_add(3)
        .map(|value| value & !3)
        .context("CodeView debug subsection padding overflows usize")?;
    let data = debug
        .get(data_start..end)
        .context("truncated CodeView debug subsection")?;
    Ok((kind, data, next))
}

fn c13_string(strings: &[u8], offset: usize) -> &[u8] {
    let Some(rest) = strings.get(offset..) else {
        return &[];
    };
    &rest[..memchr::memchr(0, rest).unwrap_or(rest.len())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_public_indices_match_the_original_collector() {
        let mut bytes = vec![0u8; 60];
        bytes[..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&60u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&4u32.to_le_bytes());
        bytes[20..25].copy_from_slice(b".text");
        // `keep` has the function type; `dup`, code without it, does not.
        for (name, class, section, kind) in [
            (b"dup".as_slice(), IMAGE_SYM_CLASS_EXTERNAL, 1i16, 0u16),
            (b"keep".as_slice(), IMAGE_SYM_CLASS_EXTERNAL, 1, 0x20),
            (b"local".as_slice(), 3, 1, 0),
            (b"undef".as_slice(), IMAGE_SYM_CLASS_EXTERNAL, 0, 0),
        ] {
            let start = bytes.len();
            bytes.resize(start + 18, 0);
            bytes[start..start + name.len()].copy_from_slice(name);
            bytes[start + 12..start + 14].copy_from_slice(&section.to_le_bytes());
            bytes[start + 14..start + 16].copy_from_slice(&kind.to_le_bytes());
            bytes[start + 16] = class;
        }
        bytes.extend_from_slice(&4u32.to_le_bytes());
        let objects = [
            CoffObject::parse("first", &bytes).unwrap(),
            CoffObject::parse("second", &bytes).unwrap(),
        ];
        let placements = vec![vec![Placement::default()]; 2];
        let out = placements[0][0].out;
        let defs = NameMap::from_groups(
            &[vec![
                (b"dup".as_slice(), Def::from_input(100, out, 1, 0)),
                (b"keep".as_slice(), Def::from_input(101, out, 0, 1)),
                (b"alias".as_slice(), Def::from_input(101, out, 0, 1)),
                (b"synthetic".as_slice(), Def::synthetic(100, out)),
            ]],
            |_, _| {},
        );
        let rvas = vec![vec![100, 101, 102, NO_RVA]; 2];
        let outputs = [OutSec {
            name: b".text".to_vec(),
            chars: bald_coff_types::IMAGE_SCN_CNT_CODE,
            align: 1,
            size: 4,
            rva: 100,
            file_off: 0,
            has_raw: true,
        }];
        let indices = [vec![1], vec![0]];
        let collect = |sources| {
            collect_pdb_modules_with_metadata(
                &objects,
                &placements,
                &defs,
                &rvas,
                &outputs,
                &[1],
                ModuleMetadata {
                    record_patches: false,
                    patch_inputs: None,
                    comdats: None,
                    public_sources: sources,
                    code_publics: false,
                },
            )
            .unwrap()
            .into_iter()
            .map(|module| {
                module
                    .symbols
                    .into_iter()
                    .map(|symbol| {
                        (
                            symbol.name.to_vec(),
                            symbol.section,
                            symbol.offset,
                            symbol.function,
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
        };
        assert_eq!(collect(Some(&indices)), collect(None));
        assert_eq!(
            collect(Some(&indices)),
            vec![
                vec![(b"keep".to_vec(), 1, 1, true)],
                vec![(b"dup".to_vec(), 1, 0, false)],
            ]
        );
    }

    fn empty_module() -> Module<'static> {
        Module {
            name: "object.o".to_string(),
            dbi_name: None,
            symbols: Vec::new(),
            types: &[],
            codeview_symbols: Vec::new(),
            symbol_names: Vec::new(),
            inlinee_indices: Vec::new(),
            frame_data: Vec::new(),
            old_fpo: Vec::new(),
            c13: Vec::new(),
            c13_patches: Vec::new(),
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
    fn symbol_strings_can_live_in_another_debug_contribution() {
        let mut table = Vec::from(4u32.to_le_bytes());
        table.extend_from_slice(&0xf3u32.to_le_bytes());
        table.extend_from_slice(&7u32.to_le_bytes());
        table.extend_from_slice(b"\0a.cpp\0\0");
        let strings = c13_strings(&table).unwrap().unwrap();
        let mut debug = Vec::from(4u32.to_le_bytes());
        debug.extend_from_slice(&0xf1u32.to_le_bytes());
        debug.extend_from_slice(&16u32.to_le_bytes());
        debug.extend_from_slice(&14u16.to_le_bytes());
        debug.extend_from_slice(&0x1153u16.to_le_bytes()); // S_FILESTATIC
        debug.extend_from_slice(&0x74u32.to_le_bytes()); // int
        debug.extend_from_slice(&1u32.to_le_bytes()); // a.cpp in other section
        debug.extend_from_slice(&[0, 0, b'x', 0]);
        let mut module = empty_module();
        append_c13_records(&debug, strings, &mut module, None).unwrap();
        assert_eq!(module.symbol_names, [(0, 8, "a.cpp".into())]);
        assert!(append_c13_records(&debug, &[], &mut empty_module(), None).is_err());
    }

    #[test]
    fn rejects_truncated_codeview_subsections() {
        let mut debug = Vec::from(4u32.to_le_bytes());
        debug.extend_from_slice(&0xf4u32.to_le_bytes());
        debug.extend_from_slice(&u32::MAX.to_le_bytes());

        let error = append_c13_records(&debug, &[], &mut empty_module(), None).unwrap_err();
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

        let error = append_c13_records(&debug, &[], &mut empty_module(), None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("truncated CodeView checksum bytes"),
            "{error}"
        );
    }
}
