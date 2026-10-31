//! Exact base-relocation placement before deferred DWARF image sections.
#![forbid(clippy::pub_use)]
use anyhow::{Context, Result};
use bald_coff::CoffObject;
use bald_error::implementation::integer_context as int_context;
use bald_pe_image_layout::{layout, symbols};
use bald_pe_image_relocations::relocations;
use bald_pe_incr_refs::RelocationOptions;
use bald_pe_write_plan::{NO_RVA, aligned_size};
use bald_pe_write_prepare::Prepared;

pub struct Contexts<'a, 'link> {
    pub objects: &'a [CoffObject<'link>],
    pub options: RelocationOptions<'a>,
    pub imports: &'a symbols::ImportAddresses,
    pub layout: &'a layout::ImageLayout,
}

/// Loaded input and synthetic sections have produced every base-relocation
/// site. Place that exact table first, then write the deferred debug inputs.
pub fn finish(
    file: &mut Vec<u8>,
    prepared: &mut Prepared<'_>,
    symbols: &mut symbols::Symbols<'_>,
    numbers: &mut Vec<u16>,
    sites: &[(u64, u16)],
    applied: &mut relocations::Applied,
    context: Contexts<'_, '_>,
) -> Result<layout::RelocLayout> {
    let result = if !sites.is_empty()
        && context.layout.explicit_reloc.is_none()
        && prepared.script_reloc.is_none()
        && let Some(first) = layout::debug_tail(prepared, context.objects)
    {
        insert(
            file,
            prepared,
            symbols,
            numbers,
            sites,
            context.layout,
            context.objects,
            first,
        )?
    } else {
        layout::append_base_relocations(file, prepared, context.layout, numbers, sites)?
    };
    relocations::finish_deferred(
        file,
        context.objects,
        context.options,
        prepared,
        symbols,
        context.imports,
        numbers,
        applied,
    )?;
    Ok(result)
}

#[expect(
    clippy::too_many_arguments,
    reason = "exact layout needs both symbol and file contexts"
)]
fn insert(
    file: &mut Vec<u8>,
    prepared: &mut Prepared<'_>,
    symbols: &mut symbols::Symbols<'_>,
    numbers: &mut Vec<u16>,
    sites: &[(u64, u16)],
    original: &layout::ImageLayout,
    objects: &[CoffObject<'_>],
    first: usize,
) -> Result<layout::RelocLayout> {
    let mut rva = aligned_size(original.headers_size, prepared.sect_align)?;
    let mut offset = original.headers_size;
    for id in &prepared.order[..first] {
        let section = &prepared.outsecs[id.index()];
        rva = rva.max(
            section
                .rva
                .checked_add(section.size)
                .context("PE section end overflows")?,
        );
        if section.raw_size() != 0 {
            offset = offset.max(
                section
                    .file_off
                    .checked_add(aligned_size(section.raw_size(), prepared.file_align)?)
                    .context("PE raw section end overflows")?,
            );
        }
    }
    let prefix = original.prefix(rva, offset);
    let tail = prepared.order.split_off(first);
    // DWARF inputs have not written their data yet. Reuse the original
    // allocation without reserving an oversized relocation table or copying it.
    file.truncate(usize::try_from(offset).map_err(|e| int_context(e, "PE prefix exceeds usize"))?);
    let mut result = layout::append_base_relocations(file, prepared, &prefix, numbers, sites)?;
    rva = result.directory[0]
        .checked_add(result.directory[1])
        .context("PE relocation end overflows")?;
    offset = u64::try_from(file.len()).map_err(|e| int_context(e, "PE image exceeds u64"))?;
    let mut shifts = vec![0; prepared.outsecs.len()];
    for id in tail {
        let section = &mut prepared.outsecs[id.index()];
        let next = aligned_size(rva, prepared.sect_align.max(section.align))?;
        shifts[id.index()] = next
            .checked_sub(section.rva)
            .context("PE debug placement moved backward")?;
        section.rva = next;
        rva = next
            .checked_add(section.size)
            .context("PE debug RVA overflows")?;
        if section.raw_size() != 0 {
            section.file_off = if prepared.sect_align < 0x1000 {
                next
            } else {
                aligned_size(offset, prepared.file_align)?
            };
            offset = section
                .file_off
                .checked_add(aligned_size(section.raw_size(), prepared.file_align)?)
                .context("PE debug file size overflows")?;
        }
        prepared.order.push(id);
        numbers[id.index()] = u16::try_from(prepared.order.len())
            .map_err(|e| int_context(e, "too many PE sections"))?;
    }
    for (id, merged) in prepared.merged.iter().enumerate() {
        if let Some(merged) = merged {
            numbers[id] = numbers[merged.target.index()];
        }
    }
    bald_pe_directory_merge::place_virtual(prepared)?;
    result.image_end = aligned_size(rva, prepared.sect_align)?;
    u32::try_from(result.image_end)
        .map_err(|e| int_context(e, "PE debug image exceeds 32-bit format"))?;
    u32::try_from(offset).map_err(|e| int_context(e, "PE debug file exceeds 32-bit format"))?;
    file.resize(
        usize::try_from(offset).map_err(|e| int_context(e, "PE debug file exceeds usize"))?,
        0,
    );
    for definition in symbols.definitions.values_mut() {
        definition.rva += shifts[definition.out.index()];
    }
    for (oi, object) in objects.iter().enumerate() {
        for (si, symbol) in object.symbols.iter().enumerate() {
            if symbol.section_number > 0 && symbols.local_rvas[oi][si] != NO_RVA {
                let place = prepared.placements[oi][symbol.section_number as usize - 1];
                symbols.local_rvas[oi][si] += shifts[place.out.index()];
            }
        }
    }
    Ok(result)
}
