//! Rebase DWARF section references that Mach-O assemblers resolve without
//! relocations. Code addresses continue through the ordinary relocation pass.
use anyhow::{Context, Result, ensure};
use bald_macho_core::MachoPlacements;
use bald_macho_ids::AtomId;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_rel_support::OutSect;
use gimli::{AttributeValue, DebugAbbrev, DebugInfo, DebugTypes, EndianSlice, LittleEndian};
mod apple;
mod line;

fn base(object: &MachoObject<'_>, oi: usize, name: &str, place: &MachoPlacements) -> u64 {
    object
        .sections
        .iter()
        .position(|s| s.segname == "__DWARF" && s.sectname == name)
        .and_then(|si| place.get(AtomId::from_indices_unchecked(oi, si)))
        .map_or(0, |p| p.offset)
}
fn patch(bytes: &mut [u8], at: usize, width: usize, delta: u64) -> Result<()> {
    if delta == 0 {
        return Ok(());
    }
    let field = bytes
        .get_mut(at..at.checked_add(width).context("DWARF offset overflow")?)
        .context("DWARF offset is outside its section")?;
    match width {
        4 => {
            let v = u32::from_le_bytes(field.try_into()?);
            field.copy_from_slice(
                &u32::try_from(
                    u64::from(v)
                        .checked_add(delta)
                        .context("DWARF offset overflow")?,
                )?
                .to_le_bytes(),
            );
        }
        8 => {
            let v = u64::from_le_bytes(field.try_into()?);
            field.copy_from_slice(
                &v.checked_add(delta)
                    .context("DWARF offset overflow")?
                    .to_le_bytes(),
            );
        }
        _ => anyhow::bail!("unsupported DWARF section offset width {width}"),
    }
    Ok(())
}
fn contribution<'a>(
    out: &'a mut [OutSect],
    place: &MachoPlacements,
    oi: usize,
    si: usize,
    section: &MachoSection,
) -> Result<&'a mut [u8]> {
    let p = place
        .get(AtomId::from_indices_unchecked(oi, si))
        .context("missing DWARF placement")?;
    let at = usize::try_from(p.offset)?;
    let end = at
        .checked_add(usize::try_from(section.size)?)
        .context("DWARF size overflow")?;
    out[p.out_sec.index()]
        .bytes
        .get_mut(at..end)
        .context("DWARF contribution outside output")
}
#[expect(clippy::wildcard_enum_match_arm)]
fn target(
    value: AttributeValue<EndianSlice<'_, LittleEndian>>,
    version: u16,
) -> Option<&'static str> {
    match value {
        AttributeValue::DebugStrRef(_) => Some("__debug_str"),
        AttributeValue::DebugLineStrRef(_) => Some("__debug_line_str"),
        AttributeValue::DebugInfoRef(_) => Some("__debug_info"),
        AttributeValue::DebugLineRef(_) => Some("__debug_line"),
        AttributeValue::DebugStrOffsetsBase(_) => Some("__debug_str_offs"),
        AttributeValue::DebugAddrBase(_) => Some("__debug_addr"),
        AttributeValue::LocationListsRef(_) => Some(if version >= 5 {
            "__debug_loclists"
        } else {
            "__debug_loc"
        }),
        AttributeValue::RangeListsRef(_) => Some(if version >= 5 {
            "__debug_rnglists"
        } else {
            "__debug_ranges"
        }),
        AttributeValue::DebugLocListsBase(_) => Some("__debug_loclists"),
        AttributeValue::DebugRngListsBase(_) => Some("__debug_rnglists"),
        AttributeValue::DebugMacinfoRef(_) => Some("__debug_macinfo"),
        AttributeValue::DebugMacroRef(_) => Some("__debug_macro"),
        _ => None,
    }
}
/// Correct only implicit section references, avoiding fields that already have
/// explicit Mach-O relocations. All parsing uses the unmodified input bytes.
pub fn rebase(
    objects: &[MachoObject<'_>],
    place: &MachoPlacements,
    out: &mut [OutSect],
) -> Result<()> {
    for (oi, object) in objects.iter().enumerate() {
        let abbrev = object
            .sections
            .iter()
            .find(|s| s.segname == "__DWARF" && s.sectname == "__debug_abbrev");
        for (si, section) in object.sections.iter().enumerate() {
            if section.segname != "__DWARF" {
                continue;
            }
            if matches!(section.sectname.as_str(), "__debug_info" | "__debug_types") {
                let abbrev = DebugAbbrev::new(
                    abbrev.map_or(&[], |s| object.section_bytes(s)),
                    LittleEndian,
                );
                let mut explicit: Vec<_> = section
                    .relocs
                    .iter()
                    .map(|r| r.r_address as usize)
                    .collect();
                explicit.sort_unstable();
                let mut apply =
                    |unit: gimli::UnitHeader<EndianSlice<'_, LittleEndian>>| -> Result<()> {
                        let bytes = contribution(out, place, oi, si, section)?;
                        let unit_start = unit.offset().0;
                        let width = usize::from(unit.format().word_size());
                        let abbrev_at = unit_start
                            + unit.format().initial_length_size() as usize
                            + if unit.version() >= 5 { 4 } else { 2 };
                        patch(
                            bytes,
                            abbrev_at,
                            width,
                            base(object, oi, "__debug_abbrev", place),
                        )?;
                        let abbreviations = unit.abbreviations(&abbrev)?;
                        let mut entries = unit.entries_raw(&abbreviations, None)?;
                        while !entries.is_empty() {
                            let Some(abbreviation) = entries.read_abbreviation()? else {
                                continue;
                            };
                            for spec in abbreviation.attributes() {
                                let at = unit_start + entries.next_offset().0;
                                let attribute = entries.read_attribute(*spec)?;
                                if let Some(name) = target(attribute.value(), unit.version()) {
                                    if explicit.binary_search(&at).is_ok() {
                                        continue;
                                    }
                                    let end = unit_start + entries.next_offset().0;
                                    // DW_FORM_indirect's ULEB form precedes its fixed-size value.
                                    ensure!(end >= at + width, "invalid DWARF section reference");
                                    patch(
                                        bytes,
                                        end - width,
                                        width,
                                        base(object, oi, name, place),
                                    )?;
                                }
                            }
                        }
                        Ok(())
                    };
                if section.sectname == "__debug_info" {
                    let info = DebugInfo::new(object.section_bytes(section), LittleEndian);
                    let mut units = info.units();
                    while let Some(unit) = units.next()? {
                        apply(unit)?;
                    }
                } else {
                    let types = DebugTypes::new(object.section_bytes(section), LittleEndian);
                    let mut units = types.units();
                    while let Some(unit) = units.next()? {
                        apply(unit)?;
                    }
                }
            }
            if section.sectname == "__debug_line" {
                line::rebase(
                    object.section_bytes(section),
                    contribution(out, place, oi, si, section)?,
                    base(object, oi, "__debug_str", place),
                    base(object, oi, "__debug_line_str", place),
                )?;
            }
            if matches!(
                section.sectname.as_str(),
                "__debug_aranges" | "__debug_pubnames" | "__debug_pubtypes"
            ) {
                let source = object.section_bytes(section);
                let bytes = contribution(out, place, oi, si, section)?;
                let mut start = 0;
                while start < source.len() {
                    let (length, width, header) = initial_length(source, start)?;
                    patch(
                        bytes,
                        start + header + 2,
                        width,
                        base(object, oi, "__debug_info", place),
                    )?;
                    start = start
                        .checked_add(header + length)
                        .context("DWARF index size overflow")?;
                    ensure!(start <= source.len(), "truncated DWARF public/arange index");
                }
            }
            if section.sectname == "__debug_names" {
                names(
                    object.section_bytes(section),
                    contribution(out, place, oi, si, section)?,
                    base(object, oi, "__debug_info", place),
                    base(object, oi, "__debug_str", place),
                )?;
            }
            if section.sectname == "__debug_str_offs" {
                let source = object.section_bytes(section);
                let bytes = contribution(out, place, oi, si, section)?;
                let mut start = 0;
                while start < source.len() {
                    let (length, width, header) = initial_length(source, start)?;
                    let end = start
                        .checked_add(header + length)
                        .context("DWARF offset overflow")?;
                    ensure!(end <= source.len(), "truncated DWARF string offsets");
                    for at in (start + header + 4..end).step_by(width) {
                        patch(bytes, at, width, base(object, oi, "__debug_str", place))?;
                    }
                    start = end;
                }
            }
        }
    }
    apple::merge(objects, place, out)?;
    Ok(())
}
fn initial_length(bytes: &[u8], at: usize) -> Result<(usize, usize, usize)> {
    let length = u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .context("truncated DWARF length")?
            .try_into()?,
    );
    if length == u32::MAX {
        Ok((
            usize::try_from(u64::from_le_bytes(
                bytes
                    .get(at + 4..at + 12)
                    .context("truncated DWARF64 length")?
                    .try_into()?,
            ))?,
            8,
            12,
        ))
    } else {
        Ok((length as usize, 4, 4))
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .context("truncated DWARF index")?
            .try_into()?,
    ))
}
fn names(source: &[u8], bytes: &mut [u8], info: u64, strings: u64) -> Result<()> {
    let mut start = 0;
    while start < source.len() {
        let (length, width, prefix) = initial_length(source, start)?;
        let end = start
            .checked_add(prefix + length)
            .context("DWARF names overflow")?;
        ensure!(end <= source.len(), "truncated DWARF names");
        let header = start + prefix + 4;
        let cus = u32_at(source, header)? as usize;
        let local_types = u32_at(source, header + 4)? as usize;
        let foreign_types = u32_at(source, header + 8)? as usize;
        let buckets = u32_at(source, header + 12)? as usize;
        let count = u32_at(source, header + 16)? as usize;
        let augmentation = u32_at(source, header + 24)? as usize;
        let mut at = header + 28 + augmentation;
        for _ in 0..cus + local_types {
            patch(bytes, at, width, info)?;
            at += width;
        }
        at = at
            .checked_add(foreign_types * 8 + buckets * 4 + count * 4)
            .context("DWARF names arrays overflow")?;
        for _ in 0..count {
            ensure!(at + width <= end, "truncated DWARF names string offsets");
            patch(bytes, at, width, strings)?;
            at += width;
        }
        start = end;
    }
    Ok(())
}
