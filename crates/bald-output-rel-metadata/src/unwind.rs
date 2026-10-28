//! Partial links retain EH records only for code that survived collection.
use anyhow::{Context, Result};
use bald_eh_frame_read::{Entry, Format, records_in};
use bald_input_types::{FileRef, InputSectionId, ObjectFile};
use bald_layout_placement::{Deletions, SectionDels};
use bald_resolve_types::{Definition, Resolution};
use std::borrow::Cow;

#[expect(clippy::wildcard_enum_match_arm)]
pub fn deletions(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    discarded: &[Option<Vec<bool>>],
) -> Result<Deletions> {
    let mut result = Deletions::default();
    for (file, object) in files.iter().enumerate() {
        for (section, header) in object.sections.iter().enumerate() {
            let name = object.section_name(header);
            if name != b".eh_frame" && !name.starts_with(b".eh_frame.") {
                continue;
            }
            if discarded[file].as_ref().is_some_and(|mask| mask[section]) {
                continue;
            }
            let data = object.section_bytes(section)?;
            let rows: rustc_hash::FxHashMap<_, _> = object
                .relas_for(section)?
                .iter()
                .filter(|row| row.rtype() != 0)
                .map(|row| (row.r_offset, row.sym()))
                .collect();
            let records: Vec<_> =
                records_in(data, object.big_endian).collect::<std::result::Result<Vec<_>, _>>()?;
            let mut kept_cies = rustc_hash::FxHashSet::default();
            let mut dead = rustc_hash::FxHashSet::default();
            for entry in &records {
                let Entry::Record(record) = *entry else {
                    continue;
                };
                if !record.is_fde() {
                    continue;
                }
                let pc = record.end() - record.body().len();
                let target = rows.get(&(pc as u64)).and_then(|&symbol| {
                    let symbol = symbol as usize;
                    if symbol < object.first_global {
                        object
                            .sym_real_section(symbol)
                            .map(|section| (file, section.index()))
                    } else {
                        let global =
                            resolution.file_globals[file].get(symbol - object.first_global)?;
                        match resolution.globals[global.index()].def {
                            Definition::Section(reference) => files[reference.file.index()]
                                .sym_real_section(reference.sym.index())
                                .map(|section| (reference.file.index(), section.index())),
                            _ => None,
                        }
                    }
                });
                if target.is_some_and(|(file, section)| {
                    discarded[file].as_ref().is_some_and(|mask| mask[section])
                }) {
                    dead.insert(record.offset());
                } else {
                    kept_cies.insert(
                        (record.id_offset() as u64)
                            .checked_sub(record.id())
                            .context("invalid FDE CIE reference")? as usize,
                    );
                }
            }
            let mut ranges = Vec::new();
            for entry in records {
                let Entry::Record(record) = entry else {
                    continue;
                };
                if dead.contains(&record.offset())
                    || record.is_cie() && !kept_cies.contains(&record.offset())
                {
                    ranges.push((
                        u32::try_from(record.offset())?,
                        u32::try_from(record.total_len())?,
                    ));
                }
            }
            if !ranges.is_empty() {
                result.insert(
                    InputSectionId::from_usize_unchecked(file, section),
                    SectionDels::new(ranges),
                );
            }
        }
    }
    Ok(result)
}

/// Move FDEs' backward CIE references along with their bytes.
pub fn bytes<'a>(
    object: &'a ObjectFile<'_>,
    section: usize,
    id: InputSectionId,
    deletions: &Deletions,
) -> Result<Cow<'a, [u8]>> {
    let data = object.section_bytes(section)?;
    let mut bytes = deletions.relaxed(id, data);
    if deletions.total(id) == 0 {
        return Ok(bytes);
    }
    for entry in records_in(data, object.big_endian) {
        let Entry::Record(record) = entry? else {
            continue;
        };
        if !record.is_fde() || deletions.deleted_at(id, record.offset() as u64) {
            continue;
        }
        let old_cie = (record.id_offset() as u64)
            .checked_sub(record.id())
            .context("invalid FDE CIE reference")?;
        let at = deletions.remap(id, record.id_offset() as u64);
        let distance = at - deletions.remap(id, old_cie);
        let encoded = match record.format() {
            Format::Dwarf32 => {
                let value = u32::try_from(distance)?;
                if object.big_endian {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                }
                .to_vec()
            }
            Format::Dwarf64 => if object.big_endian {
                distance.to_be_bytes()
            } else {
                distance.to_le_bytes()
            }
            .to_vec(),
        };
        bytes.to_mut()[at as usize..at as usize + encoded.len()].copy_from_slice(&encoded);
    }
    Ok(bytes)
}

/// Alignment between concatenated inputs must remain inside a valid record;
/// otherwise four zero padding bytes terminate the partial table early.
pub fn bridge(
    files: &[FileRef<'_>],
    bin: &bald_layout_bin_types::Bin<'_>,
    offsets: &[u64],
    deletions: &Deletions,
    output: &mut [u8],
    lld: bool,
) -> Result<()> {
    if lld && deletions.is_empty() {
        return Ok(());
    }
    let mut spans = Vec::new();
    for (file, object) in files.iter().enumerate() {
        for (section, header) in object.sections.iter().enumerate() {
            let Some(out) = bin.placements[file][section].out_sec.output_section() else {
                continue;
            };
            let name = object.section_name(header);
            if name != b".eh_frame" && !name.starts_with(b".eh_frame.") {
                continue;
            }
            let id = InputSectionId::from_usize_unchecked(file, section);
            let size = object.section_geometry(section).0 - deletions.total(id);
            if size != 0 {
                spans.push((
                    out.index(),
                    bin.placements[file][section].offset,
                    size,
                    object.section_geometry(section).1,
                    file,
                    section,
                ));
            }
        }
    }
    spans.sort_by_key(|span| (span.0, span.1));
    for pair in spans.windows(2) {
        let &(section, start, size, _, file, input) = &pair[0];
        let &(next_section, next, _, align, _, _) = &pair[1];
        if section != next_section
            || next
                != bald_arithmetic::checked_align_up_pow2(start + size, align)
                    .context("unwind input alignment overflow")?
        {
            continue;
        }
        let object = files[file];
        let id = InputSectionId::from_usize_unchecked(file, input);
        let data = bytes(object, input, id, deletions)?;
        let mut last_record = None;
        for entry in records_in(&data, object.big_endian) {
            if let Entry::Record(record) = entry? {
                last_record = Some(record);
            }
        }
        let Some(record) = last_record else { continue };
        let (last, end, format, big) = (
            record.offset() as u64,
            record.end() as u64,
            record.format(),
            object.big_endian,
        );
        if start + end == next {
            continue;
        }
        let at = usize::try_from(offsets[section] + start + last)?;
        let padding = usize::try_from(offsets[section] + start + end)?
            ..usize::try_from(offsets[section] + next)?;
        output
            .get_mut(padding)
            .context("unwind alignment exceeds output")?
            .fill(0);
        let length = next
            - start
            - last
            - match format {
                Format::Dwarf32 => 4,
                Format::Dwarf64 => 12,
            };
        match format {
            Format::Dwarf32 => {
                let value = u32::try_from(length)?;
                output[at..at + 4].copy_from_slice(&if big {
                    value.to_be_bytes()
                } else {
                    value.to_le_bytes()
                });
            }
            Format::Dwarf64 => output[at + 4..at + 12].copy_from_slice(&if big {
                length.to_be_bytes()
            } else {
                length.to_le_bytes()
            }),
        }
    }
    Ok(())
}
