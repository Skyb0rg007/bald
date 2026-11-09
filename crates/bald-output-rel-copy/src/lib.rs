//! Copy partial-link contributions and record their actual file placements.
pub mod bounds;
pub mod image;
pub mod tombstones;
use anyhow::{Context, Result};
use bald_elf_types::{Arch, SHF_EXECINSTR};
use bald_input_types::{FileRef, InputSectionId, SectionId};
use bald_layout_bin_types::Bin;
use bald_layout_placement::{DROPPED, MERGE_SEC};
use bounds::{add, output_range};
use image::Image;

pub fn copy(
    files: &[FileRef<'_>],
    bin: &Bin<'_>,
    offsets: &[u64],
    cache: Option<bald_input_cache_state::CacheRecorder<'_>>,
    target: (Arch, bool, &bald_layout_placement::Deletions),
    out: &mut Image,
) -> Result<()> {
    let (arch, lld, deletions) = target;
    let outsecs = &bin.outsecs.secs;
    let cache = cache.filter(|c| c.read().is_enabled());
    // Fill alignment gaps in executable sections with instructions rather
    // than zero bytes, which can desynchronise objtool's decoder. Inputs
    // need not come in offset order: find the gaps once all are placed.
    let mut code: Vec<(usize, u64, u64)> = Vec::new();
    let mut contents = Vec::new();
    let mut unwind = Vec::new();
    let bridge_unwind = !lld || !deletions.is_empty();
    for (file_index, object) in files.iter().enumerate() {
        let placements = bin.placements.get(file_index).ok_or_else(|| {
            bald_error::implementation::missing_message(format!(
                "{}: relocatable output is missing placement state",
                object.name
            ))
        })?;
        let record = cache.is_some() && object.cache_record.is_some();
        let mut jobs = Vec::with_capacity(if record { placements.len() } else { 0 });
        for (section_index, placement) in placements.iter().enumerate() {
            if matches!(placement.out_sec, DROPPED | MERGE_SEC) {
                continue;
            }
            let output_index = placement.out_sec.output_index();
            let output_section = outsecs.get(output_index).ok_or_else(|| {
                bald_error::implementation::missing_message(format!(
                    "{}: input section {section_index} references missing output section {output_index}",
                    object.name
                ))
            })?;
            let is_unwind = bridge_unwind && {
                let name = object.section_name(&object.sections[section_index]);
                name == b".eh_frame" || name.starts_with(b".eh_frame.")
            };
            let skip = output_section.is_nobits() || output_section.ignores_input_contents();
            if skip && !is_unwind {
                continue;
            }
            let bytes = bald_output_rel_metadata::unwind::bytes(
                object,
                section_index,
                InputSectionId::from_usize_unchecked(file_index, section_index),
                deletions,
            )?;
            if !skip {
                let section_offset = *offsets.get(output_index).ok_or_else(|| {
                    bald_error::implementation::missing_message(format!(
                        "relocatable layout is missing output section {output_index}"
                    ))
                })?;
                let content_end = add(
                    placement.offset,
                    u64::try_from(bytes.len()).map_err(|error| {
                        bald_error::implementation::integer_context(error, "input section size exceeds u64")
                    })?,
                    "input-section placement",
                )?;
                if content_end > output_section.size {
                    return Err(bald_error::implementation::message(format!(
                        "{}: input section {section_index} ends at {content_end:#x}, past output section {} size {:#x}",
                        object.name,
                        String::from_utf8_lossy(&output_section.name),
                        output_section.size
                    )));
                }
                let destination_offset = add(section_offset, placement.offset, "input-section output offset")?;
                let destination = output_range(out.len(), destination_offset, bytes.len(), "input-section contents")?;
                if output_section.flags & SHF_EXECINSTR != 0 {
                    code.push((output_index, placement.offset, content_end));
                }
                if out.sparse {
                    contents.push((output_index, destination.clone()));
                }
                out.copy(destination, &bytes, false);
                if record && deletions.total(InputSectionId::from_usize_unchecked(file_index, section_index)) == 0 {
                    jobs.push(bald_input_cache_types::SectionCopyRecord::new(
                        SectionId::from_usize_unchecked(section_index),
                        destination_offset,
                        bytes.len() as u64,
                    ));
                }
            }
            if is_unwind {
                let (size, align) = object.section_geometry(section_index);
                let size = size - deletions.total(InputSectionId::from_usize_unchecked(file_index, section_index));
                if size != 0 {
                    unwind.push(bald_output_rel_metadata::unwind::BridgeSpan {
                        section: output_index,
                        start: placement.offset,
                        size,
                        align,
                        big: object.big_endian,
                        data: bytes,
                    });
                }
            }
        }
        if let Some(cache) = cache {
            bald_input_cache_state::record_jobs(cache, object.cache_record, jobs, Vec::new());
        }
    }
    if out.sparse {
        contents.sort_unstable_by_key(|(section, span)| (*section, span.start, span.end));
        let mut cursor = 0;
        for (index, (section, &offset)) in outsecs.iter().zip(offsets).enumerate() {
            if !section.is_nobits() {
                let bounds = output_range(out.len(), offset, usize::try_from(section.size)?, "output section")?;
                let first = cursor;
                while cursor < contents.len() && contents[cursor].0 == index {
                    cursor += 1;
                }
                out.gaps_sorted(bounds, contents[first..cursor].iter().map(|(_, span)| span.clone()))?;
            }
        }
    }
    if bin.merge_writes.is_empty() {
        for (&input, map) in bin.merge_inputs.iter().zip(&bin.merge) {
            if !map.owns_fragments() {
                continue;
            }
            let bytes = files[input.file().index()].section_bytes(input.section().index())?;
            let index = map.outsec.index();
            for fragment in map.fragments().iter().filter(|fragment| fragment.owned) {
                let source = bytes
                    .get(fragment.in_off as usize..(fragment.in_off + fragment.len) as usize)
                    .context("partial merge fragment exceeds input")?;
                let offset = add(offsets[index], u64::from(fragment.out_off), "partial merge fragment")?;
                let range = output_range(out.len(), offset, source.len(), "partial merge fragment")?;
                out.copy(range, source, false);
                if outsecs[index].flags & SHF_EXECINSTR != 0 {
                    code.push((index, u64::from(fragment.out_off), u64::from(fragment.out_off) + source.len() as u64));
                }
            }
        }
    }
    for group in bin.merge_writes.groups() {
        let base = offsets[group.outsec.index()];
        for write in group.writes() {
            let offset = add(base, u64::from(write.out_off), "partial merge write")?;
            let range = output_range(out.len(), offset, write.bytes().len(), "partial merge contents")?;
            out.copy(range, write.bytes(), false);
            if outsecs[group.outsec.index()].flags & SHF_EXECINSTR != 0 {
                code.push((
                    group.outsec.index(),
                    u64::from(write.out_off),
                    u64::from(write.out_off) + write.bytes().len() as u64,
                ));
            }
        }
    }
    bald_output_rel_metadata::unwind::bridge(unwind, offsets, out)?;
    // Ordinary partial links end at their final input span. Only script
    // location-counter/data statements can leave an unrepresented tail.
    if !bin.script_plans.is_empty() {
        for (index, section) in outsecs.iter().enumerate() {
            if section.flags & SHF_EXECINSTR != 0 && !section.is_nobits() {
                code.push((index, section.size, section.size));
            }
        }
    }
    bald_elf_code_fill::fill_gaps_for(arch, lld, out, code, offsets)
        .context("executable alignment fill exceeds the relocatable output")
}
