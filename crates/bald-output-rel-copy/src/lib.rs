//! Copy partial-link contributions and record their actual file placements.
pub mod image;
use anyhow::{Context, Result, bail};
use bald_elf_types::{Arch, SHF_EXECINSTR};
use bald_input_types::{FileRef, SectionId};
use bald_layout_bin_types::Bin;
use bald_layout_placement::DROPPED;
use image::Image;
use std::ops::Range;

fn add(left: u64, right: u64, what: &str) -> Result<u64> {
    left.checked_add(right)
        .with_context(|| format!("{what} overflows u64"))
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

pub fn copy(
    files: &[FileRef<'_>],
    bin: &Bin<'_>,
    offsets: &[u64],
    cache: Option<bald_input_cache_state::CacheRecorder<'_>>,
    arch: Arch,
    out: &mut Image,
) -> Result<()> {
    let outsecs = &bin.outsecs.secs;
    let cache = cache.filter(|c| c.read().is_enabled());
    // Fill alignment gaps in executable sections with instructions rather
    // than zero bytes, which can desynchronise objtool's decoder. Inputs
    // need not come in offset order: find the gaps once all are placed.
    let mut code: Vec<(usize, u64, u64)> = Vec::new();
    let mut contents = Vec::new();
    for (file_index, object) in files.iter().enumerate() {
        let placements = bin.placements.get(file_index).with_context(|| {
            format!(
                "{}: relocatable output is missing placement state",
                object.name
            )
        })?;
        let record = cache.is_some() && object.cache_record.is_some();
        let mut jobs = Vec::with_capacity(if record { placements.len() } else { 0 });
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
            let section_offset = *offsets.get(output_index).with_context(|| {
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
                code.push((output_index, placement.offset, content_end));
            }
            if out.sparse {
                contents.push((output_index, destination.clone()));
            }
            out.copy(destination, bytes, false);
            if record {
                jobs.push(bald_input_cache_types::SectionCopyRecord::new(
                    SectionId::from_usize_unchecked(section_index),
                    destination_offset,
                    bytes.len() as u64,
                ));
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
                let bounds = output_range(
                    out.len(),
                    offset,
                    usize::try_from(section.size)?,
                    "output section",
                )?;
                let first = cursor;
                while cursor < contents.len() && contents[cursor].0 == index {
                    cursor += 1;
                }
                out.gaps_sorted(
                    bounds,
                    contents[first..cursor].iter().map(|(_, span)| span.clone()),
                )?;
            }
        }
    }
    bald_elf_code_fill::fill_gaps(arch, out, code, offsets)
        .context("executable alignment fill exceeds the relocatable output")
}
