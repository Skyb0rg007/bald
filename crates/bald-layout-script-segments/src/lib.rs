//! The LOAD segments of a script-laid-out image.

use anyhow::Result;
use bald_elf::{SHF_ALLOC, SHF_TLS};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_script_output::congruent;

pub fn layout(
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    headers_size: u64,
    base: u64,
    page: u64,
) -> Result<(Vec<Segment>, u64, u64)> {
    if !page.is_power_of_two() {
        return Err(bald_error::internal(format!(
            "internal error: script segment page size {page} is not a power of two"
        )));
    }
    for output in order {
        let section = output.index();
        if section >= outsecs.len() {
            return Err(bald_error::internal(format!(
                "internal error: script segment order names missing output section {section}"
            )));
        }
    }
    let mut segments: Vec<Segment> = Vec::new();
    let mut offset = headers_size;
    let mut previous_end = 0u64;
    let mut previous_delta = 0u64;
    let mut image_end = base;
    for (position, &index) in order.iter().enumerate() {
        let section = index.index();
        if outsecs[section].flags & SHF_ALLOC == 0 {
            continue;
        }
        let (address, size, permissions) = (
            outsecs[section].addr,
            outsecs[section].size,
            outsecs[section].perm(),
        );
        if size == 0 {
            // There are no bytes whose VMA-to-file mapping must be
            // preserved. In particular, do not project an empty orphan in a
            // distant MEMORY region through the previous segment: that can
            // put sh_offset far beyond EOF, which objcopy correctly rejects.
            outsecs[section].offset = offset;
            continue;
        }
        let nobits = outsecs[section].is_nobits();
        if outsecs[section].flags & SHF_TLS != 0
            && nobits
            && let Some(segment) = segments.last_mut()
        {
            segment.last = position;
            outsecs[section].offset = segment.offset + (address - segment.vaddr);
            continue;
        }
        let delta = outsecs[section].lma.wrapping_sub(address);
        let new_segment = match segments.last() {
            None => true,
            Some(segment) => {
                let fresh_page =
                    address & !(page - 1) > previous_end.saturating_sub(1) & !(page - 1);
                if address < segment.vaddr || delta != previous_delta {
                    true
                } else if permissions != segment.flags {
                    fresh_page
                } else {
                    address.saturating_sub(previous_end) >= page
                }
            }
        };
        if new_segment {
            let (vaddr, segment_offset) = if segments.is_empty() {
                let page_offset = address & (page - 1);
                if page_offset >= headers_size {
                    (address - page_offset, 0)
                } else {
                    (address, congruent(offset.max(headers_size), address, page))
                }
            } else {
                (address, congruent(offset, address, page))
            };
            segments.push(Segment {
                flags: permissions,
                first: position,
                last: position,
                vaddr,
                paddr: outsecs[section].lma - (address - vaddr),
                offset: segment_offset,
                filesz: 0,
                memsz: 0,
            });
        }
        let Some(segment) = segments.last_mut() else {
            return Err(bald_error::internal(
                "internal error: allocated script section has no load segment",
            ));
        };
        segment.last = position;
        segment.flags |= permissions;
        let section_offset = segment.offset + (address - segment.vaddr);
        outsecs[section].offset = if nobits { offset } else { section_offset };
        if !nobits {
            segment.filesz = section_offset + size - segment.offset;
            offset = offset.max(section_offset + size);
        }
        segment.memsz = address + size - segment.vaddr;
        previous_end = address + size;
        previous_delta = delta;
        image_end = image_end.max(previous_end);
    }
    Ok((segments, offset, image_end))
}
