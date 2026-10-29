//! Cold, final-address header planning for suspect or aliased input ranges.
use anyhow::Result;
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

pub fn count<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &Layout<'link>,
) -> Result<Option<usize>> {
    if layout.synthetic.eh_hdr_sec.is_none() || layout.synthetic.eh.omit_hdr {
        return Ok(None);
    }
    let mut high = 0;
    let overlap = layout.sections.order.iter().any(|&id| {
        let section = &layout.sections.outsecs[id];
        if section.flags & bald_elf_types::SHF_ALLOC == 0 || section.size == 0 {
            return false;
        }
        let overlap = section.addr < high;
        high = high.max(section.addr.saturating_add(section.size));
        overlap
    });
    if !layout.synthetic.eh.header_check
        && layout.sections.icf_folded.is_empty()
        && !overlap
        && layout.relocations.deletions.is_empty()
    {
        return Ok(None);
    }
    let mut entries = bald_output_apply_eh::header_ranges(
        files,
        bald_output_apply_eh::EhLayout::new(layout, resolution),
    )?;
    // Stable: the first input FDE, before appended synthetic entries, wins.
    entries.sort_by_key(|entry| entry.0);
    if !layout.target.lld {
        let mut previous_end = 0;
        for &(pc, _, range) in &entries {
            anyhow::ensure!(pc >= previous_end, "overlapping FDEs in .eh_frame");
            previous_end = pc.checked_add(range).ok_or_else(|| {
                bald_error::implementation::literal("FDE address range overflows u64")
            })?;
        }
    }
    entries.dedup_by_key(|entry| entry.0);
    Ok(Some(entries.len()))
}
