//! Address aliases between distinct script output sections only exist after layout.
use anyhow::{Result, bail};
use bald_eh_frame_policy::Table;
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

pub(super) fn needed(layout: &Layout<'_>) -> bool {
    let eh = &layout.synthetic.eh;
    if layout.synthetic.eh_hdr_sec.is_none() || eh.table == Table::Omit {
        return false;
    }
    if eh.count_estimated {
        return true;
    }
    let Some(proof) = &eh.header_proof else {
        return eh.fde_count != 0;
    };
    if proof.exact || eh.table == Table::Unique || !layout.relocations.deletions.is_empty() {
        return true;
    }
    let mut first = None;
    let mut intervals = Vec::new();
    for span in &proof.spans {
        if span.section == usize::MAX {
            continue;
        }
        let section = &layout.sections.outsecs[span.section];
        let address = section.addr;
        // Script replay may change input offsets. Proven in-input coordinates
        // remain inside the final output, including its end boundary.
        if section.flags & bald_elf_types::SHF_ALLOC == 0 {
            return true;
        }
        let (low, high) = if section.script_index().is_some() || section.backend_metadata.produced() {
            (0, section.size)
        } else {
            (span.low, span.high)
        };
        let (Some(low), Some(high)) = (address.checked_add(low), address.checked_add(high)) else {
            return true;
        };
        if layout.target.arch.is_32bit() && high > u64::from(u32::MAX) {
            return true;
        }
        if let Some(old) = first {
            if intervals.is_empty() {
                intervals.push(old);
            }
            intervals.push((low, high));
        } else {
            first = Some((low, high));
        }
    }
    let mut current = eh.generated.as_deref();
    while let Some(plan) = current {
        let pc = layout.sections.outsecs[plan.section].addr.wrapping_add(plan.code_offset);
        if let Some(old) = first {
            if intervals.is_empty() {
                intervals.push(old);
            }
            intervals.push((pc, pc));
        } else {
            first = Some((pc, pc));
        }
        current = plan.next.as_deref();
    }
    intervals.sort_unstable();
    let mut high = None;
    for (low, end) in intervals {
        if high.is_some_and(|previous| low <= previous) {
            return true;
        }
        high = Some(end);
    }
    false
}

pub(super) fn count<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &Layout<'link>,
) -> Result<Option<usize>> {
    if layout.synthetic.eh_hdr_sec.is_none() || layout.synthetic.eh.table == Table::Omit {
        return Ok(None);
    }
    let eh = bald_output_apply_eh::EhLayout::new(layout, resolution);
    if layout.target.lld {
        // LLD writes one row per distinct address. Collect them in walk
        // order and count distinct ones by a parallel sort, rather than
        // probing a set with every address on one thread.
        let mut pcs = Vec::with_capacity(layout.synthetic.eh.fde_count);
        bald_output_apply_eh::fde_locations(files, eh, |pc, _| {
            pcs.push(pc);
            Ok(())
        })?;
        use rayon::prelude::*;
        pcs.par_sort_unstable();
        pcs.dedup();
        return Ok(Some(pcs.len()));
    }
    let mut ranges = Vec::with_capacity(layout.synthetic.eh.fde_count);
    bald_output_apply_eh::fde_ranges(files, eh, |pc, _, size| {
        ranges.push((pc, size));
        Ok(())
    })?;
    // GNU rejects overlapping FDEs: sort the ranges in parallel, as above.
    rayon::slice::ParallelSliceMut::par_sort_unstable(&mut ranges[..]);
    let mut end = None;
    for &(pc, size) in &ranges {
        if end.is_some_and(|end| pc < end) {
            bail!(".eh_frame_hdr refers to overlapping FDEs");
        }
        end = Some(
            pc.checked_add(size)
                .ok_or_else(|| bald_error::implementation::literal("FDE address range overflows u64"))?,
        );
    }
    Ok(Some(ranges.len()))
}
