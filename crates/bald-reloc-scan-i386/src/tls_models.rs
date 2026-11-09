use anyhow::Result;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::FileId;
use bald_layout_placement::Placement;
use bald_reloc_scan::{ScanContext, ScanResult};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// GNU shares an existing positive IE slot with GD and descriptor accesses.
/// Only mixed-model i386 links allocate a table or repeat the demand scan.
pub fn merge(context: &ScanContext<'_>, placements: &[(usize, usize)], demands: &mut [ScanResult]) -> Result<()> {
    if !demands
        .iter()
        .flat_map(|result| &result.got)
        .any(|entry| matches!(entry, GotEntry::TlsIndex(_) | GotEntry::TlsDesc(_) | GotEntry::NegTpOff(_)))
    {
        return Ok(());
    }
    let initial_exec: FxHashSet<GotTarget> = demands
        .iter()
        .flat_map(|result| &result.got)
        .filter_map(|entry| if let GotEntry::TpOff(target) = entry { Some(*target) } else { None })
        .collect();
    if initial_exec.is_empty()
        || !demands.iter().flat_map(|result| &result.got).any(|entry| {
            matches!(entry, GotEntry::TlsIndex(target) | GotEntry::TlsDesc(target) | GotEntry::NegTpOff(target)
            if initial_exec.contains(target))
        })
    {
        return Ok(());
    }
    demands.par_iter_mut().enumerate().try_for_each(|(index, result)| {
        let (address, len) = placements[index];
        // The link storage keeps the placement slices alive throughout scanning.
        let placed = unsafe { std::slice::from_raw_parts(address as *const Placement, len) };
        let mut rescanned = crate::scan_file_i386(
            &context.inputs,
            (context.x86.publish_weak, Some(&initial_exec)),
            FileId::from_usize_unchecked(index),
            context.inputs.files[index],
            placed,
        )?;
        rescanned.absolute_sites = std::mem::take(&mut result.absolute_sites);
        *result = rescanned;
        Ok(())
    })
}
