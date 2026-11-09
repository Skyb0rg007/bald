use anyhow::Result;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::FileId;
use bald_layout_placement::Placement;
use bald_reloc_scan::{ScanContext, ScanResult};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// Only mixed IE/dynamic shared links need a second TLS-model scan. Ordinary
/// links reuse the initial scan and allocate no extra target table.
pub fn merge(context: &ScanContext<'_>, placements: &[(usize, usize)], demands: &mut [ScanResult]) -> Result<()> {
    if !demands
        .iter()
        .flat_map(|result| result.got.iter())
        .any(|entry| matches!(entry, GotEntry::TlsIndex(_) | GotEntry::TlsDesc(_)))
    {
        return Ok(());
    }
    let initial_exec: FxHashSet<GotTarget> = demands
        .iter()
        .flat_map(|result| result.got.iter())
        .filter_map(|entry| if let GotEntry::TpOff(target) = entry { Some(*target) } else { None })
        .collect();
    if initial_exec.is_empty() || !demands.iter().flat_map(|result| result.got.iter()).any(|entry| {
        matches!(entry, GotEntry::TlsIndex(target) | GotEntry::TlsDesc(target) if initial_exec.contains(target))
    }) {
        return Ok(());
    }
    let mut options = context.x86;
    options.initial_exec = Some(&initial_exec);
    demands.par_iter_mut().enumerate().try_for_each(|(index, result)| {
        let (address, len) = placements[index];
        // The link storage owns placement slices for the entire scan.
        let placed = unsafe { std::slice::from_raw_parts(address as *const Placement, len) };
        let mut rescanned = crate::scan_file_x86_64(
            &context.inputs.common,
            options,
            FileId::from_usize_unchecked(index),
            context.inputs.files[index],
            placed,
        )?;
        // Script NOLOAD filtering already handled these non-TLS data sites.
        rescanned.absolute_sites = std::mem::take(&mut result.absolute_sites);
        *result = rescanned;
        Ok(())
    })
}
