//! GNU's merge of mixed TLS models after the first demand scan, shared by
//! the targets (i386, AArch64) that rescan the files whose dynamic-model
//! accesses name an initial-exec target.
use anyhow::Result;
use bald_got_types::{GotEntry, GotTarget};
use bald_layout_placement::Placement;
use bald_reloc_scan::ScanResult;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// Rescans, with the link's initial-exec targets, each file whose GOT has a
/// dynamic-model entry (`dynamic` of the entry and those targets) for one of
/// them. `rescan` scans file `index` over its placements. A file keeps the
/// absolute sites of its first scan.
pub fn merge(
    placements: &[(usize, usize)],
    demands: &mut [ScanResult],
    dynamic: impl Fn(&GotEntry, &FxHashSet<GotTarget>) -> bool + Sync,
    rescan: impl Fn(usize, &[Placement], &FxHashSet<GotTarget>) -> Result<ScanResult> + Sync,
) -> Result<()> {
    // These bits occupy existing result padding. Ordinary links inspect
    // only one byte per file, without scanning GOT slots or allocating.
    if demands.iter().fold(0, |models, result| models | result.i386_tls_models) != 3 {
        return Ok(());
    }
    let initial_exec: FxHashSet<GotTarget> = demands
        .iter()
        .filter(|result| result.i386_tls_models & 1 != 0)
        .flat_map(|result| &result.got)
        .filter_map(|entry| if let GotEntry::TpOff(target) = entry { Some(*target) } else { None })
        .collect();
    demands.par_iter_mut().enumerate().try_for_each(|(index, result)| {
        if result.i386_tls_models & 2 == 0 || !result.got.iter().any(|entry| dynamic(entry, &initial_exec)) {
            return Ok(());
        }
        let (address, len) = placements[index];
        // The link's storage keeps these slices alive throughout scanning.
        let placed = unsafe { std::slice::from_raw_parts(address as *const Placement, len) };
        let mut rescanned = rescan(index, placed, &initial_exec)?;
        rescanned.absolute_sites = std::mem::take(&mut result.absolute_sites);
        *result = rescanned;
        Ok(())
    })
}
