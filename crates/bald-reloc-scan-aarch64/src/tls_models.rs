//! GNU AArch64 merges mixed TLS models only after the first demand scan.
use anyhow::Result;
use bald_got_types::{GotEntry, GotTarget};
use bald_input_types::FileId;
use bald_layout_placement::Placement;
use bald_reloc_scan::{ScanContext, ScanResult};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

pub fn merge(context: &ScanContext<'_>, placements: &[(usize, usize)], demands: &mut [ScanResult]) -> Result<()> {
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
        if result.i386_tls_models & 2 == 0
            || !result.got.iter().any(|entry| {
                matches!(entry, GotEntry::TlsIndex(target) | GotEntry::TlsDesc(target)
                if initial_exec.contains(target))
            })
        {
            return Ok(());
        }
        let (address, len) = placements[index];
        // The link's storage keeps these slices alive throughout scanning.
        let placed = unsafe { std::slice::from_raw_parts(address as *const Placement, len) };
        let mut rescanned = super::scan_with_models(
            &context.inputs,
            (context.x86.pie, context.lld, context.memtag, context.no_dynamic_linker),
            (context.x86.relax, context.x86.far_got, context.relax_local_ie),
            Some(&initial_exec),
            FileId::from_usize_unchecked(index),
            context.inputs.files[index],
            placed,
        )?;
        rescanned.absolute_sites = std::mem::take(&mut result.absolute_sites);
        *result = rescanned;
        Ok(())
    })
}
