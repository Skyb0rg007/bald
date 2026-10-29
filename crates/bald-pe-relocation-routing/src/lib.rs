//! PE section-relative and ARM64 call destination routing.
#![forbid(clippy::pub_use)]
pub mod discarded;

use anyhow::{Context, Result};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32, IMAGE_REL_I386_DIR32NB, IMAGE_REL_I386_REL32,
    IMAGE_REL_I386_SECREL, IMAGE_REL_I386_SECTION,
};
use bald_parallel_write::SharedMut;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_reloc::arm64_branch_bits;
use bald_pe_write_types::RelocationSite;

pub fn target_section(
    target: bald_pe_write_plan::RelocTarget,
    prepared: &Prepared<'_>,
    section_numbers: &[u16],
    machine: u16,
    rtype: u16,
) -> Result<(Option<u64>, Option<u16>)> {
    let synthetic = || {
        (!target.absolute && bald_pe_write_reloc::section_relative(machine, rtype))
            .then(|| {
                bald_pe_write_plan::section_at_rva(&prepared.outsecs, section_numbers, target.rva)
            })
            .flatten()
    };
    let Some(out) = target.out.or_else(synthetic) else {
        // MSVC's SECTION sentinel for absolute and synthetic header symbols.
        return Ok((
            None,
            matches!(rtype, 10 | 13).then(|| {
                section_numbers
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .wrapping_add(1)
            }),
        ));
    };
    let out = prepared.canonical(out);
    let offset = target
        .rva
        .checked_sub(prepared.outsecs[out.index()].rva)
        .context("relocation target precedes its PE section")?;
    let number = section_numbers[out.index()];
    Ok((Some(offset), (number != 0).then_some(number)))
}

pub fn maybe_write_range_thunk(
    file: SharedMut<'_, u8>,
    prepared: &Prepared<'_>,
    location: RelocationSite,
    reloc_type: u16,
    site_rva: u64,
    target: bald_pe_write_plan::RelocTarget,
) -> Result<(u64, bool)> {
    // The relocation writer already checks direct branch ranges and applies
    // their addends. No routing work is needed when no veneers were reserved.
    let unrouted = Ok((target.rva, target.absolute));
    if !prepared.arm64 || prepared.arm64_range_thunks.is_empty() {
        return unrouted;
    }
    let thunks = &prepared.arm64_range_thunks;
    match arm64_branch_bits(reloc_type) {
        // A thunk reserved for a branch to an absolute address (a symbol
        // /FORCE:UNRESOLVED leaves at zero) loads it whole.
        Some(_) if target.absolute && thunks.contains_key(&location) => {
            let thunk = bald_pe_range_thunks::route_absolute(
                file,
                thunks,
                &prepared.outsecs,
                location,
                target.rva,
            )?;
            Ok((thunk, false))
        }
        Some(_) if target.absolute => unrouted,
        Some(bits) => bald_pe_range_thunks::route(
            file,
            thunks,
            &prepared.outsecs,
            (location, bits),
            site_rva,
            target.rva,
        )
        .map(|rva| (rva, false)),
        None => unrouted,
    }
}

/// The bytes a relocation can rewrite. i386 never relaxes instructions;
/// its fields can be protected exactly without freezing nearby constants.
pub fn relocation_window(machine: u16, kind: u16, at: usize, len: usize) -> (usize, usize) {
    if machine == IMAGE_FILE_MACHINE_I386 {
        let width = match kind {
            IMAGE_REL_I386_DIR32
            | IMAGE_REL_I386_DIR32NB
            | IMAGE_REL_I386_REL32
            | IMAGE_REL_I386_SECREL => Some(4),
            IMAGE_REL_I386_SECTION => Some(2),
            _ => None,
        };
        if let Some(width) = width {
            return (at.min(len), at.saturating_add(width).min(len));
        }
    }
    (
        at.saturating_sub(8).min(len),
        at.saturating_add(16).min(len),
    )
}
