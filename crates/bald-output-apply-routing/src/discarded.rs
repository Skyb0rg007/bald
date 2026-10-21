//! Cold recovery for relocations whose original target was discarded.

use anyhow::Result;
use bald_elf_types::{Arch, R_X86_64_DTPOFF32, R_X86_64_DTPOFF64, SHF_ALLOC};
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};

/// The replacement for S+A, after the caller has checked DISCARDED.
/// Allocated references must not silently become null pointers. Debug
/// references either follow a surviving debug-group twin or take the
/// configured tombstone, independently of the original addend.
#[cold]
#[inline(never)]
pub fn value(
    job: &Job,
    obj: &ObjectFile<'_>,
    layout: &RelocationLayout<'_, '_>,
    symbol: usize,
    offset: u64,
    addend: i64,
) -> Result<u64> {
    let section = job.section.section().index();
    if obj.sections[section].sh_flags & SHF_ALLOC != 0 {
        crate::discarded_target(obj, section, symbol, offset)?;
        return Ok(addend as u64);
    }
    if let Some(twin) = crate::kept_twin(obj, layout, job, symbol) {
        return Ok(twin.wrapping_add_signed(addend));
    }
    Ok(tombstone(obj, section, layout.dead_reloc))
}

/// Select the last explicit rule, or the section's default discarded value.
#[inline(always)]
pub fn tombstone(obj: &ObjectFile<'_>, section: usize, rules: &[(String, u64)]) -> u64 {
    let name = obj.section_name(&obj.sections[section]);
    rules
        .iter()
        .rev()
        .find(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
        .map_or_else(
            || u64::from(matches!(name, b".debug_ranges" | b".debug_loc")),
            |&(_, value)| value,
        )
}

/// Keep the ordinary discarded relocations outside the DTPOFF writer.
#[inline(always)]
pub fn dtp_tombstone(arch: Arch, rtype: u32, dst: &mut [u8], off: usize, value: i64) -> bool {
    if arch != Arch::X86_64 {
        return false;
    }
    let width = match rtype {
        R_X86_64_DTPOFF32 => 4,
        R_X86_64_DTPOFF64 => 8,
        _ => return false,
    };
    write_dtp_tombstone(dst, off, width, value)
}

// A discarded debug DTPOFF holds the literal tombstone, not a TLS-relative address.
#[cold]
#[inline(never)]
fn write_dtp_tombstone(dst: &mut [u8], off: usize, width: usize, value: i64) -> bool {
    let Some(field) = off.checked_add(width).and_then(|end| dst.get_mut(off..end)) else {
        return false;
    };
    field.copy_from_slice(&value.to_le_bytes()[..width]);
    true
}
