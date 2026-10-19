//! Cold recovery for relocations whose original target was discarded.

use anyhow::Result;
use bald_elf_types::SHF_ALLOC;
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
    let name = obj.section_name(&obj.sections[section]);
    Ok(layout
        .dead_reloc
        .iter()
        .rev()
        .find(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
        .map_or_else(
            || u64::from(matches!(name, b".debug_ranges" | b".debug_loc")),
            |&(_, value)| value,
        ))
}
