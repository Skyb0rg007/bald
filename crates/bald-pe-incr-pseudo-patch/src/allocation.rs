//! Allocate from the table's own output, including renamed/merged outputs.
//! An in-place extension is permitted only when its owned capacity ends at
//! the allocator cursor; otherwise a new, disjoint tail allocation is used.
use bald_pe_incr_model::OutputState;
use bald_pe_incr_pseudo_state::Table;

pub fn allocate(outputs: &mut [OutputState], old: Table, used: u32) -> Option<Table> {
    if used <= old.capacity {
        return None;
    }
    let output = outputs.get_mut(old.output as usize)?;
    let old_off = u64::from(old.rva).checked_sub(output.rva)?;
    let old_len = 12u64.checked_add(u64::from(old.capacity).checked_mul(12)?)?;
    let old_end = old_off.checked_add(old_len)?;
    let len = 12u64.checked_add(u64::from(used).checked_mul(12)?)?;
    // Never infer ownership merely because bytes are zero or are close to
    // the old table. The exact allocator boundary is the extension proof.
    let at = if old_end == output.cursor && output.cursor >= output.reserve.0 {
        old_off
    } else {
        output.cursor.checked_add(3)? & !3
    };
    let end = at.checked_add(len)?;
    if output.cursor < output.reserve.0 || end > output.reserve.1 || end > output.size {
        return None;
    }
    let table = Table {
        output: old.output,
        rva: u32::try_from(output.rva.checked_add(at)?).ok()?,
        used,
        capacity: used,
    };
    table.end()?;
    output.cursor = end;
    Some(table)
}
