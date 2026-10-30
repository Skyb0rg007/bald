//! Choose the indirect table ABI after garbage collection.
use anyhow::{Result, bail};
use bald_wasm_instructions::Kind;
use bald_wasm_object::object::Object;
use bald_wasm_types::table_type::INDIRECT;
use bald_wasm_values::reachable::Reachable;

pub fn wide(objects: &[Object<'_>], active: &[bool], live: &Reachable) -> Result<bool> {
    let selected = || objects.iter().enumerate().filter(|(oi, _)| active[*oi]);
    let wide = selected().find_map(|(oi, o)| {
        o.tables
            .iter()
            .enumerate()
            .any(|(ti, t)| t.name == INDIRECT && o.table_types[ti].wide)
            .then_some(oi)
    });
    let narrow = |o: &Object<'_>| {
        o.tables
            .iter()
            .enumerate()
            .any(|(ti, t)| t.name == INDIRECT && !o.table_types[ti].wide)
    };
    let Some(wide) = wide else {
        // Preserve the legacy table32 ABI when nothing requires table64.
        return Ok(!selected().any(|(_, o)| narrow(o)));
    };
    for (oi, o) in selected().filter(|(_, o)| narrow(o)) {
        for (ci, chunk) in o
            .code
            .iter()
            .enumerate()
            .filter(|(ci, _)| live.contains(&(oi, *ci)))
        {
            // A legacy call_indirect has a type-index relocation even without
            // a table-number relocation. Data-only placeholders need no scan.
            if !o.relocs(chunk).iter().any(|r| matches!(r.kind, 6 | 20)) {
                continue;
            }
            let _ = ci;
            bald_wasm_instructions::scan_table_uses(chunk.bytes, |operand| {
                if matches!(operand.kind, Kind::Table | Kind::TableUse)
                    && let Some(table) = o.tables.get(operand.index as usize)
                    && table.name == INDIRECT
                    && !o.table_types[operand.index as usize].wide
                {
                    bail!(
                        "indirect function table width mismatch: table32 code in {} conflicts with table64 declaration in {}",
                        o.name,
                        objects[wide].name
                    );
                }
                Ok(())
            })?;
        }
    }
    Ok(true)
}
