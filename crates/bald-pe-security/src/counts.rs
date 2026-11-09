//! Count ordinary CFG targets without collecting every symbol in the link.
use super::{Table, Target};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_SECTION, SymbolId};
use bald_pe_write_prepare::Prepared;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy)]
struct Native {
    rva: u64,
    executable: bool,
    function: bool,
}

fn native(objects: &[CoffObject<'_>], prepared: &Prepared<'_>, oi: usize, id: SymbolId) -> Option<Native> {
    let object = objects.get(oi)?;
    let symbol = object.symbols.get(id.index())?;
    let section = usize::try_from(symbol.section_number.checked_sub(1)?).ok()?;
    let placement = prepared.placements.get(oi)?.get(section)?;
    if placement.dropped
        || placement.local_only
            && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && prepared.comdats[oi][section].is_some_and(|role| role.replaces_name(object.symbol_name(symbol)))
    {
        return None;
    }
    let out = &prepared.outsecs[placement.out.index()];
    if out.size == 0 {
        return None;
    }
    let value = if symbol.storage_class == IMAGE_SYM_CLASS_SECTION { 0 } else { u64::from(symbol.value) };
    Some(Native {
        rva: out.rva + placement.off + value,
        executable: out.chars & IMAGE_SCN_MEM_EXECUTE != 0,
        function: symbol.sym_type & 0x30 == 0x20,
    })
}

/// Aliases, unresolved imports and ambiguous definitions retain the full resolver.
/// Instrumented inputs normally name live native symbols directly; only the
/// entry point and exports need the sparse name lookup below.
pub(super) fn direct(objects: &[CoffObject<'_>], prepared: &Prepared<'_>, tables: &[Table; 5]) -> Option<Vec<usize>> {
    let wanted: FxHashSet<&[u8]> = tables
        .iter()
        .flat_map(|table| &table.entries)
        .filter_map(|entry| if let Target::Named(name) = entry { Some(name.as_slice()) } else { None })
        .collect();
    let lengths = wanted.iter().fold((usize::MAX, 0), |(min, max), name| (min.min(name.len()), max.max(name.len())));
    let mut named = FxHashMap::default();
    if !wanted.is_empty() {
        for (oi, object) in objects.iter().enumerate() {
            for (si, symbol) in object.symbols.iter().enumerate() {
                if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                    || (symbol.name_len as usize) < lengths.0
                    || (symbol.name_len as usize) > lengths.1
                {
                    continue;
                }
                let name = object.symbol_name(symbol);
                if !wanted.contains(name) {
                    continue;
                }
                if symbol.section_number < 0 {
                    return None;
                }
                let Some(target) = native(objects, prepared, oi, SymbolId::from_u32(si as u32)) else {
                    continue;
                };
                if named.insert(name, target).is_some() {
                    return None;
                }
            }
        }
        if named.len() != wanted.len() {
            return None;
        }
    }
    tables
        .iter()
        .enumerate()
        .map(|(kind, table)| {
            let mut values = Vec::with_capacity(table.entries.len());
            for entry in &table.entries {
                let target = match entry {
                    Target::Input(oi, id, explicit) => {
                        let target = native(objects, prepared, *oi, *id)?;
                        (*explicit || kind != 0 || target.executable && target.function).then_some(target.rva)
                    }
                    Target::Named(name) => {
                        let target = named.get(name.as_slice())?;
                        (kind != 0 || target.executable && target.function).then_some(target.rva)
                    }
                    Target::Delay(_, offset) => prepared
                        .delay_layout
                        .map(|layout| prepared.outsecs[layout.text.index()].rva + layout.text_off + offset),
                };
                if let Some(rva) = target {
                    values.push(rva);
                }
            }
            values.sort_unstable();
            values.dedup();
            Some(values.len())
        })
        .collect()
}
