//! Apply replayed input order to live objects and selected native definitions.
use bald_wasm_load_order::load_order;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use bald_wasm_select::select::record_definition;

pub fn extract_as_wasm_ld(active: &mut [bool], members: &[Option<usize>], unreached: &[usize]) {
    for &object in members.iter().flatten() {
        active[object] = true;
    }
    for &member in unreached {
        if let Some(object) = members[member] {
            active[object] = false;
        }
    }
}

/// Move the recorded definitions to the new object indices. When a name was
/// defined twice, record them again in the new order instead, where equally
/// strong ones keep the first; the recorded IDs make that a cheap replay.
#[allow(clippy::too_many_arguments)]
pub fn replay_definitions<'a>(
    slots: &mut Vec<Option<(&'a str, (usize, usize))>>,
    order: &[usize],
    duplicates: bool,
    symbols: &load_order::Symbols,
    objects: &[Object<'a>],
    active: &[bool],
    opts: &Options,
    lto: &bald_wasm_lto::lto::Lto,
) -> Option<()> {
    if !duplicates {
        // Each name has one definition: follow the moved objects' own.
        for (index, &old) in order.iter().enumerate().filter(|(index, old)| index != *old) {
            for symbol in symbols.get(old).iter() {
                if symbol.definition
                    && let Some((_, definition)) = &mut slots[symbol.id as usize]
                    && *definition == (old, symbol.index as usize)
                {
                    definition.0 = index;
                }
            }
        }
        // Parse-order replay can switch COMDAT ownership without an ordinary
        // duplicate definition. Rebind only when a retained slot now lost.
        if !objects.iter().any(|object| !object.comdats.is_empty())
            || !slots.iter().flatten().any(|(_, r)| objects[r.0].discarded(&objects[r.0].symbols[r.1]))
        {
            return Some(());
        }
    }
    for symbol in symbols.all().iter().filter(|symbol| symbol.definition) {
        slots[symbol.id as usize] = None;
    }
    for (index, &old) in order.iter().enumerate() {
        if !active[index] {
            continue;
        }
        for symbol in symbols.get(old).iter() {
            if symbol.definition {
                record_definition(slots, symbol.id as usize, objects, opts, lto, (index, symbol.index as usize))?;
            }
        }
    }
    Some(())
}

/// COMDAT ownership and LLVM module submission use parse starts, including
/// extracted members immediately after the object that requested them.
pub fn parse_ranks(
    objects: &[Object<'_>],
    lto: &bald_wasm_lto::lto::Lto<'_>,
    parse: &[usize],
) -> hashbrown::HashMap<String, usize> {
    let bitcode: Vec<_> = lto.raw_inputs().map(|(name, _)| name).collect();
    parse
        .iter()
        .enumerate()
        .map(|(rank, &file)| {
            let name = if file < objects.len() { objects[file].name.as_str() } else { bitcode[file - objects.len()] };
            (name.to_owned(), rank)
        })
        .collect()
}
