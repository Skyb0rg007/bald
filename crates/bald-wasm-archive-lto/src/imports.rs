//! Keep import-attribute history from original IR definitions after codegen.
use bald_wasm_lto::lto::Lto;
use bald_wasm_object::object::Object;
use hashbrown::{HashMap, HashSet};

/// Generated objects are appended after the native declarations they resolve.
/// A native declaration parsed after an original IR definition must not start
/// constraining that already-defined symbol just because codegen moved it.
/// The caller clears these pre-wrapping redirects at the start of each round.
pub fn defined_before_constraints(
    objects: &mut [Object<'_>],
    active: &[bool],
    lto: &Lto<'_>,
    order: &HashMap<String, usize>,
) {
    if !objects.iter().zip(active).any(|(o, &a)| a && !o.import_constraints.is_empty()) {
        return;
    }
    let constrained: HashSet<_> = objects
        .iter()
        .zip(active)
        .filter(|(_, a)| **a)
        .flat_map(|(o, _)| o.import_constraints.iter().map(|&si| o.symbols[si].name))
        .collect();
    let mut definitions = HashMap::new();
    for ((module, _), symbols) in lto.raw_inputs().zip(lto.input_symbols()) {
        let rank = order[module];
        for (name, flags) in symbols {
            if !matches!(flags & 0x700, 0x400 | 0x500)
                && let Ok(name) = std::str::from_utf8(name)
                && constrained.contains(name)
            {
                let first = definitions.entry(name).or_insert(rank);
                *first = (*first).min(rank);
            }
        }
    }
    if definitions.is_empty() {
        return;
    }
    for (object, &active) in objects.iter_mut().zip(active) {
        let Some(&rank) = order.get(&object.name).filter(|_| active) else { continue };
        object.redirected_imports.extend(object.symbols.iter().enumerate().filter_map(|(si, s)| {
            (s.undefined() && !s.local() && definitions.get(s.name).is_some_and(|&defined| defined < rank))
                .then_some(si)
        }));
    }
}
