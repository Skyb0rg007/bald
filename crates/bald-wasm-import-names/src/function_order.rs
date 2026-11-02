//! Function imports share the symbol table's insertion order, whether the
//! symbol is undefined, preemptible, or supplied by generated LTO code.
use bald_wasm_object::object::{Import, Object};
use bald_wasm_options::Options;
use hashbrown::HashMap;

pub fn reorder<'a>(
    opts: &Options,
    objects: &[Object<'a>],
    active: &[bool],
    names: &crate::ImportNames<'a>,
    imports: &mut Vec<(Import<'a>, u32)>,
) -> Option<Vec<u32>> {
    if imports.len() < 2 || !(opts.shared || objects.iter().any(|object| !object.symbol_ranks.is_empty())) {
        return None;
    }
    let mut ranks = HashMap::new();
    for (oi, object) in objects.iter().enumerate().filter(|(oi, _)| active[*oi]) {
        for (si, symbol) in object.symbols.iter().enumerate().filter(|(_, symbol)| symbol.kind == 0 && !symbol.local())
        {
            let key = if symbol.undefined() {
                let Some(import) = object.imports.get(symbol.index as usize) else { continue };
                let import = bald_wasm_wrap::wrap::import_spelling(opts, crate::spelling(names, symbol.name, import));
                (import.module, import.name)
            } else if symbol.weak() && symbol.flags & 4 == 0 {
                ("env", bald_wasm_wrap::wrap::output_name(opts, symbol.name))
            } else {
                continue;
            };
            let rank = object.symbol_rank(oi, si);
            ranks.entry(key).and_modify(|old| *old = std::cmp::min(*old, rank)).or_insert(rank);
        }
    }
    let rank = |index: usize| {
        let import = &imports[index].0;
        ranks.get(&(import.module, import.name)).copied().unwrap_or((usize::MAX, index))
    };
    if (0..imports.len()).is_sorted_by_key(|index| rank(index)) {
        return None;
    }
    let mut order: Vec<_> = (0..imports.len()).collect();
    order.sort_by_cached_key(|&index| rank(index));
    let mut map = vec![0; imports.len()];
    for (new, &old) in order.iter().enumerate() {
        map[old] = new as u32;
    }
    *imports = order.into_iter().map(|old| imports[old].clone()).collect();
    Some(map)
}
