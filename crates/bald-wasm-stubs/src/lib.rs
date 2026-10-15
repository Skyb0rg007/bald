#![forbid(unsafe_code)]
//! The trap stubs that stand in for missing Wasm functions (see
//! bald-wasm-imports).

use bald_wasm_object::object::{Object, Stub};
use bald_wasm_values::reachable::Reachable;
use hashbrown::{HashMap, HashSet};

/// Like wasm-ld, gives each missing function one stub, standing for all
/// its references (bald-wasm-memory-values gives the rest its value), and
/// weak only when its symbol is. A weak stub's address is null. So is a
/// strong one's, unless the first live relocation against it in wasm-ld's
/// scan order (each input's code, then its data) takes its address: any
/// other reference marks the symbol a stub first, and wasm-ld's table then
/// leaves it out.
pub fn order_stubs(
    objects: &[Object<'_>],
    live_code: &Reachable,
    live_data: &Reachable,
    resolve: impl Fn((usize, usize)) -> (usize, usize),
    references: Vec<((usize, usize), u32, bool)>,
) -> Vec<Stub> {
    let symbol = |r: (usize, usize)| &objects[r.0].symbols[r.1];
    let strong: HashSet<&str> = references
        .iter()
        .filter(|(r, _, _)| !symbol(*r).weak())
        .map(|(r, _, _)| symbol(*r).name)
        .collect();
    let mut seen = HashSet::new();
    let mut stubs: Vec<Stub> = references
        .into_iter()
        .filter(|(r, _, _)| {
            let s = symbol(*r);
            (!s.weak() || !strong.contains(s.name)) && seen.insert(s.name)
        })
        .map(|(symbol, ty, weak)| Stub {
            symbol,
            ty,
            weak,
            slot: false,
        })
        .collect();
    let mut pending: HashMap<&str, usize> = (stubs.iter().enumerate())
        .filter(|(_, stub)| !stub.weak)
        .map(|(i, stub)| (symbol(stub.symbol).name, i))
        .collect();
    'scan: for (oi, object) in objects.iter().enumerate() {
        if pending.is_empty() {
            break;
        }
        let code = (0..object.code.len())
            .filter(|&ci| live_code.contains(&(oi, ci)))
            .map(|ci| &object.code[ci]);
        let data = (0..object.data.len())
            .filter(|&di| live_data.contains(&(oi, di)))
            .map(|di| &object.data[di]);
        for chunk in code.chain(data) {
            // R_WASM_TYPE_INDEX_LEB names a type, not a symbol.
            for rel in object.relocs(chunk).iter().filter(|rel| rel.kind != 6) {
                let s = symbol(resolve((oi, rel.index())));
                if s.kind == 0
                    && s.undefined()
                    && let Some(i) = pending.remove(s.name)
                {
                    stubs[i].slot = matches!(rel.kind, 1 | 2 | 12 | 18 | 19 | 24);
                    if pending.is_empty() {
                        break 'scan;
                    }
                }
            }
        }
    }
    stubs.sort_by_key(|stub| stub.slot);
    stubs
}
