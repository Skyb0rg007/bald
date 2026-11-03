//! Function/tag imports use one symbol insertion order but separate indices.
use bald_wasm_object::object::{Import, Object};
use bald_wasm_options::Options;
use hashbrown::HashMap;
use std::cell::OnceCell;

type Rank = (usize, usize);

fn first(slot: &mut Option<Rank>, rank: Rank) {
    *slot = Some(slot.map_or(rank, |old| old.min(rank)));
}

pub fn reorder_tags<'a>(
    objects: &[Object<'a>],
    symbols: &[(usize, usize)],
    tags: &mut Vec<(Import<'a>, u32)>,
    value: impl Fn((usize, usize)) -> Option<u64>,
) -> Option<Vec<u32>> {
    if tags.len() < 2 {
        return None;
    }
    let mut ranks = vec![None; tags.len()];
    for &r in symbols {
        if objects[r.0].symbols[r.1].kind == 4
            && let Some(index) = value(r).and_then(|value| usize::try_from(value).ok())
            && let Some(slot) = ranks.get_mut(index)
        {
            first(slot, objects[r.0].symbol_rank(r.0, r.1));
        }
    }
    let rank = |index: usize| ranks[index].unwrap_or((usize::MAX, index));
    if (0..tags.len()).is_sorted_by_key(|index| rank(index)) {
        return None;
    }
    let mut order: Vec<_> = (0..tags.len()).collect();
    order.sort_by_key(|&index| rank(index));
    let mut map = vec![0; tags.len()];
    for (new, &old) in order.iter().enumerate() {
        map[old] = new as u32;
    }
    *tags = order.into_iter().map(|old| tags[old].clone()).collect();
    Some(map)
}

pub fn interleave(
    opts: &Options,
    objects: &[Object<'_>],
    symbols: &[(usize, usize)],
    imports: &[(Import<'_>, u32)],
    tags: &[(Import<'_>, u32)],
    value: impl Fn((usize, usize)) -> Option<u64>,
) -> Option<Vec<(u8, u32)>> {
    if tags.is_empty() {
        return None;
    }
    let mut functions = vec![None; imports.len()];
    let mut tag_ranks = vec![None; tags.len()];
    let weak_names = OnceCell::new();
    for &r in symbols {
        let object = &objects[r.0];
        let symbol = &object.symbols[r.1];
        let rank = object.symbol_rank(r.0, r.1);
        let index = value(r).and_then(|value| usize::try_from(value).ok());
        match symbol.kind {
            0 => {
                if let Some(slot) = index.and_then(|index| functions.get_mut(index)) {
                    first(slot, rank);
                } else if opts.shared
                    && symbol.weak()
                    && !symbol.undefined()
                    && !symbol.local()
                    && symbol.flags & 4 == 0
                {
                    let names: &HashMap<_, _> = weak_names.get_or_init(|| {
                        imports
                            .iter()
                            .enumerate()
                            .filter(|(_, (import, _))| import.module == "env")
                            .map(|(index, (import, _))| (import.name, index))
                            .collect()
                    });
                    if let Some(&index) = names.get(bald_wasm_wrap::wrap::output_name(opts, symbol.name)) {
                        first(&mut functions[index], rank);
                    }
                }
            }
            4 => {
                if let Some(slot) = index.and_then(|index| tag_ranks.get_mut(index)) {
                    first(slot, rank);
                }
            }
            _ => {}
        }
    }
    // Preserve each kind's established index order. Synthetics without an
    // input symbol remain the function prefix, rather than gaining new IDs.
    let mut order = Vec::with_capacity(imports.len() + tags.len());
    let (mut function, mut tag) = (0, 0);
    while function < imports.len() || tag < tags.len() {
        let function_rank =
            functions.get(function).map(|rank| rank.map_or((0, 0, function), |rank| (1, rank.0, rank.1)));
        let tag_rank = tag_ranks.get(tag).map(|rank| rank.map_or((2, 0, tag), |rank| (1, rank.0, rank.1)));
        if function_rank.is_some() && (tag_rank.is_none() || function_rank <= tag_rank) {
            order.push((0, function as u32));
            function += 1;
        } else {
            order.push((4, tag as u32));
            tag += 1;
        }
    }
    Some(order)
}
