//! Dirty-node reachability with ordered discovery materialized separately.
use bald_relink_reuse::Session;
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_gc_reuse::{Seeds, State};
use bald_wasm_object::object::{Object, Symbol};
use bald_wasm_values::reachable::Reachable;
use hashbrown::HashMap;
use std::collections::BTreeSet;
type Ref = (usize, usize);
struct Positions {
    symbol: usize,
    code: usize,
    data: usize,
    global: usize,
    tag: usize,
    file: usize,
}
fn local_root(s: &Symbol<'_>) -> bool {
    s.kind != 3 && s.local() && s.flags & 0x80 != 0
}
#[expect(clippy::too_many_arguments)]
pub fn compute(
    objects: &[Object<'_>],
    defs: &Definitions<'_>,
    active: &[bool],
    synthetic: usize,
    bounds: &HashMap<String, &str>,
    queue: &[Ref],
    pending: &[usize],
    seeds: Seeds<'_>,
    dense: bool,
    session: &Session,
) -> Option<State> {
    let mut ids = Vec::new();
    let mut positions = Vec::new();
    for object in objects {
        let mut add = |kind: u8, count: usize| {
            let start = ids.len();
            let origin = format!("{}:{kind}", object.name);
            ids.extend((0..count).map(|i| bald_incremental_graph::identity(origin.as_bytes(), i)));
            start
        };
        positions.push(Positions {
            symbol: add(0, object.symbols.len()),
            code: add(1, object.code.len()),
            data: add(2, object.data.len()),
            global: add(3, object.defined_globals.len()),
            tag: add(4, object.tags.len()),
            file: add(5, 1),
        });
    }
    let mut edges = vec![Vec::new(); ids.len()];
    let mut invalid = vec![false; ids.len()];
    let resolve = |r| bald_wasm_resolution::link::resolve(objects, defs, r);
    let symbol = |r: Ref| {
        let r = resolve(r);
        positions[r.0].symbol + r.1
    };
    let mut chunk_refs = vec![Vec::<Ref>::new(); ids.len()];
    let mut bound_data = vec![Vec::<Ref>::new(); ids.len()];
    for (o, object) in objects.iter().enumerate() {
        let p = &positions[o];
        for (chunks, base) in [
            (&object.code, p.code),
            (&object.data, p.data),
            (&object.defined_globals, p.global),
        ] {
            for (i, chunk) in chunks.iter().enumerate() {
                for relocation in object
                    .relocs(chunk)
                    .iter()
                    .filter(|r| !matches!(r.kind, 6 | 9))
                {
                    chunk_refs[base + i].push(resolve((o, relocation.index())));
                }
            }
        }
        for (i, refs) in object.global_refs.iter().enumerate() {
            let mut first = Vec::new();
            for r in refs.iter().filter(|r| !matches!(r.kind, 6 | 9)) {
                match object.global_symbol(i, r) {
                    Ok(s) => first.push(resolve((o, s))),
                    Err(_) => invalid[p.global + i] = true,
                }
            }
            first.append(&mut chunk_refs[p.global + i]);
            chunk_refs[p.global + i] = first;
        }
        for (i, s) in object.symbols.iter().enumerate() {
            let at = p.symbol + i;
            if s.undefined() {
                continue;
            }
            if object.discarded(s) {
                invalid[at] = true;
                continue;
            }
            if pending.contains(&o) {
                edges[at].push(p.file);
            }
            if o == synthetic
                && let Some(section) = bounds.get(s.name)
            {
                for (oi, other) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                    for (di, name) in other.data_names.iter().enumerate() {
                        if name == section && !other.data[di].discarded {
                            edges[at].push(positions[oi].data + di);
                            bound_data[at].push((oi, di));
                        }
                    }
                }
            }
            if s.common() || s.absolute() {
                continue;
            }
            let target = match s.kind {
                0 => s
                    .index
                    .checked_sub(object.imports.len() as u32)
                    .map(|i| p.code + i as usize),
                1 => Some(p.data + s.index as usize),
                2 => s
                    .index
                    .checked_sub(object.globals.len() as u32)
                    .map(|i| p.global + i as usize),
                4 => s
                    .index
                    .checked_sub(object.tag_imports.len() as u32)
                    .map(|i| p.tag + i as usize),
                5 => None,
                _ => {
                    invalid[at] = true;
                    None
                }
            };
            edges[at].extend(target);
        }
        for (i, refs) in chunk_refs
            .iter()
            .enumerate()
            .skip(p.code)
            .take(p.file - p.code)
        {
            edges[i].extend(refs.iter().copied().map(symbol));
        }
        for &(_, s) in &object.constructors {
            if !object.discarded(&object.symbols[s]) {
                edges[p.file].push(symbol((o, s)));
            }
        }
        for (i, s) in object.symbols.iter().enumerate() {
            if local_root(s) && !object.discarded(s) {
                edges[p.file].push(symbol((o, i)));
            }
        }
        for (i, chunk) in object.data.iter().enumerate() {
            if chunk.retain && !chunk.discarded {
                edges[p.file].push(p.data + i);
            }
        }
    }
    let mut roots = vec![false; ids.len()];
    for &r in queue {
        roots[symbol(r)] = true;
    }
    for (set, kind) in [(seeds.code, 0), (seeds.data, 1)] {
        for (o, i) in set.iter() {
            roots[if kind == 0 {
                positions[o].code + i
            } else {
                positions[o].data + i
            }] = true;
        }
    }
    for &(o, i) in seeds.globals {
        roots[positions[o].global + i] = true;
    }
    for &(o, i) in seeds.tags {
        roots[positions[o].tag + i] = true;
    }
    let result =
        bald_incremental_graph::solve(Some(session), "wasm-gc-nodes", &ids, &edges, &roots);
    if invalid
        .iter()
        .zip(&result.live)
        .any(|(&bad, &live)| bad && live)
    {
        return None;
    }
    let mut state = State {
        code: Reachable::new(objects.iter().map(|o| o.code.len()), dense),
        data: Reachable::new(objects.iter().map(|o| o.data.len()), dense),
        symbols: Reachable::new(objects.iter().map(|o| o.symbols.len()), dense),
        globals: BTreeSet::new(),
        tags: BTreeSet::new(),
        promoted: vec![false; objects.len()],
    };
    for (o, object) in objects.iter().enumerate() {
        let p = &positions[o];
        state.promoted[o] = result.live[p.file] && pending.contains(&o);
        if dense {
            for i in 0..object.symbols.len() {
                if result.live[p.symbol + i] {
                    state.symbols.insert((o, i));
                }
            }
            for i in 0..object.code.len() {
                if result.live[p.code + i] {
                    state.code.insert((o, i));
                }
            }
            for i in 0..object.data.len() {
                if result.live[p.data + i] {
                    state.data.insert((o, i));
                }
            }
        }
        for i in 0..object.defined_globals.len() {
            if result.live[p.global + i] {
                state.globals.insert((o, i));
            }
        }
        for i in 0..object.tags.len() {
            if result.live[p.tag + i] {
                state.tags.insert((o, i));
            }
        }
    }
    if dense {
        return Some(state);
    }
    // PIC uses discovery order for placement. Reconstruct the current order
    // using already resolved adjacency, without re-running semantic closure.
    for r in seeds.code.iter() {
        state.code.insert(r);
    }
    for r in seeds.data.iter() {
        state.data.insert(r);
    }
    let mut queue: Vec<_> = queue.iter().copied().map(resolve).collect();
    let mut pending = pending.to_vec();
    loop {
        while let Some((o, i)) = queue.pop() {
            if !state.symbols.insert((o, i)) {
                continue;
            }
            let object = &objects[o];
            let s = &object.symbols[i];
            let p = &positions[o];
            let at = p.symbol + i;
            if s.undefined() {
                continue;
            }
            for &(oi, di) in &bound_data[at] {
                if state.data.insert((oi, di)) {
                    queue.extend(&chunk_refs[positions[oi].data + di]);
                }
            }
            if s.common() || s.absolute() {
                continue;
            }
            let chunk = match s.kind {
                0 => {
                    let ci = s.index as usize - object.imports.len();
                    if !state.code.insert((o, ci)) {
                        continue;
                    }
                    p.code + ci
                }
                1 => {
                    let di = s.index as usize;
                    if !state.data.insert((o, di)) {
                        continue;
                    }
                    p.data + di
                }
                2 => p.global + (s.index as usize - object.globals.len()),
                _ => continue,
            };
            // Several aliases can name a global; enqueue its initializer once.
            if s.kind == 2
                && state
                    .globals
                    .contains(&(o, s.index as usize - object.globals.len()))
            {
                let gi = s.index as usize - object.globals.len();
                // A separate mark preserves the set, already materialized above.
                if std::mem::replace(&mut roots[p.global + gi], true) {
                    continue;
                }
            }
            queue.extend(&chunk_refs[chunk]);
        }
        let waiting = pending.len();
        pending.retain(|&o| {
            let object = &objects[o];
            if !state.promoted[o]
                || !object
                    .symbols
                    .iter()
                    .enumerate()
                    .any(|(i, s)| !s.undefined() && state.symbols.contains(&(o, i)))
            {
                return true;
            }
            for &(_, si) in &object.constructors {
                if !object.discarded(&object.symbols[si]) {
                    queue.push(resolve((o, si)));
                }
            }
            for (si, s) in object.symbols.iter().enumerate() {
                if local_root(s) && !object.discarded(s) {
                    queue.push(resolve((o, si)));
                }
            }
            for (di, d) in object.data.iter().enumerate() {
                if d.retain && !d.discarded && state.data.insert((o, di)) {
                    queue.extend(&chunk_refs[positions[o].data + di]);
                }
            }
            false
        });
        if pending.len() == waiting {
            break;
        }
    }
    Some(state)
}
