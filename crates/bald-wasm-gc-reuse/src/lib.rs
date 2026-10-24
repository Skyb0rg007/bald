//! Retain Wasm reachability independently of function/data body bytes.
use bald_relink_reuse::{Key, Session};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::Object;
use bald_wasm_values::reachable::Reachable;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
type Ref = (usize, usize);
#[derive(Serialize, Deserialize)]
struct Record {
    code: Vec<Ref>,
    data: Vec<Ref>,
    symbols: Vec<Ref>,
    globals: BTreeSet<Ref>,
    tags: BTreeSet<Ref>,
    promoted: Vec<bool>,
}
pub struct State {
    pub code: Reachable,
    pub data: Reachable,
    pub symbols: Reachable,
    pub globals: BTreeSet<Ref>,
    pub tags: BTreeSet<Ref>,
    pub promoted: Vec<bool>,
}
pub struct Seeds<'a> {
    pub code: &'a Reachable,
    pub data: &'a Reachable,
    pub globals: &'a BTreeSet<Ref>,
    pub tags: &'a BTreeSet<Ref>,
}
fn seed_json(seeds: &Reachable) -> Vec<u8> {
    if let Reachable::Ordered(set) = seeds {
        return serde_json::to_vec(set.iter().as_slice()).unwrap();
    }
    let mut positions = seeds.iter();
    let Some(first) = positions.next() else {
        return b"[]".to_vec();
    };
    let mut bytes = Vec::with_capacity(128);
    let mut serializer = serde_json::Serializer::new(&mut bytes);
    let mut sequence = serde::ser::Serializer::serialize_seq(&mut serializer, None).unwrap();
    sequence.serialize_element(&first).unwrap();
    positions
        .try_for_each(|position| sequence.serialize_element(&position))
        .unwrap();
    sequence.end().unwrap();
    bytes
}
pub fn key(
    objects: &[Object<'_>],
    defs: &Definitions<'_>,
    active: &[bool],
    seeds: Seeds<'_>,
    policy: &[u8],
) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"wasm-gc-closure-v4");
    key.bytes(policy);
    key.bytes(&serde_json::to_vec(active).unwrap());
    key.bytes(&seed_json(seeds.code));
    key.bytes(&seed_json(seeds.data));
    key.bytes(&serde_json::to_vec(seeds.globals).unwrap());
    key.bytes(&serde_json::to_vec(seeds.tags).unwrap());
    let mut definitions: Vec<_> = defs.iter().collect();
    definitions.sort_by_key(|(name, _)| *name);
    key.word(definitions.len() as u64);
    for (name, &(object, symbol)) in definitions {
        key.bytes(name.as_bytes());
        key.word(object as u64);
        key.word(symbol as u64);
    }
    key.word(objects.len() as u64);
    for object in objects {
        key.bytes(object.name.as_bytes());
        key.word(u64::from(object.lazy));
        // The ordered walk reads symbol classification and item identity,
        // never data addresses, sizes or alignment. Resolution and diagnostic
        // names still participate; current layout consumes geometry later.
        key.word(object.symbols.len() as u64);
        for symbol in &object.symbols {
            key.word(u64::from(symbol.kind));
            key.word(u64::from(symbol.flags));
            key.word(u64::from(symbol.index));
            key.bytes(symbol.name.as_bytes());
        }
        key.word(u64::from(!object.comdats.is_empty()));
        key.word(object.constructors.len() as u64);
        for &(_, symbol) in &object.constructors {
            key.word(symbol as u64);
        }
        key.word(object.global_refs.len() as u64);
        for (gi, references) in object.global_refs.iter().enumerate() {
            let relocated = object
                .defined_globals
                .get(gi)
                .is_some_and(|c| !c.relocs.is_empty());
            for reference in references.iter().filter(|r| r.kind != 6) {
                // Matching an explicit relocation consumes the operand position.
                // Purely implicit initializers depend only on kind/index.
                if relocated {
                    key.word(reference.start as u64);
                }
                key.word(u64::from(reference.kind));
                key.word(u64::from(reference.index));
            }
            key.word(u64::MAX);
        }
        key.word(object.data_names.len() as u64);
        for name in &object.data_names {
            key.bytes(name.as_bytes());
        }
        key.word(object.discarded_tags.len() as u64);
        for &discarded in &object.discarded_tags {
            key.word(u64::from(discarded));
        }
        key.word(object.imports.len() as u64);
        key.word(object.globals.len() as u64);
        key.word(object.tag_imports.len() as u64);
        key.word(object.tags.len() as u64);
        for chunks in [&object.code, &object.data, &object.defined_globals] {
            key.word(chunks.len() as u64);
            for chunk in chunks {
                key.word(u64::from(chunk.discarded));
                key.word(u64::from(chunk.retain));
                // Preserve edge order and duplicates for sparse/PIC discovery.
                // Type and section offsets are not runtime edges. Only global
                // initializer binding additionally consumes relocation positions.
                for relocation in object
                    .relocs(chunk)
                    .iter()
                    .filter(|r| !matches!(r.kind, 6 | 9))
                {
                    if std::ptr::eq(chunks, &object.defined_globals) {
                        key.word(relocation.offset as u64);
                    }
                    key.word(u64::from(relocation.index));
                }
                key.word(u64::MAX);
            }
        }
    }
    key.finish()
}
pub fn load(
    session: &Session,
    key: [u8; 16],
    objects: &[Object<'_>],
    dense: bool,
) -> Option<State> {
    let bytes = session.probe_plan("gc", key)?;
    let record: Record = serde_json::from_slice(&bytes).ok()?;
    if record.promoted.len() != objects.len() {
        return None;
    }
    for (positions, kind) in [(&record.code, 0), (&record.data, 1), (&record.symbols, 2)] {
        if positions.iter().any(|&(object, index)| {
            objects.get(object).is_none_or(|object| {
                index
                    >= match kind {
                        0 => object.code.len(),
                        1 => object.data.len(),
                        _ => object.symbols.len(),
                    }
            })
        }) {
            return None;
        }
    }
    if record.globals.iter().any(|&(object, index)| {
        objects
            .get(object)
            .is_none_or(|object| index >= object.defined_globals.len())
    }) || record.tags.iter().any(|&(object, index)| {
        objects
            .get(object)
            .is_none_or(|object| index >= object.tags.len())
    }) {
        return None;
    }
    let mut code = Reachable::new(objects.iter().map(|o| o.code.len()), dense);
    let mut data = Reachable::new(objects.iter().map(|o| o.data.len()), dense);
    let mut symbols = Reachable::new(objects.iter().map(|o| o.symbols.len()), dense);
    for position in record.code {
        code.insert(position);
    }
    for position in record.data {
        data.insert(position);
    }
    for position in record.symbols {
        symbols.insert(position);
    }
    session.accept_plan("gc", key, bytes);
    Some(State {
        code,
        data,
        symbols,
        globals: record.globals,
        tags: record.tags,
        promoted: record.promoted,
    })
}
pub fn record(
    session: &Session,
    key: [u8; 16],
    seeds: Seeds<'_>,
    symbols: &Reachable,
    promoted: &[bool],
) {
    let record = Record {
        code: seeds.code.iter().collect(),
        data: seeds.data.iter().collect(),
        symbols: symbols.iter().collect(),
        globals: seeds.globals.clone(),
        tags: seeds.tags.clone(),
        promoted: promoted.to_vec(),
    };
    if let Ok(bytes) = serde_json::to_vec(&record) {
        session.record(key, &bytes);
    }
}

#[cfg(test)]
mod tests;
