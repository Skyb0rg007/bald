//! Retain Wasm reachability independently of function/data body bytes.
use bald_relink_reuse::{Key, Session};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::Object;
use bald_wasm_values::reachable::Reachable;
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
pub fn key(
    objects: &[Object<'_>],
    defs: &Definitions<'_>,
    active: &[bool],
    seeds: Seeds<'_>,
    policy: &[u8],
) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"wasm-gc-closure-v1");
    key.bytes(policy);
    key.bytes(&serde_json::to_vec(active).unwrap());
    key.bytes(&serde_json::to_vec(&seeds.code.iter().collect::<Vec<_>>()).unwrap());
    key.bytes(&serde_json::to_vec(&seeds.data.iter().collect::<Vec<_>>()).unwrap());
    key.bytes(&serde_json::to_vec(seeds.globals).unwrap());
    key.bytes(&serde_json::to_vec(seeds.tags).unwrap());
    let mut definitions: Vec<_> = defs.iter().collect();
    definitions.sort_by_key(|(name, _)| *name);
    key.bytes(format!("{definitions:?}").as_bytes());
    key.word(objects.len() as u64);
    for object in objects {
        key.bytes(object.name.as_bytes());
        key.word(u64::from(object.lazy));
        key.bytes(format!("{:?}", object.symbols).as_bytes());
        key.bytes(format!("{:?}", object.constructors).as_bytes());
        key.bytes(format!("{:?}", object.global_refs).as_bytes());
        key.bytes(format!("{:?}", object.data_names).as_bytes());
        key.bytes(format!("{:?}", object.discarded_tags).as_bytes());
        key.word(object.imports.len() as u64);
        key.word(object.globals.len() as u64);
        key.word(object.tag_imports.len() as u64);
        key.bytes(
            format!(
                "{:?}|{:?}|{:?}|{:?}",
                object.code_data_refs,
                object.code_element_refs,
                object.runtime_data_segments,
                object.runtime_element_segments
            )
            .as_bytes(),
        );
        for chunks in [&object.code, &object.data, &object.defined_globals] {
            key.word(chunks.len() as u64);
            for chunk in chunks {
                key.word(u64::from(chunk.discarded));
                key.word(u64::from(chunk.retain));
                for relocation in object.relocs(chunk) {
                    key.bytes(format!("{relocation:?}").as_bytes());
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
