//! Retain winner coordinates, not symbol geometry or unrelated type tables.
use bald_relink_reuse::{Key, Session};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use bald_wasm_resolution::link::same_function_type;
type Ref = (usize, usize);
type Rows = (Vec<Ref>, Vec<(Ref, Ref)>);
pub struct Proof {
    key: [u8; 16],
    symbols: Vec<Vec<usize>>,
}
impl Proof {
    fn current(&self, (object, ordinal): Ref) -> Option<Ref> {
        Some((object, *self.symbols.get(object)?.get(ordinal)?))
    }
    fn ordinal(&self, (object, symbol): Ref) -> Option<Ref> {
        Some((
            object,
            self.symbols.get(object)?.binary_search(&symbol).ok()?,
        ))
    }
}
pub fn proof(
    objects: &[Object<'_>],
    active: &[bool],
    opts: &Options,
    generated: &[usize],
    bitcode: impl Iterator<Item = impl AsRef<str>>,
) -> Option<Proof> {
    if objects.len() != active.len() {
        return None;
    }
    let mut key = Key::with_capacity(192);
    key.bytes(b"wasm-definition-winners-v2");
    for flag in [
        opts.allow_multiple_definition,
        opts.no_inhibit_exec,
        opts.relocatable,
    ] {
        key.word(flag as u64);
    }
    key.word(generated.len() as u64);
    for &object in generated {
        key.word(object as u64);
    }
    let mut bitcode: Vec<_> = bitcode.map(|name| name.as_ref().to_owned()).collect();
    bitcode.sort();
    key.word(bitcode.len() as u64);
    for name in bitcode {
        key.compact_bytes(name.as_bytes());
    }
    key.word(objects.len() as u64);
    let mut symbols = Vec::with_capacity(objects.len());
    for (object, &active) in objects.iter().zip(active) {
        key.word(active as u64);
        let selected: Vec<_> = object
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                active && !s.undefined() && !s.local() && s.kind != 3 && !object.discarded(s)
            })
            .map(|(index, _)| index)
            .collect();
        key.word(selected.len() as u64);
        for &index in &selected {
            let symbol = &object.symbols[index];
            key.compact_bytes(symbol.name.as_bytes());
            key.word(u64::from(symbol.kind) | (u64::from(symbol.flags & 3) << 8));
        }
        symbols.push(selected);
    }
    Some(Proof {
        key: key.finish(),
        symbols,
    })
}
pub fn load<'a>(
    session: &Session,
    proof: &Proof,
    objects: &[Object<'a>],
) -> Option<Definitions<'a>> {
    let bytes = session.probe_plan("definitions", proof.key)?;
    let (winners, comparisons): Rows = serde_json::from_slice(&bytes).ok()?;
    // A successful ordinary selection compared only colliding function names.
    // Recheck those relations against current recursive types. Unique and local
    // function signatures are not dependencies of definition precedence.
    for (a, b) in comparisons {
        if !same_function_type(objects, proof.current(a)?, proof.current(b)?).ok()? {
            return None;
        }
    }
    let mut defs = Definitions::new();
    defs.reserve(winners.len());
    for reference in winners {
        let current = proof.current(reference)?;
        let symbol = objects.get(current.0)?.symbols.get(current.1)?;
        if defs.insert(symbol.name, current).is_some() {
            return None;
        }
    }
    session.accept_plan("definitions", proof.key, bytes);
    Some(defs)
}
pub fn record(session: &Session, proof: &Proof, objects: &[Object<'_>], defs: &Definitions<'_>) {
    let mut winners = Vec::new();
    let mut comparisons = Vec::new();
    for (oi, symbols) in proof.symbols.iter().enumerate() {
        for (ordinal, &si) in symbols.iter().enumerate() {
            let symbol = &objects[oi].symbols[si];
            let Some(&winner) = defs.get(symbol.name) else {
                return;
            };
            if winner == (oi, si) {
                winners.push((oi, ordinal));
            } else if symbol.kind == 0 {
                let Some(winner) = proof.ordinal(winner) else {
                    return;
                };
                comparisons.push(((oi, ordinal), winner));
            }
        }
    }
    if let Ok(bytes) = serde_json::to_vec(&(winners, comparisons)) {
        session.record(proof.key, &bytes);
    }
}
