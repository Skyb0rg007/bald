//! Definition precedence retains winners; their current values are reconstructed.
use super::{Def, MachoObject, NameId, NameTable, ObjectNames};
use bald_macho_ids::{InputSectionId, InputSymbolId, ObjectId};
use bald_relink_reuse::{Key, Session};
use rustc_hash::{FxHashMap, FxHashSet};
type Resolved = (FxHashMap<NameId, Def>, FxHashSet<NameId>);
type Rows = Vec<(usize, usize, bool)>;
struct Proof {
    key: [u8; 16],
    symbols: Vec<Vec<usize>>,
}
fn proof(objects: &[MachoObject<'_>]) -> Proof {
    let mut key = Key::with_capacity(192);
    key.bytes(b"macho-definition-winners-v4");
    key.word(objects.len() as u64);
    let mut symbols = Vec::with_capacity(objects.len());
    for object in objects {
        let selected: Vec<_> = object
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.is_stab() && s.is_ext() && (s.is_defined_sect() || s.is_absolute()))
            .map(|(i, _)| i)
            .collect();
        key.word(selected.len() as u64);
        for &index in &selected {
            let symbol = &object.symbols[index];
            key.compact_bytes(object.sym_name(symbol));
            let weak = symbol.is_weak_def();
            key.word(u64::from(weak));
            if weak {
                key.word(u64::from(
                    symbol.is_private_ext() || symbol.n_desc & super::N_WEAK_REF != 0,
                ));
            }
        }
        symbols.push(selected);
    }
    Proof {
        key: key.finish(),
        symbols,
    }
}
fn current(object: usize, symbol: usize, objects: &[MachoObject<'_>]) -> Option<Def> {
    let o = objects.get(object)?;
    let s = o.symbols.get(symbol)?;
    Some(if s.is_absolute() {
        Def::Absolute { value: s.n_value }
    } else {
        let section = *o.sym_sect.get(symbol)?;
        o.sections.get(section.index())?;
        Def::Section {
            obj: ObjectId::from_usize_unchecked(object),
            sect: InputSectionId::from_usize_unchecked(section.index()),
            value: s.n_value,
        }
    })
}
fn same(a: Def, b: Def) -> bool {
    match (a, b) {
        (Def::Absolute { value: a }, Def::Absolute { value: b }) => a == b,
        (
            Def::Section {
                obj: a,
                sect: sa,
                value: va,
            },
            Def::Section {
                obj: b,
                sect: sb,
                value: vb,
            },
        ) => a == b && sa == sb && va == vb,
        _ => false,
    }
}
fn decode(
    bytes: &[u8],
    proof: &Proof,
    objects: &[MachoObject<'_>],
    names: &NameTable<'_>,
) -> Option<Resolved> {
    let rows: Rows = serde_json::from_slice(bytes).ok()?;
    let mut globals = FxHashMap::with_capacity_and_hasher(rows.len(), Default::default());
    let mut hidden = FxHashSet::default();
    for (oi, ordinal, weak) in rows {
        let si = *proof.symbols.get(oi)?.get(ordinal)?;
        let name = names.find(objects.get(oi)?.sym_name(objects[oi].symbols.get(si)?))?;
        if globals.insert(name, current(oi, si, objects)?).is_some() {
            return None;
        }
        if weak {
            hidden.insert(name);
        }
    }
    Some((globals, hidden))
}
pub fn defined(
    session: Option<&Session>,
    objects: &[MachoObject<'_>],
    object_names: &ObjectNames,
    names: &NameTable<'_>,
    demangle: bool,
) -> anyhow::Result<Resolved> {
    let proof = session.map(|_| proof(objects));
    if let Some((session, proof)) = session.zip(proof.as_ref())
        && let Some(bytes) = session.probe_plan("definitions", proof.key)
        && let Some(result) = decode(&bytes, proof, objects, names)
    {
        session.accept_plan("definitions", proof.key, bytes);
        return Ok(result);
    }
    let (globals, weak) = super::defined_symbols(objects, object_names, demangle)?;
    if let Some((session, proof)) = session.zip(proof.as_ref()) {
        let mut rows = Vec::with_capacity(globals.len());
        for (oi, symbols) in proof.symbols.iter().enumerate() {
            for (ordinal, &si) in symbols.iter().enumerate() {
                let symbol = &objects[oi].symbols[si];
                let name = object_names.get(InputSymbolId::from_indices_unchecked(oi, si));
                // Value-equal weak and strong aliases can share a coordinate.
                // Only the selected strength can supply the retained winner.
                if symbol.is_weak_def() == weak.contains_key(&name)
                    && let Some(&chosen) = globals.get(&name)
                    && current(oi, si, objects).is_some_and(|def| same(def, chosen))
                {
                    rows.push((
                        name,
                        (oi, ordinal, weak.get(&name).copied().unwrap_or(false)),
                    ));
                }
            }
        }
        rows.sort_by_key(|(name, _)| *name);
        rows.dedup_by_key(|(name, _)| *name);
        let rows: Rows = rows.into_iter().map(|(_, row)| row).collect();
        if let Ok(bytes) = serde_json::to_vec(&rows) {
            session.record(proof.key, &bytes);
        }
    }
    let hidden = weak
        .into_iter()
        .filter(|(_, hidden)| *hidden)
        .map(|(name, _)| name)
        .collect();
    Ok((globals, hidden))
}
