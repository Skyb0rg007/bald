//! Definition precedence depends on symbol tables and atom remapping, not bodies.
use super::{Def, MachoObject, NameId, NameTable, ObjectNames};
use bald_macho_ids::{InputSectionId, ObjectId};
use bald_relink_reuse::{Key, Session};
use rustc_hash::{FxHashMap, FxHashSet};
type Resolved = (FxHashMap<NameId, Def>, FxHashSet<NameId>);
type Rows = Vec<(Vec<u8>, Option<(usize, usize)>, u64, bool)>;
fn key(objects: &[MachoObject<'_>]) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"macho-definitions-v2");
    key.word(objects.len() as u64);
    for o in objects {
        key.bytes(o.name.as_bytes());
        let definitions = o.symbols.iter().enumerate().filter(|(_, s)| {
            !s.is_stab() && s.is_ext() && (s.is_defined_sect() || s.is_absolute())
        });
        key.word(definitions.clone().count() as u64);
        for (index, s) in definitions {
            key.bytes(o.sym_name(s));
            key.word(s.n_value);
            key.word(u64::from(s.is_absolute()));
            if !s.is_absolute() {
                key.word(o.sym_sect[index].index() as u64);
            }
            key.word(u64::from(s.is_weak_def()));
            if s.is_weak_def() {
                key.word(u64::from(
                    s.is_private_ext() || s.n_desc & super::N_WEAK_REF != 0,
                ));
            }
        }
    }
    key.finish()
}
fn decode(bytes: &[u8], objects: &[MachoObject<'_>], names: &NameTable<'_>) -> Option<Resolved> {
    let rows: Rows = serde_json::from_slice(bytes).ok()?;
    let mut globals = FxHashMap::default();
    let mut hidden = FxHashSet::default();
    for (name, section, value, weak) in rows {
        let name = names.find(&name)?;
        let def = match section {
            None => Def::Absolute { value },
            Some((object, section)) => {
                objects.get(object)?.sections.get(section)?;
                Def::Section {
                    obj: ObjectId::from_usize_unchecked(object),
                    sect: InputSectionId::from_usize_unchecked(section),
                    value,
                }
            }
        };
        if globals.insert(name, def).is_some() {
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
    let key = session.map(|_| key(objects));
    if let Some((session, key)) = session.zip(key)
        && let Some(bytes) = session.probe_plan("definitions", key)
        && let Some(result) = decode(&bytes, objects, names)
    {
        session.accept_plan("definitions", key, bytes);
        return Ok(result);
    }
    let result = super::defined_symbols(objects, object_names, demangle)?;
    if let Some((session, key)) = session.zip(key) {
        let rows: Option<Rows> = result
            .0
            .iter()
            .map(|(&name, &def)| {
                let (section, value) = match def {
                    Def::Absolute { value } => (None, value),
                    Def::Section { obj, sect, value } => (Some((obj.index(), sect.index())), value),
                    _ => return None,
                };
                Some((
                    names[name].to_vec(),
                    section,
                    value,
                    result.1.contains(&name),
                ))
            })
            .collect();
        if let Some(mut rows) = rows {
            rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            if let Ok(bytes) = serde_json::to_vec(&rows) {
                session.record(key, &bytes);
            }
        }
    }
    Ok(result)
}
