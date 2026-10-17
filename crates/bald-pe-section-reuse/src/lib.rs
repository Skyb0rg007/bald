//! Dependency-keyed PE reachability and folding results.
use bald_coff::CoffObject;
use bald_pe_write_types::InputSectionRef;
use bald_relink_reuse::{Key, Session};
use rustc_hash::FxHashMap;
pub fn key(
    objects: &[CoffObject<'_>],
    kept: &[Vec<bool>],
    policy: &[u8],
    contents: bool,
) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"pe-section-plan-v1");
    key.bytes(policy);
    key.word(u64::from(contents));
    key.bytes(&serde_json::to_vec(kept).unwrap());
    key.word(objects.len() as u64);
    for object in objects {
        key.bytes(object.name.as_bytes());
        key.word(object.header.machine as u64);
        key.word(object.header.characteristics as u64);
        key.bytes(format!("{:?}", object.selected_comdats).as_bytes());
        key.word(object.symbols.len() as u64);
        for (index, symbol) in object.symbols.iter().enumerate() {
            key.bytes(format!("{symbol:?}").as_bytes());
            key.bytes(object.symbol_name(symbol));
            if let Some(aux) = object.first_aux_record(index) {
                key.bytes(aux);
            }
        }
        key.bytes(bytemuck::cast_slice(&object.sections));
        for (index, section) in object.sections.iter().enumerate() {
            key.bytes(object.section_name(section));
            for relocation in object.relocs(index) {
                key.bytes(format!("{relocation:?}").as_bytes());
            }
            if contents || object.section_name(section) == b".drectve" {
                key.bytes(object.section_data(section));
            }
        }
        for (directive, argument) in object.directives() {
            key.bytes(directive);
            key.word(u64::from(argument.is_some()));
            if let Some(argument) = argument {
                key.bytes(argument);
            }
        }
    }
    key.finish()
}
pub fn load_masks(
    session: &Session,
    key: [u8; 16],
    objects: &[CoffObject<'_>],
) -> Option<Vec<Vec<bool>>> {
    let bytes = session.probe_plan("gc", key)?;
    let masks: Vec<Vec<bool>> = serde_json::from_slice(&bytes).ok()?;
    if masks.len() != objects.len()
        || masks
            .iter()
            .zip(objects)
            .any(|(mask, object)| mask.len() != object.sections.len())
    {
        return None;
    }
    session.accept_plan("gc", key, bytes);
    Some(masks)
}
pub fn record_masks(session: &Session, key: [u8; 16], kept: &[Vec<bool>]) {
    if let Ok(bytes) = serde_json::to_vec(kept) {
        session.record(key, &bytes);
    }
}
pub fn folds(
    session: Option<&Session>,
    key: [u8; 16],
    objects: &[CoffObject<'_>],
    build: impl FnOnce() -> FxHashMap<InputSectionRef, InputSectionRef>,
) -> FxHashMap<InputSectionRef, InputSectionRef> {
    if let Some(session) = session
        && let Some(bytes) = session.probe_plan("icf", key)
        && let Ok(rows) = serde_json::from_slice::<Vec<[usize; 4]>>(&bytes)
        && rows.iter().all(|&[a, b, c, d]| {
            objects.get(a).is_some_and(|o| b < o.sections.len())
                && objects.get(c).is_some_and(|o| d < o.sections.len())
        })
    {
        let result = rows
            .into_iter()
            .map(|[a, b, c, d]| {
                (
                    InputSectionRef::from_indices_unchecked(a, b),
                    InputSectionRef::from_indices_unchecked(c, d),
                )
            })
            .collect();
        session.accept_plan("icf", key, bytes);
        return result;
    }
    let result = build();
    if let Some(session) = session {
        let mut rows: Vec<_> = result
            .iter()
            .map(|(a, b)| {
                [
                    a.object().index(),
                    a.section().index(),
                    b.object().index(),
                    b.section().index(),
                ]
            })
            .collect();
        rows.sort_unstable();
        if let Ok(bytes) = serde_json::to_vec(&rows) {
            session.record(key, &bytes);
        }
    }
    result
}
