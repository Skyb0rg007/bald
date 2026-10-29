//! Dependency-keyed PE reachability and folding results.
use bald_coff::CoffObject;
use bald_coff_types::SymbolId;
use bald_pe_comdat::Comdat;
use bald_pe_write_types::InputSectionRef;
use bald_relink_reuse::{Key, Session};
use rustc_hash::{FxHashMap, FxHashSet};
pub fn key(
    objects: &[CoffObject<'_>],
    roles: &[Vec<Option<Comdat<'_>>>],
    kept: &[Vec<bool>],
    unique: Option<&[Vec<bool>]>,
    policy: &[u8],
    contents: bool,
) -> [u8; 16] {
    let mut key = Key::default();
    key.bytes(b"pe-section-plan-v4");
    key.bytes(policy);
    key.word(u64::from(contents));
    key.bytes(&serde_json::to_vec(kept).unwrap());
    key.bytes(&serde_json::to_vec(&unique).unwrap());
    key.word(objects.len() as u64);
    let mut referenced_names = FxHashSet::default();
    let mut referenced: Vec<Vec<bool>> = objects
        .iter()
        .map(|object| vec![false; object.symbols.len()])
        .collect();
    if contents {
        for (oi, object) in objects.iter().enumerate() {
            for si in 0..object.sections.len() {
                if !kept[oi][si]
                    || unique.is_some_and(|mask| mask[oi][si])
                    || !bald_pe_icf_candidates::eligible(object, si, &roles[oi][si])
                {
                    continue;
                }
                for relocation in object.relocs(si) {
                    let index = relocation.symbol.index();
                    if let Some(symbol) = object.symbols.get(index) {
                        referenced[oi][index] = true;
                        referenced_names.insert(object.symbol_name(symbol));
                        if let Some(fallback) = object.weak_fallback_index(relocation.symbol)
                            && let Some(mark) = referenced[oi].get_mut(fallback.index())
                        {
                            *mark = true;
                        }
                    }
                }
            }
        }
    }
    for (oi, object) in objects.iter().enumerate() {
        key.bytes(object.name.as_bytes());
        key.word(object.header.machine as u64);
        key.word(object.header.characteristics as u64);
        key.word(object.symbols.len() as u64);
        for (index, symbol) in object.symbols.iter().enumerate() {
            key.bytes(object.symbol_name(symbol));
            key.word(symbol.section_number as u64);
            key.word(u64::from(symbol.storage_class));
            // GC resolves whole sections. ICF additionally consumes the
            // referenced symbol offsets and absolute weak fallback values.
            let reads_value = contents
                && (referenced[oi][index] || referenced_names.contains(object.symbol_name(symbol)));
            key.word(if reads_value {
                u64::from(symbol.value)
            } else if !contents && matches!(symbol.section_number, 0 | -1) {
                u64::from(symbol.value != 0)
            } else {
                0
            });
            let id = SymbolId::from_usize_unchecked(index);
            let fallback = object.weak_fallback_index(id);
            key.optional(fallback.map(|id| id.index() as u64));
            if fallback.is_some() {
                key.word(u64::from(object.weak_search(id).unwrap_or(0)));
            }
        }
        key.word(object.sections.len() as u64);
        for (index, section) in object.sections.iter().enumerate() {
            key.bytes(object.section_name(section));

            key.word(u64::from(object.is_droppable_section(index)));
            key.word(u64::from(object.is_kept_dwarf(index)));
            match &roles[oi][index] {
                None => key.word(0),
                Some(Comdat::Discarded) => key.word(1),
                Some(Comdat::Leader {
                    key: name,
                    selection,
                }) => {
                    key.word(2);
                    key.bytes(name);
                    key.word(u64::from(*selection));
                }
                Some(Comdat::Associative { parent }) => {
                    key.word(3);
                    key.word(parent.index() as u64);
                }
                Some(Comdat::Unique) => key.word(4),
                Some(Comdat::LocalOnly { key: name }) => {
                    key.word(5);
                    key.bytes(name);
                }
            }
            let candidate = contents
                && kept[oi][index]
                && unique.is_none_or(|mask| !mask[oi][index])
                && bald_pe_icf_candidates::eligible(object, index, &roles[oi][index]);
            key.word(u64::from(candidate));
            if candidate {
                key.word(u64::from(section.characteristics));
                key.word(u64::from(section.virtual_size));
                key.word(u64::from(section.size_of_raw_data));
                key.bytes(object.section_data(section));
                key.word(object.relocs(index).len() as u64);
                for relocation in object.relocs(index) {
                    key.word(u64::from(relocation.virtual_address));
                    key.word(u64::from(relocation.rtype));
                    key.word(relocation.symbol.index() as u64);
                }
            } else if !contents {
                // Reachability follows every relocation's symbol, without
                // reading field bytes, offsets or relocation encoding kinds.
                key.word(object.relocs(index).len() as u64);
                for relocation in object.relocs(index) {
                    key.word(relocation.symbol.index() as u64);
                }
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
    bald_icf_partition::folds::reuse(
        session,
        key,
        |object, section| {
            objects
                .get(object)
                .is_some_and(|o| section < o.sections.len())
        },
        InputSectionRef::from_indices_unchecked,
        |id| [id.object().index(), id.section().index()],
        build,
    )
}
