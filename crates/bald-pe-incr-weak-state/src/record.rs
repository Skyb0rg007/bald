use crate::{GroupInfo, Id, facts::Owner};
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_incr_model::ObjectState;
use bald_pe_incr_record_types::Inputs;
use bald_pe_incr_state::state::name_key;
use bald_pe_incr_weak_frontier::{initial_choice, order};
use bald_relink_frontier::initial as frontier;
use bald_relink_state_map::initial;
use rustc_hash::FxHashSet;
use std::collections::BTreeMap;
pub struct Proofs {
    pub root: Id,
    pub absolutes: FxHashSet<u128>,
    pub managed: FxHashSet<u128>,
    pub strong: FxHashSet<u128>,
}
pub fn retain_defaults(inputs: &Inputs<'_, '_>, defaults: &mut Vec<u128>) {
    if defaults.is_empty() {
        return;
    }
    let absolute: FxHashSet<_> = inputs
        .objects
        .iter()
        .flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|symbol| {
                    symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number == IMAGE_SYM_ABSOLUTE
                })
                .map(|symbol| name_key(object.symbol_name(symbol)))
        })
        .collect();
    defaults.retain(|key| !absolute.contains(key));
}
pub fn record(inputs: &Inputs<'_, '_>, states: &[ObjectState]) -> Option<Proofs> {
    if inputs
        .objects
        .iter()
        .any(|o| o.selected_comdats.iter().any(Option::is_some))
    {
        return None;
    }
    if inputs.options.gc_sections {
        return None;
    }
    if !inputs.import_slots.is_empty()
        || !inputs.import_thunks.is_empty()
        || !inputs.importable.names.is_empty()
    {
        return None;
    }
    let session = inputs.options.replan.as_deref()?;
    let mut groups = BTreeMap::<u128, Vec<_>>::new();
    let mut owners = Vec::new();
    let mut placements = Vec::new();
    let mut spellings = BTreeMap::new();
    let mut public = BTreeMap::new();
    let mut absolutes = FxHashSet::default();
    let mut defined = FxHashSet::default();
    for (oi, object) in inputs.objects.iter().enumerate() {
        let owner = Owner::parse(object, u32::try_from(oi).ok()?, oi as u64)?;
        if owner.digest != states.get(oi)?.digest {
            return None;
        }
        for row in &owner.declarations {
            groups
                .entry(row.key)
                .or_default()
                .push((order(owner.rank, row.candidate.symbol), row.candidate));
            spellings.entry(row.key).or_insert(
                object
                    .symbol_name(&object.symbols[row.candidate.symbol as usize])
                    .to_vec(),
            );
        }
        let sections = owner.sections();
        if !sections.is_empty() {
            placements.push((
                oi as u128,
                bald_pe_incr_weak_placement::cold(inputs, owner.digest, &sections, oi)?,
            ));
        }
        owners.push((oi as u128, owner.encode()));
        for symbol in &object.symbols {
            if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                continue;
            }
            let key = name_key(object.symbol_name(symbol));
            if symbol.section_number > 0 || symbol.common_size().is_some() {
                public.insert(key, true);
                defined.insert(key);
            } else if symbol.section_number == IMAGE_SYM_ABSOLUTE {
                public.entry(key).or_insert(symbol.value != 0);
                absolutes.insert(key);
            }
        }
    }
    let mut active = BTreeMap::<u128, BTreeMap<u128, Vec<u8>>>::new();
    let mut strength = BTreeMap::new();
    let mut recorded = Vec::new();
    let mut managed = FxHashSet::default();
    let mut strong_names = FxHashSet::default();
    let prefer = inputs.options.duplicate_weak.is_none();
    for (key, rows) in groups {
        let name = spellings.remove(&key)?;
        let strong = bald_pe_write_plan::image_base::is_symbol(&name)
            || absolutes.contains(&key)
            || inputs.definitions.get(name.as_slice()).is_some_and(|def| {
                def.source().is_none_or(|(oi, si)| {
                    let object = &inputs.objects[oi];
                    object.symbols[si].storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && object.symbol_name(&object.symbols[si]) == name
                })
            });
        if !strong && defined.contains(&key) {
            return None;
        }
        for (_, row) in &rows {
            if row.public && defined.contains(&row.fallback) {
                return None;
            }
            if row.public {
                strength.insert(
                    row.fallback,
                    vec![u8::from(
                        public.get(&row.fallback).copied().unwrap_or(false),
                    )],
                );
                active.entry(row.fallback).or_default();
            }
        }
        let (_, chosen) = initial_choice(&rows, prefer, |key| {
            Some(public.get(&key).copied().unwrap_or(false))
        })??;
        if !strong && chosen.public {
            active
                .entry(chosen.fallback)
                .or_default()
                .insert(key, vec![1]);
        }
        managed.insert(key);
        if strong {
            strong_names.insert(key);
        }
        recorded.push((
            key,
            GroupInfo {
                root: bald_pe_incr_weak_frontier::record(session, &rows, prefer)?,
                strong,
                name,
            }
            .encode(),
        ));
    }
    let active = active
        .into_iter()
        .map(|(key, rows)| Some((key, frontier(session, rows.into_iter().collect())?.to_vec())))
        .collect::<Option<Vec<_>>>()?;
    let mut count = Vec::new();
    bald_cache_codec::write_usize(&mut count, states.len());
    let keys = managed.iter().copied().collect();
    let (users, user_owners) = bald_pe_incr_weak_users::record(session, inputs.objects, &keys)?;
    let root = initial(
        session,
        vec![
            (0, initial(session, recorded)?.to_vec()),
            (1, initial(session, owners)?.to_vec()),
            (2, initial(session, active)?.to_vec()),
            (
                3,
                initial(session, strength.into_iter().collect())?.to_vec(),
            ),
            (4, count),
            (6, users.to_vec()),
            (7, user_owners.to_vec()),
            (5, b"PWEAKF05".to_vec()),
            (8, initial(session, placements)?.to_vec()),
        ],
    )?;
    Some(Proofs {
        root,
        absolutes,
        managed,
        strong: strong_names,
    })
}
