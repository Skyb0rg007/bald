//! LLD keeps a name's local-reference visibility as it reads inputs.
use bald_resolve_extract_seed_inputs::FileSeed;
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use rustc_hash::FxHashMap;

pub fn settle<'table>(lazy: &'table LazyTable, seeds: &mut [FileSeed<'_, 'table>]) {
    let mut local: FxHashMap<usize, (EntryRef<'table>, usize, bool)> = FxHashMap::default();
    for (file, seed) in seeds.iter().enumerate() {
        for entry in seed.local_undefined.iter().flat_map(|entries| entries.iter().copied()) {
            local
                .entry(entry.key())
                .and_modify(|fact| {
                    if lazy.order().precedes(file, fact.1) {
                        fact.1 = file;
                    }
                })
                .or_insert((entry, file, false));
        }
    }
    if local.is_empty() {
        return;
    }
    let states: FxHashMap<usize, usize> = local
        .iter()
        .map(|(&key, &(entry, _, _))| (std::ptr::from_ref(entry.shared_state(lazy)) as usize, key))
        .collect();
    for (file, seed) in seeds.iter_mut().enumerate().filter(|(_, seed)| seed.dso) {
        // A local undefined read first prevents a later shared definition
        // from replacing either that undefined or its archive providers.
        let mut retain = |event: &bald_resolve_extract_seed_inputs::DefinitionSeed<'_>| {
            if event.reference {
                return true;
            }
            let Some(key) = states.get(&(std::ptr::from_ref(event.target) as usize)) else {
                return true;
            };
            let fact = local.get_mut(key).unwrap();
            if lazy.order().precedes(file, fact.1) {
                fact.2 = true;
                true
            } else {
                false
            }
        };
        seed.definitions.retain(&mut retain);
        seed.ordered_dso.retain(&mut retain);
        seed.shadows.retain(|entry| {
            let Some(fact) = local.get_mut(&entry.key()) else {
                return true;
            };
            if lazy.order().precedes(file, fact.1) {
                fact.2 = true;
                true
            } else {
                false
            }
        });
    }
    for (file, seed) in seeds.iter_mut().enumerate() {
        for queued in &mut seed.queue {
            let Some(&(_, boundary, displaced)) = local.get(&queued.entry.key()) else {
                continue;
            };
            if lazy.order().precedes(file, boundary) || queued.upgrade_common {
                continue;
            }
            queued.local = true;
            if displaced {
                if let Some(member) = lazy.pick_after(queued.entry, boundary) {
                    queued.member = Some(member);
                    queued.fallback = member;
                    queued.after_provider = lazy.order().precedes(member.index(), file);
                } else {
                    queued.blocked = true;
                }
            }
        }
    }
}
