//! Filter immutable first-read facts without changing demand-query publication order.
use crate::FirstSeen;
use bald_dynamic::SharedObject;
use bald_dso_definitions::DsoSym;
use rustc_hash::FxHashMap;

/// Each strongly referenced name's id, and each id's referrers.
pub type ReferrerTables = (FxHashMap<Box<[u8]>, u32>, Vec<Vec<usize>>);
/// A library's strongly referenced definitions: (position in `defs` order, id).
type Definitions = Vec<(u32, u32)>;

/// One link's strong-referrer index over the DSOs `indexed` covers: each
/// strongly referenced name's id, and each id's referrers in input order.
pub struct Referrers {
    pub files: usize,
    pub indexed: Vec<usize>,
    ids: FxHashMap<Box<[u8]>, u32>,
    lists: Vec<Vec<usize>>,
    /// A library asked about again keeps its referenced definitions as
    /// (position in `defs` order, id); `None` after its first query.
    by_library: std::sync::Mutex<FxHashMap<usize, Option<std::sync::Arc<Definitions>>>>,
}
impl Referrers {
    pub fn new(files: usize, indexed: Vec<usize>, (ids, lists): ReferrerTables) -> Self {
        Self { files, indexed, ids, lists, by_library: Default::default() }
    }
    /// The referrers of `library`'s definitions whose slot `keep` accepts, in `defs` order.
    fn collect(
        &self,
        (library, dso, slots): (usize, &SharedObject<'_>, &[usize]),
        lookup: &impl Fn(&[u8]) -> Option<usize>,
        keep: impl Fn(usize) -> bool,
    ) -> Vec<usize> {
        let lock = || self.by_library.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let cached = match lock().entry(library) {
            std::collections::hash_map::Entry::Occupied(entry) => Some(entry.get().clone()),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(None);
                None
            }
        };
        let definitions = match cached {
            // A large library with few referenced names: probe it per name.
            None if self.ids.len() < dso.defs.len() => {
                return (self.ids.iter())
                    .filter(|&(name, _)| dso.defs.contains_key(name) && lookup(name).is_some_and(&keep))
                    .flat_map(|(_, &id)| self.lists[id as usize].iter().copied())
                    .collect();
            }
            None => {
                return (dso.defs.keys().zip(slots))
                    .filter(|&(_, &slot)| keep(slot))
                    .filter_map(|(name, _)| self.ids.get(*name))
                    .flat_map(|&id| self.lists[id as usize].iter().copied())
                    .collect();
            }
            Some(Some(definitions)) => definitions,
            Some(None) => {
                let found: Vec<(u32, u32)> = (dso.defs.keys().enumerate())
                    .filter_map(|(at, name)| Some((at as u32, *self.ids.get(*name)?)))
                    .collect();
                let found = std::sync::Arc::new(found);
                lock().insert(library, Some(found.clone()));
                found
            }
        };
        (definitions.iter())
            .filter(|&&(at, _)| keep(slots[at as usize]))
            .flat_map(|&(_, id)| self.lists[id as usize].iter().copied())
            .collect()
    }
}

pub struct Candidates<'link> {
    /// Definitions in table order whose positions allow reference or COMMON demand.
    pub guarded: Vec<(&'link [u8], &'link DsoSym<'link>, usize)>,
    pub referrers: Vec<usize>,
}
impl<'link> Candidates<'link> {
    pub fn of(
        seen: &FirstSeen,
        (referrers, visible): (&Referrers, &[usize]),
        lookup: impl Fn(&[u8]) -> Option<usize>,
        (library, boundary, referrer_boundary, common_boundary): (usize, usize, usize, usize),
        dso: &SharedObject<'link>,
        slots: &[usize],
    ) -> Self {
        if seen.plugin_reference.is_empty() {
            Self::of_impl::<false>(
                seen,
                (referrers, visible),
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                slots,
            )
        } else {
            Self::of_impl::<true>(
                seen,
                (referrers, visible),
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                slots,
            )
        }
    }
    fn of_impl<const PLUGIN: bool>(
        seen: &FirstSeen,
        (referrers, visible): (&Referrers, &[usize]),
        lookup: &impl Fn(&[u8]) -> Option<usize>,
        (library, boundary, referrer_boundary, common_boundary): (usize, usize, usize, usize),
        dso: &SharedObject<'link>,
        slots: &[usize],
    ) -> Self {
        let guarded = (dso.defs.iter().zip(slots))
            .filter(|&((&name, symbol), &slot)| {
                (if PLUGIN {
                    seen.reference_at(slot, name, symbol, library, boundary) < boundary
                } else {
                    seen.reference[slot] < boundary
                }) && seen.definition[slot] >= library
                    || seen.common[slot] < common_boundary
                        && dso.displaces_common(symbol)
                        && seen.strong_definition[slot]
                            >= if seen.common[slot] < library { library } else { common_boundary }
            })
            .map(|((&name, &symbol), &slot)| (name, symbol, slot))
            .collect();
        let mut referrers: Vec<usize> = (referrers
            .collect((library, dso, slots), lookup, |slot| seen.definition[slot] >= library))
        .into_iter()
        .filter(|&other| other < referrer_boundary && other != library && visible.binary_search(&other).is_ok())
        .collect();
        referrers.sort_unstable();
        referrers.dedup();
        Self { guarded, referrers }
    }
}
