//! Filter immutable first-read facts without changing demand-query publication order.
use crate::FirstSeen;
use bald_dso_definitions::DsoSym;
use bald_dynamic::SharedObject;
use rustc_hash::FxHashMap;

/// Each strongly referenced name's id, and each id's referrers.
pub type ReferrerTables = (FxHashMap<Box<[u8]>, u32>, Vec<Vec<usize>>);
/// A library's strongly referenced definitions, by referrer: each referrer
/// (ascending) with the start of its run in `at`, the positions in `defs`
/// order of the definitions it references.
struct Definitions {
    referrers: Vec<(u32, u32)>,
    at: Vec<u32>,
}

type Cached = std::sync::Arc<(std::sync::atomic::AtomicBool, std::sync::OnceLock<Definitions>)>;

/// One link's strong-referrer index over the DSOs `indexed` covers: each
/// strongly referenced name's id, and each id's referrers in input order.
pub struct Referrers {
    pub files: usize,
    pub indexed: Vec<usize>,
    ids: FxHashMap<Box<[u8]>, u32>,
    lists: Vec<Vec<usize>>,
    /// A library asked about again keeps its referenced definitions by
    /// referrer, built once; the flag says it was asked before. Keyed by
    /// the address of its first name, else by its input.
    by_library: std::sync::Mutex<FxHashMap<(bool, usize), Cached>>,
}
impl Referrers {
    pub fn new(files: usize, indexed: Vec<usize>, (ids, lists): ReferrerTables) -> Self {
        Self { files, indexed, ids, lists, by_library: Default::default() }
    }
    /// Which of `count` catalog slots (`find` gives a name's) some indexed
    /// library strongly references.
    pub fn referenced_slots(&self, count: usize, find: impl Fn(&[u8]) -> Option<usize>) -> Vec<bool> {
        let mut shared = vec![false; count];
        for slot in self.ids.keys().filter_map(|name| find(name)) {
            shared[slot] = true;
        }
        shared
    }
    fn definitions(&self, dso: &SharedObject<'_>) -> Definitions {
        let mut pairs: Vec<(u32, u32)> = (dso.defs.keys().enumerate())
            .filter_map(|(at, name)| Some((at as u32, *self.ids.get(*name)?)))
            .flat_map(|(at, id)| self.lists[id as usize].iter().map(move |&other| (other as u32, at)))
            .collect();
        pairs.sort_unstable();
        pairs.dedup();
        let mut referrers = Vec::new();
        for (start, &(other, _)) in pairs.iter().enumerate() {
            if referrers.last().is_none_or(|&(last, _)| last != other) {
                referrers.push((other, start as u32));
            }
        }
        let at = pairs.into_iter().map(|(_, at)| at).collect();
        Definitions { referrers, at }
    }
    /// The referrers `accept` takes of `library`'s definitions whose slot
    /// `keep` accepts, ascending and without repeats.
    fn collect(
        &self,
        (library, dso, slots): (usize, &SharedObject<'_>, &[usize]),
        lookup: &impl Fn(&[u8]) -> Option<usize>,
        keep: impl Fn(usize) -> bool,
        accept: impl Fn(usize) -> bool,
    ) -> Vec<usize> {
        // Repeats of one library on the command line share its mapping, so
        // the names of their unedited key lists: they share an entry.
        let key = (dso.defs.key_slice().and_then(|keys| keys.first()))
            .map_or((false, library), |name| (true, name.as_ptr() as usize));
        let entry =
            (self.by_library.lock().unwrap_or_else(std::sync::PoisonError::into_inner)).entry(key).or_default().clone();
        let cached = match entry.1.get() {
            Some(definitions) => Some(definitions),
            None if !entry.0.swap(true, std::sync::atomic::Ordering::Relaxed) => None,
            None => Some(entry.1.get_or_init(|| self.definitions(dso))),
        };
        let finish = |mut referrers: Vec<usize>| {
            referrers.retain(|&other| accept(other));
            referrers.sort_unstable();
            referrers.dedup();
            referrers
        };
        let Some(definitions) = cached else {
            // A large library with few referenced names: probe it per name.
            let referrers = if self.ids.len() < dso.defs.len() {
                (self.ids.iter())
                    .filter(|&(name, _)| dso.defs.contains_key(name) && lookup(name).is_some_and(&keep))
                    .flat_map(|(_, &id)| self.lists[id as usize].iter().copied())
                    .collect()
            } else {
                (dso.defs.keys().zip(slots))
                    .filter(|&(_, &slot)| keep(slot))
                    .filter_map(|(name, _)| self.ids.get(*name))
                    .flat_map(|&id| self.lists[id as usize].iter().copied())
                    .collect()
            };
            return finish(referrers);
        };
        let ends = (definitions.referrers.iter().skip(1).map(|&(_, start)| start))
            .chain(std::iter::once(definitions.at.len() as u32));
        (definitions.referrers.iter().zip(ends))
            .filter(|&(&(other, start), end)| {
                accept(other as usize)
                    && definitions.at[start as usize..end as usize].iter().any(|&at| keep(slots[at as usize]))
            })
            .map(|(&(other, _), _)| other as usize)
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
        (slots, focus): (&[usize], Option<&[u32]>),
    ) -> Self {
        if seen.plugin_reference.is_empty() {
            Self::of_impl::<false>(
                seen,
                (referrers, visible),
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                (slots, focus),
            )
        } else {
            Self::of_impl::<true>(
                seen,
                (referrers, visible),
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                (slots, None),
            )
        }
    }
    fn of_impl<const PLUGIN: bool>(
        seen: &FirstSeen,
        (referrers, visible): (&Referrers, &[usize]),
        lookup: &impl Fn(&[u8]) -> Option<usize>,
        (library, boundary, referrer_boundary, common_boundary): (usize, usize, usize, usize),
        dso: &SharedObject<'link>,
        (slots, focus): (&[usize], Option<&[u32]>),
    ) -> Self {
        let accepts = |name: &[u8], symbol: &DsoSym<'_>, slot: usize| {
            (if PLUGIN {
                seen.reference_at(slot, name, symbol, library, boundary) < boundary
            } else {
                seen.reference[slot] < boundary
            }) && seen.definition[slot] >= library
                || seen.common[slot] < common_boundary
                    && dso.displaces_common(symbol)
                    && seen.strong_definition[slot]
                        >= if seen.common[slot] < library { library } else { common_boundary }
        };
        // What `accepts` can say without the record: most names fail here.
        let may_accept = |slot: usize| {
            (PLUGIN || seen.reference[slot] < boundary) && seen.definition[slot] >= library
                || seen.common[slot] < common_boundary
                    && seen.strong_definition[slot]
                        >= if seen.common[slot] < library { library } else { common_boundary }
        };
        let mut guarded = Vec::new();
        let mut visit = |name, index, slot| {
            if may_accept(slot)
                && let Some(&symbol) = dso.defs.record(index)
                && accepts(name, symbol, slot)
            {
                guarded.push((name, symbol, slot));
            }
        };
        let walked = match focus.filter(|_| dso.defs.key_count() == slots.len()) {
            Some(focus) => {
                for &at in focus {
                    if let Some((name, index)) = dso.defs.key_at(at as usize) {
                        visit(name, index, slots[at as usize]);
                    }
                }
                true
            }
            None => {
                let mut at = 0;
                dso.defs.for_each_key(0..dso.defs.key_count(), |name, index| {
                    visit(name, index, slots[at]);
                    at += 1;
                })
            }
        };
        if !walked {
            guarded = (dso.defs.iter().zip(slots))
                .filter(|&((&name, symbol), &slot)| accepts(name, symbol, slot))
                .map(|((&name, &symbol), &slot)| (name, symbol, slot))
                .collect();
        }
        let referrers = referrers.collect(
            (library, dso, slots),
            lookup,
            |slot| seen.definition[slot] >= library,
            |other| other < referrer_boundary && other != library && visible.binary_search(&other).is_ok(),
        );
        Self { guarded, referrers }
    }
}
