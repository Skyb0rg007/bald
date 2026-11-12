//! Filter immutable first-read facts without changing demand-query publication order.
use crate::FirstSeen;
use bald_dynamic::{DsoSym, SharedObject};
use rustc_hash::FxHashMap;

/// Strongly referenced names and their shared referrers, in input order.
pub type ReferrerIndex = FxHashMap<Box<[u8]>, Vec<usize>>;

pub struct Candidates<'link> {
    /// Definitions in table order whose positions allow reference or COMMON demand.
    pub guarded: Vec<(&'link [u8], &'link DsoSym<'link>, usize)>,
    pub referrers: Vec<usize>,
}
impl<'link> Candidates<'link> {
    pub fn of(
        seen: &FirstSeen,
        (index, visible): (&ReferrerIndex, &[usize]),
        lookup: impl Fn(&[u8]) -> Option<usize>,
        (library, boundary, referrer_boundary, common_boundary): (usize, usize, usize, usize),
        dso: &SharedObject<'link>,
        slots: &[usize],
    ) -> Self {
        if seen.plugin_reference.is_empty() {
            Self::of_impl::<false>(
                seen,
                (index, visible),
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                slots,
            )
        } else {
            Self::of_impl::<true>(
                seen,
                (index, visible),
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                slots,
            )
        }
    }
    fn of_impl<const PLUGIN: bool>(
        seen: &FirstSeen,
        (index, visible): (&ReferrerIndex, &[usize]),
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
        let mut referrers: Vec<usize> = if index.len() < dso.defs.len() {
            let mut referrers = Vec::new();
            for (name, libraries) in index {
                let name = &**name;
                // Raw names recover the same Interest slots without replaying wraps.
                if dso.defs.contains_key(name) && lookup(name).is_some_and(|slot| seen.definition[slot] >= library) {
                    referrers.extend(libraries.iter().copied().filter(|&other| {
                        other < referrer_boundary && other != library && visible.binary_search(&other).is_ok()
                    }));
                }
            }
            referrers
        } else {
            (dso.defs.keys().zip(slots))
                .filter(|&(_, &slot)| seen.definition[slot] >= library)
                .filter_map(|(name, _)| index.get(*name))
                .flatten()
                .copied()
                .filter(|&other| other < referrer_boundary && other != library && visible.binary_search(&other).is_ok())
                .collect()
        };
        referrers.sort_unstable();
        referrers.dedup();
        Self { guarded, referrers }
    }
}
