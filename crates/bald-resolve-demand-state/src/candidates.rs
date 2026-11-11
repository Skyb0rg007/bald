//! Filter immutable first-read facts without changing demand-query publication order.
use crate::{FirstSeen, PluginRescan};
use bald_dynamic::{DsoSym, SharedObject};
use rustc_hash::FxHashMap;

pub struct Candidates<'link> {
    /// Definitions in table order whose positions allow reference or COMMON demand.
    pub guarded: Vec<(&'link [u8], &'link DsoSym<'link>, usize)>,
    pub referrers: Vec<usize>,
}
impl<'link> Candidates<'link> {
    /// The native-only use was already answered before the plugin ran.
    /// A default-version alias may not acquire that later regular-use flag
    /// on reload; an original IR use has its own distinct alias policy.
    pub fn settled_native_version<'a>(
        (name, symbol, slot, reference, library): (&[u8], &DsoSym<'_>, usize, usize, usize),
        policy: Option<&PluginRescan>,
        mut later: impl Iterator<Item = &'a SharedObject<'link>>,
    ) -> bool
    where
        'link: 'a,
    {
        reference >= library
            && !name.contains(&b'@')
            && policy.is_some_and(|policy| !policy.inputs.is_empty() && !policy.original.contains(&slot))
            && later.any(|other| {
                other.definition(name).is_some_and(|provider| symbol.version.is_some() || provider.version.is_some())
            })
    }
    pub fn of(
        seen: &FirstSeen,
        index: &FxHashMap<&[u8], Vec<usize>>,
        lookup: impl Fn(&[u8]) -> Option<usize>,
        (library, boundary, referrer_boundary, common_boundary): (usize, usize, usize, usize),
        dso: &SharedObject<'link>,
        slots: &[usize],
        policy: Option<&PluginRescan>,
    ) -> Self {
        if seen.plugin_reference.is_empty() {
            Self::of_impl::<false>(
                seen,
                index,
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                slots,
                policy,
            )
        } else {
            Self::of_impl::<true>(
                seen,
                index,
                &lookup,
                (library, boundary, referrer_boundary, common_boundary),
                dso,
                slots,
                policy,
            )
        }
    }
    fn of_impl<const PLUGIN: bool>(
        seen: &FirstSeen,
        index: &FxHashMap<&[u8], Vec<usize>>,
        lookup: &impl Fn(&[u8]) -> Option<usize>,
        (library, boundary, referrer_boundary, common_boundary): (usize, usize, usize, usize),
        dso: &SharedObject<'link>,
        slots: &[usize],
        policy: Option<&PluginRescan>,
    ) -> Self {
        let guarded = (dso.defs.iter().zip(slots))
            .filter(|&((&name, symbol), &slot)| {
                (if PLUGIN {
                    seen.reference_at(slot, name, symbol, library, boundary) < boundary
                } else {
                    seen.reference[slot] < boundary
                }) && seen.definition_at(slot, policy) >= library
                    || seen.common[slot] < common_boundary
                        && dso.displaces_common(symbol)
                        && seen.strong_definition[slot]
                            >= if seen.common[slot] < library { library } else { common_boundary }
            })
            .map(|((&name, &symbol), &slot)| (name, symbol, slot))
            .collect();
        let mut referrers: Vec<usize> = if index.len() < dso.defs.len() {
            let mut referrers = Vec::new();
            for (&name, libraries) in index {
                // Raw names recover the same Interest slots without replaying wraps.
                if dso.defs.contains_key(name) && lookup(name).is_some_and(|slot| seen.definition[slot] >= library) {
                    referrers.extend(
                        libraries.iter().copied().filter(|&other| other < referrer_boundary && other != library),
                    );
                }
            }
            referrers
        } else {
            (dso.defs.keys().zip(slots))
                .filter(|&(_, &slot)| seen.definition[slot] >= library)
                .filter_map(|(name, _)| index.get(name))
                .flatten()
                .copied()
                .filter(|&other| other < referrer_boundary && other != library)
                .collect()
        };
        referrers.sort_unstable();
        referrers.dedup();
        Self { guarded, referrers }
    }
}
